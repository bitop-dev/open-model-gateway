//! The output check of a generation request's delivered attempt
//! (docs/guardrails-design.md §7 "Monitor"): its output text is collected as
//! it is forwarded and scanned once, after the response ended.
//!
//! - **Never in the response's way.** Collecting is a copy of each event's
//!   text, taken after the event is validated and before it is yielded; the
//!   event itself is forwarded unchanged, in order, without waiting. The
//!   scan and the insert run in a task of their own, which owns only the
//!   copy: the stream's upstream, its settlement and its concurrency permit
//!   are never held for them, so a client drop cancels the upstream exactly
//!   as it does without output rules.
//! - **Handed off on drop.** The check starts when its [`OutputCheck`] is
//!   dropped: at `Done`, at the stream's first error, or when the client
//!   drops the stream (what was received until then is scanned). A complete
//!   response is handed off once settled.
//! - **Bounded.** At most `OUTPUT_PENDING` checks per replica run or wait at
//!   once; beyond them an output is not scanned or recorded, only counted.
//!   A large scan, or one with custom patterns or personal data, takes one of
//!   the `OUTPUT_SCANS` slots (never an input slot), waiting at most
//!   `limits::WAIT`; without one every output rule records `skipped`. The
//!   scan's custom patterns and personal data run within the decision budget
//!   (250 ms), and the insert within `RECORD_DEADLINE`.
//! - **Recorded, never refused.** Monitor never withholds output: the check
//!   cannot fail or delay the request. A failed insert is a fixed-reason log
//!   line and a metric. Checks still pending at shutdown or a crash are lost.
//!   Rows do not count toward the key's bound of unadmitted recorded requests
//!   (the request was admitted).
//! - **Memory only.** The text is never logged, stored, put in an error or a
//!   metric label: what is recorded is the rule, the category, the kind and a
//!   count.
use std::sync::Arc;
use std::time::Duration;

use uuid::Uuid;

use super::guardrails::{GuardrailRecord, LARGE_INPUT, PERSONAL_INLINE, rows};
use super::repository::InferenceRepository;
use super::types::{ChatEvent, ChatResponse};
use crate::auth::Principal;
use crate::guardrails::enforce::{Decision, Policy};
use crate::guardrails::limits::{self, OUTPUT_CHECKS, OUTPUT_SCANS};
use crate::guardrails::output::OutputText;

/// The longest an output check's insert may take.
const RECORD_DEADLINE: Duration = Duration::from_secs(3);

/// A request whose workspace has output rules: what its delivered attempt's
/// check needs.
pub(super) struct OutputWatch {
    pub(super) policy: Arc<Policy>,
    pub(super) cap: usize,
}

/// The facts the check records with its decision.
struct Facts {
    repository: Arc<dyn InferenceRepository>,
    policy: Arc<Policy>,
    principal: Principal,
    request_id: Uuid,
    operation: &'static str,
    model: String,
    streamed: bool,
}

/// One delivered attempt's output check: collects its text, and is handed
/// off to be scanned and recorded when dropped.
pub(super) struct OutputCheck {
    text: OutputText,
    facts: Option<Facts>,
}

impl OutputCheck {
    pub(super) fn new(
        watch: &OutputWatch,
        repository: Arc<dyn InferenceRepository>,
        principal: Principal,
        request_id: Uuid,
        operation: &'static str,
        model: &str,
        streamed: bool,
    ) -> Self {
        Self {
            text: OutputText::new(watch.cap),
            facts: Some(Facts {
                repository,
                policy: Arc::clone(&watch.policy),
                principal,
                request_id,
                operation,
                model: model.to_owned(),
                streamed,
            }),
        }
    }
    /// Read a streamed event the client receives (never changed).
    pub(super) fn observe(&mut self, event: &ChatEvent) {
        self.text.observe(event);
    }
    /// Read a complete response the client receives.
    pub(super) fn complete(mut self, response: &ChatResponse) {
        self.text = OutputText::of_response(response, self.text.cap());
    }
}

impl Drop for OutputCheck {
    fn drop(&mut self) {
        let Some(facts) = self.facts.take() else {
            return;
        };
        let text = std::mem::replace(&mut self.text, OutputText::new(0));
        let Ok(pending) = OUTPUT_CHECKS.try_acquire() else {
            crate::metrics::METRICS.guardrail_output_unrecorded("busy");
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            crate::metrics::METRICS.guardrail_output_unrecorded("no_runtime");
            return;
        };
        runtime.spawn(async move {
            let _pending = pending;
            check(facts, text).await;
        });
    }
}

/// Scan `text` under the output rules and record what they found.
async fn check(facts: Facts, text: OutputText) {
    let policy = Arc::clone(&facts.policy);
    let large = text.len() > LARGE_INPUT
        || policy.output_has_custom()
        || (policy.output_has_personal() && text.len() > PERSONAL_INLINE);
    let decision = if large {
        match OUTPUT_SCANS.acquire(facts.principal.workspace_id).await {
            Ok(slot) => {
                let scan = tokio::task::spawn_blocking(move || {
                    let _slot = slot;
                    timed(|| policy.decide_output(&text))
                });
                scan.await.unwrap_or_else(|_| facts.policy.output_skipped())
            }
            Err(limits::NoSlot) => {
                crate::metrics::METRICS.guardrail_output_unrecorded("no_slot");
                policy.output_skipped()
            }
        }
    } else {
        timed(|| policy.decide_output(&text))
    };
    record(&facts, &decision).await;
}

fn timed(decide: impl FnOnce() -> Decision) -> Decision {
    let started = std::time::Instant::now();
    let decision = decide();
    crate::metrics::METRICS.guardrail_detector_seconds("pattern", started.elapsed());
    decision
}

async fn record(facts: &Facts, decision: &Decision) {
    let (events, omitted) = rows(decision, "output");
    if events.is_empty() {
        return;
    }
    let record = GuardrailRecord {
        root_request_id: facts.request_id,
        principal: facts.principal,
        operation: facts.operation,
        model: &facts.model,
        streamed: facts.streamed,
        stage: "output",
        events: &events,
        omitted,
    };
    let written =
        tokio::time::timeout(RECORD_DEADLINE, facts.repository.record_guardrails(&record)).await;
    if !matches!(written, Ok(Ok(()))) {
        crate::metrics::METRICS.guardrail_output_unrecorded("record_failed");
        tracing::warn!(
            request_id = %facts.request_id,
            "guardrail output decisions were not recorded"
        );
    }
}

impl super::Engine {
    /// The workspace's output rules, when it has any (the policy is the one
    /// the request's guardrail step read: a cache hit).
    pub(super) async fn output_watch(
        &self,
        principal: &Principal,
    ) -> Result<Option<OutputWatch>, super::error::InferenceError> {
        let policy = self.repository.guardrails(principal.workspace_id).await?;
        Ok(policy.watches_output().then(|| OutputWatch {
            policy,
            cap: self.limits.guardrail_max_output_bytes,
        }))
    }
    /// The output check of the attempt `scope` delivers.
    pub(super) fn output_check(
        &self,
        scope: &super::attempt::RequestScope<'_>,
    ) -> Option<OutputCheck> {
        scope.output.map(|watch| {
            OutputCheck::new(
                watch,
                self.repository.clone(),
                scope.principal,
                scope.request_id,
                scope.operation,
                &scope.request.model,
                scope.streamed,
            )
        })
    }
}
