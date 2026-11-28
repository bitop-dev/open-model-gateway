//! The output check of a generation request's delivered attempt
//! (docs/guardrails-design.md §7 "Monitor", §14 "Output monitor (#842)"): its
//! output text is collected as it is forwarded and scanned once, after the
//! response ended.
//!
//! - **Never in the response's way.** Collecting is a copy of each event's
//!   text, taken after the event is validated and before it is yielded; the
//!   event itself is forwarded unchanged, in order, without waiting. The
//!   scan and the insert run in a task of their own, which owns only the
//!   copy: the stream's upstream, its settlement and its concurrency permit
//!   are never held for them, so a client drop cancels the upstream exactly
//!   as it does without output rules.
//! - **What the client receives.** Translated reasoning is read only when the
//!   client is shown it (a Messages request that asked for thinking): other
//!   protocols, and Messages without thinking, never forward it.
//! - **Handed off once.** The check starts at `Done`, at the stream's first
//!   error, when the client drops the stream (what was received until then
//!   is scanned), or at the request's deadline, whichever comes first: a
//!   client that stops reading never keeps the copy past the deadline (one
//!   second after it: the deadline watchdog has stopped the stream by then,
//!   so nothing is forwarded after the copy is taken). A
//!   complete response is handed off once settled. An empty output that was
//!   not cut is not checked.
//! - **Bounded.** At most `OUTPUT_PENDING` checks per replica run or wait at
//!   once; beyond them an output is not scanned or recorded, only counted. A
//!   large scan, or one with custom patterns or personal data, takes an
//!   output scan slot (never an input slot; local-layer rules in their own
//!   pool, as on input), waiting at most `limits::WAIT`; without one every
//!   output rule records `skipped`. Custom patterns and personal data scan
//!   within the decision budget (250 ms). At most one insert per ten
//!   database connections runs at once (`EngineLimits::guardrail_output_records`,
//!   at least one; waiting at most `limits::WAIT`), each within
//!   `RECORD_DEADLINE`, so output rows never take more of the database pool
//!   that settlement and authentication share. A workspace has at most
//!   `OUTPUT_PENDING_PER_WORKSPACE` checks in flight, so one workspace's
//!   traffic never takes every other's.
//! - **Recorded, never refused.** Monitor never withholds output: the check
//!   cannot fail or delay the request. An output that was not recorded is a
//!   fixed-reason log line or a metric. Checks still pending at shutdown or a
//!   crash are lost. Rows do not count toward the key's bound of unadmitted
//!   recorded requests (the request was admitted).
//! - **Memory only.** The text is never logged, stored, put in an error or a
//!   metric label: what is recorded is the rule, the category, the kind and a
//!   count.
use std::sync::{Arc, Mutex};
use std::time::Duration;

use uuid::Uuid;

use super::guardrails::{GuardrailRecord, LARGE_INPUT, PERSONAL_INLINE, rows};
use super::repository::InferenceRepository;
use super::types::{ApiProtocol, ChatEvent, ChatResponse};
use crate::auth::Principal;
use crate::guardrails::enforce::{Decision, Policy};
use crate::guardrails::limits::{self, LOCAL_OUTPUT_SCANS, OUTPUT_CHECKS, OUTPUT_SCANS};
use crate::guardrails::output::OutputText;

/// The longest an output check's insert may take.
const RECORD_DEADLINE: Duration = Duration::from_secs(3);
/// How long after the request's deadline a stream's check is handed off if
/// the stream has not ended: the deadline watchdog (`deadline_stream`) has
/// taken the upstream by then, so no event is forwarded unread.
const AFTER_DEADLINE: Duration = Duration::from_secs(1);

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
    records: Arc<tokio::sync::Semaphore>,
}

/// What is handed off: the copy and the facts.
struct Collected {
    text: OutputText,
    facts: Facts,
}
impl Collected {
    /// Start the check (once).
    fn hand_off(mut self) {
        if self.text.is_empty() && !self.text.overflowed() {
            return;
        }
        let Some(pending) = OUTPUT_CHECKS.try_enter(self.facts.principal.workspace_id) else {
            crate::metrics::METRICS.guardrail_output_unrecorded("busy");
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            crate::metrics::METRICS.guardrail_output_unrecorded("no_runtime");
            return;
        };
        runtime.spawn(async move {
            let _pending = pending;
            self.text.shrink();
            check(self.facts, self.text).await;
        });
    }
}

/// One delivered attempt's output check: collects its text, and hands it
/// off when dropped (or at the deadline, whichever comes first).
pub(super) struct OutputCheck {
    collected: Arc<Mutex<Option<Collected>>>,
    deadline: Option<tokio::task::JoinHandle<()>>,
    /// An event was forwarded after the deadline hand-off took the copy
    /// (counted once per stream).
    late: bool,
}

impl OutputCheck {
    /// A check whose copy is handed off at `deadline` at the latest.
    fn new(collected: Collected, deadline: Option<tokio::time::Instant>) -> Self {
        let collected = Arc::new(Mutex::new(Some(collected)));
        let deadline = deadline.map(|at| {
            let weak = Arc::downgrade(&collected);
            tokio::spawn(async move {
                tokio::time::sleep_until(at + AFTER_DEADLINE).await;
                if let Some(slot) = weak.upgrade() {
                    let taken = lock(&slot).take();
                    if let Some(collected) = taken {
                        collected.hand_off();
                    }
                }
            })
        });
        Self {
            collected,
            deadline,
            late: false,
        }
    }
    /// Read a streamed event the client receives (never changed).
    pub(super) fn observe(&mut self, event: &ChatEvent) {
        match lock(&self.collected).as_mut() {
            Some(c) => c.text.observe(event),
            // The deadline hand-off took the copy and the stream still
            // forwards (its watchdog was starved past `AFTER_DEADLINE`): the
            // event goes out unread, which is counted once.
            None if !self.late => {
                self.late = true;
                crate::metrics::METRICS.guardrail_output_unrecorded("late");
            }
            None => {}
        }
    }
    /// Read a complete response the client receives, and hand it off.
    pub(super) fn complete(self, response: &ChatResponse) {
        if let Some(c) = lock(&self.collected).as_mut() {
            c.text.read_response(response);
        }
    }
}

impl Drop for OutputCheck {
    fn drop(&mut self) {
        if let Some(task) = self.deadline.take() {
            task.abort();
        }
        let taken = lock(&self.collected).take();
        if let Some(collected) = taken {
            collected.hand_off();
        }
    }
}

fn lock(slot: &Mutex<Option<Collected>>) -> std::sync::MutexGuard<'_, Option<Collected>> {
    slot.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Scan `text` under the output rules and record what they found.
async fn check(facts: Facts, text: OutputText) {
    let policy = Arc::clone(&facts.policy);
    let large = text.len() > LARGE_INPUT
        || policy.output_has_custom()
        || (policy.output_has_personal() && text.len() > PERSONAL_INLINE);
    let decision = if large {
        let slots = if policy.output_is_local() {
            &LOCAL_OUTPUT_SCANS
        } else {
            &OUTPUT_SCANS
        };
        match slots.acquire(facts.principal.workspace_id).await {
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
    let Ok(Ok(_writing)) = tokio::time::timeout(limits::WAIT, facts.records.acquire()).await else {
        crate::metrics::METRICS.guardrail_output_unrecorded("busy");
        return;
    };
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
            workspace_id = %facts.principal.workspace_id,
            "guardrail output decisions were not recorded"
        );
    }
}

impl super::Engine {
    /// The output rules of `policy` (the one the request's guardrail step
    /// read), when it has any.
    pub(super) fn output_watch(&self, policy: &Arc<Policy>) -> Option<OutputWatch> {
        policy.watches_output().then(|| OutputWatch {
            policy: Arc::clone(policy),
            cap: self.limits.guardrail_max_output_bytes,
        })
    }
    /// The output check of the attempt `scope` delivers; a stream's is
    /// handed off at the request's deadline at the latest.
    pub(super) fn output_check(
        &self,
        scope: &super::attempt::RequestScope<'_>,
    ) -> Option<OutputCheck> {
        let watch = scope.output?;
        // Translated reasoning reaches only a Messages client that asked
        // for thinking (`protocols::messages`); no other protocol shows it.
        let reasoning = scope.protocol == ApiProtocol::Messages && scope.request.shows_thinking();
        let collected = Collected {
            text: OutputText::new(watch.cap).reading_reasoning(reasoning),
            facts: Facts {
                repository: self.repository.clone(),
                policy: Arc::clone(&watch.policy),
                principal: scope.principal,
                request_id: scope.request_id,
                operation: scope.operation,
                model: scope.request.model.clone(),
                streamed: scope.streamed,
                records: Arc::clone(&self.output_records),
            },
        };
        Some(OutputCheck::new(
            collected,
            scope.streamed.then_some(scope.deadline),
        ))
    }
}
