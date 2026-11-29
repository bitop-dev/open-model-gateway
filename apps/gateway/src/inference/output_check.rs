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
//!   database connections runs at once (`OutputLimits::records`,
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

use super::error::InferenceError;
use super::guardrails::{GuardrailRecord, LARGE_INPUT, PERSONAL_INLINE, rows};
use super::types::{ApiProtocol, ChatEvent, ChatResponse};
use crate::auth::Principal;
use crate::guardrails::enforce::{Decision, Policy};
use crate::guardrails::limits::{self, HeldBytes, LOCAL_OUTPUT_SCANS, OUTPUT_CHECKS, OUTPUT_SCANS};
use crate::guardrails::output::OutputText;

/// The longest an output check's insert may take.
const RECORD_DEADLINE: Duration = Duration::from_secs(3);
/// The longest a check after the response may take: a rule's largest
/// `timeout_ms` (`guardrails::write`).
const MONITOR_BOUND: Duration = Duration::from_secs(30);
/// How long after the request's deadline a stream's check is handed off if
/// the stream has not ended: the deadline watchdog (`deadline_stream`) has
/// taken the upstream by then, so no event is forwarded unread.
const AFTER_DEADLINE: Duration = Duration::from_secs(1);

/// A request whose workspace has output rules: what its delivered attempt's
/// check needs.
pub(super) struct OutputWatch {
    pub(super) policy: Arc<Policy>,
    pub(super) cap: usize,
    /// A streamed request under a block rule: the first chunk of held output,
    /// reserved before its attempt is sent; taken by the delivered attempt.
    pub(super) held: Mutex<Option<HeldBytes>>,
    /// Its block rules let it run unheld (fail-open, no room in the
    /// held-output budget): they record `skipped`.
    pub(super) released: bool,
}

/// The facts the check records with its decision.
pub(super) struct Facts {
    pub(super) engine: super::Engine,
    pub(super) policy: Arc<Policy>,
    pub(super) principal: Principal,
    pub(super) request_id: Uuid,
    operation: &'static str,
    model: String,
    streamed: bool,
}

/// What is handed off: the copy and the facts.
pub(super) struct Collected {
    pub(super) text: OutputText,
    pub(super) facts: Facts,
    /// The output was not held although a block rule applies (released
    /// fail-open): those rules record `skipped`.
    pub(super) released: bool,
    /// The stream reached its end or its error, with its client still
    /// reading ([`OutputCheck::ended`]). A stream handed off without it was
    /// dropped by its client, or its client stopped reading until the
    /// deadline hand-off: no model rule's detector call starts for it.
    pub(super) ended: bool,
}
impl Collected {
    /// Start the check (once).
    fn hand_off(mut self) {
        // An empty output is not checked, unless its block rules let it
        // through unheld (they record that).
        if self.text.is_empty() && !self.text.overflowed() && !self.released {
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
            let left = self.facts.streamed && !self.ended;
            check(self.facts, self.text, self.released, left).await;
        });
    }
}

/// One delivered attempt's output check: collects its text, and hands it
/// off when dropped (or at the deadline, whichever comes first).
pub(super) struct OutputCheck {
    pub(super) collected: Arc<Mutex<Option<Collected>>>,
    /// The held events of a stream under a block rule (`output_hold`).
    pub(super) hold: Option<super::output_hold::Hold>,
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
            hold: None,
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
    /// The stream reached its end or its error while its client read it:
    /// hand its copy off (when there is one) as one whose client is still
    /// there.
    pub(super) fn ended(check: Option<Self>) {
        let Some(check) = check else { return };
        if let Some(c) = lock(&check.collected).as_mut() {
            c.ended = true;
        }
    }
    /// Read a complete response the client receives, and hand it off; under
    /// a block rule, decide on it first (within `deadline`): `Err` withholds
    /// it (the attempt was settled and is charged).
    pub(super) async fn complete(
        self,
        response: &ChatResponse,
        deadline: tokio::time::Instant,
    ) -> Result<(), InferenceError> {
        let taken = {
            let mut slot = lock(&self.collected);
            if let Some(c) = slot.as_mut() {
                c.text.read_response(response);
            }
            slot.take_if(|c| c.facts.policy.holds_output() && !c.released)
        };
        let Some(Collected { text, facts, .. }) = taken else {
            return Ok(());
        };
        let refusal = super::output_hold::decided(facts, text, deadline).await;
        refusal.map_or(Ok(()), |r| Err(InferenceError::Guardrail(r)))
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

pub(super) fn lock(
    slot: &Mutex<Option<Collected>>,
) -> std::sync::MutexGuard<'_, Option<Collected>> {
    slot.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Scan `text` under the output rules and record what they found, after
/// the response: what a block rule finds here was not withheld (the client
/// left, the upstream failed, or the rule let it through fail-open), so it is
/// recorded as `monitored` and refuses nothing; a block rule that let the
/// output through records `skipped`.
async fn check(facts: Facts, text: OutputText, released: bool, left: bool) {
    let overflowed = text.overflowed();
    // After the response: bounded like a rule's longest timeout, so a hung
    // detector never keeps a pending check.
    let bound = tokio::time::Instant::now() + MONITOR_BOUND;
    // No detector call starts for output no one receives, so those model
    // rules record `skipped`: held output that reaches this check was never
    // delivered (its client dropped the stream, its upstream failed, or the
    // deadline took it), and a stream its client dropped (`left`) has no one
    // reading. Output delivered to a client still there (monitor rules, or
    // block rules that let it through unheld) is judged as received.
    let audience = if left || (facts.policy.holds_output() && !released) {
        super::output_hold::Audience::gone()
    } else {
        super::output_hold::Audience::default()
    };
    let mut decision = facts
        .engine
        .decide_output(
            &facts.policy,
            &facts.principal,
            facts.request_id,
            Arc::new(text),
            bound,
            &audience,
        )
        .await;
    if facts.policy.holds_output() {
        decision = decision.undelivered();
        if released && !overflowed {
            // Once per block rule (a decision without a slot has its own).
            let released: Vec<_> = facts
                .policy
                .output_released()
                .into_iter()
                .filter(|r| {
                    !decision
                        .events
                        .iter()
                        .any(|e| e.rule_id == r.rule_id && e.action == r.action)
                })
                .collect();
            decision.events.extend(released);
        }
    }
    record(&facts, &decision).await;
}

impl super::Engine {
    /// The output rules' decision on what one attempt delivered: the one
    /// call through which output is decided, after the response (monitor) or
    /// before it is released (block), within `deadline` (past it, as without
    /// a slot). Pattern rules run inline when the scan is small, else in an
    /// output scan slot (never an input slot), waiting at most
    /// `limits::WAIT`; without one the decision is `Policy::output_skipped`
    /// (a fail-closed block rule refuses). Then the output model rules
    /// (#844), through detector calls of the client request `parent` billed
    /// to `principal` (`Engine::output_model_stage`). `audience` says
    /// whether the client is still there: once it left, no work that costs
    /// money (a detector model's call) starts.
    pub(super) async fn decide_output(
        &self,
        policy: &Arc<Policy>,
        principal: &Principal,
        parent: Uuid,
        text: Arc<OutputText>,
        deadline: tokio::time::Instant,
        audience: &super::output_hold::Audience,
    ) -> Decision {
        let decided = async {
            let mut decision = self
                .decide_patterns(policy, principal.workspace_id, Arc::clone(&text))
                .await;
            let stage = super::guardrails::ModelStage {
                parent,
                workload: crate::guardrails::policy::Workload::Generation,
                deadline,
            };
            self.output_model_stage(principal, policy, stage, &text, audience, &mut decision)
                .await;
            decision
        };
        tokio::time::timeout_at(deadline, decided)
            .await
            .unwrap_or_else(|_| policy.output_skipped())
    }
    async fn decide_patterns(
        &self,
        policy: &Arc<Policy>,
        workspace: Uuid,
        text: Arc<OutputText>,
    ) -> Decision {
        #[cfg(all(test, feature = "integration-tests"))]
        {
            let gate = DECIDING
                .lock()
                .unwrap()
                .take_if(|(of, _, _)| *of == workspace);
            if let Some((_, entered, proceed)) = gate {
                entered.notify_one();
                proceed.notified().await;
            }
        }
        // Only the pattern rules: the model rules decide after this pass.
        if !policy.output_has_patterns() {
            return Decision {
                output: true,
                ..Decision::default()
            };
        }
        let large = text.len() > LARGE_INPUT
            || policy.output_has_custom()
            || (policy.output_has_personal() && text.len() > PERSONAL_INLINE);
        if !large {
            return timed(|| policy.decide_output(&text));
        }
        let slots = if policy.output_is_local() {
            &LOCAL_OUTPUT_SCANS
        } else {
            &OUTPUT_SCANS
        };
        match slots.acquire(workspace).await {
            Ok(slot) => {
                let scan = Arc::clone(policy);
                let decided = tokio::task::spawn_blocking(move || {
                    let _slot = slot;
                    timed(|| scan.decide_output(&text))
                });
                decided
                    .await
                    .unwrap_or_else(|_| policy.output_patterns_skipped())
            }
            Err(limits::NoSlot) => {
                crate::metrics::METRICS.guardrail_output_unrecorded("no_slot");
                policy.output_patterns_skipped()
            }
        }
    }
}

fn timed(decide: impl FnOnce() -> Decision) -> Decision {
    let started = std::time::Instant::now();
    let decision = decide();
    crate::metrics::METRICS.guardrail_detector_seconds("pattern", started.elapsed());
    decision
}

/// Record a decision now (the caller's task).
pub(super) async fn record_now(facts: &Facts, decision: &Decision) {
    record(facts, decision).await;
}

async fn record(facts: &Facts, decision: &Decision) {
    let (events, omitted) = rows(decision, "output");
    if events.is_empty() {
        return;
    }
    let Ok(Ok(_writing)) =
        tokio::time::timeout(limits::WAIT, facts.engine.output_records.acquire()).await
    else {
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
    let written = tokio::time::timeout(
        RECORD_DEADLINE,
        facts.engine.repository.record_guardrails(&record),
    )
    .await;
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
            cap: self.limits.guardrail_output.max_output_bytes,
            held: Mutex::new(None),
            released: false,
        })
    }
    /// For a streamed request under a block rule, before any attempt is
    /// sent: the first chunk of held output. Without room in the budget, a
    /// fail-closed block rule refuses the request (retryable
    /// `guardrail_unavailable`; nothing reserved, sent or charged, and no
    /// row written, as when no input scan slot is free); otherwise it runs
    /// unheld and its block rules record `skipped`.
    pub(super) fn hold_output(
        &self,
        watch: Option<&mut OutputWatch>,
        principal: &Principal,
        streamed: bool,
    ) -> Result<(), InferenceError> {
        let Some(watch) = watch.filter(|w| streamed && w.policy.holds_output()) else {
            return Ok(());
        };
        if let Some(held) = self.held_output.reserve(principal.workspace_id) {
            *watch
                .held
                .get_mut()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(held);
            return Ok(());
        }
        crate::metrics::METRICS.guardrail_unscanned("held_full");
        // Before anything is sent: a refusal of the request (stage `input`,
        // retryable), not of output, which was never generated.
        if let Some(refusal) = watch.policy.output_skipped().refusal {
            return Err(InferenceError::Guardrail(
                crate::guardrails::enforce::Refusal {
                    output: false,
                    ..refusal
                },
            ));
        }
        watch.released = true;
        Ok(())
    }
    /// The output check of the attempt `scope` delivers; a stream's is
    /// handed off at the request's deadline at the latest, held or not: a
    /// held stream's hold ends before then, and one released unchecked
    /// (`fail_open`) mid-stream then holds its copy like a monitor stream.
    pub(super) fn output_check(
        &self,
        scope: &super::attempt::RequestScope<'_>,
    ) -> Option<OutputCheck> {
        let watch = scope.output?;
        // Translated reasoning reaches only a Messages client that asked
        // for thinking (`protocols::messages`); no other protocol shows it.
        let reasoning = scope.protocol == ApiProtocol::Messages && scope.request.shows_thinking();
        let collected = Collected {
            ended: false,
            text: OutputText::new(watch.cap).reading_reasoning(reasoning),
            facts: Facts {
                engine: self.clone(),
                policy: Arc::clone(&watch.policy),
                principal: scope.principal,
                request_id: scope.request_id,
                operation: scope.operation,
                model: scope.request.model.clone(),
                streamed: scope.streamed,
            },
            released: watch.released,
        };
        let held = scope
            .streamed
            .then(|| lock_held(&watch.held).take())
            .flatten();
        let mut check = OutputCheck::new(collected, scope.streamed.then_some(scope.deadline));
        let fallback = watch.policy.output_skipped().refusal;
        check.hold = held.map(|held| super::output_hold::Hold::new(held, watch.cap, fallback));
        Some(check)
    }
}

/// Tests: the next output decision of the workspace says it began, then
/// waits to be let go (a stub where a model detector's call would be made).
#[cfg(all(test, feature = "integration-tests"))]
pub(super) type Gate = (Uuid, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>);
#[cfg(all(test, feature = "integration-tests"))]
pub(super) static DECIDING: std::sync::Mutex<Option<Gate>> = std::sync::Mutex::new(None);

fn lock_held(held: &Mutex<Option<HeldBytes>>) -> std::sync::MutexGuard<'_, Option<HeldBytes>> {
    held.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
