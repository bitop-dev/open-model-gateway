//! Output held until it is checked (docs/guardrails-design.md §7
//! "Block-before-sending", §14 "Output blocking (#845)"): when a workspace
//! has a `block` output rule, a streamed attempt's events are queued instead
//! of forwarded, and released or refused once the upstream ended and the
//! output rules decided.
//!
//! - **What waits.** Every event the frontend would forward is queued in
//!   order and released unchanged; nothing is synthesized. Before the
//!   release the client has only what its frontend sends when the stream
//!   opens (Responses' `response.created` and `response.in_progress`,
//!   Messages' `message_start`, all without content) and keep-alives.
//! - **Paid for.** The attempt is settled when the upstream ends, before the
//!   check, so a blocked response is charged as the provider reported it, and
//!   the request no longer counts toward its key's requests at once while it
//!   is checked. The check runs within the request's deadline; past it the
//!   stream ends with the timeout error.
//! - **Bounded.** The queue's weight (`weight`: the events' structures,
//!   every entry, their strings' capacities) stays within `QUEUE_FACTOR`
//!   times the per-attempt cap (`GATEWAY_GUARDRAIL_MAX_OUTPUT_BYTES`) and
//!   grows in `HELD_CHUNK`s of the replica's held-output budget, the first
//!   reserved before the attempt was sent. Released events and their bytes
//!   end at the request's deadline at the latest (`Released`): what a client
//!   has not read by then is dropped and the stream ends with the timeout
//!   error. The upstream transport is dropped when the upstream ends. Past the cap a fail-closed block rule stops the stream
//!   (`guardrail_output_too_large`); without room in the budget it stops it
//!   with the retryable `guardrail_unavailable`. Under `fail_open` the queue
//!   is released unchecked and the rest is forwarded as it comes, recorded
//!   `skipped`.
//! - **Stopped like a cancelled stream.** A stop drops the upstream (which
//!   cancels it) and settles the attempt failed with what the provider had
//!   reported: the rest is unknown and keeps its hold, never zero.
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use super::error::InferenceError;
use super::guardrails::{Judged, OutputCalls};
use super::output_check::{Check, Collected, OutputCheck, lock};
use super::types::{ChatEvent, ToolCallDelta};
use crate::guardrails::enforce::{Decision, Refusal};
use crate::guardrails::limits::{HeldBytes, OUTPUT_CHECKS, PendingCheck};
use crate::guardrails::output::OutputText;

/// A held stream's queue may weigh at most this many times the per-attempt
/// cap (`GATEWAY_GUARDRAIL_MAX_OUTPUT_BYTES`): its events' framing beside
/// the text the rules read. A native Messages text delta of a few
/// characters weighs about 200 bytes held, so at the default 4 MiB cap
/// (64 MiB) a stream of about 330,000 events is held before it stops; a
/// workspace's whole share of the default budget is the same 64 MiB.
pub(super) const QUEUE_FACTOR: usize = 16;

/// An event as it waits in a hold: the same content in a compact form
/// (`ChatEvent` keeps usage inline, about half a kilobyte per event; a
/// native block's tree is several times its JSON), turned back into the
/// same event when it is released (a block's JSON parses to the same tree,
/// its maps being ordered).
pub(super) enum HeldEvent {
    Delta(Option<Box<str>>, Box<[ToolCallDelta]>),
    Reasoning(Box<str>),
    MessagesBlock(Box<str>),
    MessagesTree(Box<serde_json::Value>),
    Finish(crate::inference::types::FinishReason),
    Usage(Box<crate::inference::types::Usage>),
}
impl HeldEvent {
    fn of(event: ChatEvent) -> Option<Self> {
        Some(match event {
            ChatEvent::Delta { text, tool_calls } => Self::Delta(
                text.map(String::into_boxed_str),
                tool_calls.into_boxed_slice(),
            ),
            ChatEvent::Reasoning(text) => Self::Reasoning(text.into_boxed_str()),
            // A block with a fractional number keeps its tree: its JSON
            // would parse back to a float that may differ in its last bit.
            ChatEvent::MessagesBlock(v) if has_fraction(&v) => Self::MessagesTree(Box::new(v)),
            ChatEvent::MessagesBlock(v) => match serde_json::to_string(&v) {
                Ok(json) => Self::MessagesBlock(json.into_boxed_str()),
                Err(_) => Self::MessagesTree(Box::new(v)),
            },
            ChatEvent::Finish(reason) => Self::Finish(reason),
            ChatEvent::Usage(usage) => Self::Usage(Box::new(usage)),
            ChatEvent::Done => return None,
        })
    }
    /// The event again; `None` when a block's own JSON does not parse back
    /// (it always does), which ends the stream with an error.
    fn event(self) -> Option<ChatEvent> {
        Some(match self {
            Self::Delta(text, tool_calls) => ChatEvent::Delta {
                text: text.map(String::from),
                tool_calls: tool_calls.into_vec(),
            },
            Self::Reasoning(text) => ChatEvent::Reasoning(text.into()),
            Self::MessagesBlock(json) => {
                ChatEvent::MessagesBlock(serde_json::from_str(&json).ok()?)
            }
            Self::MessagesTree(v) => ChatEvent::MessagesBlock(*v),
            Self::Finish(reason) => ChatEvent::Finish(reason),
            Self::Usage(usage) => ChatEvent::Usage(*usage),
        })
    }
}
/// The policy of a check's copy (while it holds one).
fn policy_of(
    collected: &Mutex<Option<Collected>>,
) -> Option<Arc<crate::guardrails::enforce::Policy>> {
    lock(collected)
        .as_ref()
        .map(|c| Arc::clone(&c.facts.policy))
}

/// Whether a JSON tree holds a number that is not an integer.
fn has_fraction(v: &serde_json::Value) -> bool {
    match v {
        serde_json::Value::Number(n) => n.is_f64(),
        serde_json::Value::Array(items) => items.iter().any(has_fraction),
        serde_json::Value::Object(map) => map.values().any(has_fraction),
        _ => false,
    }
}

/// What is left of a check once its client is gone (it must not start paid
/// work then: `Audience::left`).
const LEFT_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

/// A streamed attempt's held events and the budget they hold.
pub(super) struct Hold {
    queue: Vec<HeldEvent>,
    bytes: usize,
    held: HeldBytes,
    /// The queue's bound (`QUEUE_FACTOR` times the cap).
    bound: usize,
    /// What a fail-closed block rule refuses with when the check cannot run
    /// (`Policy::output_skipped`); `None` when every block rule fails open.
    fallback: Option<Refusal>,
    /// Under `stop` rules only: what releases the queue as it is read
    /// (`output_stop`); `None` holds the whole response.
    stop: Option<stop::Stopping>,
}
impl Hold {
    pub(super) fn new(
        held: HeldBytes,
        cap: usize,
        fallback: Option<Refusal>,
        stop: Option<stop::Stopping>,
    ) -> Self {
        Self {
            queue: Vec::new(),
            bytes: 0,
            held,
            bound: cap.saturating_mul(QUEUE_FACTOR),
            fallback,
            stop,
        }
    }
    /// The first events a `stop` rule's window let go, with their weight.
    fn releasable(&mut self) -> Option<Vec<HeldEvent>> {
        let stop = self.stop.as_mut()?;
        let n = stop.releasable();
        if n == 0 {
            return None;
        }
        stop.released(n);
        let out: Vec<HeldEvent> = self.queue.drain(..n).collect();
        self.bytes -= out.iter().map(weight).sum::<usize>();
        Some(out)
    }
}

/// What the stream does with one event while its output is held.
pub(super) enum Step {
    /// Queued.
    Kept,
    /// The hold ended unchecked (fail-open): forward these, then the rest as
    /// it comes.
    Release(Released),
    /// The hold refused: end the stream with this error, once recorded.
    Stop(Box<Stopped>),
}

/// A stop's decision with its facts, and the text that arrived before it
/// when a rule that does not enforce will check it (else it is dropped
/// now).
fn kept(
    collected: Collected,
    decision: Decision,
) -> (super::output_check::Facts, Decision, Option<OutputText>) {
    let text = collected
        .facts
        .policy
        .has_unenforced_output()
        .then_some(collected.text);
    (collected.facts, decision, text)
}

/// What a release has not sent yet, with its held bytes; `None` once it
/// ended (sent, or the deadline).
type Left = Option<(VecDeque<HeldEvent>, Option<HeldBytes>)>;

/// A stop of a held stream: its error, sent once its decision is recorded
/// (a failed insert still stops; counted and logged).
pub(super) struct Stopped {
    error: InferenceError,
    /// The decision to record, and the text that arrived before the stop:
    /// the rules that do not enforce check it after (`check_unenforced`).
    record: Option<(
        super::output_check::Facts,
        crate::guardrails::enforce::Decision,
        Option<OutputText>,
    )>,
}
impl Stopped {
    fn unrecorded(error: InferenceError) -> Self {
        Self {
            error,
            record: None,
        }
    }
    /// Record the decision, then give the error to send; then the rules
    /// that do not enforce check what arrived before the stop, as after a
    /// monitored response. Both run in tasks of their own, so a client that
    /// leaves meanwhile cancels neither.
    pub(super) async fn recorded(self) -> InferenceError {
        let Some((facts, decision, text)) = self.record else {
            return self.error;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            crate::metrics::METRICS.guardrail_output_unrecorded("no_runtime");
            return self.error;
        };
        // One task records and then checks; the stream waits for the record
        // only, so a client that leaves during it cancels neither.
        let (done, recorded) = tokio::sync::oneshot::channel();
        runtime.spawn(async move {
            super::output_check::record_now(&facts, &decision).await;
            let _ = done.send(());
            if let Some(text) = text {
                super::output_check::check_unenforced(facts, text).await;
            }
        });
        let _ = recorded.await;
        self.error
    }
}

/// Events released from a hold, forwarded one at a time. The queue and its
/// held bytes end at the request's deadline at the latest: then what is left
/// is dropped, the bytes go back, and the stream ends with the timeout error.
pub(super) struct Released {
    left: Arc<Mutex<Left>>,
    deadline: tokio::time::Instant,
    timer: Option<tokio::task::JoinHandle<()>>,
}
impl Released {
    pub(super) fn new(
        queue: Vec<HeldEvent>,
        held: Option<HeldBytes>,
        deadline: tokio::time::Instant,
    ) -> Self {
        // Held bytes go back at the deadline by a timer; a queue without
        // them (released as a `stop` window lets it) ends at the deadline
        // when next read (`next`).
        let timed = held.is_some();
        let left = Arc::new(Mutex::new(Some((VecDeque::from(queue), held))));
        let weak = Arc::downgrade(&left);
        let runtime = tokio::runtime::Handle::try_current().ok().filter(|_| timed);
        let timer = runtime.map(|runtime| {
            runtime.spawn(async move {
                tokio::time::sleep_until(deadline).await;
                if let Some(left) = weak.upgrade() {
                    let gone = left
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take();
                    drop(gone);
                }
            })
        });
        Self {
            left,
            deadline,
            timer,
        }
    }
    /// One event that was never queued, released at once.
    fn one(event: ChatEvent, deadline: tokio::time::Instant) -> Self {
        Self::new(HeldEvent::of(event).into_iter().collect(), None, deadline)
    }
    /// The next event; `Ok(None)` once all were forwarded (the bytes go back
    /// then); `Err(Timeout)` once the deadline took what was left.
    pub(super) fn next(&mut self) -> Result<Option<ChatEvent>, InferenceError> {
        let mut left = self
            .left
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // The deadline itself, not only its timer, ends the queue.
        if tokio::time::Instant::now() >= self.deadline {
            *left = None;
        }
        let Some((queue, _)) = left.as_mut() else {
            return Err(InferenceError::Timeout);
        };
        match queue.pop_front() {
            Some(event) => match event.event() {
                Some(event) => Ok(Some(event)),
                None => {
                    *left = None;
                    Err(InferenceError::InvalidUpstream)
                }
            },
            None => {
                *left = None;
                Ok(None)
            }
        }
    }
}
impl Drop for Released {
    fn drop(&mut self) {
        if let Some(timer) = self.timer.take() {
            timer.abort();
        }
    }
}

/// What an allocator keeps beside each allocation (its header and rounding).
const ALLOCATION: usize = 32;

/// What a held event holds in memory, counted conservatively: its place in
/// the queue twice (a growing queue's spare room), every entry (empty ones
/// too), its strings, its JSON, and `ALLOCATION` per allocation.
fn weight(event: &HeldEvent) -> usize {
    fn string(s: &str) -> usize {
        std::mem::size_of::<String>() + s.len()
    }
    fn json(v: &serde_json::Value) -> usize {
        std::mem::size_of::<serde_json::Value>()
            + match v {
                serde_json::Value::String(s) => s.len(),
                serde_json::Value::Array(items) => items.iter().map(json).sum::<usize>(),
                // A map entry: its key, its value and the map's own node.
                serde_json::Value::Object(map) => map
                    .iter()
                    .map(|(k, v)| string(k) + json(v) + 64)
                    .sum::<usize>(),
                _ => 0,
            }
    }
    2 * std::mem::size_of::<HeldEvent>()
        + match event {
            HeldEvent::MessagesBlock(json) => ALLOCATION + json.len(),
            HeldEvent::MessagesTree(v) => ALLOCATION + json(v),
            HeldEvent::Reasoning(text) => ALLOCATION + text.len(),
            HeldEvent::Delta(text, tool_calls) => {
                text.as_ref().map_or(0, |t| ALLOCATION + t.len())
                    + ALLOCATION
                    + tool_calls
                        .iter()
                        .map(|c| {
                            std::mem::size_of::<ToolCallDelta>()
                                + [&c.id, &c.name, &c.arguments]
                                    .iter()
                                    .map(|s| s.as_ref().map_or(0, |s| ALLOCATION + s.capacity()))
                                    .sum::<usize>()
                        })
                        .sum::<usize>()
            }
            HeldEvent::Usage(_) => {
                ALLOCATION + std::mem::size_of::<crate::inference::types::Usage>()
            }
            HeldEvent::Finish(_) => 0,
        }
}

impl OutputCheck {
    /// Whether this stream's output is held.
    pub(super) fn holding(&self) -> bool {
        self.hold.is_some()
    }

    /// Read and queue one event (never `Done`).
    pub(super) async fn hold(&mut self, event: ChatEvent, deadline: tokio::time::Instant) -> Step {
        self.observe(&event);
        let Some(hold) = self.hold.as_mut() else {
            return Step::Release(Released::one(event, deadline));
        };
        // Under `stop` rules the event is read in its window first.
        let stopped = match hold.stop.as_mut().zip(policy_of(&self.collected)) {
            Some((stop, policy)) => {
                let read = stop.read(&event, &policy, deadline).await;
                // Rules that let a window go unread record `skipped` with
                // the stream's decisions.
                let skipped = stop.take_skipped();
                if let Some(c) = lock(&self.collected).as_mut() {
                    c.facts.skipped.extend(skipped);
                }
                match read {
                    stop::Read::Marked(stopped) => stopped,
                    stop::Read::Whole => {
                        hold.stop = None;
                        None
                    }
                }
            }
            None => None,
        };
        let Some(event) = HeldEvent::of(event) else {
            return Step::Kept;
        };
        if let Some(decision) = stopped {
            return self.stopped(decision);
        }
        let overflowed = lock(&self.collected)
            .as_ref()
            .is_none_or(|c| c.text.overflowed());
        let need = hold.bytes.saturating_add(weight(&event));
        // A `stop` rule's windows are held beside the queue.
        let with_windows = need.saturating_add(hold.stop.as_ref().map_or(0, |s| s.len()));
        let too_large = overflowed || with_windows > hold.bound;
        let room = too_large || {
            let mut grown = true;
            while grown && hold.held.bytes() < with_windows {
                grown = hold.held.grow();
            }
            grown
        };
        if !too_large && room {
            hold.bytes = need;
            hold.queue.push(event);
            return match hold.releasable() {
                Some(events) => Step::Release(Released::new(events, None, deadline)),
                None => Step::Kept,
            };
        }
        let fallback = hold.fallback;
        let Some(collected) = lock(&self.collected).take() else {
            // The copy is gone (it never is while holding): fail closed.
            self.hold = None;
            return match fallback {
                Some(refusal) => Step::Stop(Box::new(Stopped::unrecorded(
                    InferenceError::Guardrail(refusal),
                ))),
                None => Step::Release(Released::new(vec![event], None, deadline)),
            };
        };
        let policy = Arc::clone(&collected.facts.policy);
        if policy.holds_fail_closed() {
            // Past the cap a retry meets the same output; without room in
            // the budget a retry may find some. Nothing is scanned here: the
            // stop does not depend on what the output holds.
            let decision = if too_large {
                policy.output_too_large()
            } else {
                crate::metrics::METRICS.guardrail_unscanned("held_full");
                policy.output_skipped()
            };
            self.hold = None;
            // A fail-closed block rule always gives a refusal; without one
            // (never) the stream still stops, with an error that invites no
            // retry.
            let error = decision.refusal.or(fallback).map(InferenceError::Guardrail);
            return Step::Stop(Box::new(Stopped {
                error: error.unwrap_or(InferenceError::Unsupported),
                record: Some(kept(collected, decision)),
            }));
        }
        // Fail-open: forward what is held (its bytes kept until it is sent,
        // or the deadline) and the rest unchecked; the block rules record
        // `skipped`, the others check after the end.
        let Some(Hold {
            mut queue, held, ..
        }) = self.hold.take()
        else {
            return Step::Release(Released::new(vec![event], None, deadline));
        };
        queue.push(event);
        *lock(&self.collected) = Some(Collected {
            released: true,
            ..collected
        });
        Step::Release(Released::new(queue, Some(held), deadline))
    }

    /// A `stop` rule's finding (or a window it could not read, failing
    /// closed): the stream stops with `decision`, recorded first.
    fn stopped(&mut self, decision: Decision) -> Step {
        let fallback = self.hold.take().and_then(|h| h.fallback);
        let error = decision.refusal.or(fallback).map(InferenceError::Guardrail);
        let error = error.unwrap_or(InferenceError::Unsupported);
        Step::Stop(Box::new(match lock(&self.collected).take() {
            Some(collected) => Stopped {
                error,
                record: Some(kept(collected, decision)),
            },
            // The copy is gone (it never is while holding): stopped all the
            // same, unrecorded.
            None => Stopped::unrecorded(error),
        }))
    }

    /// The hold's end, when the upstream ended and the attempt was settled:
    /// the output rules decide on everything held (`Engine::decide_output`)
    /// within the request's deadline, in a task of its own (`decide_apart`).
    /// `Ok` gives the events to forward (with their held bytes, until they
    /// are sent or the deadline); `Err` is the stream's terminal error.
    pub(super) async fn conclude(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<Released, InferenceError> {
        let Some(hold) = self.hold.take() else {
            return Ok(Released::new(Vec::new(), None, deadline));
        };
        let Some(Collected { text, facts, .. }) = lock(&self.collected).take() else {
            // The copy is gone (it never is while holding): fail closed.
            return match hold.fallback {
                Some(refusal) => Err(InferenceError::Guardrail(refusal)),
                None => Ok(Released::new(hold.queue, Some(hold.held), deadline)),
            };
        };
        match decided(facts, text, deadline).await {
            Some(refusal) => Err(InferenceError::Guardrail(refusal)),
            None => Ok(Released::new(hold.queue, Some(hold.held), deadline)),
        }
    }
}

/// Whether the client a check decides for is still there: a check whose
/// client left must not start work that costs money (a detector model's
/// call), and has `LEFT_BOUND` left.
#[derive(Clone, Default)]
pub(crate) struct Audience(Arc<AtomicBool>);
impl Audience {
    pub(crate) fn left(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
    /// An audience that is gone already: the check starts no detector call.
    pub(crate) fn gone() -> Self {
        Self(Arc::new(AtomicBool::new(true)))
    }
}

/// The refusal of the decision on `text` (`decide_apart`). A check whose
/// answer never comes (its task ended without one, or there is no runtime)
/// decides as one without a slot: a fail-closed block rule refuses, else
/// the output is released.
pub(super) async fn decided(
    facts: super::output_check::Facts,
    text: OutputText,
    deadline: tokio::time::Instant,
) -> Option<Refusal> {
    let policy = Arc::clone(&facts.policy);
    let answer = match decide_apart(facts, text, deadline) {
        Some(told) => told.await.ok(),
        None => None,
    };
    answer.unwrap_or_else(|| policy.output_skipped().refusal)
}

/// Decide on `text` within `deadline` in a task of its own, holding one of
/// the replica's pending output checks (waited for until the deadline; none
/// by then decides as one without a slot, counted as `busy`). A
/// refusal is recorded before the stream is told (a failed insert still
/// withholds; it is counted and logged); a release is told first and
/// recorded after. A client that leaves meanwhile leaves the check
/// `LEFT_BOUND` (and `Audience::left` set), and the decision is recorded as
/// one on undelivered output. `None` without a runtime (counted).
fn decide_apart(
    facts: super::output_check::Facts,
    mut text: OutputText,
    deadline: tokio::time::Instant,
) -> Option<tokio::sync::oneshot::Receiver<Option<Refusal>>> {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        crate::metrics::METRICS.guardrail_output_unrecorded("no_runtime");
        return None;
    };
    let (mut tell, told) = tokio::sync::oneshot::channel();
    runtime.spawn(async move {
        let workspace = facts.principal.workspace_id;
        let audience = Audience::default();
        text.shrink();
        let judged = Judged::of(&facts.policy, &text);
        let (decision, place) = held_decision(
            &facts,
            text,
            judged.as_ref(),
            deadline,
            &audience,
            &mut tell,
        )
        .await;
        // A check that gave its place back for its model rules' calls takes
        // one again to record, waiting at most `limits::WAIT` and never past
        // the deadline; it records either way (a refusal is recorded before
        // it is sent, and nothing else bounds held output's record).
        let record = |place: Option<PendingCheck>| async move {
            match place {
                Some(place) => Some(place),
                None => {
                    let by = tokio::time::Instant::now() + crate::guardrails::limits::WAIT;
                    OUTPUT_CHECKS
                        .reenter(workspace, true, by.min(deadline))
                        .await
                }
            }
        };
        // Output that is not released: the monitor-only rules make no call
        // and record `skipped`.
        let unreleased = |decision: Decision| {
            let mut decision = decision;
            let deferred = OutputCalls::Held.left_out(&facts.policy);
            decision
                .events
                .extend(facts.policy.output_skipped_only(&deferred).events);
            decision
        };
        if audience.left() || tell.is_closed() {
            let _place = record(place).await;
            let decision = unreleased(decision.undelivered());
            super::output_check::record_now(&facts, &decision).await;
            return;
        }
        if decision.refusal.is_some() {
            let refusal = decision.refusal;
            // A stop rule's cut: the output before it was delivered (a
            // holdback behind what was read), so its monitor-only rules judge
            // what arrived, as after a cut mid-stream (`check_unenforced`),
            // after the refusal is recorded and sent. A block rule's refusal
            // released nothing: they record `skipped`.
            let cut = decision
                .events
                .iter()
                .any(|e| e.refused && e.action == crate::guardrails::enforce::Action::Stopped);
            let place = record(place).await;
            if !cut {
                super::output_check::record_now(&facts, &unreleased(decision)).await;
                let _ = tell.send(refusal);
                return;
            }
            super::output_check::record_now(&facts, &decision).await;
            let _ = tell.send(refusal);
            if let Some(judged) = &judged {
                drop(place);
                let mut place = None;
                let after = facts
                    .engine
                    .decide_after_release(&facts, judged, &mut place)
                    .await;
                let _place = record(place).await;
                // The stop's own rows (and its unread windows) are recorded.
                super::output_check::record_now(&facts.without_skipped(), &after).await;
            }
            return;
        }
        let late = tokio::time::Instant::now() >= deadline;
        let mut decision = match tell.send(None) {
            Ok(()) if !late => decision,
            // The client left after all, or the deadline passed, which
            // ends the release before anything is sent: undelivered.
            _ => {
                let _place = record(place).await;
                let decision = unreleased(decision.undelivered());
                super::output_check::record_now(&facts, &decision).await;
                return;
            }
        };
        // Released: the calls only monitor rules need run now, as a monitor
        // check's after the response, and are recorded with the release.
        // Its monitor-only calls hold an output model check, through the
        // record, in place of the pending check's place.
        let mut place = place;
        if let Some(judged) = &judged
            && OutputCalls::Deferred.any(&facts.policy)
        {
            drop(place.take());
            let after = facts
                .engine
                .decide_after_release(&facts, judged, &mut place)
                .await;
            decision.events.extend(after.events);
        }
        let _place = record(place).await;
        super::output_check::record_now(&facts, &decision).await;
    });
    Some(told)
}

/// The decision on held output before its release: the pattern rules and
/// the model rules' calls a block rule needs (`OutputCalls::Held`), within
/// `deadline`, holding one of the replica's pending output checks for the
/// pattern pass (waited for until the deadline; none by then decides as one
/// without a slot, counted as `busy`). A client that leaves meanwhile
/// leaves the check `LEFT_BOUND` (and `audience` set). The place, when the
/// check did not give it back.
async fn held_decision(
    facts: &super::output_check::Facts,
    text: OutputText,
    judged: Option<&Judged>,
    deadline: tokio::time::Instant,
    audience: &Audience,
    tell: &mut tokio::sync::oneshot::Sender<Option<Refusal>>,
) -> (Decision, Option<PendingCheck>) {
    let workspace = facts.principal.workspace_id;
    let left_out = OutputCalls::Held.left_out(&facts.policy);
    let skipped = || facts.policy.output_skipped_except(&left_out);
    // A client that leaves gives what remains (the wait for a place, the
    // check) `LEFT_BOUND` from then.
    let mut left_by = None;
    let place = tokio::select! {
        place = OUTPUT_CHECKS.enter(workspace, deadline) => place,
        () = tell.closed() => {
            audience.0.store(true, Ordering::Relaxed);
            let by = tokio::time::Instant::now() + LEFT_BOUND;
            left_by = Some(by);
            OUTPUT_CHECKS.enter(workspace, by.min(deadline)).await
        }
    };
    let Some(place) = place else {
        crate::metrics::METRICS.guardrail_output_unrecorded("busy");
        return (skipped(), None);
    };
    let mut place = Some(place);
    let decision = {
        let check = facts.engine.decide_output(
            facts,
            Arc::new(text),
            judged,
            Check {
                deadline: left_by.map_or(deadline, |by| by.min(deadline)),
                audience,
                calls: OutputCalls::Held,
            },
            &mut place,
        );
        tokio::pin!(check);
        match left_by {
            Some(_) => check.await,
            None => tokio::select! {
                decision = &mut check => decision,
                () = tell.closed() => {
                    audience.0.store(true, Ordering::Relaxed);
                    tokio::time::timeout(LEFT_BOUND, &mut check)
                        .await
                        .unwrap_or_else(|_| skipped())
                }
            },
        }
    };
    (decision, place)
}

/// A stream's end once its attempt is `settled`: settlement's error, else
/// the hold's decision (the released events with their held bytes, or the
/// refusal); `Ok(None)` when nothing was held.
pub(super) async fn conclude_settled(
    settled: Result<(), InferenceError>,
    held: Option<&mut OutputCheck>,
    deadline: tokio::time::Instant,
) -> Result<Option<Released>, InferenceError> {
    settled?;
    match held {
        Some(hold) => hold.conclude(deadline).await.map(Some),
        None => Ok(None),
    }
}

/// Finish a stream's telemetry with its end, and give the item that ends it.
pub(super) fn finished(
    telemetry: &mut super::request_telemetry::RequestTelemetry,
    end: Result<(), InferenceError>,
) -> Result<ChatEvent, InferenceError> {
    match end {
        Ok(()) => {
            telemetry.finish(crate::telemetry::Outcome::Completed, None);
            Ok(ChatEvent::Done)
        }
        Err(error) => {
            telemetry.finish(crate::telemetry::Outcome::Error, Some(error));
            Err(error)
        }
    }
}

#[path = "output_stop.rs"]
pub(super) mod stop;

#[cfg(test)]
#[path = "output_hold_tests.rs"]
mod tests;
