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
use super::output_check::{Collected, OutputCheck, lock, spawn_record};
use super::types::{ChatEvent, ToolCallDelta};
use crate::guardrails::enforce::Refusal;
use crate::guardrails::limits::{HeldBytes, OUTPUT_CHECKS};
use crate::guardrails::output::OutputText;

/// A held stream's queue may weigh at most this many times the per-attempt
/// cap (its events' framing beside the text the rules read).
pub(super) const QUEUE_FACTOR: usize = 4;
/// What is left of a check once its client is gone (it must not start paid
/// work then: `Audience::left`).
const LEFT_BOUND: std::time::Duration = std::time::Duration::from_secs(5);

/// A streamed attempt's held events and the budget they hold.
pub(super) struct Hold {
    queue: Vec<ChatEvent>,
    bytes: usize,
    held: HeldBytes,
    /// The queue's bound (`QUEUE_FACTOR` times the cap).
    bound: usize,
    /// What a fail-closed block rule refuses with when the check cannot run
    /// (`Policy::output_skipped`); `None` when every block rule fails open.
    fallback: Option<Refusal>,
}
impl Hold {
    pub(super) fn new(held: HeldBytes, cap: usize, fallback: Option<Refusal>) -> Self {
        Self {
            queue: Vec::new(),
            bytes: 0,
            held,
            bound: cap.saturating_mul(QUEUE_FACTOR),
            fallback,
        }
    }
}

/// What the stream does with one event while its output is held.
pub(super) enum Step {
    /// Queued.
    Kept,
    /// The hold ended unchecked (fail-open): forward these, then the rest as
    /// it comes.
    Release(Released),
    /// The hold refused: end the stream with this error.
    Stop(InferenceError),
}

/// Events released from a hold, forwarded one at a time. The queue and its
/// held bytes end at the request's deadline at the latest: then what is left
/// is dropped, the bytes go back, and the stream ends with the timeout error.
pub(super) struct Released {
    left: Arc<Mutex<Option<(VecDeque<ChatEvent>, Option<HeldBytes>)>>>,
    timer: Option<tokio::task::JoinHandle<()>>,
}
impl Released {
    pub(super) fn new(
        queue: Vec<ChatEvent>,
        held: Option<HeldBytes>,
        deadline: tokio::time::Instant,
    ) -> Self {
        let left = Arc::new(Mutex::new(Some((VecDeque::from(queue), held))));
        let weak = Arc::downgrade(&left);
        let timer = tokio::runtime::Handle::try_current().ok().map(|runtime| {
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
        Self { left, timer }
    }
    /// The next event; `Ok(None)` once all were forwarded (the bytes go back
    /// then); `Err(Timeout)` once the deadline took what was left.
    pub(super) fn next(&mut self) -> Result<Option<ChatEvent>, InferenceError> {
        let mut left = self
            .left
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some((queue, _)) = left.as_mut() else {
            return Err(InferenceError::Timeout);
        };
        match queue.pop_front() {
            Some(event) => Ok(Some(event)),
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

/// What an event holds in memory, counted conservatively: its structure,
/// every entry (empty ones too), its strings' capacities, its JSON nodes.
fn weight(event: &ChatEvent) -> usize {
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
    std::mem::size_of::<ChatEvent>()
        + match event {
            ChatEvent::MessagesBlock(v) => json(v),
            ChatEvent::Reasoning(text) => text.capacity(),
            ChatEvent::Delta { text, tool_calls } => {
                text.as_ref().map_or(0, String::capacity)
                    + tool_calls
                        .iter()
                        .map(|c| {
                            std::mem::size_of::<ToolCallDelta>()
                                + [&c.id, &c.name, &c.arguments]
                                    .iter()
                                    .map(|s| s.as_ref().map_or(0, String::capacity))
                                    .sum::<usize>()
                        })
                        .sum::<usize>()
            }
            ChatEvent::Finish(_) | ChatEvent::Usage(_) | ChatEvent::Done => 0,
        }
}

impl OutputCheck {
    /// Whether this stream's output is held.
    pub(super) fn holding(&self) -> bool {
        self.hold.is_some()
    }

    /// Read and queue one event (never `Done`).
    pub(super) fn hold(&mut self, event: ChatEvent, deadline: tokio::time::Instant) -> Step {
        self.observe(&event);
        let Some(hold) = self.hold.as_mut() else {
            return Step::Release(Released::new(vec![event], None, deadline));
        };
        let overflowed = lock(&self.collected)
            .as_ref()
            .is_none_or(|c| c.text.overflowed());
        let need = hold.bytes.saturating_add(weight(&event));
        let too_large = overflowed || need > hold.bound;
        let room = too_large || {
            let mut grown = true;
            while grown && hold.held.bytes() < need {
                grown = hold.held.grow();
            }
            grown
        };
        if !too_large && room {
            hold.bytes = need;
            hold.queue.push(event);
            return Step::Kept;
        }
        let fallback = hold.fallback;
        let Some(collected) = lock(&self.collected).take() else {
            // The copy is gone (it never is while holding): fail closed.
            self.hold = None;
            return match fallback {
                Some(refusal) => Step::Stop(InferenceError::Guardrail(refusal)),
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
            let error = decision.refusal.or(fallback).map(InferenceError::Guardrail);
            spawn_record(collected.facts, decision);
            return Step::Stop(error.unwrap_or(InferenceError::GuardrailUnavailable));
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
/// the replica's pending output checks (without one, as without a slot). A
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
        let decision = match OUTPUT_CHECKS.try_enter(workspace) {
            None => {
                crate::metrics::METRICS.guardrail_output_unrecorded("busy");
                facts.policy.output_skipped()
            }
            Some(_pending) => {
                text.shrink();
                let check = facts.engine.decide_output(
                    &facts.policy,
                    workspace,
                    Arc::new(text),
                    deadline,
                    &audience,
                );
                tokio::pin!(check);
                tokio::select! {
                    decision = &mut check => decision,
                    () = tell.closed() => {
                        audience.0.store(true, Ordering::Relaxed);
                        tokio::time::timeout(LEFT_BOUND, &mut check)
                            .await
                            .unwrap_or_else(|_| facts.policy.output_skipped())
                    }
                }
            }
        };
        if audience.left() || tell.is_closed() {
            super::output_check::record_now(&facts, &decision.undelivered()).await;
            return;
        }
        if decision.refusal.is_some() {
            super::output_check::record_now(&facts, &decision).await;
            let _ = tell.send(decision.refusal);
        } else {
            let _ = tell.send(None);
            super::output_check::record_now(&facts, &decision).await;
        }
    });
    Some(told)
}

/// A held stream's end once its attempt is `settled`: the hold's decision
/// (with the released events and their held bytes), or nothing when
/// settlement failed or nothing was held.
pub(super) async fn conclude_settled(
    settled: &Result<(), InferenceError>,
    held: Option<&mut OutputCheck>,
    deadline: tokio::time::Instant,
) -> Option<Result<Released, InferenceError>> {
    match (settled, held) {
        (Ok(()), Some(hold)) => Some(hold.conclude(deadline).await),
        _ => None,
    }
}

#[cfg(test)]
#[path = "output_hold_tests.rs"]
mod tests;
