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
//! - **Bounded.** The queue holds at most the per-attempt cap
//!   (`GATEWAY_GUARDRAIL_MAX_OUTPUT_BYTES`) and grows in `HELD_CHUNK`s of
//!   the replica's held-output budget, the first reserved before the attempt
//!   was sent. Past the cap a fail-closed block rule stops the stream
//!   (`guardrail_output_too_large`); without room in the budget it stops it
//!   with the retryable `guardrail_unavailable`. Under `fail_open` the queue
//!   is released unchecked and the rest is forwarded as it comes, recorded
//!   `skipped`.
//! - **Stopped like a cancelled stream.** A stop drops the upstream (which
//!   cancels it) and settles the attempt failed with what the provider had
//!   reported: the rest is unknown and keeps its hold, never zero.
use std::sync::Arc;

use super::error::InferenceError;
use super::output_check::{Collected, OutputCheck, lock, spawn_record};
use super::types::ChatEvent;
use crate::guardrails::limits::HeldBytes;
use crate::guardrails::output::OutputText;

/// A streamed attempt's held events and the budget they hold.
pub(super) struct Hold {
    queue: Vec<ChatEvent>,
    bytes: usize,
    held: HeldBytes,
}
impl Hold {
    pub(super) fn new(held: HeldBytes) -> Self {
        Self {
            queue: Vec::new(),
            bytes: 0,
            held,
        }
    }
}

/// What the stream does with one event while its output is held.
pub(super) enum Step {
    /// Queued.
    Kept,
    /// The hold ended unchecked (fail-open): forward these, then the rest as
    /// it comes.
    Release(Vec<ChatEvent>),
    /// The hold refused: end the stream with this error.
    Stop(InferenceError),
}

/// An event's share of the held budget: its text and a fixed overhead.
fn weight(event: &ChatEvent) -> usize {
    fn strings(v: &serde_json::Value) -> usize {
        match v {
            serde_json::Value::String(s) => s.len() + 8,
            serde_json::Value::Array(items) => items.iter().map(strings).sum::<usize>() + 8,
            serde_json::Value::Object(map) => {
                map.iter().map(|(k, v)| k.len() + strings(v)).sum::<usize>() + 8
            }
            _ => 16,
        }
    }
    64 + match event {
        ChatEvent::MessagesBlock(v) => strings(v),
        ChatEvent::Reasoning(text) => text.len(),
        ChatEvent::Delta { text, tool_calls } => {
            text.as_ref().map_or(0, String::len)
                + tool_calls
                    .iter()
                    .map(|c| {
                        [&c.id, &c.name, &c.arguments]
                            .iter()
                            .map(|s| s.as_ref().map_or(0, String::len))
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
    pub(super) fn hold(&mut self, event: ChatEvent) -> Step {
        self.observe(&event);
        let Some(hold) = self.hold.as_mut() else {
            return Step::Release(vec![event]);
        };
        let overflowed = lock(&self.collected)
            .as_ref()
            .is_none_or(|c| c.text.overflowed());
        let need = hold.bytes + weight(&event);
        let room = overflowed || {
            let mut grown = true;
            while grown && hold.held.bytes() < need {
                grown = hold.held.grow();
            }
            grown
        };
        if !overflowed && room {
            hold.bytes = need;
            hold.queue.push(event);
            return Step::Kept;
        }
        let Some(collected) = lock(&self.collected).take() else {
            return Step::Release(vec![event]);
        };
        let policy = Arc::clone(&collected.facts.policy);
        if policy.holds_fail_closed() {
            // Past the cap a retry meets the same output; without room in
            // the budget a retry may find some. Nothing is scanned here: the
            // stop does not depend on what the output holds.
            let decision = if overflowed {
                policy.output_too_large()
            } else {
                crate::metrics::METRICS.guardrail_unscanned("held_full");
                policy.output_skipped()
            };
            self.hold = None;
            let error = decision.refusal.map(InferenceError::Guardrail);
            spawn_record(collected.facts, decision);
            return Step::Stop(error.unwrap_or(InferenceError::GuardrailUnavailable));
        }
        // Fail-open: forward what is held and the rest unchecked; the
        // block rules record `skipped`, the others check after the end.
        let mut queue = self.hold.take().map(|h| h.queue).unwrap_or_default();
        queue.push(event);
        *lock(&self.collected) = Some(Collected {
            released: true,
            ..collected
        });
        Step::Release(queue)
    }

    /// The hold's end, when the upstream ended and the attempt was settled:
    /// the output rules decide on everything held (`Engine::decide_output`)
    /// within the request's deadline, in a task of its own. `Ok` gives the
    /// queued events to forward; `Err` is the stream's terminal error. The
    /// held bytes come back with the queue, to be released once it is sent.
    /// The task records the decision: as made, or, when the client left
    /// meanwhile, as output that never reached it (`Decision::undelivered`).
    /// A check still running at the deadline decides as one without a slot:
    /// a fail-closed block rule refuses (retryable), else it is released.
    pub(super) async fn conclude(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> (Result<Vec<ChatEvent>, InferenceError>, Option<HeldBytes>) {
        let (queue, held) = self
            .hold
            .take()
            .map(|h| (h.queue, Some(h.held)))
            .unwrap_or_default();
        let Some(Collected { text, facts, .. }) = lock(&self.collected).take() else {
            return (Ok(queue), held);
        };
        let refusal = decided(facts, text, deadline).await;
        match refusal {
            Some(refusal) => (Err(InferenceError::Guardrail(refusal)), held),
            None => (Ok(queue), held),
        }
    }
}

/// The refusal of the decision on `text` (`decide_apart`). A check whose
/// answer never comes (its task ended without one, or there is no runtime)
/// decides as one without a slot: a fail-closed block rule refuses (the
/// retryable `guardrail_unavailable`), else the output is released.
pub(super) async fn decided(
    facts: super::output_check::Facts,
    text: OutputText,
    deadline: tokio::time::Instant,
) -> Option<crate::guardrails::enforce::Refusal> {
    let policy = Arc::clone(&facts.policy);
    let answer = match decide_apart(facts, text, deadline) {
        Some(told) => told.await.ok(),
        None => None,
    };
    answer.unwrap_or_else(|| policy.output_skipped().refusal)
}

/// Decide on `text` within `deadline` in a task of its own and record the
/// decision; the receiver gets its refusal. A dropped receiver (the client
/// left) makes the decision one on undelivered output. `None` without a
/// runtime (nothing is decided or recorded; counted).
fn decide_apart(
    facts: super::output_check::Facts,
    text: OutputText,
    deadline: tokio::time::Instant,
) -> Option<tokio::sync::oneshot::Receiver<Option<crate::guardrails::enforce::Refusal>>> {
    let Ok(runtime) = tokio::runtime::Handle::try_current() else {
        crate::metrics::METRICS.guardrail_output_unrecorded("no_runtime");
        return None;
    };
    let (tell, told) = tokio::sync::oneshot::channel();
    runtime.spawn(async move {
        let decided = tokio::time::timeout_at(
            deadline,
            facts
                .engine
                .decide_output(&facts.policy, facts.principal.workspace_id, Arc::new(text)),
        )
        .await;
        let decision = decided.unwrap_or_else(|_| facts.policy.output_skipped());
        let decision = match tell.send(decision.refusal) {
            Ok(()) => decision,
            Err(_) => decision.undelivered(),
        };
        super::output_check::record_now(&facts, &decision).await;
    });
    Some(told)
}

/// A held stream's end once its attempt is `settled`: the hold's decision
/// and its held bytes (kept until the released events are forwarded), or
/// nothing when settlement failed or nothing was held.
pub(super) async fn conclude_settled(
    settled: &Result<(), InferenceError>,
    held: Option<&mut OutputCheck>,
    deadline: tokio::time::Instant,
) -> (
    Option<Result<Vec<ChatEvent>, InferenceError>>,
    Option<HeldBytes>,
) {
    match (settled, held) {
        (Ok(()), Some(hold)) => {
            let (released, reserved) = hold.conclude(deadline).await;
            (Some(released), reserved)
        }
        _ => (None, None),
    }
}
