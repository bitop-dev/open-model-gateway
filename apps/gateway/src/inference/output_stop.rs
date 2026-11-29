//! A held stream under `stop` rules (docs/guardrails-design.md §14 "Output
//! stopping (#845)"): its events are queued as under a block rule, and
//! released, in order and whole, once the text they carry is behind the
//! `stop` rules' window (`guardrails::stop`).
//!
//! - **Release.** Every queued event is marked with where the answer and
//!   the reasoning stood once its text was read. An event leaves when both
//!   are released that far (`StopScan::safe`), so the last holdback of each
//!   stream, the end of the answer (`Finish`, usage) among it, waits for
//!   the decision at the end. A native Messages block travels before the
//!   canonical deltas carrying its text, so it is marked with theirs, and
//!   the last block (whose deltas may still come) waits for the next one.
//! - **A stream that ends early.** Only a native thinking block's end lets
//!   the reasoning go to its end before the answer finishes: in the
//!   Messages protocol a response's thinking comes before its answer, and
//!   again only after a tool call, which already holds the rest whole. Any
//!   thinking after that holds the rest whole too. Nothing else (a switch
//!   between the answer and translated reasoning, an empty delta, a new
//!   text block) releases a stream's last holdback, so a value split across
//!   such a pause is still read whole.
//! - **Tool calls.** A tool call is not read in a window: from the first
//!   event of one, the rest of the stream is held whole and checked at the
//!   end, as under a block rule, so no client sees part of a call.
//! - **The end.** When the upstream ends, what is still held is decided on
//!   with the whole output, as under a block rule (`OutputCheck::conclude`).
use std::collections::VecDeque;
use std::sync::Arc;

use uuid::Uuid;

use crate::guardrails::detector::Budget;
use crate::guardrails::enforce::{CUSTOM_BUDGET, Decision, Event, Policy, StopCheck, StopPart};
use crate::guardrails::limits::{LOCAL_OUTPUT_SCANS, OUTPUT_SCANS, ScanSlots};
use crate::guardrails::stop::{Due, StopScan, Stream};
use crate::inference::types::ChatEvent;

/// What a stream under `stop` rules keeps beside its queue.
pub(in crate::inference) struct Stopping {
    scan: StopScan,
    /// Whether translated reasoning reaches the client (it is read then).
    reasoning: bool,
    /// Per queued event, where the answer and the reasoning stood.
    marks: VecDeque<[usize; 2]>,
    /// The index of the last native block in the queue.
    block: Option<usize>,
    /// A native thinking block is open.
    thinking: bool,
    /// A native thinking block ended: its reasoning was let go to its end.
    thought: bool,
    /// Whose scan slots a costly window read takes.
    workspace: Uuid,
    /// The slots (the replica's output scan slots; tests give their own).
    slots: Option<[&'static Arc<ScanSlots>; 2]>,
    /// Whether a window can pass what personal data is read inline (then a
    /// personal-data rule's reads take a scan slot).
    personal: bool,
    /// Rules that let a window go unread (once per rule), not yet recorded.
    skipped: Vec<Event>,
    /// The most windows one event had read on the stream's task (tests).
    #[cfg(test)]
    inline_most: usize,
    skipped_rules: Vec<Uuid>,
}

/// The most windows of one event the stream's task reads itself (a few
/// holdbacks of text, each window at most about a holdback and a half); an
/// event that makes more due is read on the blocking pool.
const INLINE_WINDOWS: usize = 4;

/// Text an event adds to a stream, or the end of a stream.
enum Feed {
    Text(Stream, String),
    End(Stream),
}

/// Read what `feed` adds under the stop rules: the built-in shapes, and the
/// slot rules when `slotted` (a scan slot is held, or none is needed), else
/// the slot rules as rules that could not read the windows (also past
/// `deadline`). Text is pushed
/// in slices that keep what a window has not read to at most half a
/// holdback, so a read covers at most about a holdback and a half however
/// large the event. Returns the decision that stops the stream, if any, and
/// the rules that let a window go unread.
fn read_feed(
    scan: &mut StopScan,
    policy: &Policy,
    feed: &Feed,
    (personal, slotted): (bool, bool),
    deadline: std::time::Instant,
) -> (Option<Decision>, Vec<Event>, usize) {
    let holdback = scan.holdback();
    let mut skipped = Vec::new();
    let mut windows = 0;
    // One detector budget for all of the event's reads.
    let budget = Budget::time(CUSTOM_BUDGET);
    let mut read = |scan: &mut StopScan, due: Due| {
        windows += 1;
        // Past the request's deadline the slot rules read no more: as
        // windows they could not read.
        let slot = if slotted && std::time::Instant::now() < deadline {
            policy.stop_window(&due, holdback, StopPart::Slot { personal }, &budget)
        } else {
            policy.stop_unread(personal)
        };
        let check = policy
            .stop_window(&due, holdback, StopPart::Inline { personal }, &budget)
            .merge(slot);
        if let StopCheck::Clear { skipped: s, .. } = &check {
            skipped.extend(s.iter().copied());
        }
        scan.apply(&due, check)
    };
    let decision = match feed {
        Feed::End(stream) => scan.due_to_end(*stream).and_then(|due| read(scan, due)),
        Feed::Text(stream, text) => 'slices: {
            let half = (holdback / 2).max(4);
            let mut piece = text.as_str();
            while !piece.is_empty() {
                let mut cut = half
                    .saturating_sub(scan.unread(*stream))
                    .max(1)
                    .min(piece.len());
                while !piece.is_char_boundary(cut) {
                    cut += 1;
                }
                scan.push(*stream, &piece[..cut]);
                piece = &piece[cut..];
                while let Some(due) = scan.due() {
                    if let Some(decision) = read(scan, due) {
                        break 'slices Some(decision);
                    }
                }
            }
            None
        }
    };
    (decision, skipped, windows)
}

/// What reading one event did.
pub(in crate::inference) enum Read {
    /// Marked; `Some` stops the stream.
    Marked(Option<Decision>),
    /// A tool call began (or thinking after the reasoning was let go): the
    /// rest is held whole.
    Whole,
}

impl Stopping {
    pub(in crate::inference) fn new(holdback: usize, reasoning: bool, workspace: Uuid) -> Self {
        Self {
            scan: StopScan::new(holdback),
            reasoning,
            marks: VecDeque::new(),
            block: None,
            thinking: false,
            thought: false,
            workspace,
            slots: None,
            personal: holdback * 7 / 4 + 2 * crate::guardrails::stop::CONTEXT
                > super::super::guardrails::PERSONAL_INLINE,
            skipped: Vec::new(),
            skipped_rules: Vec::new(),
            #[cfg(test)]
            inline_most: 0,
        }
    }
    /// The scan slots to use instead of the replica's (tests).
    #[cfg(test)]
    pub(in crate::inference) fn with_slots(mut self, slots: [&'static Arc<ScanSlots>; 2]) -> Self {
        self.slots = Some(slots);
        self
    }
    /// The longest window read so far (tests).
    #[cfg(test)]
    pub(in crate::inference) fn widest(&self) -> usize {
        self.scan.widest
    }
    /// The most windows one event had read on the stream's task (tests).
    #[cfg(test)]
    pub(in crate::inference) fn inline_most(&self) -> usize {
        self.inline_most
    }
    /// Bytes the windows keep (counted with the queue).
    pub(in crate::inference) fn len(&self) -> usize {
        self.scan.len()
    }
    /// The rules that let a window go unread since last asked (each rule
    /// once per stream), to record with the stream's decisions.
    pub(in crate::inference) fn take_skipped(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.skipped)
    }

    /// Read an event about to be queued (never `Done`).
    pub(in crate::inference) async fn read(
        &mut self,
        event: &ChatEvent,
        policy: &Arc<Policy>,
        deadline: tokio::time::Instant,
    ) -> Read {
        let mut text = None;
        match event {
            ChatEvent::Delta { tool_calls, .. } if !tool_calls.is_empty() => return Read::Whole,
            ChatEvent::Delta { text: piece, .. } => {
                text = piece.as_deref().map(|t| (Stream::Text, t));
            }
            ChatEvent::Reasoning(piece) if self.reasoning => {
                text = Some((Stream::Reasoning, piece.as_str()));
            }
            ChatEvent::MessagesBlock(v) => {
                let kind = v["content_block"]["type"].as_str();
                let tool = kind.is_some_and(|t| t.ends_with("tool_use"))
                    || v["delta"]["type"] == "input_json_delta";
                let thinking = kind.is_some_and(|t| t.ends_with("thinking"))
                    || v["delta"]["type"] == "thinking_delta";
                if tool || (thinking && self.thought) {
                    return Read::Whole;
                }
                if v["type"] == "content_block_start" {
                    self.thinking = thinking;
                }
                let piece = v["delta"]["thinking"]
                    .as_str()
                    .or_else(|| v["content_block"]["thinking"].as_str());
                text = piece.map(|t| (Stream::Reasoning, t));
                if v["type"] == "content_block_stop" && self.thinking {
                    self.thinking = false;
                    self.thought = true;
                    if let Some(decision) = self
                        .feed(policy, Feed::End(Stream::Reasoning), deadline)
                        .await
                    {
                        return Read::Marked(Some(decision));
                    }
                }
                self.block = Some(self.marks.len());
            }
            ChatEvent::Reasoning(_)
            | ChatEvent::Finish(_)
            | ChatEvent::Usage(_)
            | ChatEvent::Done => {}
        }
        // In slices of at most half a holdback, each read as it comes, so a
        // read never covers more than about a holdback and a half, however
        // large a provider's event.
        if let Some((stream, piece)) = text.filter(|(_, t)| !t.is_empty())
            && let Some(decision) = self
                .feed(policy, Feed::Text(stream, piece.to_owned()), deadline)
                .await
        {
            return Read::Marked(Some(decision));
        }
        // The end of the answer never leaves before the decision at the end,
        // even after an answer with no text.
        let mark = match event {
            ChatEvent::Finish(_) | ChatEvent::Usage(_) => [usize::MAX; 2],
            _ => [
                self.scan.end(Stream::Text),
                self.scan.end(Stream::Reasoning),
            ],
        };
        // A block's text travels in the deltas after it: its mark is theirs.
        if let Some(b) = self.block.filter(|&b| b < self.marks.len()) {
            self.marks[b] = mark;
        }
        self.marks.push_back(mark);
        Read::Marked(None)
    }

    /// Read what `feed` adds to the windows. Without a stop rule whose
    /// reads may cost more, or when it makes no window due, here. Else in
    /// one scan slot for all of it (the workspace's share, waited for until
    /// the request's deadline at the latest), off the async workers; with
    /// no slot in time, the built-in shapes here and the slot rules as
    /// rules that could not read the windows (under their `on_error`).
    async fn feed(
        &mut self,
        policy: &Arc<Policy>,
        feed: Feed,
        deadline: tokio::time::Instant,
    ) -> Option<Decision> {
        let personal = self.personal;
        let until = deadline.into_std();
        let costly = policy.stop_has_slot_rules(personal) && self.makes_due(&feed);
        let slot = if costly {
            let [shared, local] = self.slots.unwrap_or([&OUTPUT_SCANS, &LOCAL_OUTPUT_SCANS]);
            let slots = if policy.stop_is_local() {
                local
            } else {
                shared
            };
            let slot = slots.acquire_for_stream(self.workspace, deadline).await;
            if slot.is_err() {
                crate::metrics::METRICS.guardrail_unscanned("stop_no_slot");
            }
            slot.ok()
        } else {
            None
        };
        // A feed of more than a few windows (or one holding a slot) is read
        // off the async workers, so the stream's task never reads more than
        // `INLINE_WINDOWS` windows of one event.
        let (decision, skipped, _windows) =
            if slot.is_some() || self.windows_due(&feed) > INLINE_WINDOWS {
                let holdback = self.scan.holdback();
                let mut scan = std::mem::replace(&mut self.scan, StopScan::new(holdback));
                let rules = Arc::clone(policy);
                let slotted = slot.is_some() || !costly;
                let read = tokio::task::spawn_blocking(move || {
                    let _slot = slot;
                    let read = read_feed(&mut scan, &rules, &feed, (personal, slotted), until);
                    (scan, read)
                })
                .await;
                let Ok((scan, read)) = read else {
                    // The read failed (it never does): its windows are gone, so
                    // the stream stops.
                    return Some(policy.stop_broken());
                };
                self.scan = scan;
                read
            } else {
                let read = read_feed(&mut self.scan, policy, &feed, (personal, !costly), until);
                #[cfg(test)]
                {
                    self.inline_most = self.inline_most.max(read.2);
                }
                read
            };
        for e in skipped {
            if !self.skipped_rules.contains(&e.rule_id) {
                self.skipped_rules.push(e.rule_id);
                crate::metrics::METRICS.guardrail_unscanned("stop_unread");
                self.skipped.push(e);
            }
        }
        decision
    }
    /// Whether `feed` makes a window due for reading.
    fn makes_due(&self, feed: &Feed) -> bool {
        self.windows_due(feed) > 0
    }
    /// How many windows `feed` makes due.
    fn windows_due(&self, feed: &Feed) -> usize {
        match feed {
            Feed::Text(stream, text) => (self.scan.unread(*stream) + text.len()) / self.scan.step(),
            Feed::End(stream) => usize::from(self.scan.due_to_end(*stream).is_some()),
        }
    }

    /// How many queued events may leave now (the first ones).
    pub(in crate::inference) fn releasable(&self) -> usize {
        let safe = [
            self.scan.safe(Stream::Text),
            self.scan.safe(Stream::Reasoning),
        ];
        let ready = self
            .marks
            .iter()
            .take_while(|m| m[0] <= safe[0] && m[1] <= safe[1])
            .count();
        // The last block's deltas may still come.
        self.block.map_or(ready, |b| ready.min(b))
    }
    /// The first `n` queued events left.
    pub(in crate::inference) fn released(&mut self, n: usize) {
        self.marks.drain(..n);
        self.block = self.block.map(|b| b - n);
    }
}

#[cfg(test)]
#[path = "output_stop_tests.rs"]
mod tests;
