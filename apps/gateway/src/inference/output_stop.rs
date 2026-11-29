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

use crate::guardrails::enforce::{Decision, Event, Policy, StopCheck};
use crate::guardrails::limits::{LOCAL_OUTPUT_SCANS, NoSlot, OUTPUT_SCANS, ScanSlots};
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
    /// Rules that let a window go unread (once per rule), not yet recorded.
    skipped: Vec<Event>,
    skipped_rules: Vec<Uuid>,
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
            skipped: Vec::new(),
            skipped_rules: Vec::new(),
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
                    if let Some(due) = self.scan.due_to_end(Stream::Reasoning)
                        && let Some(decision) = self.read_due(policy, due).await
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
        if let Some((stream, mut piece)) = text {
            let slice = (self.scan.holdback() / 2).max(4);
            while !piece.is_empty() {
                let mut cut = slice.min(piece.len());
                while !piece.is_char_boundary(cut) {
                    cut += 1;
                }
                self.scan.push(stream, &piece[..cut]);
                piece = &piece[cut..];
                if let Some(decision) = self.read_due_all(policy).await {
                    return Read::Marked(Some(decision));
                }
            }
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

    /// Read every window due.
    async fn read_due_all(&mut self, policy: &Arc<Policy>) -> Option<Decision> {
        while let Some(due) = self.scan.due() {
            if let Some(decision) = self.read_due(policy, due).await {
                return Some(decision);
            }
        }
        None
    }
    /// Read one window: the built-in shapes on it here (a window is at most
    /// about a holdback and a half: a few microseconds a kilobyte), custom
    /// patterns and personal data past `PERSONAL_INLINE` off the async
    /// workers in an output scan slot, with its workspace's share and
    /// bounded wait (none in time: as a window its rules could not read).
    async fn read_due(&mut self, policy: &Arc<Policy>, due: Due) -> Option<Decision> {
        let holdback = self.scan.holdback();
        let check =
            if policy.stop_needs_slot(due.text.len(), super::super::guardrails::PERSONAL_INLINE) {
                let [shared, local] = self.slots.unwrap_or([&OUTPUT_SCANS, &LOCAL_OUTPUT_SCANS]);
                let slots = if policy.stop_is_local() {
                    local
                } else {
                    shared
                };
                match slots.acquire(self.workspace).await {
                    Ok(slot) => {
                        let read = Arc::clone(policy);
                        let window = due.clone();
                        tokio::task::spawn_blocking(move || {
                            let _slot = slot;
                            read.stop_window(&window, holdback)
                        })
                        .await
                        .unwrap_or_else(|_| policy.stop_unread())
                    }
                    Err(NoSlot) => {
                        crate::metrics::METRICS.guardrail_unscanned("stop_no_slot");
                        policy.stop_unread()
                    }
                }
            } else {
                policy.stop_window(&due, holdback)
            };
        if let StopCheck::Clear { skipped, .. } = &check {
            for e in skipped {
                if !self.skipped_rules.contains(&e.rule_id) {
                    self.skipped_rules.push(e.rule_id);
                    crate::metrics::METRICS.guardrail_unscanned("stop_unread");
                    self.skipped.push(*e);
                }
            }
        }
        self.scan.apply(&due, check)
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
