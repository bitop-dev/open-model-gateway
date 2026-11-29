//! A held stream under `stop` rules (docs/guardrails-design.md §14 "Output
//! stopping (#845)"): its events are queued as under a block rule, and
//! released, in order and whole, once the text they carry is behind the
//! `stop` rules' window (`guardrails::stop`).
//!
//! - **Release.** Every queued event is marked with where the answer and
//!   the reasoning stood once its text was read. An event leaves when both
//!   are released that far (`StopScan::safe`). A native Messages block
//!   travels before the canonical deltas carrying its text, so it is marked
//!   with theirs, and the last block (whose deltas may still come) waits for
//!   the next one or the end. A stream pauses when the other takes over,
//!   its block ends or the answer finishes: its window is read to the end
//!   then, and what it holds may leave.
//! - **Tool calls.** A tool call is not read in a window: from the first
//!   event of one, the rest of the stream is held whole and checked at the
//!   end, as under a block rule, so no client sees part of a call.
//! - **The end.** When the upstream ends, what is still held is decided on
//!   with the whole output, as under a block rule (`OutputCheck::conclude`).
use std::collections::VecDeque;

use crate::guardrails::enforce::{Decision, Policy};
use crate::guardrails::stop::{StopScan, Stream};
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
}

/// What reading one event did.
pub(in crate::inference) enum Read {
    /// Marked; `Some` stops the stream.
    Marked(Option<Decision>),
    /// A tool call began: the rest is held whole.
    Whole,
}

impl Stopping {
    pub(in crate::inference) fn new(holdback: usize, reasoning: bool) -> Self {
        Self {
            scan: StopScan::new(holdback),
            reasoning,
            marks: VecDeque::new(),
            block: None,
        }
    }
    /// Bytes the windows keep (counted with the queue).
    pub(in crate::inference) fn len(&self) -> usize {
        self.scan.len()
    }

    /// Read an event about to be queued (never `Done`).
    pub(in crate::inference) fn read(&mut self, event: &ChatEvent, policy: &Policy) -> Read {
        // A stream pauses when the other takes over, its block ends, or the
        // answer finishes: its window is read to its end then.
        let mut closing: &[Stream] = &[];
        let mut text = None;
        match event {
            ChatEvent::Delta { tool_calls, .. } if !tool_calls.is_empty() => return Read::Whole,
            ChatEvent::Delta { text: piece, .. } => {
                closing = &[Stream::Reasoning];
                text = piece.as_deref().map(|t| (Stream::Text, t));
            }
            ChatEvent::Reasoning(piece) if self.reasoning => {
                closing = &[Stream::Text];
                text = Some((Stream::Reasoning, piece.as_str()));
            }
            ChatEvent::MessagesBlock(v) => {
                let tool = v["content_block"]["type"]
                    .as_str()
                    .is_some_and(|t| t.ends_with("tool_use"))
                    || v["delta"]["type"] == "input_json_delta";
                if tool {
                    return Read::Whole;
                }
                let thinking = v["delta"]["thinking"]
                    .as_str()
                    .or_else(|| v["content_block"]["thinking"].as_str());
                if let Some(thinking) = thinking {
                    closing = &[Stream::Text];
                    text = Some((Stream::Reasoning, thinking));
                } else if v["type"] == "content_block_stop" {
                    closing = &[Stream::Text, Stream::Reasoning];
                }
                self.block = Some(self.marks.len());
            }
            ChatEvent::Finish(_) => closing = &[Stream::Text, Stream::Reasoning],
            ChatEvent::Reasoning(_) | ChatEvent::Usage(_) | ChatEvent::Done => {}
        }
        for &stream in closing {
            if let Some(decision) = self.scan.close(stream, policy) {
                return Read::Marked(Some(decision));
            }
        }
        if let Some((stream, piece)) = text {
            self.scan.push(stream, piece);
        }
        let mark = [
            self.scan.end(Stream::Text),
            self.scan.end(Stream::Reasoning),
        ];
        // A block's text travels in the deltas after it: its mark is theirs.
        if let Some(b) = self.block.filter(|&b| b < self.marks.len()) {
            self.marks[b] = mark;
        }
        self.marks.push_back(mark);
        Read::Marked(self.scan.read(policy))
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
