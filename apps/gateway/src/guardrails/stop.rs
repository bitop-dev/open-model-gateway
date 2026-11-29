//! Output cut at its first finding (`stop` rules, docs/guardrails-design.md
//! §14 "Output stopping (#845)"): a stream's text is forwarded with a
//! holdback of `H` bytes (`GATEWAY_GUARDRAIL_OUTPUT_HOLDBACK_BYTES`), read in
//! a window as it arrives, and cut before any byte of a match leaves.
//!
//! - **The window.** Each stream of text the client reads (the answer, the
//!   reasoning) has a window: the text not yet released, and `CONTEXT` bytes
//!   before it (what the built-in shapes read around a match). It is read
//!   every `H / 4` new bytes with the `stop` rules' detectors.
//! - **What may leave.** A byte is released once it is `H` bytes behind the
//!   end read, and before the start of any match the window still holds
//!   back: one within `CONTEXT` bytes of the end, whose context is not in
//!   yet (it may still grow, or turn out glued to data). When a stream
//!   pauses (its block ends, the other stream takes over, the answer
//!   finishes) its window is read to its end and all of it may leave. So no
//!   byte of a
//!   match is released while the match can be found in a window, and a match
//!   of at most `H - CONTEXT` bytes is always found in one. A `stop` rule's
//!   custom patterns must be that bounded (`fits`); the built-in shapes are
//!   held back while they grow.
//! - **Memory only.** The window is a copy of text the stream holds anyway;
//!   nothing here is stored or logged.
use std::sync::OnceLock;

use super::detector::{Inspection, Part};
use super::enforce::{Decision, Policy, StopCheck};

/// `GATEWAY_GUARDRAIL_OUTPUT_HOLDBACK_BYTES` when unset, and its range: at
/// least an email address (254 bytes) with its context on either side.
pub const DEFAULT_HOLDBACK: usize = 512;
pub const MIN_HOLDBACK: usize = 320;
pub const MAX_HOLDBACK: usize = 4096;
/// Text read on either side of a match: the built-in shapes' glue check
/// reads up to `LABEL_MAX + 1` (33) bytes around one.
pub const CONTEXT: usize = 33;

static HOLDBACK: OnceLock<usize> = OnceLock::new();

/// Make `holdback` this process's (once, at startup): the write path checks
/// a `stop` rule's patterns against it.
pub fn publish(holdback: usize) {
    let _ = HOLDBACK.set(holdback);
}
/// This process's holdback (`DEFAULT_HOLDBACK` until published).
pub fn holdback() -> usize {
    HOLDBACK.get().copied().unwrap_or(DEFAULT_HOLDBACK)
}

/// `GATEWAY_GUARDRAIL_OUTPUT_HOLDBACK_BYTES` (320 to 4,096; 512 when unset).
pub fn holdback_from_lookup(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<usize> {
    const NAME: &str = "GATEWAY_GUARDRAIL_OUTPUT_HOLDBACK_BYTES";
    let Some(value) = get(NAME) else {
        return Ok(DEFAULT_HOLDBACK);
    };
    value
        .trim()
        .parse::<usize>()
        .ok()
        .filter(|n| (MIN_HOLDBACK..=MAX_HOLDBACK).contains(n))
        .ok_or_else(|| {
            anyhow::anyhow!("{NAME} must be an integer from {MIN_HOLDBACK} to {MAX_HOLDBACK}")
        })
}

/// Whether a match of `reach` bytes (with its context) fits a window of
/// `holdback`.
pub fn fits_reach(reach: Option<usize>, holdback: usize) -> bool {
    reach.is_some_and(|n| n.saturating_add(CONTEXT) <= holdback)
}
/// Whether a custom pattern can serve a `stop` rule under `holdback`.
pub fn fits(pattern: &str, holdback: usize) -> bool {
    fits_reach(super::patterns::reach(pattern), holdback)
}

/// The streams of text a `stop` rule reads as they arrive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stream {
    Text = 0,
    Reasoning = 1,
}

#[derive(Default)]
struct Window {
    /// What is not released yet, and `CONTEXT` bytes before it.
    text: String,
    /// The stream's offset of `text`'s first byte.
    start: usize,
    /// The stream's offset read up to.
    read: usize,
    /// The start of the earliest match held back (its context is not in).
    pending: Option<usize>,
    /// Where the stream last paused (`StopScan::close`): what came before
    /// was read to its end and may leave.
    closed: usize,
}
impl Window {
    fn end(&self) -> usize {
        self.start + self.text.len()
    }
}

/// One attempt's windows.
pub struct StopScan {
    holdback: usize,
    step: usize,
    windows: [Window; 2],
}

impl StopScan {
    pub fn new(holdback: usize) -> Self {
        Self {
            holdback,
            step: (holdback / 4).max(1),
            windows: Default::default(),
        }
    }
    /// Add text to a stream; returns the stream's offset after it.
    pub fn push(&mut self, stream: Stream, piece: &str) -> usize {
        let w = &mut self.windows[stream as usize];
        w.text.push_str(piece);
        w.end()
    }
    /// The stream's offset so far.
    pub fn end(&self, stream: Stream) -> usize {
        self.windows[stream as usize].end()
    }
    /// The stream's offset before which text may be released.
    pub fn safe(&self, stream: Stream) -> usize {
        let w = &self.windows[stream as usize];
        let behind = w.read.saturating_sub(self.holdback).max(w.closed);
        w.pending.map_or(behind, |p| p.min(behind))
    }
    /// Bytes the windows keep.
    pub fn len(&self) -> usize {
        self.windows.iter().map(|w| w.text.len()).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Read every window with at least a step of new text under `policy`'s
    /// `stop` rules. `Some` is the decision that stops the stream.
    pub fn read(&mut self, policy: &Policy) -> Option<Decision> {
        for i in 0..self.windows.len() {
            let w = &self.windows[i];
            if w.end() - w.read >= self.step
                && let Some(decision) = self.read_window(i, policy, false)
            {
                return Some(decision);
            }
        }
        None
    }
    /// The stream paused (its block ended, the other stream took over, the
    /// answer finished): read the rest of its window to its end, and what
    /// it holds may leave. Text that comes later is read after it, as one
    /// stream; a match it completes with text already left stops the stream
    /// then (or is found by the decision at the end).
    pub fn close(&mut self, stream: Stream, policy: &Policy) -> Option<Decision> {
        let i = stream as usize;
        let w = &self.windows[i];
        if w.end() > w.closed {
            if let Some(decision) = self.read_window(i, policy, true) {
                return Some(decision);
            }
            let w = &mut self.windows[i];
            w.closed = w.end();
        }
        None
    }
    /// Read window `i`; `Some` stops the stream.
    fn read_window(&mut self, i: usize, policy: &Policy, to_end: bool) -> Option<Decision> {
        let w = &self.windows[i];
        let mut input = Inspection::default();
        input.push(&w.text, Part::Content);
        // A match ending within `CONTEXT` of the end is held back while its
        // context may still come.
        let settled = if to_end {
            w.text.len()
        } else {
            w.text.len().saturating_sub(CONTEXT)
        };
        match policy.stop_window(&input, settled, self.holdback) {
            StopCheck::Stop(decision) => return Some(decision),
            StopCheck::Clear { pending } => {
                let start = w.start;
                let end = w.end();
                let w = &mut self.windows[i];
                w.pending = pending.map(|p| start + p);
                w.read = end;
            }
        }
        self.trim(i);
        None
    }

    /// Drop what is released and more than `CONTEXT` bytes before the rest.
    fn trim(&mut self, i: usize) {
        let keep = self.safe(if i == 0 {
            Stream::Text
        } else {
            Stream::Reasoning
        });
        let w = &mut self.windows[i];
        let mut cut = keep.saturating_sub(CONTEXT).saturating_sub(w.start);
        while cut > 0 && !w.text.is_char_boundary(cut) {
            cut -= 1;
        }
        if cut > 0 {
            w.text.drain(..cut);
            w.start += cut;
        }
    }
}

#[cfg(test)]
#[path = "stop_tests.rs"]
mod tests;
