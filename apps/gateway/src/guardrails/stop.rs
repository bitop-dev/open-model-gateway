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
//!   yet (it may still grow, or turn out glued to data); a match that grows
//!   to the holdback stops the stream then, so a window stays within about
//!   a holdback and a quarter. A stream that has ended for good (`close`)
//!   is read to its end and all of it may leave. So no byte of a
//!   match is released while the match can be found in a window, and a match
//!   of at most `H - CONTEXT` bytes is always found in one. A `stop` rule's
//!   custom patterns must be that bounded (`fits`); the built-in shapes are
//!   held back while they grow.
//! - **Memory only.** The window is a copy of text the stream holds anyway;
//!   nothing here is stored or logged.
use std::sync::OnceLock;

use super::enforce::{Decision, Policy, StopCheck, StopPart};

/// `GATEWAY_GUARDRAIL_OUTPUT_HOLDBACK_BYTES` when unset, and its range: at
/// least an email address (254 bytes) with its context on either side.
pub const DEFAULT_HOLDBACK: usize = 512;
pub const MIN_HOLDBACK: usize = 320;
pub const MAX_HOLDBACK: usize = 4096;
/// Text read on either side of a match: the built-in shapes' glue check
/// reads up to `LABEL_MAX + 1` (33) bytes around one.
pub const CONTEXT: usize = 33;
/// What a window's text is read with after it while the stream goes on: a
/// character a repository path holds and nothing else matches next to (no
/// letter, digit, `_` or `-`), so an address followed by `:` and a path
/// running to the window's end is read as an address, never as an SSH
/// remote the rest of the path might not make it.
const OPEN: char = '~';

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
/// `holdback`, and the custom-pattern scan's overlap
/// (`secrets::OVERLAP`): a window longer than the scan's horizon is read in
/// pieces that overlap by that much, so a longer match across a piece's end
/// could be missed.
pub fn fits_reach(reach: Option<usize>, holdback: usize) -> bool {
    reach.is_some_and(|n| n.saturating_add(CONTEXT) <= holdback && n <= super::secrets::OVERLAP)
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
    /// Where the stream ended for good (`StopScan::close`): what came
    /// before was read to its end and may leave.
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
    /// The longest window read (tests).
    #[cfg(test)]
    pub widest: usize,
}

#[derive(Clone)]
/// One window to read: its text (with `OPEN` after it while the stream goes
/// on), and the end a finding must reach to stop the stream now.
pub struct Due {
    pub stream: Stream,
    pub text: String,
    pub settled: usize,
    pub open: bool,
}

impl StopScan {
    pub fn new(holdback: usize) -> Self {
        Self {
            holdback,
            step: (holdback / 4).max(1),
            windows: Default::default(),
            #[cfg(test)]
            widest: 0,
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

    /// The next window due for reading (a step of new text), if any.
    pub fn due(&self) -> Option<Due> {
        [Stream::Text, Stream::Reasoning]
            .into_iter()
            .find_map(|stream| {
                let w = &self.windows[stream as usize];
                (w.end() - w.read >= self.step).then(|| self.window(stream, true))
            })
    }
    /// The rest of a stream that ended for good (no more of its text can
    /// follow in this response), if it holds any.
    pub fn due_to_end(&self, stream: Stream) -> Option<Due> {
        let w = &self.windows[stream as usize];
        (w.end() > w.closed).then(|| self.window(stream, false))
    }
    fn window(&self, stream: Stream, open: bool) -> Due {
        let w = &self.windows[stream as usize];
        // While the stream goes on, `OPEN` stands for what follows, so a
        // check that reads ahead (an address's repository path) never takes
        // the window's end for the text's; a match ending within `CONTEXT`
        // of the end is held back while its context may still come.
        let (text, settled) = if open {
            (
                format!("{}{OPEN}", w.text),
                w.text.len().saturating_sub(CONTEXT),
            )
        } else {
            (w.text.clone(), w.text.len())
        };
        Due {
            stream,
            text,
            settled,
            open,
        }
    }
    /// Apply the `stop` rules' verdict on a window `due` gave (nothing was
    /// added to it since); `Some` is the decision that stops the stream.
    pub fn apply(&mut self, due: &Due, check: StopCheck) -> Option<Decision> {
        let pending = match check {
            StopCheck::Stop(decision) => return Some(decision),
            StopCheck::Clear { pending, .. } => pending,
        };
        let w = &mut self.windows[due.stream as usize];
        let (start, end) = (w.start, w.end());
        // A match at `OPEN` itself is no match of the text.
        w.pending = pending.filter(|&p| p < end - start).map(|p| start + p);
        w.read = end;
        if !due.open {
            w.closed = end;
        }
        #[cfg(test)]
        {
            self.widest = self.widest.max(due.text.len());
        }
        self.trim(due.stream);
        None
    }

    /// Read every due window under `policy`'s `stop` rules, all of them
    /// here (the engine reads what may cost more in a scan slot:
    /// `inference::output_stop`). `Some` is the decision that stops the
    /// stream.
    pub fn read(&mut self, policy: &Policy) -> Option<Decision> {
        while let Some(due) = self.due() {
            if let Some(decision) = self.read_whole(&due, policy) {
                return Some(decision);
            }
        }
        None
    }
    /// Read the rest of a stream that ended for good; what it holds may
    /// leave then.
    pub fn close(&mut self, stream: Stream, policy: &Policy) -> Option<Decision> {
        let due = self.due_to_end(stream)?;
        self.read_whole(&due, policy)
    }
    fn read_whole(&mut self, due: &Due, policy: &Policy) -> Option<Decision> {
        let budget = super::detector::Budget::time(super::enforce::CUSTOM_BUDGET);
        let check = policy
            .stop_window(
                due,
                self.holdback,
                StopPart::Inline { personal: true },
                &budget,
            )
            .merge(policy.stop_window(
                due,
                self.holdback,
                StopPart::Slot { personal: true },
                &budget,
            ));
        self.apply(due, check)
    }
    pub fn holdback(&self) -> usize {
        self.holdback
    }
    /// How much new text makes a window due.
    pub fn step(&self) -> usize {
        self.step
    }
    /// Text of a stream not read yet.
    pub fn unread(&self, stream: Stream) -> usize {
        let w = &self.windows[stream as usize];
        w.end() - w.read
    }

    /// Drop what is released and more than `CONTEXT` bytes before the rest.
    fn trim(&mut self, stream: Stream) {
        let keep = self.safe(stream);
        let w = &mut self.windows[stream as usize];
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
