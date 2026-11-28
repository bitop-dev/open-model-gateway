//! The text of one generation attempt's output (docs/guardrails-design.md
//! §7): what a client receives as text, collected from the attempt's stream
//! events or its complete response so the output rules can read it.
//!
//! - **What is read.** The answer's text, the reasoning a Messages client
//!   receives (translated `Reasoning`, native `thinking` blocks), and each
//!   tool call's name and arguments. Signatures and redacted thinking are
//!   opaque provider data, not text a model wrote, and are not read.
//! - **Joined.** The text deltas are appended in order, and each tool call's
//!   argument deltas to that call's own arguments, so a value split across
//!   any number of deltas is read whole, wherever the provider cut it.
//! - **Capped.** At most `cap` bytes are kept in all
//!   (`GATEWAY_GUARDRAIL_MAX_OUTPUT_BYTES`). A delta that does not fit whole
//!   is not kept, nor is anything after it: the collector says it
//!   `overflowed`, and the output past that point is unread.
//! - **Memory only.** The text lives as long as the attempt's output checks
//!   and is dropped with them; nothing here is stored or logged.
use std::collections::BTreeMap;

use super::detector::{Inspection, Part};
use crate::inference::types::{ChatEvent, ChatResponse};

/// `GATEWAY_GUARDRAIL_MAX_OUTPUT_BYTES` when unset.
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// The accepted range of `GATEWAY_GUARDRAIL_MAX_OUTPUT_BYTES`.
pub const MIN_MAX_OUTPUT_BYTES: usize = 64 * 1024;
pub const MAX_MAX_OUTPUT_BYTES: usize = 64 * 1024 * 1024;

/// `GATEWAY_GUARDRAIL_MAX_OUTPUT_BYTES`: how much of an attempt's output the
/// output rules read (64 KiB to 64 MiB; 4 MiB when unset).
pub fn max_output_bytes(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<usize> {
    const NAME: &str = "GATEWAY_GUARDRAIL_MAX_OUTPUT_BYTES";
    let Some(value) = get(NAME) else {
        return Ok(DEFAULT_MAX_OUTPUT_BYTES);
    };
    let n = value
        .trim()
        .parse::<usize>()
        .map_err(|_| anyhow::anyhow!("{NAME} must be an integer"))?;
    anyhow::ensure!(
        (MIN_MAX_OUTPUT_BYTES..=MAX_MAX_OUTPUT_BYTES).contains(&n),
        "{NAME} must be between {MIN_MAX_OUTPUT_BYTES} and {MAX_MAX_OUTPUT_BYTES}"
    );
    Ok(n)
}

/// One tool call's name and arguments, as received.
#[derive(Default)]
struct Call {
    name: String,
    arguments: String,
}

/// An attempt's output text, collected up to a cap.
pub struct OutputText {
    cap: usize,
    bytes: usize,
    overflowed: bool,
    text: String,
    reasoning: String,
    /// By the call's index in the response.
    calls: BTreeMap<u32, Call>,
}

impl OutputText {
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            bytes: 0,
            overflowed: false,
            text: String::new(),
            reasoning: String::new(),
            calls: BTreeMap::new(),
        }
    }

    /// A complete response's text.
    pub fn of_response(response: &ChatResponse, cap: usize) -> Self {
        let mut out = Self::new(cap);
        if let Some(text) = &response.content {
            out.keep(Field::Text, text);
        }
        if let Some(reasoning) = &response.reasoning {
            out.keep(Field::Reasoning, reasoning);
        }
        // Native blocks repeat the canonical text; only their thinking is
        // text the canonical response does not carry.
        for block in response.messages_content.iter().flatten() {
            if let Some(thinking) = block.get("thinking").and_then(|v| v.as_str()) {
                out.keep(Field::Reasoning, thinking);
            }
        }
        for (index, call) in (0_u32..).zip(&response.tool_calls) {
            out.keep(Field::Name(index), &call.name);
            out.keep(Field::Arguments(index), &call.arguments);
        }
        out
    }

    /// Read one stream event (as the client receives it: call this before
    /// the event is forwarded, and never change it).
    pub fn observe(&mut self, event: &ChatEvent) {
        match event {
            ChatEvent::Delta { text, tool_calls } => {
                if let Some(text) = text {
                    self.keep(Field::Text, text);
                }
                for call in tool_calls {
                    if let Some(name) = &call.name {
                        self.keep(Field::Name(call.index), name);
                    }
                    if let Some(arguments) = &call.arguments {
                        self.keep(Field::Arguments(call.index), arguments);
                    }
                }
            }
            ChatEvent::Reasoning(text) => self.keep(Field::Reasoning, text),
            // Native blocks travel with canonical deltas carrying their text
            // and tool arguments; their thinking is carried only here.
            ChatEvent::MessagesBlock(value) => {
                let thinking = value["delta"]["thinking"]
                    .as_str()
                    .or_else(|| value["content_block"]["thinking"].as_str());
                if let Some(thinking) = thinking {
                    self.keep(Field::Reasoning, thinking);
                }
            }
            ChatEvent::Finish(_) | ChatEvent::Usage(_) | ChatEvent::Done => {}
        }
    }

    fn keep(&mut self, field: Field, piece: &str) {
        if self.overflowed || piece.is_empty() {
            return;
        }
        match self.bytes.checked_add(piece.len()) {
            Some(total) if total <= self.cap => self.bytes = total,
            _ => {
                self.overflowed = true;
                return;
            }
        }
        let target = match field {
            Field::Text => &mut self.text,
            Field::Reasoning => &mut self.reasoning,
            Field::Name(i) => &mut self.calls.entry(i).or_default().name,
            Field::Arguments(i) => &mut self.calls.entry(i).or_default().arguments,
        };
        target.push_str(piece);
    }

    /// Whether some output was past the cap (and is unread).
    pub fn overflowed(&self) -> bool {
        self.overflowed
    }
    /// The cap it was made with.
    pub fn cap(&self) -> usize {
        self.cap
    }
    /// Bytes kept.
    pub fn len(&self) -> usize {
        self.bytes
    }
    pub fn is_empty(&self) -> bool {
        self.bytes == 0
    }

    /// The kept text, for the output rules: the answer, the reasoning, and
    /// each tool call's name and arguments.
    pub fn inspection(&self) -> Inspection<'_> {
        let mut input = Inspection::default();
        input.push(&self.text, Part::Content);
        input.push(&self.reasoning, Part::Content);
        for call in self.calls.values() {
            input.push(&call.name, Part::ToolArguments);
            input.push(&call.arguments, Part::ToolArguments);
        }
        input
    }
}

#[derive(Clone, Copy)]
enum Field {
    Text,
    Reasoning,
    Name(u32),
    Arguments(u32),
}

#[cfg(test)]
#[path = "output_tests.rs"]
mod tests;
