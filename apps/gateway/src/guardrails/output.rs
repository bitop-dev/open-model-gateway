//! The text of one generation attempt's output (docs/guardrails-design.md
//! §7): what a client receives as text, collected from the attempt's stream
//! events or its complete response so the output rules can read it.
//!
//! - **What is read.** The answer's text, the reasoning a Messages client
//!   receives (native `thinking` blocks; translated `Reasoning` only when the
//!   caller says the client is shown it), and each tool call's id, name and
//!   arguments, the arguments also decoded (as input reads them: a JSON
//!   escape such as `\u0041` or `\/` never hides a value the client decodes;
//!   arguments that are not valid JSON, such as a cut stream's, are read
//!   raw only). Signatures and redacted thinking are opaque provider data,
//!   not text a model wrote, and are not read.
//! - **Joined.** The text deltas are appended in order, and each tool call's
//!   argument deltas to that call's own arguments, so a value split across
//!   any number of deltas is read whole, wherever the provider cut it.
//! - **Capped.** At most `cap` bytes are kept in all
//!   (`GATEWAY_GUARDRAIL_MAX_OUTPUT_BYTES`). Of a piece that does not fit
//!   whole, the part that fits is kept (cut at a character boundary); nothing
//!   after it is: the collector says it `overflowed`, and the output past
//!   that point is unread.
//! - **Memory only.** The text lives as long as the attempt's output checks
//!   and is dropped with them; nothing here is stored or logged.
use std::collections::BTreeMap;

use super::detector::{Inspection, Part};
use crate::inference::types::{ChatEvent, ChatResponse};

/// `GATEWAY_GUARDRAIL_MAX_OUTPUT_BYTES` when unset.
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 4 * 1024 * 1024;
/// The accepted range of `GATEWAY_GUARDRAIL_MAX_OUTPUT_BYTES`.
pub const MIN_MAX_OUTPUT_BYTES: usize = 64 * 1024;
pub const MAX_MAX_OUTPUT_BYTES: usize = 16 * 1024 * 1024;

/// `GATEWAY_GUARDRAIL_MAX_OUTPUT_BYTES`: how much of an attempt's output the
/// output rules read (64 KiB to 16 MiB; 4 MiB when unset).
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

/// The output checks' settings (`GATEWAY_GUARDRAIL_MAX_OUTPUT_BYTES`,
/// `GATEWAY_GUARDRAIL_HELD_OUTPUT_BYTES`,
/// `GATEWAY_GUARDRAIL_OUTPUT_HOLDBACK_BYTES`, and the insert bound taken
/// from `GATEWAY_DATABASE_MAX_CONNECTIONS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputLimits {
    /// How much of a delivered attempt's output the output rules read.
    pub max_output_bytes: usize,
    /// Output held until its check (block rules), per replica.
    pub held_output_bytes: usize,
    /// What a `stop` rule holds back of a stream's text (`guardrails::stop`).
    pub holdback: usize,
    /// Inserts of output decisions run at once: one in ten database
    /// connections, at least one.
    pub records: usize,
}
impl Default for OutputLimits {
    fn default() -> Self {
        Self {
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            held_output_bytes: DEFAULT_HELD_OUTPUT_BYTES,
            holdback: super::stop::DEFAULT_HOLDBACK,
            records: 1,
        }
    }
}
/// `GATEWAY_GUARDRAIL_HELD_OUTPUT_BYTES` when unset, and its range.
pub const DEFAULT_HELD_OUTPUT_BYTES: usize = 256 * 1024 * 1024;
pub const MIN_HELD_OUTPUT_BYTES: usize = 1024 * 1024;
pub const MAX_HELD_OUTPUT_BYTES: usize = 16 * 1024 * 1024 * 1024;
impl OutputLimits {
    /// This replica's held-output budget.
    pub fn held(&self) -> std::sync::Arc<super::limits::HeldOutput> {
        super::limits::HeldOutput::new(self.held_output_bytes)
    }
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        const HELD: &str = "GATEWAY_GUARDRAIL_HELD_OUTPUT_BYTES";
        let held = match get(HELD) {
            None => DEFAULT_HELD_OUTPUT_BYTES,
            Some(v) => v
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|n| (MIN_HELD_OUTPUT_BYTES..=MAX_HELD_OUTPUT_BYTES).contains(n))
                .ok_or_else(|| {
                    anyhow::anyhow!("{HELD} must be an integer from {MIN_HELD_OUTPUT_BYTES} to {MAX_HELD_OUTPUT_BYTES}")
                })?,
        };
        // The pool size itself is validated where the pool is built.
        let connections = get("GATEWAY_DATABASE_MAX_CONNECTIONS")
            .and_then(|v| v.trim().parse::<usize>().ok())
            .unwrap_or(10);
        Ok(Self {
            max_output_bytes: max_output_bytes(&get)?,
            held_output_bytes: held,
            holdback: super::stop::holdback_from_lookup(&get)?,
            records: (connections / 10).max(1),
        })
    }
}

/// One tool call's id, name and arguments, as received.
#[derive(Default)]
struct Call {
    id: String,
    name: String,
    arguments: String,
}

/// An attempt's output text, collected up to a cap.
pub struct OutputText {
    cap: usize,
    bytes: usize,
    overflowed: bool,
    /// Whether translated reasoning is read (the client is shown it).
    reasoning_shown: bool,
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
            reasoning_shown: true,
            text: String::new(),
            reasoning: String::new(),
            calls: BTreeMap::new(),
        }
    }

    /// Whether translated reasoning (`ChatEvent::Reasoning`,
    /// `ChatResponse::reasoning`) is read: only when the client is shown it.
    #[must_use]
    pub fn reading_reasoning(mut self, shown: bool) -> Self {
        self.reasoning_shown = shown;
        self
    }

    /// A complete response's text.
    pub fn of_response(response: &ChatResponse, cap: usize) -> Self {
        let mut out = Self::new(cap);
        out.read_response(response);
        out
    }
    /// Read a complete response's text.
    pub fn read_response(&mut self, response: &ChatResponse) {
        let out = self;
        if let Some(text) = &response.content {
            out.keep(Field::Text, text);
        }
        if let Some(reasoning) = response.reasoning.as_ref().filter(|_| out.reasoning_shown) {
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
            out.keep(Field::Id(index), &call.id);
            out.keep(Field::Name(index), &call.name);
            out.keep(Field::Arguments(index), &call.arguments);
        }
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
                    if let Some(id) = &call.id {
                        self.keep(Field::Id(call.index), id);
                    }
                    if let Some(name) = &call.name {
                        self.keep(Field::Name(call.index), name);
                    }
                    if let Some(arguments) = &call.arguments {
                        self.keep(Field::Arguments(call.index), arguments);
                    }
                }
            }
            ChatEvent::Reasoning(text) if self.reasoning_shown => {
                self.keep(Field::Reasoning, text);
            }
            ChatEvent::Reasoning(_) => {}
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
        let room = self.cap.saturating_sub(self.bytes);
        let piece = if piece.len() <= room {
            piece
        } else {
            self.overflowed = true;
            let mut end = room;
            while !piece.is_char_boundary(end) {
                end -= 1;
            }
            &piece[..end]
        };
        self.bytes += piece.len();
        let target = match field {
            Field::Text => &mut self.text,
            Field::Reasoning => &mut self.reasoning,
            Field::Id(i) => &mut self.calls.entry(i).or_default().id,
            Field::Name(i) => &mut self.calls.entry(i).or_default().name,
            Field::Arguments(i) => &mut self.calls.entry(i).or_default().arguments,
        };
        target.push_str(piece);
    }

    /// Release the room the collection reserved beyond what it kept.
    pub fn shrink(&mut self) {
        self.text.shrink_to_fit();
        self.reasoning.shrink_to_fit();
        for call in self.calls.values_mut() {
            call.id.shrink_to_fit();
            call.name.shrink_to_fit();
            call.arguments.shrink_to_fit();
        }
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
    /// each tool call's id, name and arguments, raw and decoded. Decoding
    /// parses the arguments (within the same bound input parses them with,
    /// `json_weight::parse_document`), so this runs in the output check,
    /// never on the request path. A value found raw and decoded is one value.
    pub fn inspection(&self) -> Inspection<'_> {
        let mut input = Inspection::default();
        input.push(&self.text, Part::Content);
        input.push(&self.reasoning, Part::Content);
        for call in self.calls.values() {
            input.push(&call.id, Part::ToolArguments);
            input.push(&call.name, Part::ToolArguments);
            input.push(&call.arguments, Part::ToolArguments);
            if let Some(parsed) = crate::inference::json_weight::parse_document(&call.arguments) {
                super::enforce::owned(&parsed, Part::ToolArguments, &mut input);
            }
        }
        input
    }
    /// The text an output model rule judges (#844): [`Self::judged`] joined
    /// by blank lines, or its length when that is more than `cap`; `None`
    /// when there is no text.
    pub fn judged_text(&self, cap: usize) -> Option<super::enforce::ModelText> {
        let inspection = self.judged();
        let texts: Vec<&str> = inspection
            .segments
            .iter()
            .map(|s| s.text.as_ref())
            .collect();
        super::enforce::ModelText::of(texts, cap)
    }
    /// The kept text a model detector judges: as [`Self::inspection`], but
    /// each tool call's arguments once, so a call never pays for two copies
    /// of one value: decoded ([`decoded_arguments`]) when they are one JSON
    /// document, else raw.
    pub fn judged(&self) -> Inspection<'_> {
        let mut input = Inspection::default();
        input.push(&self.text, Part::Content);
        input.push(&self.reasoning, Part::Content);
        for call in self.calls.values() {
            input.push(&call.id, Part::ToolArguments);
            input.push(&call.name, Part::ToolArguments);
            match decoded_arguments(&call.arguments) {
                Some(decoded) => input.push_owned(decoded, Part::ToolArguments),
                None => input.push(&call.arguments, Part::ToolArguments),
            }
        }
        input
    }
}

/// Tool-call arguments with every string decoded and written again in its
/// shortest JSON form (`\u0041` is `A`, `\/` is `/`; a quote, a backslash
/// and a control character stay escaped), and nothing else changed: keys stay in document order
/// with duplicates kept, numbers as written, so a model detector reads what
/// the client decodes and nothing a tree would drop (a duplicate key's first
/// value, a number past what a float holds). One pass over the text once it
/// is known to be one JSON document within the parse budget; `None` when it
/// is not (or holds a string a client cannot decode either).
fn decoded_arguments(raw: &str) -> Option<String> {
    use serde::de::IgnoredAny;
    if !crate::inference::json_weight::within_budget(raw.as_bytes())
        || serde_json::from_str::<IgnoredAny>(raw).is_err()
    {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    // In a valid document every quote outside a string opens one.
    while let Some(open) = rest.find('"') {
        out.push_str(&rest[..open]);
        let close = open + 1 + string_end(&rest[open + 1..])?;
        let text = unescaped(&rest[open + 1..close])?;
        out.push_str(&serde_json::to_string(&text).ok()?);
        rest = &rest[close + 1..];
    }
    out.push_str(rest);
    Some(out)
}
/// A JSON string's body (between its quotes, already validated) decoded as
/// a client decodes it: a surrogate pair is its character, and a lone
/// surrogate (which JavaScript and Python accept) is U+FFFD, so one odd
/// escape never keeps the rest of the document from being read decoded.
fn unescaped(body: &str) -> Option<String> {
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    let hex = |chars: &mut std::str::Chars<'_>| -> Option<u32> {
        let digits: String = chars.by_ref().take(4).collect();
        (digits.len() == 4).then(|| u32::from_str_radix(&digits, 16).ok())?
    };
    let mut pending: Option<u32> = None;
    while let Some(c) = chars.next() {
        let unit = match c {
            '\\' => match chars.next()? {
                'u' => Some(hex(&mut chars)?),
                e => {
                    out.push(match e {
                        'b' => '\u{8}',
                        'f' => '\u{c}',
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        other => other,
                    });
                    None
                }
            },
            other => {
                if pending.take().is_some() {
                    out.push('\u{fffd}');
                }
                out.push(other);
                continue;
            }
        };
        let Some(unit) = unit else {
            if pending.take().is_some() {
                // A lone high surrogate before a simple escape.
                let last = out.pop();
                out.push('\u{fffd}');
                out.extend(last);
            }
            continue;
        };
        match (pending.take(), unit) {
            (Some(high), 0xDC00..=0xDFFF) => {
                let c = 0x10000 + ((high - 0xD800) << 10) + (unit - 0xDC00);
                out.push(char::from_u32(c)?);
            }
            (high, 0xD800..=0xDBFF) => {
                if high.is_some() {
                    out.push('\u{fffd}');
                }
                pending = Some(unit);
            }
            (high, _) => {
                if high.is_some() {
                    out.push('\u{fffd}');
                }
                out.push(char::from_u32(unit).unwrap_or('\u{fffd}'));
            }
        }
    }
    if pending.is_some() {
        out.push('\u{fffd}');
    }
    Some(out)
}
/// The byte offset of the quote that ends a JSON string whose body is
/// `body` (after its opening quote).
fn string_end(body: &str) -> Option<usize> {
    let bytes = body.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b'"' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

#[derive(Clone, Copy)]
enum Field {
    Text,
    Reasoning,
    Id(u32),
    Name(u32),
    Arguments(u32),
}

#[cfg(test)]
#[path = "output_tests.rs"]
mod tests;
