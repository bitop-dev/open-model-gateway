//! Request text extraction for guardrail inspection: every message, tool
//! definition, and native Messages envelope text, plus zero-allocation
//! uninspectable-attachment detection and out-of-scope filtering for
//! redaction.
use serde_json::Value;

use super::redact;
use super::system_texts::SystemTexts;
use crate::guardrails::detector::{Inspection, Part};
use crate::guardrails::policy::RedactScope;
use crate::inference::types::{ChatRequest, Role};

/// The text a generation request sends upstream: every message (content,
/// tool-call ids, names and arguments, raw and parsed), tool definitions, the
/// forced tool's name, and the native Messages envelopes and options that
/// replace or add to them on Anthropic routes (system, stop sequences,
/// output schema, context management, thinking, task budget, cache controls,
/// deferred tools, earlier thinking, `anthropic-beta` values). A value present in
/// several forms counts once. Consecutive system messages, and a native
/// message's text blocks, are also read joined, so text split across blocks
/// is found, and so are a message's text parts. Images (image parts of
/// Chat Completions and Responses messages, native image blocks), audio, and
/// documents that are not plain text cannot be read: the request is
/// uninspectable.
pub fn chat_inspection(request: &ChatRequest) -> Inspection<'_> {
    chat_inspection_filtered(request, None)
}

/// Whether `request` carries any part no detector can read (images, audio,
/// files, or non-text documents), matching [`chat_inspection`] without
/// collecting or decoding text segments.
pub fn chat_uninspectable(request: &ChatRequest) -> bool {
    for m in &request.messages {
        if let Some(crate::inference::types::Content::Parts(parts)) = &m.content
            && parts.iter().any(|p| {
                matches!(
                    p,
                    crate::inference::types::Part::Image(_)
                        | crate::inference::types::Part::Document(_)
                )
            })
        {
            return true;
        }
    }
    if let Some(options) = &request.messages_options {
        for m in &options.native_messages {
            if m.get("content").is_some_and(content_uninspectable) {
                return true;
            }
        }
        if options.system.as_ref().is_some_and(content_uninspectable) {
            return true;
        }
        if options.history_thinking.iter().any(block_uninspectable) {
            return true;
        }
    }
    false
}

fn content_uninspectable(c: &Value) -> bool {
    match c {
        Value::Array(blocks) => blocks.iter().any(block_uninspectable),
        _ => false,
    }
}

fn block_uninspectable(b: &Value) -> bool {
    let Some(map) = b.as_object() else {
        return false;
    };
    match map.get("type").and_then(Value::as_str) {
        Some("image" | "image_url" | "input_image" | "audio" | "input_audio" | "file") => true,
        Some("document") => map.get("source").is_some_and(source_uninspectable),
        Some("tool_result") => map.get("content").is_some_and(content_uninspectable),
        _ => false,
    }
}

fn source_uninspectable(s: &Value) -> bool {
    match s.get("type").and_then(Value::as_str) {
        Some("text") => !matches!(s.get("data"), Some(Value::String(_))),
        Some("content") => s.get("content").is_none_or(content_uninspectable),
        _ => true,
    }
}

/// As [`chat_inspection`], omitting text already covered (and rewritten) by
/// `skip` when `Some`. Used by redaction's out-of-scope monitoring pass so
/// in-scope messages are not rescanned after rewriting.
pub(super) fn chat_inspection_filtered(
    request: &ChatRequest,
    skip: Option<RedactScope>,
) -> Inspection<'_> {
    let mut input = Inspection::default();
    let mut system = SystemTexts::default();
    let canonical_replied = skip
        .filter(|&s| s == RedactScope::LatestUserTurn)
        .and_then(|_| redact::canonical_replied(&request.messages));
    for (i, m) in request.messages.iter().enumerate() {
        let part = match m.role {
            Role::System | Role::Developer => Part::System,
            Role::Tool => Part::ToolResult,
            Role::User | Role::Assistant => Part::Content,
        };
        let covered = skip.is_some_and(|scope| match m.role {
            Role::User => redact::covers_user(scope, canonical_replied.is_none_or(|a| i > a)),
            Role::Tool => scope == RedactScope::All,
            _ => false,
        });
        if !covered {
            match &m.content {
                Some(crate::inference::types::Content::Text(text)) => {
                    input.push(text, part);
                    if part == Part::System {
                        system.push(text);
                    }
                }
                Some(crate::inference::types::Content::Parts(parts)) => {
                    // Text parts are read alone and joined (text split across
                    // parts is found); an image cannot be read, so the request is
                    // uninspectable. Nothing of an image is read, kept or shown.
                    let mut texts = Vec::new();
                    for p in parts {
                        match p {
                            crate::inference::types::Part::Text(text) => {
                                input.push(text, part);
                                texts.push(text.as_str());
                                if part == Part::System {
                                    system.push(text);
                                }
                            }
                            // The text on both sides of an image is still read
                            // joined: a provider reads the parts in order.
                            crate::inference::types::Part::Image(_)
                            | crate::inference::types::Part::Document(_) => {
                                input.uninspectable = true
                            }
                        }
                    }
                    join(&mut input, &mut texts, part);
                }
                None => {}
            }
        }
        system.message(part == Part::System, m.content.is_some(), &mut input);
        if let Some(id) = &m.tool_call_id {
            input.push(id, Part::ToolResult);
        }
        for call in &m.tool_calls {
            input.push(&call.id, Part::ToolArguments);
            input.push(&call.name, Part::ToolArguments);
            input.push(&call.arguments, Part::ToolArguments);
            // Adapters may decode the arguments: read every string decoded
            // too (`json_strings`: duplicates kept, a lone surrogate read).
            for decoded in crate::guardrails::json_strings::decoded_strings(&call.arguments) {
                input.push_owned(decoded, Part::ToolArguments);
            }
        }
    }
    system.finish(&mut input);
    for tool in request.tools.iter() {
        input.push(&tool.name, Part::ToolDescription);
        if let Some(d) = &tool.description {
            input.push(d, Part::ToolDescription);
        }
        json(&tool.parameters, Part::ToolDescription, &mut input);
    }
    if let Some(crate::inference::types::ToolChoice::Function(name)) = &request.tool_choice {
        input.push(name, Part::ToolDescription);
    }
    if let Some(options) = &request.messages_options {
        inspect_messages_options(options, skip, &mut input);
    }
    input
}

fn inspect_messages_options<'a>(
    options: &'a crate::inference::types::MessagesOptions,
    skip: Option<RedactScope>,
    input: &mut Inspection<'a>,
) {
    let native_replied = skip
        .filter(|&s| s == RedactScope::LatestUserTurn)
        .and_then(|_| redact::native_replied(&options.native_messages));
    for (i, m) in options.native_messages.iter().enumerate() {
        if let Some(scope) = skip
            && m["role"] == "user"
        {
            let user_covered = redact::covers_user(scope, native_replied.is_none_or(|a| i > a));
            let tool_covered = scope == RedactScope::All;
            native_user_out_of_scope(m, user_covered, tool_covered, input);
        } else {
            message(m, input);
        }
    }
    for t in &options.native_tools {
        json(t, Part::ToolDescription, input);
    }
    if let Some(system) = &options.system {
        content(system, Part::System, input);
    }
    for t in &options.history_thinking {
        block(t, Part::Content, input);
    }
    for v in [
        &options.output_config,
        &options.context_management,
        &options.thinking,
        &options.task_budget,
    ]
    .into_iter()
    .flatten()
    {
        json(v, Part::System, input);
    }
    for v in options.cache_controls.iter().chain(&options.defer_loading) {
        json(v, Part::System, input);
    }
    // `anthropic-beta` values are client text forwarded as headers.
    for beta in &options.beta_headers {
        input.push(beta, Part::System);
    }
    for stop in options.stop_sequences.iter().flatten() {
        input.push(stop, Part::System);
    }
}

/// Inspect only the parts of a native `user` message not covered by the
/// active redaction scope.
fn native_user_out_of_scope<'a>(
    m: &'a Value,
    user_covered: bool,
    tool_covered: bool,
    input: &mut Inspection<'a>,
) {
    let Some(c) = m.get("content") else {
        return json(m, Part::Content, input);
    };
    match c {
        Value::String(s) => {
            if !user_covered {
                input.push(s, Part::Content);
            }
        }
        Value::Array(blocks) => {
            // `content()` joins `"text"` strings across all array blocks. Keep
            // covered `text` blocks in the join buffer when another block type
            // also carries a string `"text"` field so cross-block matches are
            // still monitored without rescanning covered blocks individually.
            let join_covered_text = user_covered
                && blocks.iter().any(|b| {
                    b["type"] != "text" && matches!(b.get("text"), Some(Value::String(_)))
                });
            let mut texts = Vec::new();
            for b in blocks {
                if user_covered
                    && b["type"] == "text"
                    && let Some(Value::String(t)) = b.get("text")
                {
                    if join_covered_text {
                        texts.push(t.as_str());
                    }
                    if let Some(map) = b.as_object() {
                        for (key, value) in map {
                            if key != "type" && key != "text" {
                                input.push(key, Part::Content);
                                json(value, Part::Content, input);
                            }
                        }
                    }
                    continue;
                }
                if tool_covered && b["type"] == "tool_result" {
                    if let Some(Value::String(t)) = b.get("text") {
                        texts.push(t.as_str());
                    }
                    if let Some(map) = b.as_object() {
                        for (key, value) in map {
                            if key == "content" {
                                native_tool_result_content_out_of_scope(value, input);
                            } else if key != "type" {
                                json(value, Part::ToolResult, input);
                            }
                        }
                    }
                    continue;
                }
                if let Some(Value::String(t)) = b.get("text") {
                    texts.push(t.as_str());
                }
                block(b, Part::Content, input);
            }
            join(input, &mut texts, Part::Content);
        }
        other => json(other, Part::Content, input),
    }
}

fn native_tool_result_content_out_of_scope<'a>(c: &'a Value, input: &mut Inspection<'a>) {
    match c {
        Value::String(_) => {}
        Value::Array(parts) => {
            let join_covered_text = parts
                .iter()
                .any(|p| p["type"] != "text" && matches!(p.get("text"), Some(Value::String(_))));
            let mut texts = Vec::new();
            for p in parts {
                if p["type"] == "text"
                    && let Some(Value::String(t)) = p.get("text")
                {
                    if join_covered_text {
                        texts.push(t.as_str());
                    }
                    if let Some(map) = p.as_object() {
                        for (key, value) in map {
                            if key != "type" && key != "text" {
                                input.push(key, Part::ToolResult);
                                json(value, Part::ToolResult, input);
                            }
                        }
                    }
                    continue;
                }
                if let Some(Value::String(t)) = p.get("text") {
                    texts.push(t.as_str());
                }
                block(p, Part::ToolResult, input);
            }
            join(input, &mut texts, Part::ToolResult);
        }
        other => json(other, Part::ToolResult, input),
    }
}

/// Push the joined texts of `pending` (two or more) and clear it.
pub(super) fn join<'a>(input: &mut Inspection<'a>, pending: &mut Vec<&'a str>, part: Part) {
    if pending.len() > 1 {
        input.push_owned(pending.concat(), part);
    }
    pending.clear();
}

/// The text of embedding inputs.
pub fn texts_inspection<'a>(texts: impl IntoIterator<Item = &'a String>) -> Inspection<'a> {
    let mut input = Inspection::default();
    for t in texts {
        input.push(t, Part::Content);
    }
    input
}

/// A native Messages message: `{role, content}`.
pub(super) fn message<'a>(m: &'a Value, input: &mut Inspection<'a>) {
    // A mid-conversation system message (#931) is system text here too, as
    // its canonical copy is: never user content a redact rule rewrites.
    let part = if m["role"] == "system" {
        Part::System
    } else {
        Part::Content
    };
    match m.get("content") {
        Some(c) => content(c, part, input),
        None => json(m, part, input),
    }
}

/// Message or system content: a string, or blocks (whose texts are also
/// read joined).
fn content<'a>(c: &'a Value, part: Part, input: &mut Inspection<'a>) {
    match c {
        Value::String(s) => input.push(s, part),
        Value::Array(blocks) => {
            let mut texts = Vec::new();
            for b in blocks {
                if let Some(Value::String(t)) = b.get("text") {
                    texts.push(t.as_str());
                }
                block(b, part, input);
            }
            join(input, &mut texts, part);
        }
        other => json(other, part, input),
    }
}

/// One content block. Known shapes skip only what cannot be read (an
/// encoded or remote source); any other value has every string read,
/// signatures and redacted reasoning included (a client may send them).
fn block<'a>(b: &'a Value, part: Part, input: &mut Inspection<'a>) {
    let Some(map) = b.as_object() else {
        return json(b, part, input);
    };
    match map.get("type").and_then(Value::as_str) {
        Some("image" | "image_url" | "input_image" | "audio" | "input_audio" | "file") => {
            input.uninspectable = true;
        }
        Some("document") => {
            for (key, value) in map {
                if key == "source" {
                    source(value, part, input);
                } else {
                    json(value, part, input);
                }
            }
        }
        Some("tool_result") => {
            for (key, value) in map {
                if key == "content" {
                    content(value, Part::ToolResult, input);
                } else {
                    json(value, Part::ToolResult, input);
                }
            }
        }
        _ => json(b, part, input),
    }
}

/// A document's source: plain text or content blocks are read; anything
/// else (base64, a URL, a file) cannot be.
fn source<'a>(s: &'a Value, part: Part, input: &mut Inspection<'a>) {
    match s.get("type").and_then(Value::as_str) {
        Some("text") => match s.get("data") {
            Some(Value::String(data)) => input.push(data, part),
            _ => input.uninspectable = true,
        },
        Some("content") => match s.get("content") {
            Some(c) => content(c, part, input),
            None => input.uninspectable = true,
        },
        _ => input.uninspectable = true,
    }
}

/// Every string of an arbitrary JSON value, object keys included.
fn json<'a>(v: &'a Value, part: Part, input: &mut Inspection<'a>) {
    match v {
        Value::String(s) => input.push(s, part),
        Value::Array(items) => items.iter().for_each(|i| json(i, part, input)),
        Value::Object(map) => {
            for (key, value) in map {
                input.push(key, part);
                json(value, part, input);
            }
        }
        _ => {}
    }
}
