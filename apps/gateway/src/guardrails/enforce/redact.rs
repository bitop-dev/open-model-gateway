//! The redact action (#841, docs/guardrails-design.md §6 and §8). A redact
//! rule replaces what it finds in the text its scope covers with
//! `[REDACTED:<LABEL>_<n>]` before the request is routed, admitted or sent:
//! in a user's own text (`user_text`, every user turn; `latest_user_turn`,
//! the last user message with text) and, with `all`, in tool results too.
//! Assistant turns, tool-call arguments, system and developer text and
//! thinking are never changed; what a rule finds there is sent as it is and
//! recorded as monitored.
//!
//! The replacement is deterministic: numbers are given per label by first
//! appearance in the conversation, and a value always gets the same number.
//! So a conversation resent with one more turn yields byte-identical text for
//! the turns before it, and the provider's prompt cache keeps its prefix.
//! Only the text of string values changes: keys, block order, cache markers,
//! images and signed thinking blocks are left as they are. The value-to-
//! number map lives in this call only; nothing found is kept.
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

use serde_json::Value;

use super::*;
use crate::inference::types::{Content, Message, Part as Piece};

/// Where a text sits in the conversation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// A user's own text; `latest`: in the last user message with text.
    User {
        latest: bool,
    },
    ToolResult,
}

fn covers(scope: RedactScope, place: Place) -> bool {
    match (scope, place) {
        (RedactScope::UserText, Place::User { .. }) | (RedactScope::All, _) => true,
        (RedactScope::LatestUserTurn, Place::User { latest }) => latest,
        _ => false,
    }
}

/// The token label of a finding (`EMAIL`, `SECRET`, `CUSTOM`, …).
fn label(category: Category, kind: Option<Kind>) -> &'static str {
    match (category, kind) {
        (_, Some(kind)) => crate::guardrails::personal::def(kind).label,
        (Category::Secret, None) => "SECRET",
        (Category::Custom, None) => "CUSTOM",
        _ => "VALUE",
    }
}

/// The texts of the canonical messages a scope can cover, in conversation
/// order: user text, and tool results.
fn canonical(messages: &mut [Message]) -> Vec<(&mut String, Place)> {
    let has_text = |m: &Message| match &m.content {
        Some(Content::Text(t)) => !t.is_empty(),
        Some(Content::Parts(p)) => p.iter().any(|p| matches!(p, Piece::Text(_))),
        None => false,
    };
    let latest = messages
        .iter()
        .rposition(|m| m.role == Role::User && has_text(m));
    let mut out = Vec::new();
    for (i, m) in messages.iter_mut().enumerate() {
        let place = match m.role {
            Role::User => Place::User {
                latest: Some(i) == latest,
            },
            Role::Tool => Place::ToolResult,
            _ => continue,
        };
        match &mut m.content {
            Some(Content::Text(t)) => out.push((t, place)),
            Some(Content::Parts(parts)) => {
                for p in parts {
                    if let Piece::Text(t) = p {
                        out.push((t, place));
                    }
                }
            }
            None => {}
        }
    }
    out
}

/// The same texts in native Messages envelopes (Anthropic routes send
/// these): a user message's string content and `text` blocks, and the
/// content of its `tool_result` blocks.
fn native(messages: &mut [Value]) -> Vec<(&mut String, Place)> {
    let user_text = |m: &Value| {
        m["role"] == "user"
            && match &m["content"] {
                Value::String(s) => !s.is_empty(),
                Value::Array(blocks) => blocks.iter().any(|b| b["type"] == "text"),
                _ => false,
            }
    };
    let latest = messages.iter().rposition(user_text);
    let mut out = Vec::new();
    for (i, m) in messages.iter_mut().enumerate() {
        if m["role"] != "user" {
            continue;
        }
        let user = Place::User {
            latest: Some(i) == latest,
        };
        match m.get_mut("content") {
            Some(Value::String(s)) => out.push((s, user)),
            Some(Value::Array(blocks)) => {
                for b in blocks {
                    let tool_result = b["type"] == "tool_result";
                    if b["type"] == "text" {
                        if let Some(Value::String(t)) = b.get_mut("text") {
                            out.push((t, user));
                        }
                    } else if tool_result {
                        match b.get_mut("content") {
                            Some(Value::String(s)) => out.push((s, Place::ToolResult)),
                            Some(Value::Array(parts)) => {
                                for p in parts {
                                    if p["type"] == "text"
                                        && let Some(Value::String(t)) = p.get_mut("text")
                                    {
                                        out.push((t, Place::ToolResult));
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// A match a redact rule found in one text.
struct Hit {
    span: Range<usize>,
    rule: usize,
    category: Category,
    kind: Option<Kind>,
}

/// Distinct values a rule replaced, per category and kind.
type Replaced = HashMap<(Category, Option<Kind>), HashSet<String>>;

/// The numbering of one request: per label, value -> number.
#[derive(Default)]
struct Numbers {
    of: HashMap<(&'static str, String), usize>,
    next: HashMap<&'static str, usize>,
}
impl Numbers {
    fn of(&mut self, tag: &'static str, value: &str) -> usize {
        let next = &mut self.next;
        *self.of.entry((tag, value.to_owned())).or_insert_with(|| {
            let n = next.entry(tag).or_insert(0);
            *n += 1;
            *n
        })
    }
}

/// Why a rewrite stopped: the rule that could not finish.
struct Stopped<'r>(&'r CompiledRule, RefusalKind);

/// Rewrite one text for the rules whose scope covers `place`.
fn rewrite<'r>(
    text: &mut String,
    place: Place,
    rules: &[&'r CompiledRule],
    budget: &Budget,
    numbers: &mut Numbers,
    replaced: &mut [Replaced],
) -> Result<(), Stopped<'r>> {
    let mut hits = Vec::new();
    {
        let mut input = Inspection::default();
        input.push(text.as_str(), Part::Content);
        for (i, r) in rules.iter().enumerate() {
            if !covers(r.redact_scope, place) {
                continue;
            }
            let detector = r.detector.as_ref().expect("a runnable rule");
            match detector.spans(&input, budget) {
                Ok(Some(found)) => hits.extend(found.0.into_iter().map(|f| Hit {
                    span: f.span,
                    rule: i,
                    category: f.category,
                    kind: f.kind,
                })),
                Ok(None) => return Err(Stopped(r, RefusalKind::Unavailable)),
                Err(_) => return Err(Stopped(r, RefusalKind::DetectorFailed)),
            }
        }
    }
    if hits.is_empty() {
        return Ok(());
    }
    // Leftmost, then longest; a match overlapping a kept one is part of it.
    hits.sort_by_key(|h| (h.span.start, std::cmp::Reverse(h.span.end)));
    let mut out = String::with_capacity(text.len());
    let mut end = 0;
    for (i, h) in hits.iter().enumerate() {
        if h.span.start < end {
            continue;
        }
        let value = &text[h.span.clone()];
        let tag = label(h.category, h.kind);
        let n = numbers.of(tag, value);
        // Every rule that found this very value counts it.
        for same in hits[i..].iter().take_while(|o| o.span == h.span) {
            replaced[same.rule]
                .entry((same.category, same.kind))
                .or_default()
                .insert(value.to_owned());
        }
        out.push_str(&text[end..h.span.start]);
        out.push_str(&format!("[REDACTED:{tag}_{n}]"));
        end = h.span.end;
    }
    out.push_str(&text[end..]);
    *text = out;
    Ok(())
}

impl Policy {
    /// Rewrite `request` for its redact rules (generation only) and decide
    /// what they did: a `redacted` decision per rule and category (and kind)
    /// with the distinct values replaced, and a `monitored` one for what
    /// they find that their scope does not cover. A scan that runs out of
    /// budget refuses the request (retryable): a request is never sent with
    /// values its rules should have replaced.
    pub fn redact(&self, request: &mut ChatRequest) -> Decision {
        let budget = Budget::time(CUSTOM_BUDGET);
        let rules: Vec<&CompiledRule> = self
            .rules
            .iter()
            .filter(|r| {
                r.action == InputAction::Redact
                    && r.workloads.contains(&Workload::Generation)
                    && r.detector.is_some()
            })
            .collect();
        let mut decision = Decision::default();
        let mut numbers = Numbers::default();
        let mut replaced: Vec<Replaced> = vec![HashMap::new(); rules.len()];
        let ChatRequest {
            messages,
            messages_options,
            ..
        } = request;
        let mut places = canonical(messages);
        if let Some(options) = messages_options.as_mut() {
            places.extend(native(&mut Arc::make_mut(options).native_messages));
        }
        for (text, place) in places {
            if let Err(Stopped(r, kind)) =
                rewrite(text, place, &rules, &budget, &mut numbers, &mut replaced)
            {
                failed(&mut decision, r, r.first(), kind);
                mark_refused(&mut decision);
                return decision;
            }
        }
        for (r, by) in rules.iter().zip(&replaced) {
            for (&(category, kind), values) in by {
                let count = u32::try_from(values.len()).unwrap_or(u32::MAX);
                decision.events.push(Event {
                    kind,
                    ..r.event(category, Action::Redacted, count)
                });
            }
        }
        remaining(&rules, request, &budget, &mut decision);
        mark_refused(&mut decision);
        decision
    }

    /// Whether a rule redacts this workload's input.
    pub fn redacts(&self, workload: Workload) -> bool {
        self.rules
            .iter()
            .any(|r| r.action == InputAction::Redact && r.workloads.contains(&workload))
    }
}

/// What the rules still find in the rewritten request lies outside their
/// scopes and is sent as it is: recorded as monitored.
fn remaining(
    rules: &[&CompiledRule],
    request: &ChatRequest,
    budget: &Budget,
    decision: &mut Decision,
) {
    let input = chat_inspection(request);
    let builtin: OnceCell<Findings> = OnceCell::new();
    let personal = std::cell::RefCell::new(HashMap::new());
    let ctx = DetectContext {
        budget,
        builtin: &builtin,
        personal: &personal,
    };
    for r in rules {
        let detector = r.detector.as_ref().expect("a runnable rule");
        let Ok(inspected) = detector.inspect(&ctx, &input) else {
            failed(decision, r, r.first(), RefusalKind::DetectorFailed);
            continue;
        };
        if let Some(category) = inspected.spent {
            failed(decision, r, category, RefusalKind::Unavailable);
        }
        for (category, kind, count) in inspected.counts {
            if count > 0 {
                let count = u32::try_from(count).unwrap_or(u32::MAX).min(1_000_000);
                decision.events.push(Event {
                    kind,
                    ..r.event(category, Action::Monitored, count)
                });
            }
        }
    }
}

impl Decision {
    /// Add `other`'s decisions; the stronger refusal answers, and only its
    /// decision is the one the client was refused with.
    pub fn merge(&mut self, other: Decision) {
        self.events.extend(other.events);
        if let Some(r) = other.refusal
            && self.refusal.is_none_or(|c| rank(r.kind) < rank(c.kind))
        {
            self.refusal = Some(r);
            for e in &mut self.events {
                e.refused = false;
            }
            mark_refused(self);
        }
    }
}

#[cfg(test)]
#[path = "redact_tests.rs"]
mod tests;
