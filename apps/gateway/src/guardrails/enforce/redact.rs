//! The redact action (#841, docs/guardrails-design.md §6 and §8). A redact
//! rule replaces what it finds in the text its scope covers with
//! `[REDACTED:<LABEL>_<n>]` before the request is routed, admitted or sent:
//! in a user's own text (`user_text`, every user turn; `latest_user_turn`,
//! what users sent since the assistant last replied) and, with `all`, in
//! tool results too.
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
use crate::guardrails::detector::{DetectorError, Spans};
use crate::inference::types::{Content, Message, Part as Piece};

/// Where a text sits in the conversation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// A user's own text; `latest`: sent since the assistant last replied
    /// (the latest user turn, alike in both forms of the request: one wire
    /// message may become several canonical ones).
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

/// A text a scope can cover: the run of texts a provider reads joined
/// (the message's user text, or one tool result's parts), the text, and
/// where it sits.
type Located<'a> = ((usize, usize), &'a mut String, Place);

/// The texts of the canonical messages a scope can cover, in conversation
/// order: user text, and tool results.
fn canonical(messages: &mut [Message]) -> Vec<Located<'_>> {
    // The assistant's last reply before the last message with user text (a
    // trailing prefill is no reply, and a message of tool results only, a
    // `Tool` message here, carries none: as in the native form).
    let user_text = |m: &Message| {
        m.role == Role::User
            && match &m.content {
                Some(Content::Text(t)) => !t.is_empty(),
                Some(Content::Parts(p)) => p
                    .iter()
                    .any(|p| matches!(p, Piece::Text(t) if !t.is_empty())),
                None => false,
            }
    };
    let last_user = messages.iter().rposition(user_text);
    let replied = last_user.and_then(|u| {
        messages[..u]
            .iter()
            .rposition(|m| m.role == Role::Assistant)
    });
    let mut out = Vec::new();
    for (i, m) in messages.iter_mut().enumerate() {
        let place = match m.role {
            Role::User => Place::User {
                latest: replied.is_none_or(|a| i > a),
            },
            Role::Tool => Place::ToolResult,
            _ => continue,
        };
        match &mut m.content {
            Some(Content::Text(t)) => out.push(((i, 0), t, place)),
            Some(Content::Parts(parts)) => {
                for p in parts {
                    if let Piece::Text(t) = p {
                        out.push(((i, 0), t, place));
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
/// content of its `tool_result` blocks. Message indices start at `first`,
/// after the canonical ones.
fn native(messages: &mut [Value], first: usize) -> Vec<Located<'_>> {
    // As in the canonical form: the last message with user text (a string,
    // or a text block, that is not empty), and the reply before it.
    let user_text = |m: &Value| {
        m["role"] == "user"
            && match &m["content"] {
                Value::String(s) => !s.is_empty(),
                Value::Array(blocks) => blocks.iter().any(|b| {
                    b["type"] == "text" && b["text"].as_str().is_some_and(|t| !t.is_empty())
                }),
                _ => false,
            }
    };
    let last_user = messages.iter().rposition(user_text);
    let replied =
        last_user.and_then(|u| messages[..u].iter().rposition(|m| m["role"] == "assistant"));
    let mut out = Vec::new();
    for (i, m) in messages.iter_mut().enumerate() {
        if m["role"] != "user" {
            continue;
        }
        let (at, user) = (
            first + i,
            Place::User {
                latest: replied.is_none_or(|a| i > a),
            },
        );
        match m.get_mut("content") {
            Some(Value::String(s)) => out.push(((at, 0), s, user)),
            Some(Value::Array(blocks)) => {
                for (k, b) in blocks.iter_mut().enumerate() {
                    if b["type"] == "text" {
                        if let Some(Value::String(t)) = b.get_mut("text") {
                            out.push(((at, 0), t, user));
                        }
                        continue;
                    }
                    if b["type"] != "tool_result" {
                        continue;
                    }
                    // Each tool result is a run of its own.
                    let run = (at, 1 + k);
                    match b.get_mut("content") {
                        Some(Value::String(s)) => out.push((run, s, Place::ToolResult)),
                        Some(Value::Array(parts)) => {
                            for p in parts {
                                if p["type"] == "text"
                                    && let Some(Value::String(t)) = p.get_mut("text")
                                {
                                    out.push((run, t, Place::ToolResult));
                                }
                            }
                        }
                        _ => {}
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

/// Why a rewrite stopped: the rule that could not finish, the category
/// and kind it was replacing, and the refusal.
struct Stopped<'r>(&'r CompiledRule, Category, Option<Kind>, RefusalKind);

/// A scan's matches, or why the rewrite stops: out of budget is retryable;
/// more matches than a scan keeps blocks the request (the rule cannot
/// replace them all, and the same input would meet the cap again).
fn found<'r>(
    r: &'r CompiledRule,
    spans: Result<Spans, DetectorError>,
) -> Result<Findings, Stopped<'r>> {
    match spans {
        Ok(Spans::Found(found)) => Ok(found),
        Ok(Spans::Spent) => Err(Stopped(r, r.first(), None, RefusalKind::Unavailable)),
        Ok(Spans::Capped) => Err(Stopped(r, r.first(), None, RefusalKind::InputBlocked)),
        Err(_) => Err(Stopped(r, r.first(), None, RefusalKind::DetectorFailed)),
    }
}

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
            let found = found(r, detector.spans(&input, budget))?;
            hits.extend(found.0.into_iter().map(|f| Hit {
                span: f.span,
                rule: i,
                category: f.category,
                kind: f.kind,
            }));
        }
    }
    if hits.is_empty() {
        return Ok(());
    }
    // Leftmost, then longest. Overlapping matches are replaced together, as
    // one value with the label of the leftmost-longest: no part of either
    // is left in clear.
    hits.sort_by_key(|h| (h.span.start, std::cmp::Reverse(h.span.end)));
    let mut out = String::with_capacity(text.len());
    let mut end = 0;
    let mut i = 0;
    while i < hits.len() {
        let first = &hits[i];
        let mut span = first.span.clone();
        let mut j = i + 1;
        while j < hits.len() && hits[j].span.start < span.end {
            span.end = span.end.max(hits[j].span.end);
            j += 1;
        }
        let value = &text[span.clone()];
        let tag = label(first.category, first.kind);
        let n = numbers.of(tag, value);
        // Every rule whose match is part of this value counts it.
        for h in &hits[i..j] {
            replaced[h.rule]
                .entry((h.category, h.kind))
                .or_default()
                .insert(text[h.span.clone()].to_owned());
        }
        out.push_str(&text[end..span.start]);
        out.push_str(&format!("[REDACTED:{tag}_{n}]"));
        end = span.end;
        i = j;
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
        let first = messages.len();
        let mut places = canonical(messages);
        if let Some(options) = messages_options.as_mut() {
            places.extend(native(&mut Arc::make_mut(options).native_messages, first));
        }
        // A value split across two parts of a message (as a provider reads
        // them, joined) cannot be replaced in place: the request is blocked
        // before anything is rewritten.
        if let Err(stop) = crossing(&places, &rules, &budget) {
            return stopped(decision, stop);
        }
        for (_, text, place) in &mut places {
            if let Err(stop) = rewrite(text, *place, &rules, &budget, &mut numbers, &mut replaced) {
                return stopped(decision, stop);
            }
        }
        drop(places);
        for (r, by) in rules.iter().zip(&replaced) {
            for (&(category, kind), values) in by {
                let count = u32::try_from(values.len())
                    .unwrap_or(u32::MAX)
                    .min(1_000_000);
                decision.events.push(Event {
                    kind,
                    ..r.event(category, Action::Redacted, count)
                });
            }
        }
        // Out of scope, read with a budget of its own (the rewrite's is
        // spent on the texts it covers). A refusal here sends nothing, so
        // nothing was redacted.
        remaining(&rules, request, &Budget::time(CUSTOM_BUDGET), &mut decision);
        if decision.refusal.is_some() {
            decision.events.retain(|e| e.action != Action::Redacted);
        }
        mark_refused(&mut decision);
        decision
    }
}

/// A rewrite left part way refuses whatever the rule's `on_error`: the
/// request is never sent half redacted.
fn stopped(mut decision: Decision, Stopped(r, category, kind, refusal): Stopped<'_>) -> Decision {
    decision.events.push(Event {
        kind,
        ..r.event(category, refusing_action(refusal, r.output_mode), 1)
    });
    refuse(&mut decision, r, refusal, category);
    mark_refused(&mut decision);
    decision
}

/// The first match of a rule that crosses a boundary between two texts its
/// scope covers that a provider reads joined (one message's user text, or
/// one tool result's parts).
fn crossing<'r>(
    places: &[Located<'_>],
    rules: &[&'r CompiledRule],
    budget: &Budget,
) -> Result<(), Stopped<'r>> {
    for r in rules {
        let mut i = 0;
        while i < places.len() {
            let run = places[i].0;
            let mut joined = String::new();
            let mut ends = Vec::new();
            while i < places.len() && places[i].0 == run {
                if covers(r.redact_scope, places[i].2) {
                    joined.push_str(&places[i].1[..]);
                    ends.push(joined.len());
                }
                i += 1;
            }
            if ends.len() < 2 {
                continue;
            }
            let mut input = Inspection::default();
            input.push(&joined, Part::Content);
            let detector = r.detector.as_ref().expect("a runnable rule");
            for f in found(r, detector.spans(&input, budget))?.0 {
                // A match crosses when a part ends strictly inside it.
                if ends.iter().any(|&e| f.span.start < e && e < f.span.end) {
                    return Err(Stopped(r, f.category, f.kind, RefusalKind::InputBlocked));
                }
            }
        }
    }
    Ok(())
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
    /// This decision once its request was rewritten: its redact rules'
    /// findings, recorded as monitored while the request might still be
    /// refused, are replaced by what the rewrite did.
    pub fn rewritten(mut self, policy: &Policy, redaction: Decision) -> Self {
        // A refused rewrite sent nothing: the findings stay monitored.
        if redaction.refusal.is_some() {
            self.merge(redaction);
            return self;
        }
        self.events.retain(|e| {
            e.action != Action::Monitored
                || !policy
                    .rules
                    .iter()
                    .any(|r| r.id == e.rule_id && r.action == InputAction::Redact)
        });
        self.merge(redaction);
        self
    }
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
