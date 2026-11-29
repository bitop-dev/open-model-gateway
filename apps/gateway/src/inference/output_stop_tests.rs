//! Release of a held stream under `stop` rules (no database).
use super::*;
use crate::guardrails::enforce::Policy;
use crate::guardrails::policy::{
    Category, Detector, DetectorKind, Entry, InputAction, Layer, OnError, OutputMode, Protection,
    RedactScope, Rule, RuleSet, StoredRule, Uninspectable, Workload, compose,
};
use crate::guardrails::stop::DEFAULT_HOLDBACK;
use crate::inference::types::ToolCallDelta;
use uuid::Uuid;

fn secrets() -> Policy {
    let rule = Rule {
        name: "R".into(),
        protection: Protection::Secrets,
        detector: Detector {
            kind: DetectorKind::Pattern,
            categories: [Category::Secret].into_iter().collect(),
            patterns: Vec::new(),
            kinds: Default::default(),
            reference: None,
        },
        input_action: InputAction::Off,
        redact_scope: RedactScope::UserText,
        output_mode: OutputMode::Stop,
        threshold: None,
        on_error: OnError::FailClosed,
        timeout_ms: None,
        workloads: [Workload::Generation].into_iter().collect(),
        uninspectable: Uninspectable::Deny,
    };
    let set = RuleSet {
        id: Uuid::now_v7(),
        layer: Layer::TypeDefault,
        revision: 1,
        local_only: Some(false),
        rules: vec![StoredRule {
            id: Uuid::now_v7(),
            entry: Entry::Rule(Box::new(rule)),
        }],
    };
    Policy::compile(&compose(Some(&set), None))
}
fn text(piece: &str) -> ChatEvent {
    ChatEvent::Delta {
        text: Some(piece.to_owned()),
        tool_calls: Vec::new(),
    }
}
fn marked(stop: &mut Stopping, event: &ChatEvent, p: &Policy) {
    assert!(matches!(stop.read(event, p), Read::Marked(None)));
}

/// Translated deltas leave once their text is a holdback behind what was
/// read, in order; nothing leaves before the first holdback is read.
#[test]
fn deltas_leave_a_holdback_behind() {
    let p = secrets();
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, false);
    let piece = "x".repeat(64);
    let mut queued = 0;
    let mut left = 0;
    for _ in 0..40 {
        marked(&mut stop, &text(&piece), &p);
        queued += 1;
        let n = stop.releasable();
        stop.released(n);
        left += n;
        // What left is at least a holdback behind what was read.
        assert!(left * 64 + DEFAULT_HOLDBACK <= queued * 64 || left == 0);
    }
    assert!(left > 0, "deltas left");
    assert!(queued - left >= DEFAULT_HOLDBACK / 64, "a holdback stays");
}

/// A native block waits for the deltas after it (which carry its text), and
/// the last block for the next one.
#[test]
fn a_native_block_waits_for_its_deltas() {
    let p = secrets();
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, true);
    let piece = "y".repeat(100);
    let block = |t: &str| {
        ChatEvent::MessagesBlock(serde_json::json!({
            "type": "content_block_delta", "index": 0,
            "delta": {"type": "text_delta", "text": t},
        }))
    };
    for _ in 0..20 {
        marked(&mut stop, &block(&piece), &p);
        marked(&mut stop, &text(&piece), &p);
    }
    let n = stop.releasable();
    assert!(
        n > 0 && n.is_multiple_of(2),
        "blocks leave with their deltas: {n}"
    );
    assert!(n < 40, "the last block waits");
}

/// The first event of a tool call holds the rest whole.
#[test]
fn a_tool_call_holds_the_rest_whole() {
    let p = secrets();
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, false);
    let call = ChatEvent::Delta {
        text: None,
        tool_calls: vec![ToolCallDelta {
            index: 0,
            id: Some("c".into()),
            name: Some("f".into()),
            arguments: None,
        }],
    };
    assert!(matches!(stop.read(&call, &p), Read::Whole));
    let native = ChatEvent::MessagesBlock(serde_json::json!({
        "type": "content_block_start", "index": 1,
        "content_block": {"type": "tool_use", "id": "t", "name": "n", "input": {}},
    }));
    assert!(matches!(stop.read(&native, &p), Read::Whole));
}
