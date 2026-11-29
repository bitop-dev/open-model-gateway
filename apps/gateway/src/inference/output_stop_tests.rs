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

/// A secret of the corpus, a byte offset into `events` where it begins, and
/// the events carrying `lead`, the secret and `trail` in pieces of `piece`
/// bytes, each through `wrap`.
fn carried(
    lead: &str,
    secret: &str,
    piece: usize,
    wrap: impl Fn(&str) -> Vec<ChatEvent>,
) -> Vec<ChatEvent> {
    let text = format!("{lead}{secret} {}", "z ".repeat(400));
    let bytes: Vec<char> = text.chars().collect();
    bytes
        .chunks(piece)
        .flat_map(|c| wrap(&c.iter().collect::<String>()))
        .collect()
}
/// Feed `events`; returns whether the stream stopped and how many events
/// left before.
fn fed(stop: &mut Stopping, p: &Policy, events: &[ChatEvent]) -> (bool, usize) {
    let mut left = 0;
    for e in events {
        match stop.read(e, p) {
            Read::Marked(Some(_)) => return (true, left),
            Read::Marked(None) => {}
            Read::Whole => panic!("no tool call here"),
        }
        let n = stop.releasable();
        stop.released(n);
        left += n;
    }
    (false, left)
}
fn value(name: &str) -> String {
    crate::guardrails::secrets::tests::positives()
        .into_iter()
        .find(|(n, _)| *n == name)
        .unwrap()
        .1
}

/// Translated reasoning arrives with an empty answer delta in every chunk
/// (OpenRouter, local servers): that is no pause, and a secret spread over
/// such chunks is cut before any byte of it leaves.
#[test]
fn reasoning_with_empty_answer_deltas_is_held_back() {
    let p = secrets();
    let lead = "thinking about it ".repeat(40);
    for name in ["anthropic_api_key", "aws_access_key_id", "github_token"] {
        let events = carried(&lead, &value(name), 4, |t| {
            vec![
                ChatEvent::Reasoning(t.to_owned()),
                ChatEvent::Delta {
                    text: Some(String::new()),
                    tool_calls: Vec::new(),
                },
            ]
        });
        let mut stop = Stopping::new(DEFAULT_HOLDBACK, true);
        let (stopped, left) = fed(&mut stop, &p, &events);
        assert!(stopped, "{name}");
        // Two events per piece of four bytes: none of the secret's.
        assert!(left * 2 <= lead.len(), "{name}: {left} events left");
    }
}

/// A value split across two native text blocks, or across a switch between
/// the answer and translated reasoning, is read whole: no such pause lets
/// the answer's last holdback go.
#[test]
fn a_value_split_across_a_pause_is_read_whole() {
    let p = secrets();
    let secret = value("anthropic_api_key");
    let (head, tail) = secret.split_at(20);
    let lead = "words before it ".repeat(50);
    let block = |v: serde_json::Value| ChatEvent::MessagesBlock(v);
    let delta = |t: &str| {
        vec![
            block(
                serde_json::json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":t}}),
            ),
            text(t),
        ]
    };
    let mut events = delta(&format!("{lead}{head}"));
    events.push(block(
        serde_json::json!({"type":"content_block_stop","index":0}),
    ));
    events.push(block(serde_json::json!({"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}})));
    events.extend(delta(&format!("{tail} {}", "z ".repeat(400))));
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, true);
    let (stopped, left) = fed(&mut stop, &p, &events);
    assert!(
        stopped && left == 0,
        "split across text blocks: {left} left"
    );
    let mut events = vec![
        text(&format!("{lead}{head}")),
        ChatEvent::Reasoning("hm".into()),
    ];
    events.push(text(&format!("{tail} {}", "z ".repeat(400))));
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, true);
    let (stopped, left) = fed(&mut stop, &p, &events);
    assert!(stopped && left == 0, "split across reasoning: {left} left");
}

/// The end of the answer waits for the decision at the end: `Finish` and
/// usage never leave before it.
#[test]
fn the_finish_waits_for_the_end() {
    let p = secrets();
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, false);
    let mut events: Vec<ChatEvent> = (0..40).map(|_| text(&"w".repeat(64))).collect();
    events.push(ChatEvent::Finish(
        crate::inference::types::FinishReason::Stop,
    ));
    let (stopped, left) = fed(&mut stop, &p, &events);
    assert!(!stopped && left > 0 && left < 40);
    // Nor after an answer with no text (hidden reasoning cut at its length).
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, false);
    let events = [
        text(""),
        ChatEvent::Finish(crate::inference::types::FinishReason::Length),
        ChatEvent::Usage(crate::inference::types::Usage::default()),
    ];
    assert_eq!(
        fed(&mut stop, &p, &events),
        (false, 1),
        "only the empty delta"
    );
}

/// A native thinking block's end lets its reasoning go to its end; thinking
/// after it holds the rest whole.
#[test]
fn a_native_thinking_block_ends_its_reasoning() {
    let p = secrets();
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, true);
    let block = |v: serde_json::Value| ChatEvent::MessagesBlock(v);
    let events = [
        block(
            serde_json::json!({"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}),
        ),
        block(
            serde_json::json!({"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"short thought"}}),
        ),
        block(serde_json::json!({"type":"content_block_stop","index":0})),
        block(
            serde_json::json!({"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}),
        ),
    ];
    let (stopped, _) = fed(&mut stop, &p, &events);
    assert!(!stopped);
    for _ in 0..30 {
        let piece = "a".repeat(64);
        fed(
            &mut stop,
            &p,
            &[
                block(
                    serde_json::json!({"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":piece}}),
                ),
                text(&piece),
            ],
        );
    }
    assert!(
        stop.marks.len() < 64,
        "the thought and the answer's start left"
    );
    let again = block(
        serde_json::json!({"type":"content_block_start","index":2,"content_block":{"type":"thinking","thinking":"","signature":""}}),
    );
    assert!(matches!(stop.read(&again, &p), Read::Whole));
}
