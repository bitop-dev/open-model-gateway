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

fn secrets() -> std::sync::Arc<Policy> {
    let rule = Rule {
        name: "R".into(),
        protection: Protection::Secrets,
        detector: Detector {
            kind: DetectorKind::Pattern,
            categories: [Category::Secret].into_iter().collect(),
            patterns: Vec::new(),
            kinds: Default::default(),
            reference: None,
            rubric: None,
            scope: None,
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
    std::sync::Arc::new(Policy::compile(&compose(Some(&set), None)))
}
/// A deadline the tests never reach.
fn later() -> tokio::time::Instant {
    tokio::time::Instant::now() + std::time::Duration::from_secs(600)
}
fn text(piece: &str) -> ChatEvent {
    ChatEvent::Delta {
        text: Some(piece.to_owned()),
        tool_calls: Vec::new(),
    }
}
async fn marked(stop: &mut Stopping, event: &ChatEvent, p: &std::sync::Arc<Policy>) {
    assert!(matches!(
        stop.read(event, p, later()).await,
        Read::Marked(None)
    ));
}

/// Translated deltas leave once their text is a holdback behind what was
/// read, in order; nothing leaves before the first holdback is read.
#[tokio::test]
async fn deltas_leave_a_holdback_behind() {
    let p = secrets();
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, false, Uuid::now_v7());
    let piece = "x".repeat(64);
    let mut queued = 0;
    let mut left = 0;
    for _ in 0..40 {
        marked(&mut stop, &text(&piece), &p).await;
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
#[tokio::test]
async fn a_native_block_waits_for_its_deltas() {
    let p = secrets();
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, true, Uuid::now_v7());
    let piece = "y".repeat(100);
    let block = |t: &str| {
        ChatEvent::MessagesBlock(serde_json::json!({
            "type": "content_block_delta", "index": 0,
            "delta": {"type": "text_delta", "text": t},
        }))
    };
    for _ in 0..20 {
        marked(&mut stop, &block(&piece), &p).await;
        marked(&mut stop, &text(&piece), &p).await;
    }
    let n = stop.releasable();
    assert!(
        n > 0 && n.is_multiple_of(2),
        "blocks leave with their deltas: {n}"
    );
    assert!(n < 40, "the last block waits");
}

/// The first event of a tool call holds the rest whole.
#[tokio::test]
async fn a_tool_call_holds_the_rest_whole() {
    let p = secrets();
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, false, Uuid::now_v7());
    let call = ChatEvent::Delta {
        text: None,
        tool_calls: vec![ToolCallDelta {
            index: 0,
            id: Some("c".into()),
            name: Some("f".into()),
            arguments: None,
        }],
    };
    assert!(matches!(stop.read(&call, &p, later()).await, Read::Whole));
    let native = ChatEvent::MessagesBlock(serde_json::json!({
        "type": "content_block_start", "index": 1,
        "content_block": {"type": "tool_use", "id": "t", "name": "n", "input": {}},
    }));
    assert!(matches!(stop.read(&native, &p, later()).await, Read::Whole));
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
async fn fed(
    stop: &mut Stopping,
    p: &std::sync::Arc<Policy>,
    events: &[ChatEvent],
) -> (bool, usize) {
    let mut left = 0;
    for e in events {
        match stop.read(e, p, later()).await {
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
#[tokio::test]
async fn reasoning_with_empty_answer_deltas_is_held_back() {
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
        let mut stop = Stopping::new(DEFAULT_HOLDBACK, true, Uuid::now_v7());
        let (stopped, left) = fed(&mut stop, &p, &events).await;
        assert!(stopped, "{name}");
        // Two events per piece of four bytes: none of the secret's.
        assert!(left * 2 <= lead.len(), "{name}: {left} events left");
    }
}

/// A value split across two native text blocks, or across a switch between
/// the answer and translated reasoning, is read whole: no such pause lets
/// the answer's last holdback go.
#[tokio::test]
async fn a_value_split_across_a_pause_is_read_whole() {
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
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, true, Uuid::now_v7());
    let (stopped, left) = fed(&mut stop, &p, &events).await;
    assert!(
        stopped && left == 0,
        "split across text blocks: {left} left"
    );
    let mut events = vec![
        text(&format!("{lead}{head}")),
        ChatEvent::Reasoning("hm".into()),
    ];
    events.push(text(&format!("{tail} {}", "z ".repeat(400))));
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, true, Uuid::now_v7());
    let (stopped, left) = fed(&mut stop, &p, &events).await;
    assert!(stopped && left == 0, "split across reasoning: {left} left");
}

/// The end of the answer waits for the decision at the end: `Finish` and
/// usage never leave before it.
#[tokio::test]
async fn the_finish_waits_for_the_end() {
    let p = secrets();
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, false, Uuid::now_v7());
    let mut events: Vec<ChatEvent> = (0..40).map(|_| text(&"w".repeat(64))).collect();
    events.push(ChatEvent::Finish(
        crate::inference::types::FinishReason::Stop,
    ));
    let (stopped, left) = fed(&mut stop, &p, &events).await;
    assert!(!stopped && left > 0 && left < 40);
    // Nor after an answer with no text (hidden reasoning cut at its length).
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, false, Uuid::now_v7());
    let events = [
        text(""),
        ChatEvent::Finish(crate::inference::types::FinishReason::Length),
        ChatEvent::Usage(crate::inference::types::Usage::default()),
    ];
    assert_eq!(
        fed(&mut stop, &p, &events).await,
        (false, 1),
        "only the empty delta"
    );
}

/// A native thinking block's end lets its reasoning go to its end; thinking
/// after it holds the rest whole.
#[tokio::test]
async fn a_native_thinking_block_ends_its_reasoning() {
    let p = secrets();
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, true, Uuid::now_v7());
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
    let (stopped, _) = fed(&mut stop, &p, &events).await;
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
        )
        .await;
    }
    assert!(
        stop.marks.len() < 64,
        "the thought and the answer's start left"
    );
    let again = block(
        serde_json::json!({"type":"content_block_start","index":2,"content_block":{"type":"thinking","thinking":"","signature":""}}),
    );
    assert!(matches!(stop.read(&again, &p, later()).await, Read::Whole));
}

fn custom_local(patterns: usize, on_error: OnError) -> std::sync::Arc<Policy> {
    let rule = Rule {
        name: "Mine".into(),
        protection: Protection::Custom,
        detector: Detector {
            kind: DetectorKind::Pattern,
            categories: [Category::Custom].into_iter().collect(),
            patterns: (0..patterns)
                .map(|i| format!("NEVER{i}-[0-9]{{9}}"))
                .collect(),
            kinds: Default::default(),
            reference: None,
            rubric: None,
            scope: None,
        },
        input_action: InputAction::Off,
        redact_scope: RedactScope::UserText,
        output_mode: OutputMode::Stop,
        threshold: None,
        on_error,
        timeout_ms: None,
        workloads: [Workload::Generation].into_iter().collect(),
        uninspectable: Uninspectable::Deny,
    };
    let local = RuleSet {
        id: Uuid::now_v7(),
        layer: Layer::WorkspaceLocal,
        revision: 1,
        local_only: None,
        rules: vec![StoredRule {
            id: Uuid::now_v7(),
            entry: Entry::Rule(Box::new(rule)),
        }],
    };
    std::sync::Arc::new(Policy::compile(&compose(None, Some(&local))))
}

/// One provider event of a mebibyte is read in slices: no window read
/// covers more than about a holdback and a half.
#[tokio::test]
async fn a_mebibyte_delta_is_read_in_slices() {
    let p = secrets();
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, false, Uuid::now_v7());
    marked(&mut stop, &text(&"plain words ".repeat(90_000)), &p).await;
    // Text a window has not read yet is counted in the next event's first
    // slice: a short event, then a long one.
    marked(&mut stop, &text(&"w".repeat(127)), &p).await;
    marked(&mut stop, &text(&"plain words ".repeat(1_000)), &p).await;
    let bound = DEFAULT_HOLDBACK * 3 / 2 + 2 * crate::guardrails::stop::CONTEXT;
    assert!(stop.widest() <= bound, "{} > {bound}", stop.widest());
    // The mebibyte was read on the blocking pool: the stream's task read at
    // most a few windows of any one event.
    assert!(
        stop.inline_most() <= super::INLINE_WINDOWS,
        "{}",
        stop.inline_most()
    );
    assert!(stop.len() <= bound);
}

/// A local layer's rule of 50 custom patterns reads its windows off the
/// async workers in the local output scan slots, each workspace within its
/// share: with one workspace's whole share taken, its streams wait the
/// bounded wait and let their windows go unread (`fail_open`, recorded
/// `skipped` once a stream), while another workspace's streams, read
/// concurrently, are read in full.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custom_windows_take_their_workspace_s_share_of_the_slots() {
    use crate::guardrails::limits::ScanSlots;
    let wait = std::time::Duration::from_millis(200);
    let local: &'static _ = Box::leak(Box::new(ScanSlots::new(4, 2, 4, wait)));
    let shared: &'static _ = Box::leak(Box::new(ScanSlots::new(4, 2, 4, wait)));
    let busy = custom_local(50, OnError::FailOpen);
    let quiet = custom_local(50, OnError::FailClosed);
    let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
    // Workspace A's share of the local slots, taken.
    let taken = [
        local.acquire(a).await.unwrap(),
        local.acquire(a).await.unwrap(),
    ];
    let stream = |p: std::sync::Arc<Policy>, ws: Uuid, reads: usize| async move {
        let mut stop = Stopping::new(DEFAULT_HOLDBACK, false, ws).with_slots([shared, local]);
        let piece = "plain words, nothing to find in them. ".repeat(4);
        for _ in 0..reads {
            if let Read::Marked(Some(_)) = stop.read(&text(&piece), &p, later()).await {
                return (true, stop.take_skipped().len());
            }
        }
        (false, stop.take_skipped().len())
    };
    let busy_streams: Vec<_> = (0..2)
        .map(|_| tokio::spawn(stream(busy.clone(), a, 6)))
        .collect();
    let quiet_streams: Vec<_> = (0..2)
        .map(|_| tokio::spawn(stream(quiet.clone(), b, 60)))
        .collect();
    for s in quiet_streams {
        assert_eq!(
            s.await.unwrap(),
            (false, 0),
            "the other workspace is read in full"
        );
    }
    for s in busy_streams {
        assert_eq!(
            s.await.unwrap(),
            (false, 1),
            "unread, fail-open, recorded once"
        );
    }
    drop(taken);
}

fn mixed(on_error: OnError) -> std::sync::Arc<Policy> {
    // A platform built-in secrets rule and a local custom rule, both stop.
    let rule = |protection, categories: &[Category], patterns: Vec<String>| Rule {
        name: "R".into(),
        protection,
        detector: Detector {
            kind: DetectorKind::Pattern,
            categories: categories.iter().copied().collect(),
            patterns,
            kinds: Default::default(),
            reference: None,
            rubric: None,
            scope: None,
        },
        input_action: InputAction::Off,
        redact_scope: RedactScope::UserText,
        output_mode: OutputMode::Stop,
        threshold: None,
        on_error,
        timeout_ms: None,
        workloads: [Workload::Generation].into_iter().collect(),
        uninspectable: Uninspectable::Deny,
    };
    let set = |layer, local_only, rule: Rule| RuleSet {
        id: Uuid::now_v7(),
        layer,
        revision: 1,
        local_only,
        rules: vec![StoredRule {
            id: Uuid::now_v7(),
            entry: Entry::Rule(Box::new(rule)),
        }],
    };
    let platform = set(
        Layer::TypeDefault,
        Some(false),
        rule(Protection::Secrets, &[Category::Secret], Vec::new()),
    );
    let local = set(
        Layer::WorkspaceLocal,
        None,
        rule(
            Protection::Custom,
            &[Category::Custom],
            vec!["NEVER-[0-9]{9}".into()],
        ),
    );
    std::sync::Arc::new(Policy::compile(&compose(Some(&platform), Some(&local))))
}
fn busy_slots(
    wait_ms: u64,
) -> (
    &'static std::sync::Arc<crate::guardrails::limits::ScanSlots>,
    [&'static std::sync::Arc<crate::guardrails::limits::ScanSlots>; 2],
) {
    use crate::guardrails::limits::ScanSlots;
    let wait = std::time::Duration::from_millis(wait_ms);
    let local: &'static _ = Box::leak(Box::new(ScanSlots::new(4, 2, 4, wait)));
    let shared: &'static _ = Box::leak(Box::new(ScanSlots::new(4, 2, 4, wait)));
    (local, [shared, local])
}

/// With no scan slot for the custom rule, the built-in shapes are still
/// read on the stream's task: an AWS secret key's label held back by them
/// stays held, and its value never leaves after a padded run.
#[tokio::test]
async fn no_slot_never_clears_what_the_built_in_shapes_hold() {
    let p = mixed(OnError::FailOpen);
    let (local, slots) = busy_slots(20);
    let ws = Uuid::now_v7();
    let taken = [
        local.acquire(ws).await.unwrap(),
        local.acquire(ws).await.unwrap(),
    ];
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, false, ws).with_slots(slots);
    let key: String = "aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zaB3dE5gH7j"
        .chars()
        .take(40)
        .collect();
    let lead = "words before it, ".repeat(60);
    let events = carried(
        &lead,
        &format!("aws_secret_{}_key ={}{key}", "access", " ".repeat(400)),
        37,
        |t| vec![text(t)],
    );
    let (stopped, left) = fed(&mut stop, &p, &events).await;
    assert!(stopped, "the built-in shapes stop it");
    assert!(left * 37 <= lead.len(), "{left} events left");
    assert_eq!(
        stop.take_skipped().len(),
        1,
        "the custom rule, unread, once"
    );
    drop(taken);
}

/// A stream's window reads wait for their workspace's share, never refused
/// at once for the workspace's requests in the step: more concurrent
/// streams than that bound are all read (fail-closed, none cut).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn more_streams_than_the_waiters_bound_are_all_read() {
    let p = mixed(OnError::FailClosed);
    let (_, slots) = busy_slots(1_000);
    let ws = Uuid::now_v7();
    let streams: Vec<_> = (0..8)
        .map(|_| {
            let p = p.clone();
            tokio::spawn(async move {
                let mut stop = Stopping::new(DEFAULT_HOLDBACK, false, ws).with_slots(slots);
                let piece = "plain words, nothing to find in them. ".repeat(8);
                for _ in 0..20 {
                    if let Read::Marked(Some(_)) = stop.read(&text(&piece), &p, later()).await {
                        return true;
                    }
                }
                false
            })
        })
        .collect();
    for s in streams {
        assert!(!s.await.unwrap(), "no stream cut");
    }
}

/// A window read never waits for a slot past the request's deadline.
#[tokio::test]
async fn a_slot_is_never_awaited_past_the_deadline() {
    let p = mixed(OnError::FailClosed);
    let (local, slots) = busy_slots(5_000);
    let ws = Uuid::now_v7();
    let taken = [
        local.acquire(ws).await.unwrap(),
        local.acquire(ws).await.unwrap(),
    ];
    let mut stop = Stopping::new(DEFAULT_HOLDBACK, false, ws).with_slots(slots);
    let started = std::time::Instant::now();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(50);
    let read = stop
        .read(&text(&"plain words ".repeat(100)), &p, deadline)
        .await;
    assert!(
        matches!(read, Read::Marked(Some(_))),
        "fail-closed: no slot in time stops it"
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
    drop(taken);
}

/// A rule of personal-data kinds alone is read in its windows at the
/// default holdback (inline: its windows stay well under what personal data
/// is read inline), so an address is cut before any byte of it leaves.
#[tokio::test]
async fn a_personal_data_rule_is_read_in_its_windows() {
    let rule = Rule {
        name: "P".into(),
        protection: Protection::PersonalData,
        detector: Detector {
            kind: DetectorKind::Pattern,
            categories: [Category::PersonalData].into_iter().collect(),
            patterns: Vec::new(),
            kinds: [crate::guardrails::policy::Kind::Email]
                .into_iter()
                .collect(),
            reference: None,
            rubric: None,
            scope: None,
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
    let p = std::sync::Arc::new(Policy::compile(&compose(Some(&set), None)));
    for holdback in [
        crate::guardrails::stop::MIN_HOLDBACK,
        DEFAULT_HOLDBACK,
        4096,
    ] {
        let mut stop = Stopping::new(holdback, false, Uuid::now_v7());
        let lead = "words before it, ".repeat(300);
        let mut events = carried(
            &lead,
            &format!("{}@{}", "ana.lima", "acme-corp.io"),
            9,
            |t| vec![text(t)],
        );
        // Text after it, past a step at the largest holdback.
        events.extend((0..20).map(|_| text(&"z ".repeat(64))));
        let (stopped, left) = fed(&mut stop, &p, &events).await;
        assert!(stopped, "H={holdback}");
        assert!(left * 9 <= lead.len(), "H={holdback}: {left} events left");
    }
}
