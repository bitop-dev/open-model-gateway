//! The held queue's bounds, on a paused clock (no wall-clock bound).
use super::*;
use crate::guardrails::limits::HeldOutput;
use crate::inference::types::{ChatEvent, ToolCallDelta};
use uuid::Uuid;

fn text(piece: &str) -> HeldEvent {
    held(ChatEvent::Delta {
        text: Some(piece.to_owned()),
        tool_calls: Vec::new(),
    })
}

fn held(event: ChatEvent) -> HeldEvent {
    HeldEvent::of(event).expect("not Done")
}

fn messages_delta(field: &str, kind: &str, piece: &str) -> ChatEvent {
    ChatEvent::MessagesBlock(serde_json::json!({
        "type": "content_block_delta", "index": 0,
        "delta": {"type": kind, field: piece},
    }))
}

/// Released events and their held bytes end at the request's deadline: what
/// a client has not read by then is dropped, the bytes go back, and the next
/// read is the timeout. The same holds for a fail-open release mid-stream
/// and for the release after a check: both are this queue.
#[tokio::test(start_paused = true)]
async fn released_events_and_their_bytes_end_at_the_deadline() {
    let budget = HeldOutput::new(8 * crate::guardrails::limits::HELD_CHUNK);
    let workspace = Uuid::now_v7();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut released = Released::new(
        vec![text("a"), text("b")],
        Some(budget.reserve(workspace).unwrap()),
        deadline,
    );
    assert!(matches!(released.next(), Ok(Some(_))));
    assert!(budget.held_by(workspace) > 0, "kept while events wait");
    tokio::time::advance(std::time::Duration::from_secs(6)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        budget.held_by(workspace),
        0,
        "the deadline gave the bytes back"
    );
    assert!(matches!(released.next(), Err(InferenceError::Timeout)));
}

/// A queue read to its end gives its bytes back at once.
#[tokio::test(start_paused = true)]
async fn a_drained_queue_gives_its_bytes_back() {
    let budget = HeldOutput::new(8 * crate::guardrails::limits::HELD_CHUNK);
    let workspace = Uuid::now_v7();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    let mut released = Released::new(
        vec![text("a")],
        Some(budget.reserve(workspace).unwrap()),
        deadline,
    );
    assert!(matches!(released.next(), Ok(Some(_))));
    assert!(matches!(released.next(), Ok(None)));
    assert_eq!(budget.held_by(workspace), 0);
}

/// What an event weighs counts every entry and its place, so a provider
/// cannot grow a queue with empty entries or one-character deltas for free.
#[test]
fn an_event_weighs_its_entries_and_its_place() {
    let empty = held(ChatEvent::Delta {
        text: None,
        tool_calls: (0..10_000)
            .map(|index| ToolCallDelta {
                index,
                id: None,
                name: None,
                arguments: None,
            })
            .collect(),
    });
    assert!(weight(&empty) >= 10_000 * std::mem::size_of::<ToolCallDelta>());
    // One byte of thinking weighs its JSON and its place, far past one byte.
    let thinking = held(messages_delta("thinking", "thinking_delta", "a"));
    assert!(weight(&thinking) > 64, "{}", weight(&thinking));
    // So one-character deltas reach a 64 KiB cap's queue bound after a
    // fraction of the cap in text.
    let cap = 64 * 1024;
    let events = cap * QUEUE_FACTOR / weight(&thinking) + 1;
    assert!(events < cap, "{events} one-byte deltas pass the bound");
}

/// An ordinary long native Messages stream (30,000 deltas of four
/// characters, about 120 KB of text) is held, not stopped: its queue stays
/// well within the bound at the default cap.
#[test]
fn a_long_messages_stream_fits_the_queue() {
    let cap = 4 * 1024 * 1024;
    let delta = weight(&held(messages_delta("text", "text_delta", "abcd")));
    assert!(delta <= 160, "a four-character delta weighs {delta}");
    assert!(30_000 * delta < cap * QUEUE_FACTOR / 4);
}

/// A held event is released as the same event: a native block's JSON gives
/// back the same tree, so the bytes the frontend writes are unchanged.
#[test]
fn a_held_event_is_released_unchanged() {
    let events = vec![
        messages_delta("text", "text_delta", "caf\u{e9} \"q\" \\ \n"),
        ChatEvent::MessagesBlock(serde_json::json!({
            "type": "content_block_start", "index": 1,
            "content_block": {"type": "tool_use", "id": "t", "name": "n", "input": {}},
            "n": [1, -2, 3.5, 1e300, u64::MAX, null, true],
        })),
        ChatEvent::Reasoning("why".into()),
        ChatEvent::Delta {
            text: Some("x".into()),
            tool_calls: vec![ToolCallDelta {
                index: 0,
                id: Some("c".into()),
                name: None,
                arguments: Some("{}".into()),
            }],
        },
    ];
    // The event's content as one comparable string (`ChatEvent` has no
    // `Debug`).
    fn content(event: &ChatEvent) -> String {
        match event {
            ChatEvent::MessagesBlock(v) => v.to_string(),
            ChatEvent::Reasoning(text) => format!("reasoning {text}"),
            ChatEvent::Delta { text, tool_calls } => {
                let calls: Vec<_> = tool_calls
                    .iter()
                    .map(|c| (c.index, &c.id, &c.name, &c.arguments))
                    .collect();
                format!("delta {text:?} {calls:?}")
            }
            _ => unreachable!("not in this test"),
        }
    }
    for event in events {
        let before = content(&event);
        assert_eq!(content(&held(event).event().unwrap()), before);
    }
}

/// A place in the replica's pending output checks is waited for until the
/// deadline, and a freed place wakes its waiter.
#[tokio::test(start_paused = true)]
async fn a_pending_check_waits_for_a_place_until_its_deadline() {
    use crate::guardrails::limits::{OUTPUT_CHECKS, OUTPUT_PENDING_PER_WORKSPACE};
    let workspace = Uuid::now_v7();
    let places: Vec<_> = (0..OUTPUT_PENDING_PER_WORKSPACE)
        .map(|_| OUTPUT_CHECKS.try_enter(workspace).unwrap())
        .collect();
    let soon = tokio::time::Instant::now() + std::time::Duration::from_secs(1);
    assert!(
        OUTPUT_CHECKS.enter(workspace, soon).await.is_none(),
        "none by the deadline"
    );
    let later = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    let waiting = tokio::spawn(OUTPUT_CHECKS.enter(workspace, later));
    tokio::task::yield_now().await;
    drop(places);
    let place = waiting.await.unwrap();
    assert!(place.is_some(), "a freed place goes to its waiter");
    assert!(tokio::time::Instant::now() < later);
}
