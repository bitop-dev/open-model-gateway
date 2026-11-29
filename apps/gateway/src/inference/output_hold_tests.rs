//! The held queue's bounds, on a paused clock (no wall-clock bound).
use super::*;
use crate::guardrails::limits::HeldOutput;
use crate::inference::types::{ChatEvent, ToolCallDelta};
use uuid::Uuid;

fn text(piece: &str) -> ChatEvent {
    ChatEvent::Delta {
        text: Some(piece.to_owned()),
        tool_calls: Vec::new(),
    }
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

/// What an event weighs counts every entry and node, so a provider cannot
/// grow a queue with empty entries or one-character deltas for free.
#[test]
fn an_event_weighs_its_entries_and_nodes() {
    let empty = ChatEvent::Delta {
        text: None,
        tool_calls: (0..10_000)
            .map(|index| ToolCallDelta {
                index,
                id: None,
                name: None,
                arguments: None,
            })
            .collect(),
    };
    assert!(weight(&empty) >= 10_000 * std::mem::size_of::<ToolCallDelta>());
    let thinking = ChatEvent::MessagesBlock(serde_json::json!({
        "type": "content_block_delta", "index": 0,
        "delta": {"type": "thinking_delta", "thinking": "a"},
    }));
    // One byte of text, several hundred bytes held.
    assert!(weight(&thinking) > 256);
    // So 64 KiB of such deltas pass a 64 KiB cap's queue bound long before
    // their text would reach the cap.
    let cap = 64 * 1024;
    assert!(weight(&thinking) * cap > cap * QUEUE_FACTOR);
}
