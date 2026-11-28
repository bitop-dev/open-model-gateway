//! #841: the redact action end to end (real PostgreSQL, the HTTP router and
//! a recording mock upstream per wire). A conversation is replayed the way an
//! agent sends it, each turn resending the whole history with one more user
//! turn: on every wire the upstream body of a turn repeats the turns before
//! it byte for byte, so the provider's prompt cache keeps its prefix; values
//! are replaced in user text only, and assistant text and signed thinking
//! blocks reach the provider as the client sent them.
use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;

use super::guardrail_db_tests::{World, send, type_default_on, world_on};

/// The user turns of the conversation, with values repeated and new.
const TURNS: [&str; 3] = [
    "mail alice@acme-corp.io",
    "and bob@acme-corp.io with alice@acme-corp.io",
    "now carol@acme-corp.io",
];
/// The user turns as the provider receives them.
const REDACTED: [&str; 3] = [
    "mail [REDACTED:EMAIL_1]",
    "and [REDACTED:EMAIL_2] with [REDACTED:EMAIL_1]",
    "now [REDACTED:EMAIL_3]",
];
/// The assistant's reply in the history, which names a value too.
const REPLY: &str = "noted alice@acme-corp.io";

async fn redacting(w: &World) {
    type_default_on(
        w,
        "redact",
        "{personal_data}",
        &[],
        &["email"],
        "{generation}",
        "deny",
    )
    .await;
}

/// Replay the conversation through `path`, the client body of the first `n`
/// turns made by `body`, and return each turn's upstream message list
/// (`messages` of the upstream body, or `input` for Responses).
async fn replay(
    w: &World,
    path: &str,
    body: impl Fn(usize) -> Value,
    list: &str,
) -> Vec<Vec<Value>> {
    let mut sent = Vec::new();
    for n in 1..=TURNS.len() {
        let before = w.bodies.lock().unwrap().len();
        let (status, _, answer) = send(w, path, body(n)).await;
        assert_eq!(status, StatusCode::OK, "{path} turn {n}: {answer}");
        let bodies = w.bodies.lock().unwrap()[before..].to_vec();
        assert_eq!(bodies.len(), 1, "{path}: one upstream call per turn");
        let upstream: Value = serde_json::from_str(&bodies[0].1).unwrap();
        // Every user turn is sent as its redacted text, and no user value.
        for (i, redacted) in REDACTED[..n].iter().enumerate() {
            assert!(
                bodies[0].1.contains(redacted),
                "{path} turn {n}: user turn {i} is not sent as {redacted}"
            );
        }
        for user in TURNS {
            assert!(
                !bodies[0].1.contains(user),
                "{path} turn {n}: a user's text reached the provider"
            );
        }
        assert!(
            !bodies[0].1.contains("bob@") && !bodies[0].1.contains("carol@"),
            "{path} turn {n}"
        );
        if n > 1 {
            assert!(
                bodies[0].1.contains(REPLY),
                "{path}: the assistant's text is unchanged"
            );
        }
        sent.push(upstream[list].as_array().unwrap().clone());
    }
    // Each turn repeats the one before it, element by element, byte for byte.
    for n in 1..sent.len() {
        let (before, now) = (&sent[n - 1], &sent[n]);
        assert!(now.len() > before.len(), "{path}: the history grows");
        for (i, m) in before.iter().enumerate() {
            assert_eq!(
                serde_json::to_string(&now[i]).unwrap(),
                serde_json::to_string(m).unwrap(),
                "{path}: turn {} changes message {i} of turn {n}",
                n + 1
            );
        }
    }
    sent
}

fn chat_turns(n: usize) -> Vec<Value> {
    let mut messages = Vec::new();
    for (i, t) in TURNS[..n].iter().enumerate() {
        messages.push(json!({"role":"user","content":t}));
        if i + 1 < n {
            messages.push(json!({"role":"assistant","content":REPLY}));
        }
    }
    messages
}

#[dbtest::test]
async fn openai_chat_and_responses_keep_their_prefix(pool: PgPool) {
    let w = world_on(pool, "'chat_completions','responses'", "openai").await;
    redacting(&w).await;
    let chat = replay(
        &w,
        "/v1/chat/completions",
        |n| json!({"model":"company/smart","messages":chat_turns(n)}),
        "messages",
    )
    .await;
    assert_eq!(
        chat[2].last().unwrap()["content"],
        "now [REDACTED:EMAIL_3]",
        "numbers follow first appearance"
    );
    let responses = |n: usize| {
        let mut input = Vec::new();
        for (i, t) in TURNS[..n].iter().enumerate() {
            input.push(json!({"role":"user","content":[{"type":"input_text","text":t}]}));
            if i + 1 < n {
                input.push(
                    json!({"role":"assistant","content":[{"type":"output_text","text":REPLY}]}),
                );
            }
        }
        json!({"model":"company/smart","max_output_tokens":16,"input":input})
    };
    replay(&w, "/v1/responses", responses, "input").await;
}

#[dbtest::test]
async fn native_anthropic_messages_keep_signatures_and_prefix(pool: PgPool) {
    // (A cache marker needs a route priced for caching; that it passes the
    // rewrite unchanged is the unit test's `native_envelopes_…`.)
    let w = world_on(pool, "'messages'", "anthropic").await;
    redacting(&w).await;
    let body = |n: usize| {
        let mut messages = Vec::new();
        for (i, t) in TURNS[..n].iter().enumerate() {
            messages.push(json!({"role":"user","content":[{"type":"text","text":t}]}));
            if i + 1 < n {
                messages.push(json!({"role":"assistant","content":[
                    {"type":"thinking","thinking":"weighing alice@acme-corp.io","signature":"sig-opaque-1"},
                    {"type":"text","text":REPLY}]}));
            }
        }
        json!({"model":"company/smart","max_tokens":16,"system":"Reply briefly.",
"messages":messages})
    };
    let sent = replay(&w, "/v1/messages", body, "messages").await;
    let last = &sent[2];
    assert_eq!(
        last[0]["content"][0],
        json!({"type":"text","text":"mail [REDACTED:EMAIL_1]"})
    );
    assert_eq!(
        last[1]["content"][0],
        json!({"type":"thinking","thinking":"weighing alice@acme-corp.io","signature":"sig-opaque-1"}),
        "a signed thinking block reaches the provider unchanged"
    );
}

#[dbtest::test]
async fn bedrock_converse_keeps_its_prefix(pool: PgPool) {
    let w = world_on(pool, "'messages'", "bedrock").await;
    redacting(&w).await;
    let body = |n: usize| {
        let mut messages = Vec::new();
        for (i, t) in TURNS[..n].iter().enumerate() {
            messages.push(json!({"role":"user","content":t}));
            if i + 1 < n {
                messages.push(json!({"role":"assistant","content":REPLY}));
            }
        }
        json!({"model":"company/smart","max_tokens":16,"messages":messages})
    };
    replay(&w, "/v1/messages", body, "messages").await;
}

/// A token count sends the rewritten text, as the request it counts would.
#[dbtest::test]
async fn a_token_count_counts_the_redacted_text(pool: PgPool) {
    let w = world_on(pool, "'messages'", "anthropic").await;
    redacting(&w).await;
    let body = json!({"model":"company/smart","messages":[{"role":"user","content":TURNS[0]}]});
    let before = w.bodies.lock().unwrap().len();
    let (status, _, answer) = send(&w, "/v1/messages/count_tokens", body).await;
    let bodies = w.bodies.lock().unwrap()[before..].to_vec();
    // The provider's count was asked (whatever the mock answers), with the
    // rewritten text.
    assert_eq!(bodies.len(), 1, "{status}: {answer}");
    assert!(bodies[0].0.ends_with("/count_tokens"), "{}", bodies[0].0);
    assert!(bodies[0].1.contains(REDACTED[0]), "{}", bodies[0].1);
    assert!(!bodies[0].1.contains("alice@acme-corp.io"));
    let actions: Vec<(String, String)> =
        sqlx::query_as("SELECT operation,action FROM guardrail_events ORDER BY created_at,id")
            .fetch_all(&w.f.store.pool)
            .await
            .unwrap();
    assert_eq!(actions, [("count_tokens".into(), "redacted".into())]);
}
