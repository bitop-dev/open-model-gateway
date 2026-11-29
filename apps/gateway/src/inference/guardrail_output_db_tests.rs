//! Guardrail output monitor end to end (#842): real PostgreSQL, the HTTP
//! routers, the real adapters and a mock upstream that streams its output in
//! pieces, a secret split across them.
//!
//! - What the client receives is byte for byte the same with an output rule
//!   and without one, on Chat Completions, Responses and Messages (native
//!   Anthropic with a signed thinking block), streamed and not.
//! - The findings are recorded with stage `output`, after the response; the
//!   execution, reservation and ledger rows are the same as without the rule.
//! - A client that drops the stream cancels the upstream as before, and what
//!   it had received is still checked.
//! - A failed insert of the output rows never fails the request.
//!
//! Values are assembled at test time; assertions report lengths and offsets,
//! never bodies.
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::Duration;

use axum::{Router, body::Body, http::Response};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::Notify;
use uuid::Uuid;

use super::admission_validation_tests::{Server, add_deployment, issue_key, serve};
use super::guardrail_db_tests::secret;
use crate::governance::tests::db::{Fixture, fixture};
use crate::providers::{
    ProviderRegistry,
    anthropic::AnthropicAdapter,
    openai::OpenAiAdapter,
    stream_class_tests::{Resolver, sse},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wire {
    Chat,
    Responses,
    Messages,
}

/// A value only this process's mock writes, which a custom output rule finds
/// and nothing may keep (the canary of design §11).
static CANARY: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| format!("CANARY-{}", &Uuid::now_v7().simple().to_string()[20..]));

/// The secret, cut where the upstream's pieces cut it.
fn halves() -> (String, String) {
    let s = secret();
    let (head, tail) = s.split_at(20);
    (head.to_owned(), tail.to_owned())
}

fn chat_chunk(delta: Value, reason: Value) -> Value {
    json!({"id":"c","object":"chat.completion.chunk","model":"m","choices":[{"index":0,"delta":delta,"finish_reason":reason}]})
}
fn responses_done(text: &str) -> Value {
    json!({"id":"r1","object":"response","created_at":1,"model":"m","status":"completed",
        "output":[{"id":"m","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":text,"annotations":[]}]}],
        "usage":{"input_tokens":3,"output_tokens":2,"total_tokens":5}})
}

/// The upstream's streamed body, in pieces: `before` up to the secret's
/// head, then the rest.
fn stream(wire: Wire) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let (head, tail) = halves();
    let first = format!(
        "Mail ana.lima@acme-corp.io. Ref {}. Your key is {head}",
        *CANARY
    );
    let second = format!("{tail}, keep it.");
    let whole = format!("{first}{second}");
    match wire {
        Wire::Chat => (
            vec![sse(&[chat_chunk(
                json!({"role":"assistant","content":first}),
                Value::Null,
            )])],
            vec![
                sse(&[chat_chunk(json!({"content":second}), Value::Null)]),
                sse(&[
                    chat_chunk(json!({}), json!("stop")),
                    json!({"id":"c","object":"chat.completion.chunk","model":"m","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}),
                ]),
                b"data: [DONE]\n\n".to_vec(),
            ],
        ),
        Wire::Responses => (
            vec![sse(&[
                json!({"type":"response.created","response":{"status":"in_progress"}}),
                json!({"type":"response.output_item.added","output_index":0,"item":{"type":"message","id":"m","role":"assistant","content":[],"status":"in_progress"}}),
                json!({"type":"response.content_part.added","output_index":0,"content_index":0,"part":{"type":"output_text","text":"","annotations":[]}}),
                json!({"type":"response.output_text.delta","output_index":0,"item_id":"m","content_index":0,"delta":first}),
            ])],
            vec![
                sse(&[
                    json!({"type":"response.output_text.delta","output_index":0,"item_id":"m","content_index":0,"delta":second}),
                ]),
                sse(&[
                    json!({"type":"response.output_text.done","output_index":0,"item_id":"m","content_index":0,"text":whole}),
                    json!({"type":"response.content_part.done","output_index":0,"content_index":0,"part":{"type":"output_text","text":whole,"annotations":[]}}),
                    json!({"type":"response.output_item.done","output_index":0,"item":responses_done(&whole)["output"][0]}),
                    json!({"type":"response.completed","response":responses_done(&whole)}),
                ]),
            ],
        ),
        Wire::Messages => (
            vec![sse(&[
                json!({"type":"message_start","message":{"id":"x","type":"message","role":"assistant","model":"m","content":[],"stop_reason":null,"usage":{"input_tokens":4,"output_tokens":0}}}),
                json!({"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}),
                json!({"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"The user wants bo.ruiz@acme-corp.io and ana.lima@"}}),
            ])],
            vec![
                sse(&[
                    json!({"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"acme-corp.io to have it."}}),
                    json!({"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"c2lnbmVkLXRoaW5raW5n"}}),
                    json!({"type":"content_block_stop","index":0}),
                    json!({"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}),
                    json!({"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":first}}),
                ]),
                sse(&[
                    json!({"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":second}}),
                    json!({"type":"content_block_stop","index":1}),
                    json!({"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":2}}),
                    json!({"type":"message_stop"}),
                ]),
            ],
        ),
    }
}

/// The upstream's complete (non-streamed) body.
fn complete(wire: Wire) -> Value {
    let whole = format!(
        "Mail ana.lima@acme-corp.io. Ref {}. Your key is {}, keep it.",
        *CANARY,
        secret()
    );
    match wire {
        Wire::Chat => json!({"id":"c1","object":"chat.completion","created":1,"model":"m",
            "choices":[{"index":0,"message":{"role":"assistant","content":whole},"finish_reason":"stop"}],
            "usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}),
        Wire::Responses => responses_done(&whole),
        Wire::Messages => json!({"id":"m1","type":"message","role":"assistant","model":"m",
            "content":[{"type":"thinking","thinking":"The user wants bo.ruiz@acme-corp.io and ana.lima@acme-corp.io to have it.","signature":"c2lnbmVkLXRoaW5raW5n"},{"type":"text","text":whole}],
            "stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":4,"output_tokens":2}}),
    }
}

/// When set, the next streamed answer sends its first piece and then stays
/// open until the gateway closes it (which notifies).
#[derive(Default)]
struct Hang {
    on: AtomicBool,
    closed: Notify,
    /// The next streamed answer's first piece is one text delta this many
    /// bytes long (Chat Completions), instead of the usual one.
    big: std::sync::atomic::AtomicUsize,
    /// The next streamed answer fails (a reset) after its first piece.
    fail: AtomicBool,
    /// The next streamed answer (Messages) is this many one-character
    /// thinking deltas, then the usual end.
    tiny: std::sync::atomic::AtomicUsize,
    /// The next streamed answer sends this many 64-byte text deltas of
    /// filler before its second piece (and, but on Messages, after it).
    lead: std::sync::atomic::AtomicUsize,
}

/// 64 bytes of text no rule finds anything in.
fn filler() -> String {
    "plain words, nothing to find in them, just going on and on now. ".to_owned()
}
/// `n` filler deltas on `wire` (its answer's text block on Messages).
fn fillers(wire: Wire, n: usize) -> Vec<Vec<u8>> {
    let piece = match wire {
        Wire::Chat => chat_chunk(json!({"content": filler()}), Value::Null),
        Wire::Responses => {
            json!({"type":"response.output_text.delta","output_index":0,"item_id":"m","content_index":0,"delta":filler()})
        }
        Wire::Messages => {
            json!({"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":filler()}})
        }
    };
    vec![sse(&vec![piece; n])]
}
struct Closed(Arc<Hang>);
impl Drop for Closed {
    fn drop(&mut self) {
        self.0.closed.notify_one();
    }
}

fn mock(wire: Wire, hang: Arc<Hang>) -> Router {
    Router::new().fallback(move |body: String| {
        let hang = hang.clone();
        async move {
            let request: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            if request["stream"] != json!(true) {
                return Response::builder()
                    .header("content-type", "application/json")
                    .body(Body::from(complete(wire).to_string()))
                    .unwrap();
            }
            let (mut first, rest) = stream(wire);
            let big = hang.big.swap(0, Ordering::SeqCst);
            let tiny = hang.tiny.swap(0, Ordering::SeqCst);
            let mut rest = rest;
            let lead = hang.lead.swap(0, Ordering::SeqCst);
            if lead > 0 {
                // Messages' second piece is its answer's first text.
                let at = usize::from(wire == Wire::Messages);
                rest.splice(at..at, fillers(wire, lead));
                // After the second piece too (where it is a piece of its own).
                if wire != Wire::Messages {
                    rest.splice(at + 2..at + 2, fillers(wire, lead));
                }
            }
            if tiny > 0 {
                first = vec![sse(&[
                    json!({"type":"message_start","message":{"id":"x","type":"message","role":"assistant","model":"m","content":[],"stop_reason":null,"usage":{"input_tokens":4,"output_tokens":0}}}),
                    json!({"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}),
                ])];
                rest = vec![sse(&vec![json!({"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"a"}}); tiny])];
            }
            // After the first piece: one text delta past the cap.
            let oversized = (big > 0).then(|| sse(&[chat_chunk(json!({"content":"x".repeat(big)}), Value::Null)]));
            let failing = hang.fail.swap(false, Ordering::SeqCst);
            let hanging = hang.on.swap(false, Ordering::SeqCst);
            let body = async_stream::stream! {
                for piece in first {
                    yield Ok::<_, std::io::Error>(axum::body::Bytes::from(piece));
                }
                if let Some(piece) = oversized {
                    yield Ok(axum::body::Bytes::from(piece));
                }
                if failing {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    yield Err(std::io::Error::other("reset"));
                    return;
                }
                if hanging {
                    let _closed = Closed(hang);
                    std::future::pending::<()>().await;
                }
                for piece in rest {
                    // Each piece in its own read, so the gateway sees the
                    // secret cut between deltas.
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    yield Ok(axum::body::Bytes::from(piece));
                }
            };
            Response::builder()
                .header("content-type", "text/event-stream")
                .body(Body::from_stream(body))
                .unwrap()
        }
    })
}

struct World {
    f: Fixture,
    token: String,
    base: String,
    hang: Arc<Hang>,
    _upstream: Server,
    _gateway: Server,
}
async fn world(pool: PgPool, wire: Wire) -> World {
    world_with(pool, wire, crate::inference::EngineLimits::default()).await
}
async fn world_with(pool: PgPool, wire: Wire, limits: crate::inference::EngineLimits) -> World {
    let mut f = fixture(pool).await;
    let token = issue_key(&mut f).await;
    sqlx::query("UPDATE deployments SET enabled=false WHERE id=$1")
        .bind(f.deployment)
        .execute(&f.store.pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE models SET supported_protocols=ARRAY['chat_completions','responses','messages']",
    )
    .execute(&f.store.pool)
    .await
    .unwrap();
    let provider = if wire == Wire::Messages {
        "anthropic"
    } else {
        "openai"
    };
    add_deployment(&f, provider, "env:NOT_RESOLVED", None, "gpt-test", 1).await;
    let hang = Arc::new(Hang::default());
    let (upstream, up) = serve(mock(wire, hang.clone())).await;
    let mut registry = ProviderRegistry::default();
    let base = format!("{upstream}/v1");
    if wire == Wire::Messages {
        registry
            .register(Arc::new(AnthropicAdapter::for_test(
                Arc::new(Resolver),
                base,
            )))
            .unwrap();
    } else {
        registry
            .register(Arc::new(OpenAiAdapter::for_test(Arc::new(Resolver), base)))
            .unwrap();
    }
    let engine =
        crate::inference::Engine::new(Arc::new(f.store.clone()), registry, limits).unwrap();
    let (base, gw) = serve(crate::http::router_with_engine(
        f.store.clone(),
        None,
        engine,
    ))
    .await;
    World {
        f,
        token,
        base,
        hang,
        _upstream: up,
        _gateway: gw,
    }
}

impl World {
    fn request(&self, wire: Wire, stream: bool) -> reqwest::RequestBuilder {
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let (path, body) = match wire {
            Wire::Chat => (
                "chat/completions",
                json!({"model":"company/smart","stream":stream,
                "messages":[{"role":"user","content":"hi"}]}),
            ),
            Wire::Responses => (
                "responses",
                json!({"model":"company/smart","stream":stream,"input":"hi"}),
            ),
            Wire::Messages => (
                "messages",
                json!({"model":"company/smart","stream":stream,"max_tokens":16,
                "messages":[{"role":"user","content":"hi"}]}),
            ),
        };
        let mut body = body;
        if stream && wire == Wire::Chat {
            body["stream_options"] = json!({"include_usage": true});
        }
        http.post(format!("{}/v1/{path}", self.base))
            .bearer_auth(&self.token)
            .header("anthropic-version", "2023-06-01")
            .json(&body)
    }
    /// The request id and the body the client received.
    async fn call(&self, wire: Wire, stream: bool) -> (Uuid, String) {
        let response = self.request(wire, stream).send().await.unwrap();
        assert_eq!(response.status(), 200, "{wire:?} stream={stream}");
        let id = response.headers()["x-request-id"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        (id, response.text().await.unwrap())
    }
    /// A platform output rule for the workspace's kind: secrets and email
    /// addresses, input off, output monitor.
    async fn output_rule(&self) -> Uuid {
        self.output_rules(false).await
    }
    /// As [`World::output_rule`], with a custom-pattern output rule for the
    /// canary beside it when `canary`.
    async fn output_rules(&self, canary: bool) -> Uuid {
        let pool = &self.f.store.pool;
        let kind: String = sqlx::query_scalar("SELECT kind FROM workspaces WHERE id=$1")
            .bind(self.f.principal.workspace_id)
            .fetch_one(pool)
            .await
            .unwrap();
        let set = Uuid::now_v7();
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,kind,local_only,updated_by) VALUES($1,'type_default',$2,false,$3)")
            .bind(set).bind(&kind).bind(self.f.owner).execute(&mut *tx).await.unwrap();
        let rule = Uuid::now_v7();
        sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable,patterns,kinds) VALUES($1,$2,0,'Output','personal_data','pattern','{secret,personal_data}','off','user_text','monitor','fail_closed','{generation}','deny','{}','{email}')")
            .bind(rule).bind(set).execute(&mut *tx).await.unwrap();
        if canary {
            sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable,patterns,kinds) VALUES($1,$2,1,'Canary','custom','pattern','{custom}','off','user_text','monitor','fail_open','{generation}','deny',$3,'{}')")
                .bind(Uuid::now_v7()).bind(set).bind(vec!["CANARY-[0-9a-f]{12}".to_owned()]).execute(&mut *tx).await.unwrap();
        }
        tx.commit().await.unwrap();
        rule
    }
    /// The output rows of `request`, once its check wrote them (it runs
    /// after the response): `(action, category, kind, count, refused, refuses)`.
    async fn output_rows(&self, request: Uuid, expected: usize) -> Vec<Row> {
        for _ in 0..200 {
            let rows: Vec<Row> = sqlx::query_as("SELECT action,category,kind,count,refused,refuses FROM guardrail_events WHERE root_request_id=$1 AND stage='output' ORDER BY category,kind")
                .bind(request).fetch_all(&self.f.store.pool).await.unwrap();
            if rows.len() >= expected {
                return rows;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("the output check of {request} wrote fewer than {expected} rows");
    }
    /// What the request left in the execution, reservation and ledger rows.
    async fn accounting(&self, request: Uuid) -> Accounting {
        let (state, finish, input, output, reservation, actual, id): Execution = sqlx::query_as(
            "SELECT e.state,e.finish_reason,e.input_tokens,e.output_tokens,r.state,r.actual_microusd,e.id FROM inference_executions e JOIN governance_reservations r ON r.execution_id=e.id WHERE e.root_request_id=$1",
        )
        .bind(request)
        .fetch_one(&self.f.store.pool)
        .await
        .unwrap();
        let ledger: Vec<(String, i64)> = sqlx::query_as(
            "SELECT kind,amount_microusd FROM monetary_ledger WHERE execution_id=$1 ORDER BY kind",
        )
        .bind(id)
        .fetch_all(&self.f.store.pool)
        .await
        .unwrap();
        (state, finish, input, output, reservation, actual, ledger)
    }
}
type Row = (String, String, Option<String>, i32, bool, bool);
/// state, finish reason, input and output tokens, reservation state, actual cost, id.
type Execution = (
    String,
    Option<String>,
    Option<i64>,
    Option<i64>,
    String,
    Option<i64>,
    Uuid,
);
type Accounting = (
    String,
    Option<String>,
    Option<i64>,
    Option<i64>,
    String,
    Option<i64>,
    Vec<(String, i64)>,
);

/// The body with what differs between two requests by design (the request's
/// own ids and timestamps) taken out.
fn normalized(body: &str, request: Uuid) -> String {
    let mut out = body
        .replace(&request.to_string(), "<request>")
        .replace(&request.simple().to_string(), "<request>");
    for key in ["\"created\":", "\"created_at\":"] {
        let mut from = 0;
        while let Some(at) = out[from..].find(key) {
            let start = from + at + key.len();
            let end = start + out[start..].bytes().take_while(u8::is_ascii_digit).count();
            out.replace_range(start..end, "0");
            from = start + 1;
        }
    }
    out
}
/// Bodies compared without printing them: lengths and the first offset.
fn same(a: &str, b: &str, at: &str) {
    if a != b {
        let first = a
            .bytes()
            .zip(b.bytes())
            .position(|(x, y)| x != y)
            .unwrap_or(a.len().min(b.len()));
        panic!(
            "{at}: bodies differ (lengths {} and {}, first difference at byte {first})",
            a.len(),
            b.len()
        );
    }
}

/// Each wire in a database of its own (one fixture per database).
macro_rules! per_wire {
    ($($name:ident: $wire:expr => $case:ident;)*) => {$(
        #[dbtest::test]
        async fn $name(pool: PgPool) {
            $case(pool, $wire).await;
        }
    )*};
}
per_wire! {
    chat_is_byte_identical_with_output_monitor_on: Wire::Chat => byte_identical;
    responses_is_byte_identical_with_output_monitor_on: Wire::Responses => byte_identical;
    messages_is_byte_identical_with_output_monitor_on: Wire::Messages => byte_identical;
    a_dropped_chat_stream_is_cancelled_as_before_and_checked: Wire::Chat => dropped;
    a_dropped_responses_stream_is_cancelled_as_before_and_checked: Wire::Responses => dropped;
    a_dropped_messages_stream_is_cancelled_as_before_and_checked: Wire::Messages => dropped;
    a_canary_in_chat_output_is_stored_logged_and_measured_nowhere: Wire::Chat => canary;
    a_canary_in_responses_output_is_stored_logged_and_measured_nowhere: Wire::Responses => canary;
    a_canary_in_messages_output_is_stored_logged_and_measured_nowhere: Wire::Messages => canary;
}

/// What the client receives with the output rule on is byte for byte what
/// it received before the rule existed (the policy is read on every request:
/// a rule written meanwhile applies to the next one). The findings are
/// recorded, and the accounting rows are the same.
async fn byte_identical(pool: PgPool, wire: Wire) {
    let w = world(pool, wire).await;
    let mut off = Vec::new();
    for stream in [true, false] {
        off.push((stream, w.call(wire, stream).await));
    }
    // Two requests' bodies differ only in their own ids and times.
    let (again_id, again) = w.call(wire, true).await;
    let (first_id, first) = &off[0].1;
    same(
        &normalized(first, *first_id),
        &normalized(&again, again_id),
        &format!("{wire:?} twice"),
    );
    let rule = w.output_rule().await;
    for (stream, (off_id, off_body)) in off {
        let (on_id, on) = w.call(wire, stream).await;
        same(
            &normalized(&off_body, off_id),
            &normalized(&on, on_id),
            &format!("{wire:?} stream={stream}"),
        );
        // Found and recorded after the response: the secret cut between
        // deltas, the address (and on Messages a second one, in the
        // thinking block, cut between deltas too).
        let emails = if wire == Wire::Messages { 2 } else { 1 };
        assert_eq!(
            w.output_rows(on_id, 2).await,
            vec![
                (
                    "monitored".into(),
                    "personal_data".into(),
                    Some("email".into()),
                    emails,
                    false,
                    false
                ),
                ("monitored".into(), "secret".into(), None, 1, false, false),
            ],
            "{wire:?} stream={stream}"
        );
        let rules: Vec<Uuid> =
            sqlx::query_scalar("SELECT rule_id FROM guardrail_events WHERE root_request_id=$1")
                .bind(on_id)
                .fetch_all(&w.f.store.pool)
                .await
                .unwrap();
        assert!(
            rules.iter().all(|r| *r == rule),
            "output rows of the rule only"
        );
        // Settlement, usage and the finish reason are untouched.
        assert_eq!(
            w.accounting(on_id).await,
            w.accounting(off_id).await,
            "{wire:?} stream={stream}"
        );
        let none: i64 =
            sqlx::query_scalar("SELECT count(*) FROM guardrail_events WHERE root_request_id=$1")
                .bind(off_id)
                .fetch_one(&w.f.store.pool)
                .await
                .unwrap();
        assert_eq!(none, 0);
    }
}

/// A client that drops the stream cancels the upstream and is recorded as
/// without the rule; what it had received is checked.
async fn dropped(pool: PgPool, wire: Wire) {
    let w = world(pool, wire).await;
    let drop_one = || async {
        w.hang.on.store(true, Ordering::SeqCst);
        let mut response = w.request(wire, true).send().await.unwrap();
        let id: Uuid = response.headers()["x-request-id"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        // The first piece arrives; then the client goes away.
        let first = tokio::time::timeout(Duration::from_secs(5), response.chunk())
            .await
            .unwrap()
            .unwrap();
        assert!(first.is_some());
        drop(response);
        tokio::time::timeout(Duration::from_secs(5), w.hang.closed.notified())
            .await
            .unwrap_or_else(|_| panic!("{wire:?}: the upstream stayed open"));
        let mut state = String::new();
        for _ in 0..200 {
            state = sqlx::query_scalar(
                "SELECT state FROM inference_executions WHERE root_request_id=$1",
            )
            .bind(id)
            .fetch_optional(&w.f.store.pool)
            .await
            .unwrap()
            .unwrap_or_default();
            if state != "started" && !state.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        (id, state)
    };
    let (_, before) = drop_one().await;
    w.output_rule().await;
    let (id, after) = drop_one().await;
    assert_eq!(after, before, "{wire:?}: recorded as without the rule");
    assert_eq!(after, "cancelled");
    // What arrived is checked: one whole address (the secret's head alone
    // is no value).
    assert_eq!(
        w.output_rows(id, 1).await,
        vec![(
            "monitored".into(),
            "personal_data".into(),
            Some("email".into()),
            1,
            false,
            false
        )],
        "{wire:?}"
    );
}

#[dbtest::test]
async fn a_failed_output_insert_never_fails_the_request(pool: PgPool) {
    let w = world(pool, Wire::Chat).await;
    w.output_rule().await;
    // The insert of output rows fails (input rows would still be written).
    sqlx::query("CREATE FUNCTION refuse_output() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.stage='output' THEN RAISE EXCEPTION 'refused'; END IF; RETURN NEW; END $$")
        .execute(&w.f.store.pool).await.unwrap();
    sqlx::query("CREATE TRIGGER refuse_output BEFORE INSERT ON guardrail_events FOR EACH ROW EXECUTE FUNCTION refuse_output()")
        .execute(&w.f.store.pool).await.unwrap();
    async fn failed() -> f64 {
        crate::metrics::METRICS
            .render(None)
            .await
            .lines()
            .find(|l| {
                l.starts_with("gateway_guardrail_output_unrecorded_total{reason=\"record_failed\"}")
            })
            .and_then(|l| l.rsplit(' ').next()?.parse::<f64>().ok())
            .unwrap_or(0.0)
    }
    let before = failed().await;
    for stream in [true, false] {
        let (id, _) = w.call(Wire::Chat, stream).await;
        let state: String =
            sqlx::query_scalar("SELECT state FROM inference_executions WHERE root_request_id=$1")
                .bind(id)
                .fetch_one(&w.f.store.pool)
                .await
                .unwrap();
        assert_eq!(state, "succeeded");
    }
    for _ in 0..200 {
        if failed().await >= before + 2.0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("the failed inserts were not counted");
}

/// The canary of design §11 through the output path: a custom output rule
/// finds it in streamed and complete responses, on each wire, and no table
/// (bytea columns read as hex too, the archive schema included), log line or
/// metric holds it.
async fn canary(pool: PgPool, wire: Wire) {
    let capture = crate::log_capture_test::Capture::start();
    let w = world(pool, wire).await;
    w.output_rules(true).await;
    for stream in [true, false] {
        let (id, body) = w.call(wire, stream).await;
        assert!(
            body.contains(&*CANARY),
            "the client receives its output unchanged"
        );
        let rows = w.output_rows(id, 3).await;
        assert!(
            rows.contains(&("monitored".into(), "custom".into(), None, 1, false, false)),
            "the canary is found ({wire:?}, stream={stream})"
        );
    }
    nowhere(&w, &capture).await;
}

/// No table (bytea columns read as hex too, the archive schema included),
/// log line or metric holds the canary.
async fn nowhere(w: &World, capture: &crate::log_capture_test::Capture) {
    let hex: String = CANARY.bytes().map(|b| format!("{b:02x}")).collect();
    let tables: Vec<(String, String)> = sqlx::query_as(
        "SELECT schemaname::text,tablename::text FROM pg_tables WHERE schemaname IN ('public','omg_archive') ORDER BY 1,2",
    )
    .fetch_all(&w.f.store.pool)
    .await
    .unwrap();
    assert!(tables.iter().any(|(_, t)| t == "guardrail_events"));
    for (schema, table) in tables {
        let rows: String = sqlx::query_scalar(&format!(
            "SELECT coalesce(jsonb_agg(to_jsonb(t)),'[]'::jsonb)::text FROM \"{schema}\".\"{table}\" t"
        ))
        .fetch_one(&w.f.store.pool)
        .await
        .unwrap();
        assert!(!rows.contains(&*CANARY), "found in table {schema}.{table}");
        assert!(
            !rows.contains(&hex),
            "found hex-encoded in table {schema}.{table}"
        );
    }
    let metrics = crate::metrics::METRICS.render(None).await;
    assert!(metrics.contains("gateway_guardrail_decisions_total"));
    for (name, text) in [("metrics", metrics), ("log", capture.text())] {
        assert!(!text.contains(&*CANARY), "found in the {name}");
    }
}

// ---- #845: block mode ----

impl World {
    /// A platform block rule: built-in secret shapes, or the custom
    /// `patterns`, with `on_error`.
    async fn block_rule(&self, patterns: &[&str], on_error: &str) -> Uuid {
        self.held_rule(patterns, on_error, "block").await
    }
    /// A platform output rule in `mode` (`block` or `stop`).
    async fn held_rule(&self, patterns: &[&str], on_error: &str, mode: &str) -> Uuid {
        let pool = &self.f.store.pool;
        let kind: String = sqlx::query_scalar("SELECT kind FROM workspaces WHERE id=$1")
            .bind(self.f.principal.workspace_id)
            .fetch_one(pool)
            .await
            .unwrap();
        let (protection, categories) = if patterns.is_empty() {
            ("secrets", "{secret}")
        } else {
            ("custom", "{custom}")
        };
        let set = Uuid::now_v7();
        let rule = Uuid::now_v7();
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,kind,local_only,updated_by) VALUES($1,'type_default',$2,false,$3)")
            .bind(set).bind(&kind).bind(self.f.owner).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable,patterns,kinds) VALUES($1,$2,0,'Hold',$3,'pattern',$4::text[],'off','user_text',$7,$5,'{generation}','deny',$6,'{}')")
            .bind(rule).bind(set).bind(protection).bind(categories).bind(on_error)
            .bind(patterns.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>())
            .bind(mode)
            .execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
        rule
    }
    /// The raw response: status and body.
    async fn raw(&self, wire: Wire, stream: bool) -> (u16, Uuid, String) {
        let response = self.request(wire, stream).send().await.unwrap();
        let status = response.status().as_u16();
        let id = response.headers()["x-request-id"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        (status, id, response.text().await.unwrap())
    }
}

per_wire! {
    a_blocked_chat_response_is_withheld_and_charged: Wire::Chat => blocked;
    a_blocked_responses_response_is_withheld_and_charged: Wire::Responses => blocked;
    a_blocked_messages_response_is_withheld_and_charged: Wire::Messages => blocked;
    a_clean_chat_response_under_a_block_rule_is_released_unchanged: Wire::Chat => released;
    a_clean_responses_response_under_a_block_rule_is_released_unchanged: Wire::Responses => released;
    a_clean_messages_response_under_a_block_rule_is_released_unchanged: Wire::Messages => released;
    a_held_chat_stream_the_client_drops_is_cancelled_and_monitored: Wire::Chat => dropped_while_held;
    a_held_messages_stream_the_client_drops_is_cancelled_and_monitored: Wire::Messages => dropped_while_held;
}

/// A block rule's finding withholds the response: the stream ends with the
/// output-blocked error and nothing of the output before it (only what the
/// frontend sends when a stream opens), the complete response is a 400; the
/// attempt is settled and charged as without the rule.
async fn blocked(pool: PgPool, wire: Wire) {
    let w = world(pool, wire).await;
    let mut before = Vec::new();
    for stream in [true, false] {
        before.push(w.call(wire, stream).await.0);
    }
    let rule = w.block_rule(&[], "fail_closed").await;
    let (head, tail) = halves();
    for (stream, off) in [true, false].into_iter().zip(before) {
        let (status, id, body) = w.raw(wire, stream).await;
        assert!(
            !body.contains(&head) && !body.contains(&tail) && !body.contains("Your key is"),
            "{wire:?} stream={stream}: no output"
        );
        assert!(
            body.contains("guardrail_output_blocked") || wire == Wire::Messages,
            "{wire:?} stream={stream}"
        );
        assert!(
            body.contains(r#""stage":"output""#),
            "{wire:?} stream={stream}"
        );
        assert!(body.contains(&rule.to_string()));
        if stream {
            assert_eq!(status, 200);
            match wire {
                // The role chunk the frontend sends when the stream opens,
                // without content, then the error.
                Wire::Chat => assert!(!body.contains("[DONE]") && !body.contains(r#""content""#)),
                Wire::Responses => {
                    assert!(body.contains("response.created") && body.contains("event: error"));
                    assert!(
                        !body.contains("response.completed") && !body.contains("output_text.delta")
                    );
                }
                Wire::Messages => {
                    // The gateway's own opening event, without content, and
                    // the error: nothing the upstream sent.
                    assert!(body.contains("event: message_start") && body.contains("event: error"));
                    assert!(!body.contains("content_block") && !body.contains("message_stop"));
                    assert!(body.contains(r#""type":"invalid_request_error""#));
                }
            }
        } else {
            assert_eq!(status, 400, "{wire:?}");
        }
        // Charged as the provider reported it.
        let (state, ..) = w.accounting(id).await;
        assert_eq!(state, "succeeded");
        assert_eq!(
            w.accounting(id).await,
            w.accounting(off).await,
            "{wire:?} stream={stream}"
        );
        // Recorded by the check's own task.
        let rows = w.output_rows(id, 1).await;
        assert_eq!(rows.len(), 1, "{wire:?} stream={stream}");
        assert_eq!(
            (rows[0].0.as_str(), rows[0].4, rows[0].5),
            ("blocked", true, true),
            "{wire:?} stream={stream}"
        );
    }
}

/// Output a block rule finds nothing in is released as it came: the client
/// receives byte for byte what it would without the rule.
async fn released(pool: PgPool, wire: Wire) {
    let w = world(pool, wire).await;
    let mut off = Vec::new();
    for stream in [true, false] {
        off.push((stream, w.call(wire, stream).await));
    }
    w.block_rule(&["NEVER-[0-9]{9}"], "fail_closed").await;
    for (stream, (off_id, off_body)) in off {
        let (on_id, on) = w.call(wire, stream).await;
        same(
            &normalized(&off_body, off_id),
            &normalized(&on, on_id),
            &format!("{wire:?} stream={stream}"),
        );
    }
}

/// A client that drops a held stream cancels the upstream, as without the
/// rule; nothing was enforced on it, so what arrived is recorded as
/// `monitored`, not refused.
async fn dropped_while_held(pool: PgPool, wire: Wire) {
    let w = world(pool, wire).await;
    // A whole address in the first piece of every wire (Messages' is its
    // thinking block's).
    w.block_rule(&["(ana\\.lima|bo\\.ruiz)@acme-corp\\.io"], "fail_closed")
        .await;
    w.hang.on.store(true, Ordering::SeqCst);
    let response = w.request(wire, true).send().await.unwrap();
    let id: Uuid = response.headers()["x-request-id"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    // The first piece reached the gateway and is held; the client leaves.
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(response);
    tokio::time::timeout(Duration::from_secs(5), w.hang.closed.notified())
        .await
        .unwrap_or_else(|_| panic!("{wire:?}: the upstream stayed open"));
    let mut state = String::new();
    for _ in 0..200 {
        state =
            sqlx::query_scalar("SELECT state FROM inference_executions WHERE root_request_id=$1")
                .bind(id)
                .fetch_optional(&w.f.store.pool)
                .await
                .unwrap()
                .unwrap_or_default();
        if state != "started" && !state.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(state, "cancelled");
    assert_eq!(
        w.output_rows(id, 1).await,
        vec![("monitored".into(), "custom".into(), None, 1, false, false)]
    );
}

/// The attempt is settled when the upstream ends, before its held output is
/// checked: during the check the request no longer counts toward its key's
/// requests at once (a model detector's call would then be admitted).
#[dbtest::test]
async fn a_held_check_runs_after_the_request_stopped_counting_toward_its_key(pool: PgPool) {
    let w = world(pool, Wire::Chat).await;
    sqlx::query("INSERT INTO key_policies(workspace_id,governance_key_id,concurrent_requests) SELECT workspace_id,governance_key_id,1 FROM api_keys WHERE id=$1")
        .bind(w.f.principal.key_id).execute(&w.f.store.pool).await.unwrap();
    w.block_rule(&["NEVER-[0-9]{9}"], "fail_closed").await;
    let (entered, proceed) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    *super::output_check::DECIDING.lock().unwrap() =
        Some((w.f.principal.workspace_id, entered.clone(), proceed.clone()));
    let first = tokio::spawn({
        let request = w.request(Wire::Chat, true);
        async move { request.send().await.unwrap().text().await.unwrap() }
    });
    tokio::time::timeout(Duration::from_secs(5), entered.notified())
        .await
        .expect("the held check began");
    // The first request is being checked: a second one of the same key, with
    // a limit of one request at once, is admitted.
    let (status, _, _) = w.raw(Wire::Chat, false).await;
    assert_eq!(
        status, 200,
        "admitted while the first request's output is checked"
    );
    proceed.notify_one();
    let body = first.await.unwrap();
    assert!(body.contains("[DONE]"));
}

/// A fail-closed block rule stops a stream whose output passes the cap
/// (`guardrail_output_too_large`): the upstream is dropped and the attempt is
/// settled with the usage and hold a cancelled stream keeps (what the
/// provider reported stands, the rest is unknown and keeps its hold).
#[dbtest::test]
async fn a_stream_past_the_cap_is_stopped_and_settled_as_a_cancelled_one(pool: PgPool) {
    let mut limits = crate::inference::EngineLimits::default();
    limits.guardrail_output.max_output_bytes = crate::guardrails::output::MIN_MAX_OUTPUT_BYTES;
    let w = world_with(pool, Wire::Chat, limits).await;
    w.block_rule(&["NEVER-[0-9]{9}"], "fail_closed").await;
    let settled = |id: Uuid| {
        let pool = w.f.store.pool.clone();
        async move {
            for _ in 0..200 {
                let row: Option<(String, Option<String>)> = sqlx::query_as(
                    "SELECT state,error_code FROM inference_executions WHERE root_request_id=$1",
                )
                .bind(id)
                .fetch_optional(&pool)
                .await
                .unwrap();
                if let Some(row) = row.filter(|r| r.0 != "started") {
                    return row;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            panic!("{id} was not settled");
        }
    };

    // Cancelled: the client leaves a held stream.
    w.hang.on.store(true, Ordering::SeqCst);
    let response = w.request(Wire::Chat, true).send().await.unwrap();
    let cancelled: Uuid = response.headers()["x-request-id"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    drop(response);
    tokio::time::timeout(Duration::from_secs(5), w.hang.closed.notified())
        .await
        .unwrap();
    // Settled before the next request: a cancelled stream settles in a task
    // of its own, holding its key's scope rows, and an admission that waits
    // for them past its bound (`ADMISSION_LOCK_WAIT`, which a loaded run
    // can pass) is shed with `scope_busy` (503).
    assert_eq!(settled(cancelled).await, ("cancelled".into(), None));
    // Stopped: the first piece is past the cap; the upstream stays open
    // until the gateway drops it.
    w.hang.on.store(true, Ordering::SeqCst);
    w.hang.big.store(
        crate::guardrails::output::MIN_MAX_OUTPUT_BYTES + 1,
        Ordering::SeqCst,
    );
    let (status, stopped, body) = w.raw(Wire::Chat, true).await;
    let code = serde_json::from_str::<Value>(&body)
        .ok()
        .map(|v| v["error"]["code"].clone());
    assert_eq!(status, 200, "{code:?}");
    assert!(body.contains("guardrail_output_too_large") && !body.contains("[DONE]"));
    assert!(!body.contains("xxxx"), "nothing of the held output");
    tokio::time::timeout(Duration::from_secs(5), w.hang.closed.notified())
        .await
        .expect("the upstream is dropped");
    assert_eq!(
        settled(stopped).await,
        ("failed".into(), Some("guardrail_output_too_large".into()))
    );
    // Usage and the hold: as the cancelled stream's.
    let usage = |id: Uuid| {
        let pool = w.f.store.pool.clone();
        async move {
            let row: (Option<i64>, Option<i64>, String, Option<i64>, Option<i64>) = sqlx::query_as(
                "SELECT e.input_tokens,e.output_tokens,r.state,r.actual_microusd,r.held_microusd FROM inference_executions e JOIN governance_reservations r ON r.execution_id=e.id WHERE e.root_request_id=$1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
            row
        }
    };
    assert_eq!(usage(stopped).await, usage(cancelled).await);
    let rows = w.output_rows(stopped, 1).await;
    assert_eq!(
        rows.iter().map(|r| (r.0.as_str(), r.4)).collect::<Vec<_>>(),
        [("skipped", true)]
    );
}

/// An upstream that fails while its output is held: the client gets only
/// the error (nothing of what was held), and what arrived is recorded as
/// found, not enforced.
#[dbtest::test]
async fn an_upstream_error_while_held_reaches_the_client_alone(pool: PgPool) {
    let w = world(pool, Wire::Chat).await;
    w.block_rule(&["ana\\.lima@acme-corp\\.io"], "fail_closed")
        .await;
    w.hang.fail.store(true, Ordering::SeqCst);
    let (status, id, body) = w.raw(Wire::Chat, true).await;
    assert_eq!(status, 200);
    assert!(body.contains("upstream_unavailable"));
    assert!(
        !body.contains("ana.lima") && !body.contains(r#""content""#),
        "nothing of the held output"
    );
    assert_eq!(
        w.output_rows(id, 1).await,
        vec![("monitored".into(), "custom".into(), None, 1, false, false)]
    );
}

/// The request's deadline while its output is held: the stream ends with
/// the timeout error and nothing of what was held; what arrived is recorded
/// as found.
#[dbtest::test]
async fn the_deadline_while_held_ends_the_stream_with_nothing_held(pool: PgPool) {
    // Long enough that a loaded run opens the stream well within it (the
    // guardrail step, admission and the upstream's first piece), short
    // enough to wait out.
    let limits = crate::inference::EngineLimits {
        request_timeout: Duration::from_secs(5),
        ..Default::default()
    };
    let w = world_with(pool, Wire::Chat, limits).await;
    w.block_rule(&["ana\\.lima@acme-corp\\.io"], "fail_closed")
        .await;
    w.hang.on.store(true, Ordering::SeqCst);
    let (status, id, body) = w.raw(Wire::Chat, true).await;
    assert_eq!(status, 200);
    assert!(body.contains("timeout_error"));
    assert!(!body.contains("ana.lima") && !body.contains("[DONE]"));
    assert_eq!(
        w.output_rows(id, 1).await,
        vec![("monitored".into(), "custom".into(), None, 1, false, false)]
    );
}

/// One-character native thinking deltas carry almost no text but weigh
/// their JSON: the queue's own bound stops the stream long before the text
/// would reach the cap (`QUEUE_FACTOR`).
#[dbtest::test]
async fn a_queue_of_tiny_events_is_stopped_at_its_bound(pool: PgPool) {
    let mut limits = crate::inference::EngineLimits::default();
    limits.guardrail_output.max_output_bytes = crate::guardrails::output::MIN_MAX_OUTPUT_BYTES;
    let w = world_with(pool, Wire::Messages, limits).await;
    w.block_rule(&["NEVER-[0-9]{9}"], "fail_closed").await;
    // 12,000 bytes of thinking text, far below the 64 KiB cap; about 200
    // bytes each held, past the 1 MiB bound.
    w.hang.tiny.store(12_000, Ordering::SeqCst);
    let (status, _, body) = w.raw(Wire::Messages, true).await;
    assert_eq!(status, 200);
    // The Anthropic shape names no code: the stage and the message do.
    assert!(
        body.contains(r#""stage":"output""#)
            && body.contains("larger than")
            && body.contains("event: error"),
        "stopped"
    );
    assert!(!body.contains("thinking_delta") && !body.contains("message_stop"));
}

/// Fail-open, past the cap: what was held is forwarded first, in order, then
/// the rest as it comes; the client receives byte for byte what it would
/// without the rule.
#[dbtest::test]
async fn a_fail_open_release_forwards_the_held_events_first_and_in_order(pool: PgPool) {
    let mut limits = crate::inference::EngineLimits::default();
    limits.guardrail_output.max_output_bytes = crate::guardrails::output::MIN_MAX_OUTPUT_BYTES;
    let w = world_with(pool, Wire::Chat, limits).await;
    let big = crate::guardrails::output::MIN_MAX_OUTPUT_BYTES + 1;
    w.hang.big.store(big, Ordering::SeqCst);
    let (off_id, off) = w.call(Wire::Chat, true).await;
    w.block_rule(&["NEVER-[0-9]{9}"], "fail_open").await;
    w.hang.big.store(big, Ordering::SeqCst);
    let (on_id, on) = w.call(Wire::Chat, true).await;
    same(
        &normalized(&off, off_id),
        &normalized(&on, on_id),
        "fail-open release",
    );
    let rows = w.output_rows(on_id, 1).await;
    assert!(rows.iter().any(|r| r.0 == "skipped" && !r.4), "{rows:?}");
}

// ---- #845: stop mode ----

impl World {
    /// A platform stop rule with one custom pattern and `on_error`.
    async fn stop_rule(&self, pattern: &str, on_error: &str) -> Uuid {
        self.held_rule(&[pattern], on_error, "stop").await
    }
}

per_wire! {
    a_chat_stream_under_a_stop_rule_is_cut_before_its_finding: Wire::Chat => stopped;
    a_responses_stream_under_a_stop_rule_is_cut_before_its_finding: Wire::Responses => stopped;
    a_messages_stream_under_a_stop_rule_is_cut_before_its_finding: Wire::Messages => stopped;
    a_clean_chat_stream_under_a_stop_rule_is_released_unchanged: Wire::Chat => released_by_stop;
    a_clean_responses_stream_under_a_stop_rule_is_released_unchanged: Wire::Responses => released_by_stop;
    a_clean_messages_stream_under_a_stop_rule_is_released_unchanged: Wire::Messages => released_by_stop;
}

/// A stop rule forwards the text its window has read and cuts the stream
/// before its finding: the client receives what came a holdback before it,
/// never the finding, and the terminal error (`stage: "output"`), no
/// successful end; `stopped` is recorded, refused.
async fn stopped(pool: PgPool, wire: Wire) {
    let w = world(pool, wire).await;
    let rule = w.stop_rule("keep it\\.", "fail_closed").await;
    w.hang.lead.store(40, Ordering::SeqCst);
    let (status, id, body) = w.raw(wire, true).await;
    assert_eq!(status, 200);
    assert!(
        body.contains("Mail ana.lima"),
        "{wire:?}: the text before it left"
    );
    assert!(!body.contains("keep it"), "{wire:?}: the finding never");
    assert!(body.contains(r#""stage":"output""#) && body.contains(&rule.to_string()));
    match wire {
        Wire::Chat => {
            assert!(body.contains("guardrail_output_blocked") && !body.contains("[DONE]"))
        }
        Wire::Responses => {
            assert!(body.contains("event: error") && !body.contains("response.completed"))
        }
        Wire::Messages => assert!(body.contains("event: error") && !body.contains("message_stop")),
    }
    let rows = w.output_rows(id, 1).await;
    assert_eq!(
        rows,
        vec![("stopped".into(), "custom".into(), None, 1, true, true)],
        "{wire:?}"
    );
}

/// Output a stop rule finds nothing in is released as it came, in order:
/// the client receives byte for byte what it would without the rule.
async fn released_by_stop(pool: PgPool, wire: Wire) {
    let w = world(pool, wire).await;
    // Short, and on Chat Completions long enough to leave in pieces.
    let leads: &[usize] = if wire == Wire::Chat { &[0, 40] } else { &[0] };
    let mut off = Vec::new();
    for &lead in leads {
        w.hang.lead.store(lead, Ordering::SeqCst);
        off.push(w.call(wire, true).await);
    }
    w.stop_rule("NEVER-[0-9]{9}", "fail_closed").await;
    for (&lead, (off_id, off_body)) in leads.iter().zip(off) {
        w.hang.lead.store(lead, Ordering::SeqCst);
        let (on_id, on) = w.call(wire, true).await;
        same(
            &normalized(&off_body, off_id),
            &normalized(&on, on_id),
            &format!("{wire:?} lead={lead}"),
        );
    }
}

/// Cut in its window, the attempt is stopped like a cancelled stream: the
/// upstream is dropped and the execution is `failed`.
#[dbtest::test]
async fn a_stream_cut_in_its_window_drops_the_upstream(pool: PgPool) {
    let w = world(pool, Wire::Chat).await;
    w.stop_rule("keep it\\.", "fail_closed").await;
    w.hang.lead.store(40, Ordering::SeqCst);
    let (_, id, body) = w.raw(Wire::Chat, true).await;
    // The filler after the finding never left.
    let fillers = body.matches("just going on").count();
    assert!(fillers > 20 && fillers < 40, "{fillers} filler deltas");
    let (state, ..) = w.accounting(id).await;
    assert_eq!(state, "failed");
}

/// A cut keeps what the other rules found in the text that arrived before
/// it: the rules that do not enforce check that text after the cut, as
/// after a monitored response (here, a monitor rule's address beside the
/// stop rule's finding).
#[dbtest::test]
async fn a_cut_keeps_the_monitor_rules_findings(pool: PgPool) {
    let w = world(pool, Wire::Chat).await;
    let db = &w.f.store.pool;
    let kind: String = sqlx::query_scalar("SELECT kind FROM workspaces WHERE id=$1")
        .bind(w.f.principal.workspace_id)
        .fetch_one(db)
        .await
        .unwrap();
    let set = Uuid::now_v7();
    let mut tx = db.begin().await.unwrap();
    sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,kind,local_only,updated_by) VALUES($1,'type_default',$2,false,$3)")
        .bind(set).bind(&kind).bind(w.f.owner).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable,patterns,kinds) VALUES($1,$2,0,'Cut','custom','pattern','{custom}','off','user_text','stop','fail_closed','{generation}','deny',$3,'{}')")
        .bind(Uuid::now_v7()).bind(set).bind(vec!["keep it\\.".to_owned()]).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable,patterns,kinds) VALUES($1,$2,1,'Watch','personal_data','pattern','{personal_data}','off','user_text','monitor','fail_open','{generation}','deny','{}','{email}')")
        .bind(Uuid::now_v7()).bind(set).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    w.hang.lead.store(40, Ordering::SeqCst);
    let (status, id, body) = w.raw(Wire::Chat, true).await;
    assert_eq!(status, 200);
    assert!(!body.contains("keep it") && body.contains("guardrail_output_blocked"));
    let mut rows = w.output_rows(id, 2).await;
    rows.sort();
    assert_eq!(
        rows,
        vec![
            (
                "monitored".into(),
                "personal_data".into(),
                Some("email".into()),
                1,
                false,
                false
            ),
            ("stopped".into(), "custom".into(), None, 1, true, true),
        ]
    );
}

/// A fail-open stop rule whose pattern this replica's window cannot hold
/// (written before a smaller holdback, or around the write check) lets the
/// stream go unread by it and records `skipped` once.
#[dbtest::test]
async fn a_fail_open_stop_rule_that_cannot_read_records_skipped_once(pool: PgPool) {
    let w = world(pool, Wire::Chat).await;
    w.stop_rule("NEVER-[0-9]+", "fail_open").await;
    w.hang.lead.store(40, Ordering::SeqCst);
    let (status, id, body) = w.raw(Wire::Chat, true).await;
    assert_eq!(status, 200);
    assert!(body.contains("[DONE]"), "released unread by it");
    assert_eq!(
        w.output_rows(id, 1).await,
        vec![("skipped".into(), "custom".into(), None, 1, false, false)]
    );
}

per_wire! {
    a_canary_a_stop_rule_cuts_in_chat_output_reaches_no_client_and_nowhere: Wire::Chat => canary_stopped;
    a_canary_a_stop_rule_cuts_in_responses_output_reaches_no_client_and_nowhere: Wire::Responses => canary_stopped;
    a_canary_a_stop_rule_cuts_in_messages_output_reaches_no_client_and_nowhere: Wire::Messages => canary_stopped;
    a_canary_a_block_rule_withholds_in_chat_output_reaches_no_client_and_nowhere: Wire::Chat => canary_blocked;
    a_canary_a_block_rule_withholds_in_responses_output_reaches_no_client_and_nowhere: Wire::Responses => canary_blocked;
    a_canary_a_block_rule_withholds_in_messages_output_reaches_no_client_and_nowhere: Wire::Messages => canary_blocked;
}
async fn canary_stopped(pool: PgPool, wire: Wire) {
    canary_enforced(pool, wire, "stop").await;
}
async fn canary_blocked(pool: PgPool, wire: Wire) {
    canary_enforced(pool, wire, "block").await;
}
/// The canary of design §11 under a rule that enforces on output (`stop` or
/// `block`), streamed and complete: the client never receives it, the
/// terminal error carries none of the output, and no table, log line or
/// metric holds it.
async fn canary_enforced(pool: PgPool, wire: Wire, mode: &str) {
    let capture = crate::log_capture_test::Capture::start();
    let w = world(pool, wire).await;
    w.held_rule(&["CANARY-[0-9a-f]{12}"], "fail_closed", mode)
        .await;
    let action = if mode == "stop" { "stopped" } else { "blocked" };
    for stream in [true, false] {
        let (status, id, body) = w.raw(wire, stream).await;
        assert_eq!(
            status,
            if stream { 200 } else { 400 },
            "{wire:?} {mode} stream={stream}"
        );
        assert!(
            !body.contains(&*CANARY),
            "the client never receives it ({wire:?} {mode} stream={stream})"
        );
        assert!(!body.contains("Your key is"), "nor the output around it");
        assert!(body.contains(r#""stage":"output""#));
        let rows = w.output_rows(id, 1).await;
        assert_eq!(
            rows,
            vec![(action.into(), "custom".into(), None, 1, true, true)],
            "{wire:?} {mode} stream={stream}"
        );
    }
    nowhere(&w, &capture).await;
}
