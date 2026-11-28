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

use super::admission_validation_tests::{Server, add_deployment, issue_key, serve, start_gateway};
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
            let (first, rest) = stream(wire);
            let hanging = hang.on.swap(false, Ordering::SeqCst);
            let body = async_stream::stream! {
                for piece in first {
                    yield Ok::<_, std::io::Error>(axum::body::Bytes::from(piece));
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
    let (base, gw) = start_gateway(&f, registry).await;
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
