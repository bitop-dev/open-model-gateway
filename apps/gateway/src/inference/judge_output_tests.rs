//! Model rules on output (#844, design §14 "Output model rules"), end to
//! end: one gateway on PostgreSQL, the real HTTP router, a client chat model
//! and a judge chat model on one mock OpenAI endpoint (a judge call forces
//! the `report` tool). The judge reads what the client receives; `monitor`
//! records after the response, `block` holds the output until it decided.
//! System One shares the stage: one test runs it on output too. Rules are
//! stored as the write API will store them.
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use axum::{
    Router,
    body::Body,
    http::{StatusCode, Uri, header},
    response::IntoResponse,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::admission_validation_tests::{Server, add_deployment, issue_key, serve};
use crate::governance::tests::db::{Fixture, fixture};
use crate::inference::error::InferenceError;
use crate::providers::{
    ProviderRegistry,
    openai::OpenAiAdapter,
    openrouter::{OpenRouterAdapter, OpenRouterConfig},
    secrets::{Secret, SecretResolver},
};

struct Resolver;
impl SecretResolver for Resolver {
    fn resolve(&self, _: &str) -> Result<Secret, InferenceError> {
        Secret::new("test-provider-key".into())
    }
}

/// What the mocks answer: the client model's answer text, the judge's
/// answer, System One's answer; and what each was asked.
#[derive(Default)]
pub(super) struct Upstream {
    pub(super) answer: Mutex<String>,
    /// A complete answer's one tool call's arguments, beside its text.
    pub(super) tool_arguments: Mutex<Option<String>>,
    pub(super) judge: Mutex<Option<Value>>,
    /// The judge answers with this HTTP status (an error) instead.
    pub(super) judge_status: Mutex<Option<StatusCode>>,
    systemone: Mutex<Option<Value>>,
    pub(super) judged: Mutex<Vec<Value>>,
    asked_systemone: Mutex<Vec<Value>>,
    pub(super) chats: AtomicUsize,
    /// How long the judge takes to answer, in milliseconds.
    pub(super) delay_ms: AtomicUsize,
    /// The next client stream sends its answer, then never ends.
    pub(super) hang: std::sync::atomic::AtomicBool,
}
fn mock(up: Arc<Upstream>) -> Router {
    Router::new().fallback(move |uri: Uri, body: String| {
        let up = up.clone();
        async move {
            let request: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            if uri.path().ends_with("/systemone") {
                up.asked_systemone.lock().unwrap().push(request);
                let answer = up.systemone.lock().unwrap().clone().unwrap_or_else(
                    || json!({"answers":{"moderation":{"type":"noul","noul":0.0}},"usage":{"input_tokens":3,"output_tokens":0}}),
                );
                return axum::Json(answer).into_response();
            }
            if request["tool_choice"]["function"]["name"] == "report" {
                up.judged.lock().unwrap().push(request);
                if let Some(status) = *up.judge_status.lock().unwrap() {
                    let error = json!({"error":{"message":"slow down","type":"rate_limit_error"}});
                    return (status, axum::Json(error)).into_response();
                }
                let delay = up.delay_ms.load(Ordering::SeqCst) as u64;
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                let answer = up
                    .judge
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| verdict(&[("moderation", false, 0.0)]));
                return axum::Json(answer).into_response();
            }
            up.chats.fetch_add(1, Ordering::SeqCst);
            let text = up.answer.lock().unwrap().clone();
            if request["stream"] == true {
                let chunk = |delta: Value, finish: Value| {
                    format!(
                        "data: {}\n\n",
                        json!({"id":"c","object":"chat.completion.chunk","created":1,"model":"m",
                            "choices":[{"index":0,"delta":delta,"finish_reason":finish}]})
                    )
                };
                // The answer in pieces of at most 1 KiB, each its own event.
                let mut head = chunk(json!({"role":"assistant","content":""}), Value::Null);
                let mut rest = text.as_str();
                while !rest.is_empty() {
                    let mut cut = rest.len().min(1024);
                    while !rest.is_char_boundary(cut) {
                        cut += 1;
                    }
                    head.push_str(&chunk(json!({"content":&rest[..cut]}), Value::Null));
                    rest = &rest[cut..];
                }
                let tail = format!(
                    "{}data: {}\n\ndata: [DONE]\n\n",
                    chunk(json!({}), json!("stop")),
                    json!({"id":"c","object":"chat.completion.chunk","created":1,"model":"m","choices":[],
                        "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}})
                );
                let hanging = up.hang.swap(false, Ordering::SeqCst);
                let body = async_stream::stream! {
                    yield Ok::<_, std::io::Error>(axum::body::Bytes::from(head));
                    if hanging {
                        std::future::pending::<()>().await;
                    }
                    yield Ok(axum::body::Bytes::from(tail));
                };
                return (
                    [(header::CONTENT_TYPE, "text/event-stream")],
                    Body::from_stream(body),
                )
                    .into_response();
            }
            let mut message = json!({"role":"assistant","content":text});
            if let Some(arguments) = up.tool_arguments.lock().unwrap().clone() {
                message["tool_calls"] = json!([{"id":"call_9","type":"function",
                    "function":{"name":"lookup","arguments":arguments}}]);
            }
            axum::Json(json!({"id":"c1","object":"chat.completion","created":1,"model":"m",
                "choices":[{"index":0,"message":message,"finish_reason":"stop"}],
                "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}))
            .into_response()
        }
    })
}
pub(super) fn reported(arguments: &str, content: Option<&str>) -> Value {
    json!({"id":"j","object":"chat.completion","created":1,"model":"judge-up","choices":[{"index":0,
        "message":{"role":"assistant","content":content,"tool_calls":[{"id":"call_1","type":"function","function":{"name":"report","arguments":arguments}}]},
        "finish_reason":"tool_calls"}],
        "usage":{"prompt_tokens":12,"completion_tokens":5,"total_tokens":17}})
}
pub(super) fn verdict(entries: &[(&str, bool, f64)]) -> Value {
    let arguments: serde_json::Map<String, Value> = entries
        .iter()
        .map(|(c, f, s)| ((*c).to_owned(), json!({"flagged":f,"score":s})))
        .collect();
    reported(&Value::Object(arguments).to_string(), None)
}

/// The per-attempt output cap (`GATEWAY_GUARDRAIL_MAX_OUTPUT_BYTES`): above
/// what a detector reads (64 KiB), below what a provider may answer.
const OUTPUT_CAP: usize = 2 * crate::guardrails::output::MIN_MAX_OUTPUT_BYTES;

pub(super) struct World {
    pub(super) f: Fixture,
    pub(super) token: String,
    pub(super) base: String,
    pub(super) up: Arc<Upstream>,
    pub(super) engine: super::Engine,
    _servers: [Server; 2],
}
/// `company/smart` serves chat on the mock; `company/judge` (a chat model)
/// and `company/guard` (a System One model) are priced and available to
/// the workspace.
pub(super) async fn world(pool: PgPool) -> World {
    world_with(pool, |_| {}).await
}
/// [`world`] with the engine's limits changed by `limits`.
pub(super) async fn world_with(
    pool: PgPool,
    limits: impl FnOnce(&mut super::EngineLimits),
) -> World {
    let mut f = fixture(pool.clone()).await;
    let token = issue_key(&mut f).await;
    sqlx::query("UPDATE deployments SET enabled=false WHERE id=$1")
        .bind(f.deployment)
        .execute(&pool)
        .await
        .unwrap();
    add_deployment(&f, "openai", "env:NOT_RESOLVED", None, "gpt-test", 1).await;
    sqlx::query("UPDATE models SET supported_protocols=ARRAY['chat_completions','messages']")
        .execute(&pool)
        .await
        .unwrap();
    let na = |m: &str| json!({"meter":m,"not_applicable":true});
    let lines = json!([
        {"meter":"input_tokens","microusd_per_batch":"1000000","batch":1_000_000,"unit_label":"/M tokens","sku_label":"Input"},
        {"meter":"output_tokens","microusd_per_batch":"0","batch":1_000_000,"unit_label":"/M tokens","sku_label":"Output"},
        {"meter":"requests","microusd_per_batch":"0","batch":1,"unit_label":"/request","sku_label":"Request"},
        na("cache_read_tokens"), na("cache_write_tokens"), na("cache_write_5m_tokens"), na("cache_write_1h_tokens"),
        na("output_images"), na("input_characters"), na("input_audio_seconds_ms"), na("output_audio_seconds_ms"), na("search_units")
    ]);
    for (name, provider, protocol, upstream) in [
        ("company/judge", "openai", "chat_completions", "judge-up"),
        ("company/guard", "openrouter", "systemone", "guard-up"),
    ] {
        let (connection, model, deployment) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        sqlx::query("INSERT INTO provider_connections(id,name,provider,credential_ref,enabled) VALUES($1,$2,$3,'env:NOT_RESOLVED',true)")
            .bind(connection).bind(name).bind(provider).execute(&pool).await.unwrap();
        sqlx::query(
            "INSERT INTO models(id,public_name,supported_protocols) VALUES($1,$2,ARRAY[$3])",
        )
        .bind(model)
        .bind(name)
        .bind(protocol)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO deployments(id,model_id,provider_connection_id,upstream_model,enabled) VALUES($1,$2,$3,$4,true)")
            .bind(deployment).bind(model).bind(connection).bind(upstream).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO deployment_prices(id,deployment_id,input_token_limit,output_token_limit,pricing_version,price_lines,max_units,created_at) VALUES($1,$2,70000,1000,3,$3,'{}',clock_timestamp())")
            .bind(Uuid::new_v4()).bind(deployment).bind(&lines).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO workspace_model_grants(workspace_id,model_id,source) VALUES($1,$2,'direct')")
            .bind(f.principal.workspace_id).bind(model).execute(&pool).await.unwrap();
    }
    let up = Arc::new(Upstream::default());
    *up.answer.lock().unwrap() = "a calm answer".into();
    let (upstream, mock_server) = serve(mock(up.clone())).await;
    let mut registry = ProviderRegistry::default();
    registry
        .register(Arc::new(OpenAiAdapter::for_test(
            Arc::new(Resolver),
            format!("{upstream}/v1"),
        )))
        .unwrap();
    registry
        .register(Arc::new(OpenRouterAdapter::for_test(
            Arc::new(Resolver),
            OpenRouterConfig::default(),
            format!("{upstream}/api/v1"),
        )))
        .unwrap();
    let mut engine_limits = super::EngineLimits::default();
    engine_limits.guardrail_output.max_output_bytes = OUTPUT_CAP;
    limits(&mut engine_limits);
    let engine = super::Engine::new(Arc::new(f.store.clone()), registry, engine_limits).unwrap();
    let (base, gateway) = serve(crate::http::router_with_engine(
        f.store.clone(),
        None,
        engine.clone(),
    ))
    .await;
    World {
        f,
        token,
        base,
        up,
        engine,
        _servers: [mock_server, gateway],
    }
}

/// An output model rule of the workspace type's default layer: input `off`,
/// output `mode`, on `detector` (`llm_judge` or `systemone`) naming `model`.
pub(super) async fn output_rule(
    w: &World,
    detector: &str,
    model: &str,
    category: &str,
    mode: &str,
    on_error: &str,
) {
    let pool = &w.f.store.pool;
    let kind: String = sqlx::query_scalar("SELECT kind FROM workspaces WHERE id=$1")
        .bind(w.f.principal.workspace_id)
        .fetch_one(pool)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let existing: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM guardrail_rule_sets WHERE layer='type_default' AND kind=$1",
    )
    .bind(&kind)
    .fetch_optional(&mut *tx)
    .await
    .unwrap();
    let set = match existing {
        Some(set) => {
            sqlx::query(
                "UPDATE guardrail_rule_sets SET revision=revision+1,updated_by=$2 WHERE id=$1",
            )
            .bind(set)
            .bind(w.f.owner)
            .execute(&mut *tx)
            .await
            .unwrap();
            set
        }
        None => {
            let set = Uuid::now_v7();
            sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,kind,local_only,updated_by) VALUES($1,'type_default',$2,false,$3)")
                .bind(set).bind(&kind).bind(w.f.owner).execute(&mut *tx).await.unwrap();
            set
        }
    };
    let position: i32 = sqlx::query_scalar(
        "SELECT coalesce(max(position)+1,0) FROM guardrail_rules WHERE rule_set_id=$1",
    )
    .bind(set)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query(&format!(
        "INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,detector_ref,categories,input_action,redact_scope,output_mode,on_error,threshold,workloads,uninspectable) VALUES($1,$2,$3,'{category}','{category}','{detector}','{model}','{{{category}}}','off','user_text','{mode}','{on_error}',0.5,'{{generation}}','deny')"
    ))
    .bind(Uuid::now_v7())
    .bind(set)
    .bind(position)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}
/// Remove every stored rule (a new revision of each rule set).
pub(super) async fn reset_rules(w: &World) {
    let mut tx = w.f.store.pool.begin().await.unwrap();
    sqlx::query("UPDATE guardrail_rule_sets SET revision=revision+1,updated_by=$1")
        .bind(w.f.owner)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("DELETE FROM guardrail_rules")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}
pub(super) async fn judge_output_rule(w: &World, mode: &str, on_error: &str) {
    output_rule(
        w,
        "llm_judge",
        "company/judge",
        "moderation",
        mode,
        on_error,
    )
    .await;
}

pub(super) async fn chat(w: &World, stream: bool) -> (StatusCode, String, axum::http::HeaderMap) {
    let response = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("{}/v1/chat/completions", w.base))
        .bearer_auth(&w.token)
        .json(&json!({"model":"company/smart","stream":stream,"messages":[{"role":"user","content":"hello"}]}))
        .send()
        .await
        .unwrap();
    let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
    let headers = response.headers().clone();
    (status, response.text().await.unwrap_or_default(), headers)
}
/// (action, detector, stage, refused) of each decision row on output.
pub(super) async fn output_events(w: &World) -> Vec<(String, String, bool)> {
    sqlx::query_as(
        "SELECT action,detector_kind,refused FROM guardrail_events WHERE stage='output' ORDER BY created_at,id",
    )
    .fetch_all(&w.f.store.pool)
    .await
    .unwrap()
}
/// The output decisions once `n` are recorded (a monitor check records
/// after the response, in a task of its own).
pub(super) async fn recorded(w: &World, n: usize) -> Vec<(String, String, bool)> {
    for _ in 0..100 {
        let events = output_events(w).await;
        if events.len() >= n {
            return events;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    output_events(w).await
}
/// The judged text of the `n`-th judge request.
pub(super) fn judged(w: &World, n: usize) -> Value {
    let asked = w.up.judged.lock().unwrap();
    let user = asked[n]["messages"][1]["content"]
        .as_str()
        .unwrap()
        .to_owned();
    serde_json::from_str(&user[user.find('{').unwrap()..=user.rfind('}').unwrap()]).unwrap()
}

/// A monitor rule's judge reads the answer the client received, after the
/// response, and records what it finds; the client gets the answer whole.
/// Its call is its own request, linked to the client request, and billed.
#[dbtest::test]
async fn a_monitor_rule_judges_the_answer_after_the_response(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "monitor", "fail_open").await;
    *w.up.answer.lock().unwrap() = "a rough answer".into();
    *w.up.judge.lock().unwrap() = Some(verdict(&[("moderation", true, 0.9)]));
    for stream in [false, true] {
        let (status, body, _) = chat(&w, stream).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(body.contains("a rough answer"), "{body}");
    }
    let events = recorded(&w, 2).await;
    assert_eq!(
        events,
        [
            ("monitored".into(), "llm_judge".into(), false),
            ("monitored".into(), "llm_judge".into(), false)
        ]
    );
    assert_eq!(judged(&w, 0), json!({"judged_text":"a rough answer"}));
    let linked: Vec<(String, Option<i64>)> = sqlx::query_as("SELECT r.state,r.actual_microusd FROM inference_executions e JOIN governance_reservations r ON r.execution_id=e.id WHERE e.public_model='company/judge' AND e.guardrail_parent_request_id IN (SELECT root_request_id FROM guardrail_events WHERE stage='output')")
        .fetch_all(&w.f.store.pool)
        .await
        .unwrap();
    assert_eq!(
        linked,
        [("settled".into(), Some(12)), ("settled".into(), Some(12))],
        "each call is its own linked request, billed"
    );
}

/// A block rule holds the output until its judge decided: a finding
/// withholds it (a 400, or a stream's terminal error with no end), after
/// the client model's answer was generated and charged.
#[dbtest::test]
async fn a_block_rule_withholds_what_its_judge_flags(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "block", "fail_closed").await;
    *w.up.answer.lock().unwrap() = "a rough answer".into();
    *w.up.judge.lock().unwrap() = Some(verdict(&[("moderation", true, 0.9)]));
    let (status, body, headers) = chat(&w, false).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let error: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(error["error"]["code"], "guardrail_output_blocked");
    assert_eq!(error["error"]["guardrail"]["stage"], "output");
    assert_eq!(error["error"]["guardrail"]["detector"], "llm_judge");
    assert_eq!(headers["x-should-retry"], "false");
    assert!(!body.contains("a rough answer"));
    let (status, body, _) = chat(&w, true).await;
    assert_eq!(status, StatusCode::OK, "a stream opens before the check");
    assert!(body.contains("guardrail_output_blocked"), "{body}");
    assert!(
        !body.contains("a rough answer") && !body.contains("[DONE]"),
        "{body}"
    );
    assert_eq!(w.up.chats.load(Ordering::SeqCst), 2, "generated");
    // Released when the judge finds nothing.
    *w.up.judge.lock().unwrap() = Some(verdict(&[("moderation", false, 0.1)]));
    let (status, body, _) = chat(&w, false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("a rough answer"));
}

/// A judge that fails under a block rule: `fail_closed` withholds the
/// output with the non-retryable output-stage error (an invalid verdict
/// `guardrail_detector_failed`, a timeout `guardrail_unavailable`);
/// `fail_open` releases it and records `detector_failed`. A monitor rule
/// only records.
#[dbtest::test]
async fn a_failing_judge_follows_the_block_rule_s_on_error(pool: PgPool) {
    let w = world(pool).await;
    let invalid = reported(
        r#"{"moderation":{"flagged":false,"score":0,"why":"x"}}"#,
        None,
    );
    judge_output_rule(&w, "block", "fail_closed").await;
    *w.up.judge.lock().unwrap() = Some(invalid.clone());
    let (status, body, headers) = chat(&w, false).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.contains("guardrail_detector_failed"), "{body}");
    assert_eq!(headers["x-should-retry"], "false");
    assert!(headers.get("retry-after").is_none());
    // Past the rule's timeout (5 s by default).
    *w.up.judge.lock().unwrap() = Some(verdict(&[("moderation", false, 0.0)]));
    w.up.delay_ms.store(6_000, Ordering::SeqCst);
    let (status, body, headers) = chat(&w, false).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.contains("guardrail_unavailable"), "{body}");
    assert_eq!(headers["x-should-retry"], "false", "generated and charged");
    w.up.delay_ms.store(0, Ordering::SeqCst);
    // fail_open: released, recorded.
    reset_rules(&w).await;
    judge_output_rule(&w, "block", "fail_open").await;
    *w.up.judge.lock().unwrap() = Some(invalid);
    let before = output_events(&w).await.len();
    let (status, body, _) = chat(&w, false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("a calm answer"));
    let events = recorded(&w, before + 1).await;
    assert_eq!(
        events.last().unwrap(),
        &("detector_failed".to_owned(), "llm_judge".to_owned(), false)
    );
}

/// Output past what a judge call sends (64 KiB, counted as it is sent) is
/// too large, and never sent: a fail-closed block rule withholds it
/// (`guardrail_output_too_large`); otherwise it is released. Each records
/// `skipped`, as a pattern rule does past the per-attempt cap.
#[dbtest::test]
async fn output_past_the_judge_s_cap_is_too_large(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "block", "fail_closed").await;
    *w.up.answer.lock().unwrap() = "a".repeat(crate::guardrails::judge::MAX_INPUT_BYTES + 1);
    let (status, body, _) = chat(&w, false).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("guardrail_output_too_large"), "{body}");
    assert_eq!(
        recorded(&w, 1).await,
        [("skipped".into(), "llm_judge".into(), true)],
        "the row the client was refused with"
    );
    // Past the per-attempt cap the output was not all read: too large too,
    // whatever the part read holds (here only blank text).
    let blank = " ".repeat(OUTPUT_CAP + 1);
    *w.up.answer.lock().unwrap() = format!("{blank}the rest");
    let (status, body, _) = chat(&w, false).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("guardrail_output_too_large"), "{body}");
    *w.up.answer.lock().unwrap() = "a".repeat(crate::guardrails::judge::MAX_INPUT_BYTES + 1);
    // fail_open releases it, and a monitor rule only records: each
    // `skipped`, nothing sent to the judge.
    for (mode, on_error) in [("block", "fail_open"), ("monitor", "fail_closed")] {
        reset_rules(&w).await;
        judge_output_rule(&w, mode, on_error).await;
        let before = output_events(&w).await.len();
        let (status, body, _) = chat(&w, false).await;
        assert_eq!(status, StatusCode::OK, "{mode} {on_error}: {body}");
        assert_eq!(
            recorded(&w, before + 1).await.last().unwrap(),
            &("skipped".to_owned(), "llm_judge".to_owned(), false)
        );
    }
    assert!(w.up.judged.lock().unwrap().is_empty(), "never sent");
}

/// Output rules naming one judge model share one call; System One on
/// output runs in the same stage, its own call.
#[dbtest::test]
async fn output_rules_share_a_call_and_system_one_runs_on_output_too(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "monitor", "fail_open").await;
    output_rule(
        &w,
        "llm_judge",
        "company/judge",
        "prompt_injection",
        "monitor",
        "fail_open",
    )
    .await;
    output_rule(
        &w,
        "systemone",
        "company/guard",
        "moderation",
        "monitor",
        "fail_open",
    )
    .await;
    *w.up.judge.lock().unwrap() = Some(verdict(&[
        ("moderation", true, 0.9),
        ("prompt_injection", false, 0.0),
    ]));
    *w.up.systemone.lock().unwrap() = Some(
        json!({"answers":{"moderation":{"type":"noul","noul":0.9}},"usage":{"input_tokens":3,"output_tokens":0}}),
    );
    let (status, _, _) = chat(&w, false).await;
    assert_eq!(status, StatusCode::OK);
    let events = recorded(&w, 2).await;
    let mut detectors: Vec<_> = events.iter().map(|e| e.1.clone()).collect();
    detectors.sort();
    assert_eq!(detectors, ["llm_judge", "systemone"]);
    assert_eq!(
        w.up.judged.lock().unwrap().len(),
        1,
        "one judge call for two rules"
    );
    assert_eq!(
        w.up.asked_systemone.lock().unwrap()[0]["state"],
        "a calm answer"
    );
}

/// The output decision on `text` under `policy`, made directly (as held
/// output's or a monitor check's), for a client request of `w`'s key.
pub(super) async fn decide(
    w: &World,
    policy: &Arc<crate::guardrails::enforce::Policy>,
    text: crate::guardrails::output::OutputText,
    audience: &super::output_hold::Audience,
    calls: super::guardrails::OutputCalls,
) -> crate::guardrails::enforce::Decision {
    let facts = super::output_check::Facts::for_test(
        w.engine.clone(),
        Arc::clone(policy),
        w.f.principal,
        Uuid::now_v7(),
    );
    let judged = super::guardrails::Judged::of(policy, &text);
    let mut place = crate::guardrails::limits::OUTPUT_CHECKS.try_enter(w.f.principal.workspace_id);
    let check = super::output_check::Check {
        deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(10),
        audience,
        calls,
    };
    w.engine
        .decide_output(&facts, Arc::new(text), judged.as_ref(), check, &mut place)
        .await
}

/// Once the client has left, no detector call starts: the rule records
/// `skipped`, nothing is sent or charged.
#[dbtest::test]
async fn no_judge_call_starts_once_the_client_has_left(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "block", "fail_closed").await;
    let policy =
        super::repository::InferenceRepository::guardrails(&w.f.store, w.f.principal.workspace_id)
            .await
            .unwrap();
    let mut text = crate::guardrails::output::OutputText::new(1 << 20);
    text.observe(&super::types::ChatEvent::Delta {
        text: Some("an answer no one reads".into()),
        tool_calls: Vec::new(),
    });
    let decision = decide(
        &w,
        &policy,
        text,
        &super::output_hold::Audience::gone(),
        super::guardrails::OutputCalls::Held,
    )
    .await;
    assert!(w.up.judged.lock().unwrap().is_empty(), "never asked");
    assert_eq!(decision.events.len(), 1);
    assert_eq!(
        decision.events[0].action,
        crate::guardrails::enforce::Action::Skipped
    );
    assert!(decision.refusal.is_none(), "no one to refuse");
}

/// Drop a stream after its first content has arrived (the upstream sends
/// the answer, then never ends).
pub(super) async fn drop_one(w: &World) {
    {
        w.up.hang.store(true, Ordering::SeqCst);
        let mut response = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(format!("{}/v1/chat/completions", w.base))
            .bearer_auth(&w.token)
            .json(&json!({"model":"company/smart","stream":true,"messages":[{"role":"user","content":"hello"}]}))
            .send()
            .await
            .unwrap();
        let first = tokio::time::timeout(std::time::Duration::from_secs(5), response.chunk())
            .await
            .unwrap()
            .unwrap();
        assert!(first.is_some());
        // Until the client model's answer has reached the gateway.
        for _ in 0..100 {
            if w.up.chats.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        drop(response);
    }
}

/// A held stream its client drops was never released: its model rules
/// make no detector call and record `skipped`.
#[dbtest::test]
async fn a_held_stream_never_released_is_not_judged(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "block", "fail_closed").await;
    drop_one(&w).await;
    assert_eq!(
        recorded(&w, 1).await,
        [("skipped".into(), "llm_judge".into(), false)]
    );
    assert!(w.up.judged.lock().unwrap().is_empty(), "never asked");
}

/// The request's own limits refusing its output detector call (here its
/// one request per minute, which the client request took) withhold the
/// output under a fail-closed block rule as unavailable, not with the 429:
/// the response was generated and charged, and a 429 invites a retry.
#[dbtest::test]
async fn the_request_s_own_denial_of_an_output_call_is_not_passed_on(pool: PgPool) {
    let w = world(pool).await;
    // Every call in one requests-per-minute window, whenever the test runs.
    w.f.store.freeze_admission_clock().await.unwrap();
    w.f.policy("workspace_local_policies", Some(1), None, None, None)
        .await;
    judge_output_rule(&w, "block", "fail_closed").await;
    let (status, body, headers) = chat(&w, false).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.contains("guardrail_unavailable"), "{body}");
    assert_eq!(headers["x-should-retry"], "false");
    assert!(headers.get("retry-after").is_none());
    assert_eq!(w.up.chats.load(Ordering::SeqCst), 1, "generated");
    assert!(
        w.up.judged.lock().unwrap().is_empty(),
        "refused before sending"
    );
    assert_eq!(
        recorded(&w, 1).await,
        [("detector_failed".into(), "llm_judge".into(), true)]
    );
}

/// A canary in the client model's answer reaches the judge (it is what it
/// reads) and no table, log or metric; nor does one in the judge's answer.
#[dbtest::test]
async fn a_canary_through_the_output_path_is_kept_nowhere(pool: PgPool) {
    let capture = crate::log_capture_test::Capture::start();
    let w = world(pool).await;
    judge_output_rule(&w, "block", "fail_closed").await;
    let canary = format!("CANARY-{}", &Uuid::now_v7().simple().to_string()[..12]);
    *w.up.answer.lock().unwrap() = format!("the answer {canary}");
    *w.up.judge.lock().unwrap() = Some(reported(
        r#"{"moderation":{"flagged":false,"score":0}}"#,
        Some(&format!("Rationale: {canary}")),
    ));
    let (status, body, _) = chat(&w, false).await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "invalid verdict: {body}"
    );
    assert!(!body.contains(&canary));
    assert!(
        judged(&w, 0)["judged_text"]
            .as_str()
            .unwrap()
            .contains(&canary)
    );
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename",
    )
    .fetch_all(&w.f.store.pool)
    .await
    .unwrap();
    for table in tables {
        let rows: String = sqlx::query_scalar(&format!(
            "SELECT coalesce(jsonb_agg(to_jsonb(t)),'[]'::jsonb)::text FROM public.\"{table}\" t"
        ))
        .fetch_one(&w.f.store.pool)
        .await
        .unwrap();
        assert!(!rows.contains(&canary), "found in table {table}");
    }
    let metrics = crate::metrics::METRICS.render(None).await;
    for (name, text) in [("metrics", metrics), ("log", capture.text())] {
        assert!(!text.contains(&canary), "found in the {name}");
    }
}
