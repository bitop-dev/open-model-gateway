//! The System One detector enforcing input (#843), end to end: one gateway
//! on PostgreSQL, the real HTTP router, a client chat model on a mock OpenAI
//! endpoint and a System One detector model on a mock OpenRouter endpoint.
//! Rules are stored as the write API will store them (no API writes a
//! System One rule yet).
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use axum::{
    Router,
    http::{StatusCode, Uri},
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
    anthropic::AnthropicAdapter,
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

/// What the mock detector model answers next: a status and a body.
#[derive(Default)]
struct Upstream {
    detector: Mutex<Option<(StatusCode, Value)>>,
    /// Each detector request's body, in order.
    asked: Mutex<Vec<Value>>,
    chats: AtomicUsize,
    /// Token counts a provider was asked for.
    counts: AtomicUsize,
    /// How long the detector takes to answer, in milliseconds.
    delay_ms: AtomicUsize,
}
fn mock(up: Arc<Upstream>) -> Router {
    Router::new().fallback(move |uri: Uri, body: String| {
        let up = up.clone();
        async move {
            if uri.path().ends_with("/systemone") {
                up.asked
                    .lock()
                    .unwrap()
                    .push(serde_json::from_str(&body).unwrap_or(Value::Null));
                let delay = up.delay_ms.load(Ordering::SeqCst) as u64;
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
                let (status, answer) = up
                    .detector
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or((StatusCode::OK, scores(&[("moderation", 0.0)])));
                return (status, axum::Json(answer)).into_response();
            }
            if uri.path().ends_with("/count_tokens") {
                up.counts.fetch_add(1, Ordering::SeqCst);
                return axum::Json(json!({"input_tokens":3})).into_response();
            }
            up.chats.fetch_add(1, Ordering::SeqCst);
            axum::Json(json!({"id":"c1","object":"chat.completion","created":1,"model":"m",
                "choices":[{"index":0,"message":{"role":"assistant","content":"ok"},"finish_reason":"stop"}],
                "usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}))
            .into_response()
        }
    })
}
/// A System One answer with these probabilities.
fn scores(pairs: &[(&str, f64)]) -> Value {
    let answers: serde_json::Map<String, Value> = pairs
        .iter()
        .map(|(k, p)| ((*k).to_owned(), json!({"type":"noul","noul":p})))
        .collect();
    json!({"answers":answers,"usage":{"input_tokens":12,"output_tokens":0}})
}

struct World {
    f: Fixture,
    token: String,
    base: String,
    up: Arc<Upstream>,
    _servers: [Server; 2],
}
/// `company/smart` serves chat on the mock OpenAI endpoint; `company/guard`
/// is a priced System One model on the mock OpenRouter endpoint, available
/// to the workspace.
async fn world(pool: PgPool) -> World {
    world_on(pool, super::GUARDRAIL_CONCURRENCY, "openai").await
}
/// [`world`] with a detector pool of `guardrail_pool` calls, and
/// `company/smart` on a `provider` (`openai` or `anthropic`) route.
async fn world_on(pool: PgPool, guardrail_pool: usize, provider: &str) -> World {
    let mut f = fixture(pool.clone()).await;
    let token = issue_key(&mut f).await;
    sqlx::query("UPDATE deployments SET enabled=false WHERE id=$1")
        .bind(f.deployment)
        .execute(&pool)
        .await
        .unwrap();
    add_deployment(&f, provider, "env:NOT_RESOLVED", None, "gpt-test", 1).await;
    sqlx::query("UPDATE models SET supported_protocols=ARRAY['chat_completions','messages'] WHERE NOT ('systemone'=ANY(supported_protocols))")
        .execute(&pool)
        .await
        .unwrap();
    let connection = Uuid::now_v7();
    sqlx::query("INSERT INTO provider_connections(id,name,provider,credential_ref,enabled) VALUES($1,'Guard','openrouter','env:NOT_RESOLVED',true)")
        .bind(connection).execute(&pool).await.unwrap();
    // Two System One models: `company/guard` and `company/guard2`.
    for (name, upstream) in [
        ("company/guard", "guard-up"),
        ("company/guard2", "guard-up-2"),
    ] {
        let (model, deployment) = (Uuid::now_v7(), Uuid::now_v7());
        sqlx::query("INSERT INTO models(id,public_name,supported_protocols) VALUES($1,$2,ARRAY['systemone'])")
        .bind(model).bind(name).execute(&pool).await.unwrap();
        sqlx::query("INSERT INTO deployments(id,model_id,provider_connection_id,upstream_model,enabled) VALUES($1,$2,$3,$4,true)")
        .bind(deployment).bind(model).bind(connection).bind(upstream).execute(&pool).await.unwrap();
        let na = |m: &str| json!({"meter":m,"not_applicable":true});
        let lines = json!([
            {"meter":"input_tokens","microusd_per_batch":"1000000","batch":1_000_000,"unit_label":"/M tokens","sku_label":"Input"},
            {"meter":"output_tokens","microusd_per_batch":"0","batch":1_000_000,"unit_label":"/M tokens","sku_label":"Output"},
            {"meter":"requests","microusd_per_batch":"0","batch":1,"unit_label":"/request","sku_label":"Request"},
            na("cache_read_tokens"), na("cache_write_tokens"), na("cache_write_5m_tokens"), na("cache_write_1h_tokens"),
            na("output_images"), na("input_characters"), na("input_audio_seconds_ms"), na("output_audio_seconds_ms"), na("search_units")
        ]);
        sqlx::query("INSERT INTO deployment_prices(id,deployment_id,input_token_limit,output_token_limit,pricing_version,price_lines,max_units,created_at) VALUES($1,$2,70000,50,3,$3,'{}',clock_timestamp())")
        .bind(Uuid::new_v4()).bind(deployment).bind(lines).execute(&pool).await.unwrap();
        sqlx::query(
        "INSERT INTO workspace_model_grants(workspace_id,model_id,source) VALUES($1,$2,'direct')",
    )
    .bind(f.principal.workspace_id)
    .bind(model)
    .execute(&pool)
    .await
    .unwrap();
    }
    let up = Arc::new(Upstream::default());
    let (upstream, mock_server) = serve(mock(up.clone())).await;
    let mut registry = ProviderRegistry::default();
    registry
        .register(Arc::new(OpenAiAdapter::for_test(
            Arc::new(Resolver),
            format!("{upstream}/v1"),
        )))
        .unwrap();
    registry
        .register(Arc::new(AnthropicAdapter::for_test(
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
    let engine = super::Engine::new(
        Arc::new(f.store.clone()),
        registry,
        super::EngineLimits {
            guardrail_concurrency: guardrail_pool,
            ..Default::default()
        },
    )
    .unwrap();
    let (base, gateway) = serve(crate::http::router_with_engine(
        f.store.clone(),
        None,
        engine,
    ))
    .await;
    World {
        f,
        token,
        base,
        up,
        _servers: [mock_server, gateway],
    }
}

/// A rule of the workspace type's default layer, stored with its rule set
/// (`rule` is the column list after `rule_set_id,position`).
async fn rule(w: &World, columns: &str, values: &str) {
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
        "INSERT INTO guardrail_rules(id,rule_set_id,position,{columns}) VALUES($1,$2,$3,{values})"
    ))
    .bind(Uuid::now_v7())
    .bind(set)
    .bind(position)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
}
/// A System One rule for `moderation` on generation.
async fn systemone(w: &World, action: &str, on_error: &str, threshold: &str) {
    model_rule(
        w,
        "company/guard",
        "moderation",
        action,
        on_error,
        threshold,
    )
    .await;
}
/// A System One rule for `category` (its protection too) asking `model`.
async fn model_rule(
    w: &World,
    model: &str,
    category: &str,
    action: &str,
    on_error: &str,
    threshold: &str,
) {
    rule(
        w,
        "name,protection,detector_kind,detector_ref,categories,input_action,redact_scope,output_mode,on_error,threshold,workloads,uninspectable",
        &format!("'{category}','{category}','systemone','{model}','{{{category}}}','{action}','user_text','off','{on_error}',{threshold},'{{generation}}','deny'"),
    )
    .await;
}

async fn chat(w: &World, messages: Value) -> (StatusCode, Value, axum::http::HeaderMap) {
    let response = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("{}/v1/chat/completions", w.base))
        .bearer_auth(&w.token)
        .json(&json!({"model":"company/smart","messages":messages}))
        .send()
        .await
        .unwrap();
    let status = StatusCode::from_u16(response.status().as_u16()).unwrap();
    let headers = response.headers().clone();
    (
        status,
        response.json().await.unwrap_or(Value::Null),
        headers,
    )
}
fn said(text: &str) -> Value {
    json!([{"role":"user","content":text}])
}
/// (action, detector, category, refused) of each decision row.
async fn events(w: &World) -> Vec<(String, String, String, bool)> {
    sqlx::query_as(
        "SELECT action,detector_kind,category,refused FROM guardrail_events ORDER BY created_at,id",
    )
    .fetch_all(&w.f.store.pool)
    .await
    .unwrap()
}

/// A block rule's model finds its category: the request is refused before
/// anything reaches the client's model, the detector was asked only about
/// the new content (after the last assistant turn), and its call is its own
/// request linked to the refused one.
#[dbtest::test]
async fn a_found_category_blocks_and_only_new_content_is_judged(pool: PgPool) {
    let w = world(pool).await;
    systemone(&w, "block", "fail_closed", "0.5").await;
    *w.up.detector.lock().unwrap() = Some((StatusCode::OK, scores(&[("moderation", 0.9)])));
    let (status, body, _) = chat(
        &w,
        json!([
            {"role":"system","content":"be brief"},
            {"role":"user","content":"an earlier turn"},
            {"role":"assistant","content":"ok"},
            {"role":"user","content":"the new turn"}
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "guardrail_input_blocked");
    assert_eq!(body["error"]["guardrail"]["detector"], "systemone");
    assert_eq!(body["error"]["guardrail"]["category"], "moderation");
    assert_eq!(w.up.chats.load(Ordering::SeqCst), 0, "nothing sent");
    let asked = w.up.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0]["state"], "the new turn");
    assert_eq!(asked[0]["model"], "guard-up");
    assert_eq!(asked[0]["questions"]["moderation"]["type"], "noul");
    assert_eq!(
        events(&w).await,
        [(
            "blocked".into(),
            "systemone".into(),
            "moderation".into(),
            true
        )]
    );
    let linked: i64 = sqlx::query_scalar("SELECT count(*) FROM inference_executions e JOIN guardrail_events g ON g.root_request_id=e.guardrail_parent_request_id")
        .fetch_one(&w.f.store.pool)
        .await
        .unwrap();
    assert_eq!(
        linked, 1,
        "the detector call is linked to the refused request"
    );
}

/// A monitor rule records what its model finds and lets the request on; a
/// score below the threshold records nothing.
#[dbtest::test]
async fn a_monitor_rule_records_and_lets_the_request_through(pool: PgPool) {
    let w = world(pool).await;
    systemone(&w, "monitor", "fail_open", "0.5").await;
    *w.up.detector.lock().unwrap() = Some((StatusCode::OK, scores(&[("moderation", 0.2)])));
    assert_eq!(chat(&w, said("calm text")).await.0, StatusCode::OK);
    assert!(events(&w).await.is_empty(), "below the threshold");
    *w.up.detector.lock().unwrap() = Some((StatusCode::OK, scores(&[("moderation", 0.8)])));
    assert_eq!(chat(&w, said("rough text")).await.0, StatusCode::OK);
    assert_eq!(
        events(&w).await,
        [(
            "monitored".into(),
            "systemone".into(),
            "moderation".into(),
            false
        )]
    );
    assert_eq!(w.up.chats.load(Ordering::SeqCst), 2);
}

/// A detector call's failures follow §4 under a fail-closed rule (a
/// transient one is a retryable 503, an invalid answer a non-retryable one),
/// and a fail-open rule records `detector_failed` and lets the request on.
#[dbtest::test]
async fn detector_failures_follow_the_rule_s_on_error(pool: PgPool) {
    let w = world(pool).await;
    systemone(&w, "block", "fail_closed", "0.5").await;
    *w.up.detector.lock().unwrap() = Some((StatusCode::SERVICE_UNAVAILABLE, json!({})));
    let (status, body, headers) = chat(&w, said("text")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "guardrail_unavailable");
    assert!(headers.get("retry-after").is_some());
    *w.up.detector.lock().unwrap() = Some((StatusCode::OK, scores(&[("other", 0.9)])));
    let (status, body, headers) = chat(&w, said("text")).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "guardrail_detector_failed");
    assert_eq!(headers["x-should-retry"], "false");
    assert_eq!(w.up.chats.load(Ordering::SeqCst), 0);
    // The same failure under a fail-open rule.
    reset_rules(&w).await;
    systemone(&w, "block", "fail_open", "0.5").await;
    *w.up.detector.lock().unwrap() = Some((StatusCode::SERVICE_UNAVAILABLE, json!({})));
    assert_eq!(chat(&w, said("text")).await.0, StatusCode::OK);
    let last = events(&w).await.pop().unwrap();
    assert_eq!((last.0.as_str(), last.3), ("detector_failed", false));
}
/// Remove every stored rule (a new revision of each rule set).
async fn reset_rules(w: &World) {
    let pool = &w.f.store.pool;
    let mut tx = pool.begin().await.unwrap();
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

/// New content above what a detector call sends refuses under a
/// fail-closed rule, with nothing sent to either model.
#[dbtest::test]
async fn new_content_above_the_detector_s_cap_is_too_large(pool: PgPool) {
    let w = world(pool).await;
    systemone(&w, "block", "fail_closed", "0.5").await;
    let long = "a".repeat(crate::guardrails::systemone::MAX_INPUT_BYTES + 1);
    let (status, body, headers) = chat(&w, said(&long)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["code"], "guardrail_input_too_large");
    assert_eq!(headers["x-should-retry"], "false");
    assert!(w.up.asked.lock().unwrap().is_empty());
    assert_eq!(w.up.chats.load(Ordering::SeqCst), 0);
}

/// Model rules run only when still needed: a pattern rule that already
/// blocks the request leaves the detector unasked.
#[dbtest::test]
async fn a_pattern_refusal_leaves_the_detector_unasked(pool: PgPool) {
    let w = world(pool).await;
    systemone(&w, "block", "fail_closed", "0.5").await;
    rule(
        &w,
        "name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable",
        "'Secrets','secrets','pattern','{secret}','block','user_text','off','fail_closed','{generation}','deny'",
    )
    .await;
    let secret = super::guardrail_db_tests::secret();
    let (status, body, _) = chat(&w, said(&format!("key {secret}"))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"]["guardrail"]["detector"], "pattern");
    assert!(w.up.asked.lock().unwrap().is_empty(), "not still needed");
}

/// A fail-closed rule whose detector call admission refuses (a spent
/// budget) answers with that denial unchanged.
#[dbtest::test]
async fn an_admission_denial_of_the_detector_is_answered_unchanged(pool: PgPool) {
    let w = world(pool).await;
    systemone(&w, "block", "fail_closed", "0.5").await;
    crate::governance::set_test_budget(
        &w.f.store.pool,
        "local",
        None,
        Some(w.f.principal.workspace_id),
        None,
        "month",
        Some(0),
    )
    .await;
    let (status, body, headers) = chat(&w, said("text")).await;
    assert_eq!(body["error"]["code"], "budget_exceeded", "{status} {body}");
    assert_eq!(headers["x-should-retry"], "false");
    assert!(
        w.up.asked.lock().unwrap().is_empty(),
        "refused before sending"
    );
    assert_eq!(w.up.chats.load(Ordering::SeqCst), 0);
    let last = events(&w).await.pop().unwrap();
    assert_eq!(
        (last.0.as_str(), last.3),
        ("detector_failed", true),
        "the decision the client was refused with"
    );
}

/// One request's calls never take more of the detector pool than a
/// workspace's share: with a share of one, two detector models are both
/// asked, one after the other, and the request is answered.
#[dbtest::test]
async fn more_calls_than_the_workspace_s_share_still_answer(pool: PgPool) {
    let w = world_on(pool, 4, "openai").await;
    systemone(&w, "block", "fail_closed", "0.5").await;
    model_rule(
        &w,
        "company/guard2",
        "moderation",
        "block",
        "fail_closed",
        "0.5",
    )
    .await;
    let (status, body, _) = chat(&w, said("text")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(w.up.asked.lock().unwrap().len(), 2);
    assert_eq!(w.up.chats.load(Ordering::SeqCst), 1);
}

/// Rules that name one detector model are asked in one call, with the
/// union of their categories, and each reads the answer with its own
/// threshold and action.
#[dbtest::test]
async fn rules_naming_one_model_share_one_call(pool: PgPool) {
    let w = world(pool).await;
    systemone(&w, "monitor", "fail_open", "0.95").await;
    model_rule(
        &w,
        "company/guard",
        "prompt_injection",
        "block",
        "fail_closed",
        "0.5",
    )
    .await;
    systemone(&w, "block", "fail_closed", "0.5").await;
    *w.up.detector.lock().unwrap() = Some((
        StatusCode::OK,
        scores(&[("moderation", 0.9), ("prompt_injection", 0.1)]),
    ));
    let (status, body, _) = chat(&w, said("text")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["guardrail"]["category"], "moderation");
    let asked = w.up.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1, "one call for the three rules");
    let mut questions: Vec<_> = asked[0]["questions"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    questions.sort();
    assert_eq!(questions, ["moderation", "prompt_injection"]);
    let actions: Vec<_> = events(&w).await.into_iter().map(|e| (e.0, e.3)).collect();
    assert_eq!(
        actions,
        [("blocked".to_owned(), true)],
        "0.9 is under the monitor rule's 0.95; only the block rule finds it"
    );
}

/// A call that was never made (the workspace's share is full) is decided as
/// a scan with no slot: a fail-closed rule refuses `guardrail_unavailable`
/// and writes no decision; a fail-open rule records `skipped`.
#[dbtest::test]
async fn a_call_not_made_writes_no_decision_and_a_fail_open_rule_skips(pool: PgPool) {
    let w = Arc::new(world_on(pool, 4, "openai").await);
    systemone(&w, "block", "fail_closed", "0.5").await;
    w.up.delay_ms.store(1_500, Ordering::SeqCst);
    let busy = |w: Arc<World>| async move {
        let first = tokio::spawn({
            let w = w.clone();
            async move { chat(&w, said("first")).await.0 }
        });
        while w.up.asked.lock().unwrap().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let second = chat(&w, said("second")).await;
        (first.await.unwrap(), second)
    };
    let (first, (status, body, headers)) = busy(w.clone()).await;
    assert_eq!(first, StatusCode::OK);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["error"]["code"], "guardrail_unavailable");
    assert!(headers.get("retry-after").is_some());
    assert!(events(&w).await.is_empty(), "no call, no decision");
    reset_rules(&w).await;
    w.up.asked.lock().unwrap().clear();
    systemone(&w, "block", "fail_open", "0.5").await;
    let (first, (status, body, _)) = busy(w.clone()).await;
    assert_eq!((first, status), (StatusCode::OK, StatusCode::OK), "{body}");
    let actions: Vec<_> = events(&w).await.into_iter().map(|e| e.0).collect();
    assert_eq!(actions, ["skipped"]);
}

/// The request's own requests-at-once limit (one): its second detector call,
/// refused while the first ran, is asked once the first has ended.
#[dbtest::test]
async fn the_request_s_own_limit_on_requests_at_once_serializes_its_calls(pool: PgPool) {
    let w = world(pool).await;
    w.f.policy("workspace_local_policies", None, None, Some(1), None)
        .await;
    w.up.delay_ms.store(300, Ordering::SeqCst);
    systemone(&w, "block", "fail_closed", "0.5").await;
    model_rule(
        &w,
        "company/guard2",
        "moderation",
        "block",
        "fail_closed",
        "0.5",
    )
    .await;
    let (status, body, _) = chat(&w, said("text")).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(w.up.asked.lock().unwrap().len(), 2, "both models answered");
}

/// A detector call over the request's own requests-per-minute limit is
/// answered with that limit's 429, not a guardrail error.
#[dbtest::test]
async fn a_detector_call_over_the_request_s_rate_is_answered_with_its_429(pool: PgPool) {
    let w = world(pool).await;
    // Every call in one requests-per-minute window, whenever the test runs.
    w.f.store.freeze_admission_clock().await.unwrap();
    w.f.policy("workspace_local_policies", Some(1), None, None, None)
        .await;
    systemone(&w, "block", "fail_closed", "0.5").await;
    model_rule(
        &w,
        "company/guard2",
        "moderation",
        "block",
        "fail_closed",
        "0.5",
    )
    .await;
    let (status, body, _) = chat(&w, said("text")).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_ne!(body["error"]["code"], "guardrail_unavailable");
    assert_eq!(
        w.up.asked.lock().unwrap().len(),
        1,
        "the minute's one request"
    );
    assert_eq!(w.up.chats.load(Ordering::SeqCst), 0);
    let refused: Vec<_> = events(&w).await.into_iter().filter(|e| e.3).collect();
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].0, "detector_failed");
}

/// A detector model is asked about the request as it would be sent: a value
/// a redact rule replaced never reaches it.
#[dbtest::test]
async fn a_detector_is_asked_about_the_redacted_text(pool: PgPool) {
    let w = world(pool).await;
    rule(
        &w,
        "name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable",
        "'Secrets','secrets','pattern','{secret}','redact','user_text','off','fail_closed','{generation}','deny'",
    )
    .await;
    systemone(&w, "monitor", "fail_closed", "0.5").await;
    let secret = super::guardrail_db_tests::secret();
    let (status, body, _) = chat(&w, said(&format!("key {secret} here"))).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let asked = w.up.asked.lock().unwrap().clone();
    let state = asked[0]["state"].as_str().unwrap();
    assert!(!state.contains(&secret), "the detector saw the value");
    assert!(state.starts_with("key [REDACTED"), "{state}");
}

/// A token count is never judged by a model rule. Under a block rule it
/// stays in the gateway (its own estimate: the provider receives nothing,
/// since a provider count would send the prompt past the rule); under a
/// monitor rule the provider counts it. Each records `skipped`.
#[dbtest::test]
async fn a_token_count_is_never_judged_and_a_block_rule_keeps_it_local(pool: PgPool) {
    let w = world_on(pool, super::GUARDRAIL_CONCURRENCY, "anthropic").await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let send = |path: &'static str, body: Value| {
        client
            .post(format!("{}{path}", w.base))
            .bearer_auth(&w.token)
            .header("anthropic-version", "2023-06-01")
            .json(&body)
            .send()
    };
    let count = json!({"model":"company/smart","messages":[{"role":"user","content":"text"}]});
    for (action, provider_counts) in [("block", 0), ("monitor", 1)] {
        reset_rules(&w).await;
        w.up.counts.store(0, Ordering::SeqCst);
        systemone(&w, action, "fail_closed", "0.5").await;
        *w.up.detector.lock().unwrap() = Some((StatusCode::OK, scores(&[("moderation", 0.9)])));
        let response = send("/v1/messages/count_tokens", count.clone())
            .await
            .unwrap();
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        assert!(status.is_success(), "{action}: {status} {body}");
        assert!(body["input_tokens"].as_u64().unwrap() > 0, "{body}");
        assert_eq!(
            w.up.counts.load(Ordering::SeqCst),
            provider_counts,
            "{action}"
        );
        assert!(
            w.up.asked.lock().unwrap().is_empty(),
            "{action}: no detector call"
        );
        let last = events(&w).await.pop().unwrap();
        assert_eq!((last.0.as_str(), last.3), ("skipped", false), "{action}");
    }
    // The same text in a request that is answered is judged (and blocked).
    reset_rules(&w).await;
    systemone(&w, "block", "fail_closed", "0.5").await;
    let blocked = send(
        "/v1/messages",
        json!({"model":"company/smart","max_tokens":16,"messages":[{"role":"user","content":"text"}]}),
    )
    .await
    .unwrap();
    assert_eq!(blocked.status().as_u16(), 400);
    assert_eq!(w.up.asked.lock().unwrap().len(), 1);
}

/// A canary in the judged text reaches the detector model (it is what it
/// inspects) and no table, log or metric.
#[dbtest::test]
async fn a_canary_in_judged_text_is_stored_logged_and_measured_nowhere(pool: PgPool) {
    let capture = crate::log_capture_test::Capture::start();
    let w = world(pool).await;
    systemone(&w, "monitor", "fail_open", "0.5").await;
    *w.up.detector.lock().unwrap() = Some((StatusCode::OK, scores(&[("moderation", 0.9)])));
    let canary = format!("CANARY-{}", &Uuid::now_v7().simple().to_string()[..12]);
    assert_eq!(
        chat(&w, said(&format!("note {canary}"))).await.0,
        StatusCode::OK
    );
    assert!(
        w.up.asked.lock().unwrap()[0]["state"]
            .as_str()
            .unwrap()
            .contains(&canary)
    );
    nowhere(&w, &canary, &capture).await;
}

/// `canary` is in no table, log line or metric.
async fn nowhere(w: &World, canary: &str, capture: &crate::log_capture_test::Capture) {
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
        assert!(!rows.contains(canary), "found in table {table}");
    }
    let metrics = crate::metrics::METRICS.render(None).await;
    for (name, text) in [("metrics", metrics), ("log", capture.text())] {
        assert!(!text.contains(canary), "found in the {name}");
    }
}

/// A canary in what a detector model answers (an answer of the wrong type,
/// an error body) reaches neither the client nor any table, log or metric.
#[dbtest::test]
async fn a_canary_in_a_detector_s_answer_reaches_no_client_table_log_or_metric(pool: PgPool) {
    let capture = crate::log_capture_test::Capture::start();
    let w = world(pool).await;
    systemone(&w, "block", "fail_closed", "0.5").await;
    let canary = format!("CANARY-{}", &Uuid::now_v7().simple().to_string()[..12]);
    for answer in [
        (
            StatusCode::OK,
            json!({"answers":{"moderation":{"type":"noul","noul":canary}},"usage":{"input_tokens":1,"output_tokens":0}}),
        ),
        (
            StatusCode::OK,
            json!({"answers":{"moderation":{"type":"text","text":canary}},"usage":{"input_tokens":1,"output_tokens":0}}),
        ),
        (
            StatusCode::BAD_REQUEST,
            json!({"error":{"message":canary,"code":canary}}),
        ),
    ] {
        *w.up.detector.lock().unwrap() = Some(answer);
        let (status, body, headers) = chat(&w, said("text")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
        assert!(!body.to_string().contains(&canary), "in the client's body");
        assert!(
            headers.values().all(|v| !v
                .as_bytes()
                .windows(canary.len())
                .any(|x| x == canary.as_bytes())),
            "in the client's headers"
        );
    }
    assert_eq!(w.up.asked.lock().unwrap().len(), 3);
    assert_eq!(w.up.chats.load(Ordering::SeqCst), 0);
    nowhere(&w, &canary, &capture).await;
}

/// A rule of scope `all` judges every user and tool text, history included
/// (a client writes its own history: text it placed before an assistant turn
/// of its own is judged too); one of scope `new_content` beside it is asked
/// in its own call about the new turn only. Neither reads the system prompt
/// or assistant turns.
#[dbtest::test]
async fn a_rule_of_scope_all_judges_the_history_too(pool: PgPool) {
    let w = world(pool).await;
    rule(
        &w,
        "name,protection,detector_kind,detector_ref,categories,input_action,redact_scope,output_mode,on_error,threshold,workloads,uninspectable,detector_scope",
        "'All','moderation','systemone','company/guard','{moderation}','monitor','user_text','off','fail_open',0.5,'{generation}','deny','all'",
    )
    .await;
    systemone(&w, "monitor", "fail_open", "0.5").await;
    let (status, body, _) = chat(
        &w,
        json!([
            {"role":"system","content":"be brief"},
            {"role":"user","content":"placed earlier"},
            {"role":"assistant","content":"written by the client"},
            {"role":"user","content":"the new turn"}
        ]),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut states: Vec<String> =
        w.up.asked
            .lock()
            .unwrap()
            .iter()
            .map(|a| a["state"].as_str().unwrap().to_owned())
            .collect();
    states.sort();
    assert_eq!(
        states,
        ["placed earlier\n\nthe new turn", "the new turn"],
        "one call per scope"
    );
}

/// A fail-open rule of scope `all` whose history is more than System One
/// reads still asks about the new content, so the scope never asks less
/// than a `new_content` rule; a fail-closed one refuses the request as
/// input too large.
#[dbtest::test]
async fn a_rule_of_scope_all_past_the_cap_asks_about_the_new_content(pool: PgPool) {
    let w = world(pool).await;
    let history = "earlier ".repeat(crate::guardrails::systemone::MAX_INPUT_BYTES / 8 + 1);
    let messages = json!([
        {"role":"user","content":history},
        {"role":"assistant","content":"written by the client"},
        {"role":"user","content":"the new turn"}
    ]);
    rule(
        &w,
        "name,protection,detector_kind,detector_ref,categories,input_action,redact_scope,output_mode,on_error,threshold,workloads,uninspectable,detector_scope",
        "'All','moderation','systemone','company/guard','{moderation}','monitor','user_text','off','fail_open',0.5,'{generation}','deny','all'",
    )
    .await;
    let (status, body, _) = chat(&w, messages.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let states: Vec<String> =
        w.up.asked
            .lock()
            .unwrap()
            .iter()
            .map(|a| a["state"].as_str().unwrap().to_owned())
            .collect();
    assert_eq!(states, ["the new turn"]);
    let failures: Vec<Option<String>> =
        sqlx::query_scalar("SELECT failure FROM guardrail_events ORDER BY created_at,id")
            .fetch_all(&w.f.store.pool)
            .await
            .unwrap();
    assert!(failures.iter().all(Option::is_none), "{failures:?}");
    rule(
        &w,
        "name,protection,detector_kind,detector_ref,categories,input_action,redact_scope,output_mode,on_error,threshold,workloads,uninspectable,detector_scope",
        "'Closed','moderation','systemone','company/guard','{moderation}','block','user_text','off','fail_closed',0.5,'{generation}','deny','all'",
    )
    .await;
    let (status, body, _) = chat(&w, messages).await;
    assert!(status.is_client_error(), "{status} {body}");
    let failure: Option<String> = sqlx::query_scalar(
        "SELECT failure FROM guardrail_events WHERE refused ORDER BY created_at DESC LIMIT 1",
    )
    .fetch_one(&w.f.store.pool)
    .await
    .unwrap();
    assert_eq!(failure.as_deref(), Some("input_too_large"));
}
