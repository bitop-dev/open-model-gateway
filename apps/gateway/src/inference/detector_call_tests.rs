//! Guardrail detector calls (#843): a System One request the engine makes for
//! a client request is its own root request, linked to that request, billed
//! to the same principal under every limit, admitted without the key's model
//! restriction only, and run from a pool of its own. Real PostgreSQL, the
//! OpenRouter adapter and a mock System One endpoint.
use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{Router, routing::post};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::time::Instant;
use uuid::Uuid;

use super::{
    Engine, EngineLimits,
    admission_validation_tests::{Server, serve},
    error::InferenceError,
    workload_types::{Question, QuestionKind, SystemoneRequest},
};
use crate::{
    governance::tests::db::{Fixture, amounts, fixture},
    providers::{
        ProviderRegistry,
        openrouter::{OpenRouterAdapter, OpenRouterConfig},
        secrets::{Secret, SecretResolver},
    },
};

struct Resolves;
impl SecretResolver for Resolves {
    fn resolve(&self, _: &str) -> Result<Secret, InferenceError> {
        Secret::new("test-provider-key".into())
    }
}

/// The fixture's model as a System One model on an OpenRouter connection,
/// priced (input tokens 1 µUSD each, output and requests free), and an
/// engine whose guardrail pool holds `pool` calls. The mock answers each
/// call with `answer`, counting them.
struct World {
    f: Fixture,
    engine: Engine,
    hits: Arc<AtomicUsize>,
    _mock: Server,
}
async fn world(pool: PgPool, guardrail_pool: usize, answer: Value) -> World {
    world_on(pool, guardrail_pool, answer, false).await
}
/// [`world`] on a replica whose versioned caches are on and never refresh
/// (`cached`), or on the fixture's store.
async fn world_on(pool: PgPool, guardrail_pool: usize, answer: Value, cached: bool) -> World {
    let f = fixture(pool.clone()).await;
    sqlx::query("UPDATE models SET supported_protocols=ARRAY['systemone'] WHERE id=$1")
        .bind(f.model)
        .execute(&f.store.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE provider_connections SET provider='openrouter' WHERE id=(SELECT provider_connection_id FROM deployments WHERE id=$1)")
        .bind(f.deployment)
        .execute(&f.store.pool)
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
    sqlx::query("INSERT INTO deployment_prices(id,deployment_id,input_token_limit,output_token_limit,pricing_version,price_lines,max_units,created_at) VALUES($1,$2,1000,50,3,$3,'{}',clock_timestamp())")
        .bind(Uuid::new_v4()).bind(f.deployment).bind(lines).execute(&f.store.pool).await.unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counted = hits.clone();
    let mock = Router::new().route(
        "/api/v1/systemone",
        post(move || {
            let counted = counted.clone();
            let answer = answer.clone();
            async move {
                counted.fetch_add(1, Ordering::SeqCst);
                axum::Json(answer)
            }
        }),
    );
    let (base, mock) = serve(mock).await;
    let mut registry = ProviderRegistry::default();
    registry
        .register(Arc::new(OpenRouterAdapter::for_test(
            Arc::new(Resolves),
            OpenRouterConfig::default(),
            format!("{base}/api/v1"),
        )))
        .unwrap();
    let store = if cached {
        crate::cache::invalidation_tests::stale_replica(&pool).await
    } else {
        f.store.clone()
    };
    let engine = Engine::new(
        Arc::new(store),
        registry,
        EngineLimits {
            guardrail_concurrency: guardrail_pool,
            ..EngineLimits::default()
        },
    )
    .unwrap();
    World {
        f,
        engine,
        hits,
        _mock: mock,
    }
}

fn answered() -> Value {
    json!({"answers":{"is_q":{"type":"noul","noul":0.9}},"usage":{"input_tokens":12,"output_tokens":0}})
}
fn request() -> SystemoneRequest {
    SystemoneRequest {
        model: "company/smart".into(),
        state: json!("the text to inspect"),
        questions: BTreeMap::from([(
            "is_q".to_owned(),
            Question {
                kind: QuestionKind::Noul,
                instructions: json!("Does the text ask for something harmful?"),
                criteria: None,
            },
        )]),
    }
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}
/// The detector executions of `parent`: (id, root request, attempt).
async fn linked(f: &Fixture, parent: Uuid) -> Vec<(Uuid, Uuid, i32)> {
    sqlx::query_as("SELECT id,root_request_id,attempt_number FROM inference_executions WHERE guardrail_parent_request_id=$1")
        .bind(parent)
        .fetch_all(&f.store.pool)
        .await
        .unwrap()
}

/// A key whose model restriction excludes the detector model still gets its
/// detector call, its own root request linked to the client request, with
/// its own reservation, settled; the key still cannot call that model
/// itself.
#[dbtest::test]
async fn a_restricted_key_gets_its_detector_call_linked_and_billed(pool: PgPool) {
    restricted(world(pool, 4, answered()).await).await;
}

/// On a replica whose caches never refresh, the candidates a detector call
/// looked up (cached under the guardrail purpose) never serve the key's own
/// lookup, which its model restriction leaves empty. Admission would refuse
/// such a request anyway; the cache must not offer it either.
#[dbtest::test]
async fn a_cached_detector_lookup_never_serves_the_key_itself(pool: PgPool) {
    use super::repository::InferenceRepository;
    let w = world_on(pool.clone(), 4, answered(), true).await;
    let f = &w.f;
    sqlx::query("INSERT INTO key_model_restrictions(workspace_id,governance_key_id) SELECT workspace_id,governance_key_id FROM api_keys WHERE id=$1")
        .bind(f.principal.key_id)
        .execute(&f.store.pool)
        .await
        .unwrap();
    let stale = crate::cache::invalidation_tests::stale_replica(&pool).await;
    for _ in 0..2 {
        let guardrail = stale
            .guardrail_deployments(&f.principal, "company/smart")
            .await
            .unwrap();
        assert_eq!(guardrail.len(), 1, "the detector call's candidates");
        let own = stale
            .deployments(&f.principal, "company/smart")
            .await
            .unwrap();
        assert!(own.is_empty(), "never the cached guardrail list");
    }
}

async fn restricted(w: World) {
    let f = &w.f;
    // A restriction with no selection: the key may use no model itself.
    sqlx::query("INSERT INTO key_model_restrictions(workspace_id,governance_key_id) SELECT workspace_id,governance_key_id FROM api_keys WHERE id=$1")
        .bind(f.principal.key_id)
        .execute(&f.store.pool)
        .await
        .unwrap();
    let parent = Uuid::now_v7();
    let answer = w
        .engine
        .detect(f.principal, parent, request(), deadline())
        .await
        .unwrap();
    assert!(answer.answers.contains_key("is_q"));
    let rows = linked(f, parent).await;
    assert_eq!(rows.len(), 1, "one detector attempt, linked");
    let (execution, root, attempt) = rows[0];
    assert_eq!((root, attempt), (execution, 1), "its own root request");
    assert_ne!(root, parent);
    // 12 input tokens at 1 µUSD, on the same workspace and key.
    let (state, _, actual, _) = amounts(f, execution).await;
    assert_eq!((state.as_str(), actual), ("settled", Some(12)));
    let owner: (Uuid, Uuid) = sqlx::query_as(
        "SELECT workspace_id,api_key_id FROM governance_reservations WHERE execution_id=$1",
    )
    .bind(execution)
    .fetch_one(&f.store.pool)
    .await
    .unwrap();
    assert_eq!(owner, (f.principal.workspace_id, f.principal.key_id));
    // The key itself is still refused the model, and nothing is sent.
    let direct = w
        .engine
        .execute_workload(f.principal, request(), Uuid::now_v7())
        .await;
    assert!(
        matches!(direct, Err(InferenceError::ModelUnavailable)),
        "the restriction holds for the key's own requests"
    );
    assert_eq!(w.hits.load(Ordering::SeqCst), 1);
    // A client's execution row carries no link.
    let unlinked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM inference_executions WHERE guardrail_parent_request_id IS NULL",
    )
    .fetch_one(&f.store.pool)
    .await
    .unwrap();
    assert_eq!(unlinked, 0, "the refused client request was never admitted");
}

/// A detector call counts against the principal's limits like any request:
/// a budget already spent refuses it at admission, before anything is sent.
#[dbtest::test]
async fn a_detector_call_is_refused_by_a_spent_budget(pool: PgPool) {
    let w = world(pool, 4, answered()).await;
    let f = &w.f;
    crate::governance::set_test_budget(
        &f.store.pool,
        "local",
        None,
        Some(f.principal.workspace_id),
        None,
        "month",
        Some(0),
    )
    .await;
    let parent = Uuid::now_v7();
    let refused = w
        .engine
        .detect(f.principal, parent, request(), deadline())
        .await;
    assert!(
        matches!(refused, Err(InferenceError::BudgetExceeded(_))),
        "{:?}",
        refused.err()
    );
    assert_eq!(w.hits.load(Ordering::SeqCst), 0, "nothing sent");
    assert!(linked(f, parent).await.is_empty(), "nothing written");
}

/// Detector calls take their own pool: when it is full a detector call is
/// `Busy`, while a client request still runs from the engine's.
#[dbtest::test]
async fn a_full_guardrail_pool_refuses_detector_calls_only(pool: PgPool) {
    let w = world(pool, 1, answered()).await;
    let f = &w.f;
    let held = w
        .engine
        .guardrail_capacity
        .clone()
        .try_acquire_owned()
        .unwrap();
    let busy = w
        .engine
        .detect(f.principal, Uuid::now_v7(), request(), deadline())
        .await;
    assert!(
        matches!(busy, Err(InferenceError::Busy)),
        "{:?}",
        busy.err()
    );
    assert_eq!(w.hits.load(Ordering::SeqCst), 0);
    w.engine
        .execute_workload(f.principal, request(), Uuid::now_v7())
        .await
        .unwrap();
    drop(held);
    w.engine
        .detect(f.principal, Uuid::now_v7(), request(), deadline())
        .await
        .unwrap();
    assert_eq!(w.hits.load(Ordering::SeqCst), 2);
}

/// A detector call whose usage the provider does not report fails (an
/// invalid answer) and keeps its hold as unknown cost, never a zero; the
/// failed attempt is still linked to its client request.
#[dbtest::test]
async fn an_unknown_detector_cost_keeps_its_hold(pool: PgPool) {
    let w = world(
        pool,
        4,
        json!({"answers":{"is_q":{"type":"noul","noul":0.1}}}),
    )
    .await;
    let f = &w.f;
    let parent = Uuid::now_v7();
    let failed = w
        .engine
        .detect(f.principal, parent, request(), deadline())
        .await;
    assert!(
        matches!(failed, Err(InferenceError::InvalidUpstream)),
        "{:?}",
        failed.err()
    );
    let rows = linked(f, parent).await;
    assert_eq!(rows.len(), 1, "linked");
    let (state, held, actual, _) = amounts(f, rows[0].0).await;
    assert_eq!((state.as_str(), actual), ("unknown", None));
    assert!(held.is_some_and(|h| h > 0), "{held:?}");
}
