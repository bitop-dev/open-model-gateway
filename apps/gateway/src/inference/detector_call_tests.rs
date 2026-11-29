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
    world_on(pool, guardrail_pool, answer, false, Duration::ZERO).await
}
/// [`world`] on a replica whose versioned caches are on and never refresh
/// (`cached`), or on the fixture's store.
/// The mock answers after `delay`.
async fn world_on(
    pool: PgPool,
    guardrail_pool: usize,
    answer: Value,
    cached: bool,
    delay: Duration,
) -> World {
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
                tokio::time::sleep(delay).await;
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
    let w = world_on(pool.clone(), 4, answered(), true, Duration::ZERO).await;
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
        let key = (
            f.principal.workspace_id,
            f.principal.key_id,
            "company/smart".to_owned(),
            super::repository::Purpose::Guardrail,
        );
        assert!(
            matches!(
                stale.caches.candidates.get(&stale.caches.versions, &key),
                crate::cache::Lookup::Hit(_)
            ),
            "served from the cache under the guardrail purpose"
        );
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
/// `Busy` while a client request still runs from the engine's; and when the
/// engine's pool is full (the client request being inspected holds the last
/// permit), a detector call still runs.
#[dbtest::test]
async fn detector_calls_and_client_requests_take_separate_pools(pool: PgPool) {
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
    let permits = w.engine.capacity.available_permits() as u32;
    let parents = w
        .engine
        .capacity
        .clone()
        .try_acquire_many_owned(permits)
        .unwrap();
    let client = w
        .engine
        .execute_workload(f.principal, request(), Uuid::now_v7())
        .await;
    assert!(
        matches!(client, Err(InferenceError::Busy)),
        "{:?}",
        client.err()
    );
    w.engine
        .detect(f.principal, Uuid::now_v7(), request(), deadline())
        .await
        .unwrap();
    drop(parents);
    assert_eq!(w.hits.load(Ordering::SeqCst), 2);
}

/// A client request planned on a stale replica whose cached candidates
/// predate a model restriction of its key reaches admission, which refuses
/// it: only a detector call leaves the restriction out there, and it still
/// gets its call.
#[dbtest::test]
async fn admission_still_applies_the_restriction_to_the_key_s_own_request(pool: PgPool) {
    let w = world_on(pool, 4, answered(), true, Duration::ZERO).await;
    let f = &w.f;
    // Cached while the key may use the model.
    w.engine
        .execute_workload(f.principal, request(), Uuid::now_v7())
        .await
        .unwrap();
    sqlx::query("INSERT INTO key_model_restrictions(workspace_id,governance_key_id) SELECT workspace_id,governance_key_id FROM api_keys WHERE id=$1")
        .bind(f.principal.key_id)
        .execute(&f.store.pool)
        .await
        .unwrap();
    let id = Uuid::now_v7();
    let refused = w.engine.execute_workload(f.principal, request(), id).await;
    assert!(
        matches!(refused, Err(InferenceError::ModelUnavailable)),
        "{:?}",
        refused.err()
    );
    assert_eq!(w.hits.load(Ordering::SeqCst), 1, "nothing more sent");
    let written: i64 =
        sqlx::query_scalar("SELECT count(*) FROM governance_reservations WHERE execution_id=$1")
            .bind(id)
            .fetch_one(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(written, 0);
    w.engine
        .detect(f.principal, Uuid::now_v7(), request(), deadline())
        .await
        .unwrap();
}

/// A detector call returns by its deadline, settlement included, even when
/// its model answers later; the attempt it dropped keeps its hold.
#[dbtest::test]
async fn a_detector_call_returns_by_its_deadline(pool: PgPool) {
    let w = world_on(pool, 4, answered(), false, Duration::from_secs(3)).await;
    let f = &w.f;
    let parent = Uuid::now_v7();
    let started = Instant::now();
    let late = w
        .engine
        .detect(
            f.principal,
            parent,
            request(),
            Instant::now() + Duration::from_millis(300),
        )
        .await;
    assert!(
        matches!(late, Err(InferenceError::Timeout)),
        "{:?}",
        late.err()
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    // Settled in the background, as cancelled: never a zero.
    let mut state = String::new();
    for _ in 0..50 {
        if let Some((execution, _, _)) = linked(f, parent).await.first().copied() {
            let (s, held, actual, _) = amounts(f, execution).await;
            if s != "pending" {
                assert_eq!(actual, None);
                assert!(held.is_some_and(|h| h > 0));
                state = s;
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(state, "unknown");
}

/// A canary in the detector input, answered and failed, is stored, logged
/// and measured nowhere.
#[dbtest::test]
async fn a_canary_in_a_detector_call_is_stored_logged_and_measured_nowhere(pool: PgPool) {
    let capture = crate::log_capture_test::Capture::start();
    let w = world(pool, 4, answered()).await;
    let f = &w.f;
    let canary = format!("CANARY-{}", &Uuid::now_v7().simple().to_string()[..12]);
    let mut asked = request();
    asked.state = json!(format!("inspect this: {canary}"));
    w.engine
        .detect(f.principal, Uuid::now_v7(), asked.clone(), deadline())
        .await
        .unwrap();
    assert_eq!(w.hits.load(Ordering::SeqCst), 1);
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename",
    )
    .fetch_all(&f.store.pool)
    .await
    .unwrap();
    for table in tables {
        let rows: String = sqlx::query_scalar(&format!(
            "SELECT coalesce(jsonb_agg(to_jsonb(t)),'[]'::jsonb)::text FROM public.\"{table}\" t"
        ))
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
        assert!(!rows.contains(&canary), "found in table {table}");
    }
    let metrics = crate::metrics::METRICS.render(None).await;
    for (name, text) in [("metrics", metrics), ("log", capture.text())] {
        assert!(!text.contains(&canary), "found in the {name}");
    }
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

/// Only the key's model restriction is left out: a model no longer available
/// to the workspace, and a revoked key, refuse a detector call as they
/// refuse the key's own request, before anything is sent.
#[dbtest::test]
async fn every_other_check_still_applies_to_a_detector_call(pool: PgPool) {
    let w = world(pool, 4, answered()).await;
    let f = &w.f;
    sqlx::query("DELETE FROM workspace_model_grants WHERE workspace_id=$1 AND model_id=$2")
        .bind(f.principal.workspace_id)
        .bind(f.model)
        .execute(&f.store.pool)
        .await
        .unwrap();
    let unavailable = w
        .engine
        .detect(f.principal, Uuid::now_v7(), request(), deadline())
        .await;
    assert!(
        matches!(unavailable, Err(InferenceError::ModelUnavailable)),
        "{:?}",
        unavailable.err()
    );
    sqlx::query("UPDATE api_keys SET revoked_at=now() WHERE id=$1")
        .bind(f.principal.key_id)
        .execute(&f.store.pool)
        .await
        .unwrap();
    let revoked = w
        .engine
        .detect(f.principal, Uuid::now_v7(), request(), deadline())
        .await;
    assert!(
        matches!(revoked, Err(InferenceError::Unauthenticated)),
        "{:?}",
        revoked.err()
    );
    assert_eq!(w.hits.load(Ordering::SeqCst), 0);
}

/// A detector call runs no guardrails: a rule that refuses the key's own
/// System One request (it names that workload, whose content it cannot
/// read, and refuses it) records a decision for that request and none for
/// the detector call, which is served.
#[dbtest::test]
async fn a_detector_call_runs_no_guardrails(pool: PgPool) {
    let w = world(pool, 4, answered()).await;
    let f = &w.f;
    let kind: String = sqlx::query_scalar("SELECT kind FROM workspaces WHERE id=$1")
        .bind(f.principal.workspace_id)
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    // A rule is written with its rule set, in one transaction.
    let set = Uuid::now_v7();
    let mut tx = f.store.pool.begin().await.unwrap();
    sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,kind,local_only,updated_by) VALUES($1,'type_default',$2,false,$3)")
        .bind(set).bind(&kind).bind(f.owner).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable) VALUES($1,$2,0,'Rule','secrets','pattern','{secret}','block','user_text','off','fail_closed','{systemone}','deny')")
        .bind(Uuid::now_v7()).bind(set).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let events = async || -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM guardrail_events")
            .fetch_one(&f.store.pool)
            .await
            .unwrap()
    };
    let own = w
        .engine
        .execute_workload(f.principal, request(), Uuid::now_v7())
        .await;
    assert!(own.is_err(), "the key's own request is refused");
    let recorded = events().await;
    assert!(recorded > 0, "and recorded");
    w.engine
        .detect(f.principal, Uuid::now_v7(), request(), deadline())
        .await
        .unwrap();
    assert_eq!(
        events().await,
        recorded,
        "nothing recorded for the detector"
    );
    assert_eq!(w.hits.load(Ordering::SeqCst), 1);
}

/// A detector call counts against the workspace's requests per minute and
/// snapshots its cost center, like any request.
#[dbtest::test]
async fn a_detector_call_counts_against_rates_and_snapshots_the_cost_center(pool: PgPool) {
    let w = world(pool, 4, answered()).await;
    let f = &w.f;
    // Both calls in one requests-per-minute window, whenever the test runs.
    f.store.freeze_admission_clock().await.unwrap();
    let center = Uuid::now_v7();
    sqlx::query("INSERT INTO cost_centers(id,name,code) VALUES($1,'Research','R-1')")
        .bind(center)
        .execute(&f.store.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE workspaces SET cost_center_id=$2 WHERE id=$1")
        .bind(f.principal.workspace_id)
        .bind(center)
        .execute(&f.store.pool)
        .await
        .unwrap();
    f.policy("workspace_local_policies", Some(1), None, None, None)
        .await;
    let parent = Uuid::now_v7();
    w.engine
        .detect(f.principal, parent, request(), deadline())
        .await
        .unwrap();
    let snapshot: (Option<Uuid>, Option<String>) = sqlx::query_as(
        "SELECT cost_center_id,cost_center_code FROM inference_executions WHERE guardrail_parent_request_id=$1",
    )
    .bind(parent)
    .fetch_one(&f.store.pool)
    .await
    .unwrap();
    assert_eq!(snapshot, (Some(center), Some("R-1".to_owned())));
    let limited = w
        .engine
        .detect(f.principal, Uuid::now_v7(), request(), deadline())
        .await;
    assert!(
        matches!(limited, Err(InferenceError::Busy)),
        "{:?}",
        limited.err()
    );
    assert_eq!(w.hits.load(Ordering::SeqCst), 1);
}

/// An engine with another repository (a gateway-run batch line's) makes its
/// detector calls through the interactive one: the line's repository is
/// never asked.
#[dbtest::test]
async fn a_batch_line_engine_s_detector_call_uses_the_interactive_repository(pool: PgPool) {
    let w = world(pool, 4, answered()).await;
    let f = &w.f;
    let line = w.engine.with_repository(Arc::new(Unusable), 4);
    line.detect(f.principal, Uuid::now_v7(), request(), deadline())
        .await
        .unwrap();
    assert_eq!(w.hits.load(Ordering::SeqCst), 1);
}

/// A repository no detector call may use.
struct Unusable;
#[async_trait::async_trait]
impl super::repository::InferenceRepository for Unusable {
    async fn residency_admits(&self, _: Uuid, _: Option<&str>) -> Result<bool, InferenceError> {
        unreachable!("a detector call asked the line's repository")
    }
    async fn guardrails(
        &self,
        _: Uuid,
    ) -> Result<Arc<crate::guardrails::enforce::Policy>, InferenceError> {
        unreachable!("a detector call asked the line's repository")
    }
    async fn record_guardrails(
        &self,
        _: &super::guardrails::GuardrailRecord<'_>,
    ) -> Result<(), InferenceError> {
        unreachable!("a detector call asked the line's repository")
    }
    async fn deployments(
        &self,
        _: &crate::auth::Principal,
        _: &str,
    ) -> Result<Vec<super::types::Deployment>, InferenceError> {
        unreachable!("a detector call asked the line's repository")
    }
    async fn live_candidates(
        &self,
        _: &crate::auth::Principal,
        _: &str,
    ) -> Result<Vec<super::types::Deployment>, InferenceError> {
        unreachable!("a detector call asked the line's repository")
    }
    async fn start(&self, _: &super::repository::ExecutionStart) -> Result<(), InferenceError> {
        unreachable!("a detector call asked the line's repository")
    }
    async fn finish(&self, _: &super::repository::ExecutionFinish) -> Result<(), InferenceError> {
        unreachable!("a detector call asked the line's repository")
    }
}

/// One workspace never holds the whole guardrail pool: with a pool of four
/// a workspace's share is one, so while its detector call is in flight its
/// next one is `Busy`, and another workspace's detector call still runs.
#[dbtest::test]
async fn a_workspace_at_its_share_is_busy_while_another_s_call_runs(pool: PgPool) {
    let w = world_on(pool, 4, answered(), false, Duration::from_millis(800)).await;
    let f = &w.f;
    let engine = w.engine.clone();
    let principal = f.principal;
    let held = tokio::spawn(async move {
        engine
            .detect(principal, Uuid::now_v7(), request(), deadline())
            .await
    });
    for _ in 0..100 {
        if w.hits.load(Ordering::SeqCst) == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        w.hits.load(Ordering::SeqCst),
        1,
        "the first call is in flight"
    );
    let busy = w
        .engine
        .detect(f.principal, Uuid::now_v7(), request(), deadline())
        .await;
    assert!(
        matches!(busy, Err(InferenceError::Busy)),
        "{:?}",
        busy.err()
    );
    w.engine
        .detect(f.team, Uuid::now_v7(), request(), deadline())
        .await
        .unwrap();
    held.await.unwrap().unwrap();
    assert_eq!(w.hits.load(Ordering::SeqCst), 2);
}

/// A detector call's hold is leased until its own deadline (plus the
/// settlement margin), never a whole request timeout: one cancelled while its
/// admission commits stops counting toward requests at once that soon (its
/// hold, if its cost is unknown, is kept by lease reconciliation).
#[dbtest::test]
async fn a_detector_call_s_lease_ends_with_its_deadline(pool: PgPool) {
    let w = world(pool, 4, answered()).await;
    let f = &w.f;
    let parent = Uuid::now_v7();
    w.engine
        .detect(
            f.principal,
            parent,
            request(),
            Instant::now() + Duration::from_secs(2),
        )
        .await
        .unwrap();
    let leased: f64 = sqlx::query_scalar("SELECT extract(epoch FROM r.lease_expires_at-r.admitted_at)::float8 FROM governance_reservations r JOIN inference_executions e ON e.id=r.execution_id WHERE e.guardrail_parent_request_id=$1")
        .bind(parent)
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    assert!(leased <= 8.0, "leased {leased} s for a 2 s detector call");
    assert!(leased >= 5.0, "the settlement margin: {leased} s");
}

/// A detector call's workspace share is given back with its pool permit: a
/// call whose settlement outlives its deadline keeps both until it is
/// settled, so its workspace cannot start another call beyond its share
/// meanwhile.
#[dbtest::test]
async fn a_timed_out_call_s_share_is_held_until_it_is_settled(pool: PgPool) {
    // The detector model never answers in time.
    let w = world_on(pool, 4, answered(), false, Duration::from_secs(5)).await;
    let f = &w.f;
    // The timed-out call's settlement waits at the gate.
    let gate = held_settlements(&f.store.pool).await;
    let soon = || Instant::now() + Duration::from_millis(500);
    let first = w
        .engine
        .detect(f.principal, Uuid::now_v7(), request(), soon())
        .await;
    assert!(
        matches!(first, Err(InferenceError::Timeout)),
        "{:?}",
        first.err()
    );
    // Its settlement is in progress, with the workspace's share (one).
    gate.settling().await;
    let second = w
        .engine
        .detect(f.principal, Uuid::now_v7(), request(), soon())
        .await;
    assert!(
        matches!(second, Err(InferenceError::Busy)),
        "{:?}",
        second.err()
    );
    assert_eq!(
        w.hits.load(Ordering::SeqCst),
        1,
        "the second call was not made"
    );
    gate.open().await;
}

/// Every reservation settlement waits until the returned gate is opened
/// ([`SettlementGate::open`]): the settlement is in progress, holding its
/// call's permit and share, for as long as the test needs, whatever the
/// host's load.
async fn held_settlements(pool: &PgPool) -> SettlementGate {
    sqlx::raw_sql("CREATE FUNCTION held_settle() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.state<>OLD.state THEN PERFORM pg_advisory_xact_lock_shared(843); END IF; RETURN NEW; END $$; CREATE TRIGGER held_settle BEFORE UPDATE ON governance_reservations FOR EACH ROW EXECUTE FUNCTION held_settle();")
        .execute(pool)
        .await
        .unwrap();
    let mut held = pool.acquire().await.unwrap();
    sqlx::query("SELECT pg_advisory_lock(843)")
        .execute(&mut *held)
        .await
        .unwrap();
    SettlementGate {
        pool: pool.clone(),
        held,
    }
}
/// The session lock every settlement waits for ([`held_settlements`]).
struct SettlementGate {
    pool: PgPool,
    held: sqlx::pool::PoolConnection<sqlx::Postgres>,
}
impl SettlementGate {
    /// Until a settlement waits at the gate (it has started, and holds its
    /// call's permit and share).
    async fn settling(&self) {
        let waiting = || {
            sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT FROM pg_locks WHERE locktype='advisory' AND objid=843 AND NOT granted AND database=(SELECT oid FROM pg_database WHERE datname=current_database()))")
                .fetch_one(&self.pool)
        };
        while !waiting().await.unwrap() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    /// Let the settlements finish.
    async fn open(mut self) {
        sqlx::query("SELECT pg_advisory_unlock(843)")
            .execute(&mut *self.held)
            .await
            .unwrap();
    }
}

/// A detector call dropped mid-attempt (its client went away) is settled in
/// the background as cancelled: that settlement keeps the call's pool permit
/// and its workspace's share until it ends, as a timed-out call's does.
#[dbtest::test]
async fn a_dropped_call_s_share_is_held_until_it_is_settled(pool: PgPool) {
    let w = world_on(pool, 4, answered(), false, Duration::from_secs(5)).await;
    let f = &w.f;
    let gate = held_settlements(&f.store.pool).await;
    let (engine, principal) = (w.engine.clone(), f.principal);
    let call = tokio::spawn(async move {
        engine
            .detect(principal, Uuid::now_v7(), request(), deadline())
            .await
    });
    while w.hits.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    call.abort();
    let _ = call.await;
    gate.settling().await;
    let soon = Instant::now() + Duration::from_millis(500);
    let second = w
        .engine
        .detect(f.principal, Uuid::now_v7(), request(), soon)
        .await;
    assert!(
        matches!(second, Err(InferenceError::Busy)),
        "{:?}",
        second.err()
    );
    assert_eq!(
        w.hits.load(Ordering::SeqCst),
        1,
        "the second call was not made"
    );
    gate.open().await;
}
