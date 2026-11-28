//! Residency is read again at admission (#893): a residency change committed
//! after a request's route plan, the model's required residency or a
//! planned route's own label, refuses the attempt under the catalog lock.
//! Nothing is sent upstream and no hold is written. One gateway on
//! PostgreSQL, the real HTTP router, the OpenAI adapter and a mock upstream;
//! the change commits inside the plan call, right after the plan is made.
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use axum::{Router, http::StatusCode, response::IntoResponse};
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::{
    Engine, EngineLimits,
    admission_validation_tests::{add_deployment, issue_key, serve},
    error::InferenceError,
    repository::{
        AttemptTelemetry, ExecutionFinish, ExecutionStart, GenerationAdmission, InferenceRepository,
    },
    types::{ChatRequest, Deployment},
};
use crate::{
    auth::Principal,
    governance::tests::db::{Fixture, fixture},
    providers::{
        ProviderRegistry,
        openai::OpenAiAdapter,
        secrets::{Secret, SecretResolver},
    },
    routing::{RoutePlan, RouteState},
    store::Store,
};

struct Resolves;
impl SecretResolver for Resolves {
    fn resolve(&self, _: &str) -> Result<Secret, InferenceError> {
        Secret::new("test-provider-key".into())
    }
}

/// The store, committing `change` (one SQL statement) once, right after the
/// first plan is made: a residency change between the plan and admission.
struct AfterPlan {
    store: Store,
    change: Mutex<Option<String>>,
}
impl AfterPlan {
    async fn changed(&self, plan: RoutePlan) -> Result<RoutePlan, InferenceError> {
        let change = self.change.lock().unwrap().take();
        if let Some(sql) = change {
            sqlx::query(&sql).execute(&self.store.pool).await.unwrap();
        }
        Ok(plan)
    }
}
#[async_trait]
impl InferenceRepository for AfterPlan {
    async fn residency_admits(
        &self,
        deployment: Uuid,
        planned: Option<&str>,
    ) -> Result<bool, InferenceError> {
        self.store.residency_admits(deployment, planned).await
    }
    async fn guardrails(
        &self,
        workspace_id: Uuid,
    ) -> Result<Arc<crate::guardrails::enforce::Policy>, InferenceError> {
        self.store.guardrails(workspace_id).await
    }
    async fn record_guardrails(
        &self,
        record: &super::guardrails::GuardrailRecord<'_>,
    ) -> Result<(), InferenceError> {
        self.store.record_guardrails(record).await
    }
    async fn deployments(
        &self,
        principal: &Principal,
        model: &str,
    ) -> Result<Vec<Deployment>, InferenceError> {
        self.store.deployments(principal, model).await
    }
    async fn live_candidates(
        &self,
        principal: &Principal,
        model: &str,
    ) -> Result<Vec<Deployment>, InferenceError> {
        self.store.live_candidates(principal, model).await
    }
    async fn start(&self, record: &ExecutionStart) -> Result<(), InferenceError> {
        self.store.start(record).await
    }
    async fn finish(&self, record: &ExecutionFinish) -> Result<(), InferenceError> {
        self.store.finish(record).await
    }
    async fn finish_attempt(
        &self,
        record: &ExecutionFinish,
        telemetry: &AttemptTelemetry,
    ) -> Result<(), InferenceError> {
        self.store.finish_attempt(record, telemetry).await
    }
    async fn admit(
        &self,
        record: &ExecutionStart,
        request: &ChatRequest,
        lease_seconds: i64,
        deployment: &Deployment,
        output_limit: u32,
        forwards_cache_controls: bool,
    ) -> Result<GenerationAdmission, InferenceError> {
        self.store
            .admit(
                record,
                request,
                lease_seconds,
                deployment,
                output_limit,
                forwards_cache_controls,
            )
            .await
    }
    async fn route_plan(
        &self,
        principal: &Principal,
        model: &str,
        candidates: &[Deployment],
        request_id: Uuid,
    ) -> Result<RoutePlan, InferenceError> {
        let plan = self
            .store
            .route_plan(principal, model, candidates, request_id)
            .await?;
        self.changed(plan).await
    }
    async fn route_plan_probing(
        &self,
        principal: &Principal,
        model: &str,
        candidates: &[Deployment],
        request_id: Uuid,
    ) -> Result<RoutePlan, InferenceError> {
        let plan = self
            .store
            .route_plan_probing(principal, model, candidates, request_id)
            .await?;
        self.changed(plan).await
    }
    async fn route_result(
        &self,
        deployment: Uuid,
        error: Option<InferenceError>,
    ) -> Result<(), InferenceError> {
        self.store.route_result(deployment, error).await
    }
    async fn route_state(&self, deployment: Uuid) -> Result<RouteState, InferenceError> {
        self.store.route_state(deployment).await
    }
}

/// A mock upstream: the route whose upstream model is `failing` answers
/// `503` before any body, every other one a chat completion. Each request's
/// upstream model is recorded.
fn upstream(seen: Arc<Mutex<Vec<String>>>, failing: &'static str) -> Router {
    Router::new().fallback(move |axum::Json(body): axum::Json<Value>| {
        let seen = seen.clone();
        async move {
            let model = body["model"].as_str().unwrap_or_default().to_owned();
            seen.lock().unwrap().push(model.clone());
            if model == failing {
                return (StatusCode::SERVICE_UNAVAILABLE, axum::Json(json!({}))).into_response();
            }
            axum::Json(json!({"id":"c1","object":"chat.completion","created":1,"model":"m",
                "choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],
                "usage":{"prompt_tokens":3,"completion_tokens":1,"total_tokens":4}}))
            .into_response()
        }
    })
}

/// Routes `first` and `second` of the fixture's model, at these residency
/// labels and in that order, under this policy; the gateway's answer to one
/// chat request with `change` committed after its plan, the upstream models
/// it reached, and the reservations written on the two routes.
async fn race(
    pool: PgPool,
    labels: (Option<&str>, Option<&str>),
    required: Option<&str>,
    max_attempts: i32,
    change: &str,
) -> (StatusCode, Vec<String>, i64) {
    let mut f = fixture(pool.clone()).await;
    let token = issue_key(&mut f).await;
    sqlx::query("UPDATE deployments SET enabled=false WHERE model_id=$1")
        .bind(f.model)
        .execute(&pool)
        .await
        .unwrap();
    let first = add_deployment(&f, "openai", "env:OMG_RESIDENCY_TEST_KEY", None, "first", 0).await;
    let second = add_deployment(
        &f,
        "openai",
        "env:OMG_RESIDENCY_TEST_KEY",
        None,
        "second",
        1,
    )
    .await;
    for (deployment, priority, label) in [(first, 0, labels.0), (second, 1, labels.1)] {
        sqlx::query(
            "INSERT INTO deployment_routing(deployment_id,priority,residency) VALUES($1,$2,$3)",
        )
        .bind(deployment)
        .bind(priority)
        .bind(label)
        .execute(&pool)
        .await
        .unwrap();
    }
    // A first route's 503 fails over only when ambiguous failover is allowed.
    sqlx::query("INSERT INTO routing_policies(model_id,strategy,max_attempts,allow_ambiguous_failover,required_residency) VALUES($1,'priority',$2,$2>1,$3)")
        .bind(f.model)
        .bind(max_attempts)
        .bind(required)
        .execute(&pool)
        .await
        .unwrap();
    let change = change
        .replace("{model}", &f.model.to_string())
        .replace("{first}", &first.to_string())
        .replace("{second}", &second.to_string());
    let seen = Arc::new(Mutex::new(Vec::new()));
    // The first route fails only when a failover may follow.
    let failing = if max_attempts > 1 { "first" } else { "" };
    let status = request(&f, &token, change, seen.clone(), failing).await;
    let seen = seen.lock().unwrap().clone();
    let reservations: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM governance_reservations WHERE deployment_id = ANY($1)",
    )
    .bind(vec![first, second])
    .fetch_one(&pool)
    .await
    .unwrap();
    let executions: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM inference_executions WHERE deployment_id = ANY($1)",
    )
    .bind(vec![first, second])
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(executions, reservations, "an execution row for each hold");
    (status, seen, reservations)
}

/// One chat request through a gateway whose repository commits `change`
/// after its plan; the upstream models reached go to `seen`.
async fn request(
    f: &Fixture,
    token: &str,
    change: String,
    seen: Arc<Mutex<Vec<String>>>,
    failing: &'static str,
) -> StatusCode {
    let (mock_base, _mock) = serve(upstream(seen, failing)).await;
    let repository = AfterPlan {
        store: f.store.clone(),
        change: Mutex::new(Some(change)),
    };
    let mut registry = ProviderRegistry::default();
    registry
        .register(Arc::new(OpenAiAdapter::for_test(
            Arc::new(Resolves),
            format!("{mock_base}/v1"),
        )))
        .unwrap();
    let engine = Engine::new(Arc::new(repository), registry, EngineLimits::default()).unwrap();
    let (base, _server) = serve(crate::http::router_with_engine(
        f.store.clone(),
        None,
        engine,
    ))
    .await;
    let http = reqwest::Client::builder().no_proxy().build().unwrap();
    let response = http
        .post(format!("{base}/v1/chat/completions"))
        .bearer_auth(token)
        .json(&json!({"model":"company/smart","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    response.status()
}

/// The model comes to require `eu` after its `us` route was planned: the
/// attempt is refused, nothing is sent and no hold is written.
#[dbtest::test]
async fn a_required_residency_committed_after_the_plan_refuses_the_attempt(pool: PgPool) {
    let (status, seen, reservations) = race(
        pool,
        (Some("us"), Some("us")),
        None,
        1,
        "UPDATE routing_policies SET required_residency='eu' WHERE model_id='{model}'",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "answered as no eligible route"
    );
    assert_eq!((seen, reservations), (Vec::<String>::new(), 0));
}

/// The planned route's own label changes from `eu` to `us` under a policy
/// requiring `eu`: refused, nothing sent, no hold.
#[dbtest::test]
async fn a_planned_route_relabelled_after_the_plan_is_refused(pool: PgPool) {
    let (status, seen, reservations) = race(
        pool,
        (Some("eu"), Some("eu")),
        Some("eu"),
        1,
        "UPDATE deployment_routing SET residency='us' WHERE deployment_id='{first}'",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "answered as no eligible route"
    );
    assert_eq!((seen, reservations), (Vec::<String>::new(), 0));
}

/// A single-attempt plan cannot fail over: with no required residency, its
/// route relabelled after the plan still serves the request.
#[dbtest::test]
async fn a_single_attempt_plan_is_served_after_its_route_is_relabelled(pool: PgPool) {
    let (status, seen, reservations) = race(
        pool,
        (Some("eu"), Some("eu")),
        None,
        1,
        "UPDATE deployment_routing SET residency='us' WHERE deployment_id='{first}'",
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!((seen, reservations), (vec!["first".to_owned()], 1));
}

/// A plan that may fail over was made for its first route's residency: that
/// route relabelled after the plan is refused on the first attempt, before
/// anything is sent.
#[dbtest::test]
async fn a_failover_plan_s_first_route_relabelled_is_refused(pool: PgPool) {
    let (status, seen, reservations) = race(
        pool,
        (Some("eu"), Some("eu")),
        None,
        2,
        "UPDATE deployment_routing SET residency='us' WHERE deployment_id='{first}'",
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!((seen, reservations), (Vec::<String>::new(), 0));
}

/// The control for the failover case: with nothing changed after the plan,
/// the first route's 503 fails over and the second serves.
#[dbtest::test]
async fn without_a_change_the_failover_serves(pool: PgPool) {
    let (status, seen, reservations) =
        race(pool, (Some("eu"), Some("eu")), None, 2, "SELECT 1").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(seen, vec!["first".to_owned(), "second".to_owned()]);
    assert_eq!(reservations, 2);
}

/// Failover stays in the residency the plan was made for: both routes `eu`,
/// no required residency, two attempts; the second route is relabelled `us`
/// after the plan, and the first fails. The first attempt goes to `eu`; the
/// failover to the relabelled route is refused, so `us` receives nothing and
/// it holds nothing.
#[dbtest::test]
async fn a_failover_route_relabelled_after_the_plan_is_refused(pool: PgPool) {
    let (status, seen, reservations) = race(
        pool,
        (Some("eu"), Some("eu")),
        None,
        2,
        "UPDATE deployment_routing SET residency='us' WHERE deployment_id='{second}'",
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "answered as no eligible route"
    );
    assert_eq!(seen, vec!["first".to_owned()], "only the eu route");
    assert_eq!(reservations, 1, "the first attempt's hold only");
}
