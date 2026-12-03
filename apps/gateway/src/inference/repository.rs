use async_trait::async_trait;
use uuid::Uuid;

use super::{
    error::InferenceError,
    types::{Deployment, Usage},
};
use crate::{auth::Principal, store::Store};

pub struct ExecutionStart {
    pub id: Uuid,
    pub root_request_id: Uuid,
    pub attempt_number: i32,
    pub principal: Principal,
    pub deployment_id: Uuid,
    pub provider: String,
    pub model: String,
    pub streamed: bool,
    /// Configured upstream model id this attempt is sent to (snapshot).
    pub upstream_model: Option<String>,
    /// Optional client labels of the root request (see `inference::client`).
    pub client: super::client::ClientMetadata,
    /// The residency the request's plan was made for
    /// (`routing::RoutePlan::residency`): admission refuses the attempt when
    /// its route no longer carries it. Admission input only, never stored.
    pub route_residency: Option<String>,
    /// The client request a guardrail detector call inspects (its
    /// `root_request_id`): `Some` only for a call the guardrails' model stage
    /// makes (only it can make a `DetectorParent`), never from a client's
    /// request. Such an attempt is
    /// admitted without the key's model restriction (an administrator chose
    /// the detector model), with every other check and limit, and the link is
    /// recorded on its execution (`guardrail_parent_request_id`, 0103).
    pub guardrail_parent: Option<crate::inference::guardrails::DetectorParent>,
}

/// Who a candidate lookup is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Purpose {
    /// A client's own request: the key's model restriction applies.
    Client,
    /// A guardrail detector call the engine makes for a client request: the
    /// key's model restriction does not apply (only that predicate is left
    /// out; the key, the workspace's model availability and the enabled
    /// checks stay).
    Guardrail,
}

/// Output bound resolved under the admission transaction's price/catalog lock.
/// `None` preserves legacy unpriced requests; it never means zero usage/cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenerationAdmission {
    pub max_output_tokens: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Succeeded,
    Failed,
    Cancelled,
}
impl Outcome {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Normalized finish reason of an attempt (stored in `finish_reason`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FinishLabel {
    Stop,
    Length,
    ToolCalls,
    ContentFilter,
    Error,
    Cancelled,
    Unknown,
}
impl FinishLabel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stop => "stop",
            Self::Length => "length",
            Self::ToolCalls => "tool_calls",
            Self::ContentFilter => "content_filter",
            Self::Error => "error",
            Self::Cancelled => "cancelled",
            Self::Unknown => "unknown",
        }
    }
    pub const ALL: [&'static str; 7] = [
        "stop",
        "length",
        "tool_calls",
        "content_filter",
        "error",
        "cancelled",
        "unknown",
    ];
}
impl From<super::types::FinishReason> for FinishLabel {
    fn from(reason: super::types::FinishReason) -> Self {
        use super::types::FinishReason as F;
        match reason {
            F::Stop => Self::Stop,
            F::Length => Self::Length,
            F::ToolCalls => Self::ToolCalls,
            // Persist the existing coarse telemetry vocabulary; native client
            // codecs retain the distinct canonical outcomes (no schema change).
            F::ContentFilter | F::Refusal => Self::ContentFilter,
            F::ContextWindowExceeded => Self::Length,
        }
    }
}

/// Per-attempt timing and outcome telemetry; `None` = not observed (never a
/// fabricated zero). Metadata, except `stream_returned` and `nothing_sent`,
/// which settlement reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AttemptTelemetry {
    pub finish_reason: Option<FinishLabel>,
    /// Streams: upstream dispatch to the first delta.
    pub time_to_first_token_ms: Option<u64>,
    /// Upstream dispatch to the end of the upstream response.
    pub generation_ms: Option<u64>,
    /// A response stream had already been returned to the caller when the
    /// attempt ended. A failure after that point is never a rejection "before
    /// processing" (the provider accepted the request): settlement does not
    /// treat it as a known zero (`governance::free_rejection`). Not stored.
    pub stream_returned: bool,
    /// The adapter call ended without building any upstream request
    /// (`inference::dispatch`), so nothing of this attempt reached the
    /// provider. Settlement records such a failure as a known zero on any
    /// price. `false` (the default) is the safe value: every path that cannot
    /// prove it leaves it unset. Not stored.
    pub nothing_sent: bool,
}
impl AttemptTelemetry {
    /// The stored finish reason for an outcome: failures are `error`,
    /// cancellations `cancelled`; a success keeps the provider's reason.
    pub fn for_outcome(mut self, outcome: Outcome) -> Self {
        self.finish_reason = match outcome {
            Outcome::Failed => Some(FinishLabel::Error),
            Outcome::Cancelled => Some(FinishLabel::Cancelled),
            Outcome::Succeeded => self.finish_reason,
        };
        self
    }
}

pub struct ExecutionFinish {
    pub id: Uuid,
    pub outcome: Outcome,
    pub error: Option<InferenceError>,
    pub usage: Usage,
    pub elapsed_ms: u64,
}

#[async_trait]
pub trait InferenceRepository: Send + Sync {
    /// Whether `deployment` is enabled, undrained and still has the residency
    /// a request sending to it was planned for
    /// (`governance::route_residency_admits`), for a path that sends without an
    /// admission (a provider token count). Required, with no default: a
    /// repository that omitted it would send past a residency, disable or
    /// drain change.
    async fn residency_admits(
        &self,
        deployment: Uuid,
        planned: Option<&str>,
    ) -> Result<(), InferenceError>;
    /// The workspace's compiled guardrail policy (an empty one when no rule
    /// applies). Required, with no default: a repository that omitted it
    /// would run requests without their guardrails.
    async fn guardrails(
        &self,
        workspace_id: Uuid,
    ) -> Result<std::sync::Arc<crate::guardrails::enforce::Policy>, InferenceError>;
    /// Append one request's guardrail decisions. Required, like `guardrails`.
    async fn record_guardrails(
        &self,
        record: &super::guardrails::GuardrailRecord<'_>,
    ) -> Result<(), InferenceError>;
    async fn deployments(
        &self,
        principal: &Principal,
        model: &str,
    ) -> Result<Vec<Deployment>, InferenceError>;
    /// The candidates of a guardrail detector call (`Purpose::Guardrail`).
    /// Default: none, so a repository without them fails a detector call
    /// (the model is unavailable) rather than skipping the key's other checks.
    async fn guardrail_deployments(
        &self,
        _principal: &Principal,
        _model: &str,
    ) -> Result<Vec<Deployment>, InferenceError> {
        Ok(Vec::new())
    }
    /// The deployments [`super::Engine::execute_protocol`] validates and
    /// routes against for one attempt. Default: every live candidate
    /// (`deployments`), unchanged for interactive requests.
    ///
    /// A repository that pins one attempt to a single route (gateway-run
    /// batch lines, `jobs::runner::repository::LineRepository`) can narrow this to just
    /// that route. Then the deterministic pre-admission check this shares
    /// with interactive requests (#228) judges a pinned line on its own
    /// route only, instead of on every deployment of the model, so a pin
    /// whose route deterministically refuses the request reaches the
    /// existing "every capable route refused" classification (400/501)
    /// instead of a bare `ModelUnavailable` from `route_plan`'s pin
    /// enforcement (#238).
    async fn candidate_deployments(
        &self,
        principal: &Principal,
        model: &str,
        _request_id: Uuid,
    ) -> Result<Vec<Deployment>, InferenceError> {
        self.deployments(principal, model).await
    }
    /// The deployments of a request that has no admission (a token count,
    /// `super::count`): read live, never from a per-replica cache, because
    /// no later admission re-checks the key, the workspace grant or the key
    /// restriction. Required, with no default: the cached `deployments` is
    /// exactly what this must not use.
    async fn live_candidates(
        &self,
        principal: &Principal,
        model: &str,
    ) -> Result<Vec<Deployment>, InferenceError>;
    async fn start(&self, record: &ExecutionStart) -> Result<(), InferenceError>;
    async fn finish(&self, record: &ExecutionFinish) -> Result<(), InferenceError>;
    /// Finish with attempt telemetry (finish reason, timings). Telemetry is
    /// metadata only; repositories without telemetry storage just finish.
    async fn finish_attempt(
        &self,
        record: &ExecutionFinish,
        _telemetry: &AttemptTelemetry,
    ) -> Result<(), InferenceError> {
        self.finish(record).await
    }
    async fn admit(
        &self,
        record: &ExecutionStart,
        request: &super::types::ChatRequest,
        _lease_seconds: i64,
        _deployment: &Deployment,
        output_limit: u32,
        _forwards_cache_controls: bool,
    ) -> Result<GenerationAdmission, InferenceError> {
        let admission =
            crate::governance::generation_bound(None, request.max_output_tokens, output_limit)?;
        self.start(record).await?;
        Ok(admission)
    }
    async fn admit_embeddings(
        &self,
        record: &ExecutionStart,
        _request: &super::types::EmbeddingRequest,
        _lease_seconds: i64,
        _deployment: &Deployment,
    ) -> Result<(), InferenceError> {
        self.start(record).await
    }
    /// Generic non-generation workload admission (see `inference::workload`).
    async fn admit_workload(
        &self,
        record: &ExecutionStart,
        _admission: &super::workload::WorkloadAdmission,
        _lease_seconds: i64,
        _deployment: &Deployment,
    ) -> Result<(), InferenceError> {
        self.start(record).await
    }
    async fn route_plan(
        &self,
        _principal: &Principal,
        _model: &str,
        candidates: &[Deployment],
        _request_id: Uuid,
    ) -> Result<crate::routing::RoutePlan, InferenceError> {
        Ok(crate::routing::RoutePlan::single(
            candidates.iter().map(|d| d.id).collect(),
        ))
    }
    /// [`Self::route_plan`] for attempts that record health and may be a
    /// half-open route's probe (`routing::plan_probing`).
    async fn route_plan_probing(
        &self,
        principal: &Principal,
        model: &str,
        candidates: &[Deployment],
        request_id: Uuid,
    ) -> Result<crate::routing::RoutePlan, InferenceError> {
        self.route_plan(principal, model, candidates, request_id)
            .await
    }
    async fn route_result(
        &self,
        _deployment: Uuid,
        _error: Option<InferenceError>,
    ) -> Result<(), InferenceError> {
        Ok(())
    }
    /// The routes among `deployments` whose latest price rates image input
    /// tokens (a v3 `input_image_tokens` line with a rate): the only routes
    /// an image edit may be sent to. Closed by default: a repository that
    /// does not say prices none.
    async fn image_input_priced(&self, _deployments: &[Uuid]) -> Result<Vec<Uuid>, InferenceError> {
        Ok(Vec::new())
    }
    /// `routing::record_probe_result`: the result of the attempt that holds
    /// the probe slot under `epoch`.
    async fn route_probe_result(
        &self,
        deployment: Uuid,
        error: Option<InferenceError>,
        _epoch: i64,
    ) -> Result<(), InferenceError> {
        self.route_result(deployment, error).await
    }
    /// `routing::record_unclaimed_result`: the result of a kind that never
    /// claims the probe slot (realtime sessions).
    async fn route_unclaimed_result(
        &self,
        deployment: Uuid,
        error: Option<InferenceError>,
    ) -> Result<(), InferenceError> {
        self.route_result(deployment, error).await
    }
    /// `routing::route_state`: the route's circuit now.
    async fn route_state(
        &self,
        _deployment: Uuid,
    ) -> Result<crate::routing::RouteState, InferenceError> {
        Ok(crate::routing::RouteState::Closed)
    }
    /// `routing::claim_probe`.
    async fn route_probe_claim(
        &self,
        _deployment: Uuid,
        _holder: Uuid,
        _hold: std::time::Duration,
    ) -> Result<crate::routing::ProbeClaim, InferenceError> {
        Ok(crate::routing::ProbeClaim::Closed)
    }
    /// `routing::close_probe`.
    async fn route_probe_close(
        &self,
        _deployment: Uuid,
        _epoch: i64,
    ) -> Result<(), InferenceError> {
        Ok(())
    }
    /// `routing::release_probe`.
    async fn route_probe_release(
        &self,
        _deployment: Uuid,
        _epoch: i64,
    ) -> Result<(), InferenceError> {
        Ok(())
    }
    /// `routing::renew_probe`.
    async fn route_probe_renew(
        &self,
        _deployment: Uuid,
        _epoch: i64,
        _hold: std::time::Duration,
    ) -> Result<bool, InferenceError> {
        Ok(true)
    }
    // Realtime sessions (`inference::realtime`, `governance::realtime`).
    /// Per-response output window: `cap`, lowered to the latest price's
    /// output ceiling.
    async fn realtime_window_output(
        &self,
        _deployment: Uuid,
        cap: u32,
    ) -> Result<u32, InferenceError> {
        Ok(cap)
    }
    /// Reserve response window `window`: resize the reserved unused window
    /// `armed`, or add one when there is none (growth is budget-checked).
    async fn realtime_reserve_window(
        &self,
        _principal: &Principal,
        _session: Uuid,
        _model: &str,
        _window: super::realtime::ResponseBound,
        _armed: Option<super::realtime::ResponseBound>,
    ) -> Result<(), InferenceError> {
        Ok(())
    }
    /// Record that a reserved window now belongs to response `sequence`.
    async fn realtime_open_response(
        &self,
        _session: Uuid,
        _sequence: i32,
        _window: super::realtime::ResponseBound,
    ) -> Result<(), InferenceError> {
        Ok(())
    }
    /// Settle one response (`None` usage keeps its window as unknown).
    async fn realtime_settle_response(
        &self,
        _session: Uuid,
        _sequence: i32,
        _status: Option<super::realtime::ResponseStatus>,
        _usage: Option<super::realtime::RealtimeUsage>,
        _window: super::realtime::ResponseBound,
    ) -> Result<(), InferenceError> {
        Ok(())
    }
    /// Finish the session's single attempt from its response rows.
    async fn realtime_finish(
        &self,
        record: &super::realtime::RealtimeFinish,
    ) -> Result<(), InferenceError> {
        self.finish_attempt(
            &ExecutionFinish {
                id: record.id,
                outcome: record.outcome,
                error: record.error,
                usage: Usage::default(),
                elapsed_ms: record.elapsed_ms,
            },
            &record.telemetry,
        )
        .await
    }
}

#[async_trait]
impl InferenceRepository for Store {
    async fn residency_admits(
        &self,
        deployment: Uuid,
        planned: Option<&str>,
    ) -> Result<(), InferenceError> {
        crate::governance::route_residency_admits(self, deployment, planned).await
    }
    async fn guardrails(
        &self,
        workspace_id: Uuid,
    ) -> Result<std::sync::Arc<crate::guardrails::enforce::Policy>, InferenceError> {
        self.guardrail_policy(workspace_id).await
    }
    async fn record_guardrails(
        &self,
        record: &super::guardrails::GuardrailRecord<'_>,
    ) -> Result<(), InferenceError> {
        self.record_guardrail_events(record).await
    }
    async fn deployments(
        &self,
        principal: &Principal,
        model: &str,
    ) -> Result<Vec<Deployment>, InferenceError> {
        self.cached_deployments(principal, model, Purpose::Client)
            .await
    }
    async fn guardrail_deployments(
        &self,
        principal: &Principal,
        model: &str,
    ) -> Result<Vec<Deployment>, InferenceError> {
        self.cached_deployments(principal, model, Purpose::Guardrail)
            .await
    }

    async fn live_candidates(
        &self,
        principal: &Principal,
        model: &str,
    ) -> Result<Vec<Deployment>, InferenceError> {
        if !super::types::model_name_is_queryable(model) {
            return Ok(Vec::new());
        }
        self.live_deployments(principal, model, Purpose::Client)
            .await
    }
    async fn start(&self, record: &ExecutionStart) -> Result<(), InferenceError> {
        self.start_unaccounted(record).await
    }

    async fn finish(&self, record: &ExecutionFinish) -> Result<(), InferenceError> {
        crate::governance::finish(self, record).await
    }
    async fn finish_attempt(
        &self,
        record: &ExecutionFinish,
        telemetry: &AttemptTelemetry,
    ) -> Result<(), InferenceError> {
        crate::governance::finish_with_telemetry(self, record, telemetry).await
    }
    async fn admit(
        &self,
        record: &ExecutionStart,
        request: &super::types::ChatRequest,
        lease_seconds: i64,
        deployment: &Deployment,
        output_limit: u32,
        forwards_cache_controls: bool,
    ) -> Result<GenerationAdmission, InferenceError> {
        crate::governance::admit_generation(
            self,
            record,
            request,
            lease_seconds,
            deployment,
            output_limit,
            forwards_cache_controls,
        )
        .await
    }
    async fn admit_embeddings(
        &self,
        record: &ExecutionStart,
        request: &super::types::EmbeddingRequest,
        lease_seconds: i64,
        deployment: &Deployment,
    ) -> Result<(), InferenceError> {
        crate::governance::admit_embeddings_for_deployment(
            self,
            record,
            request,
            lease_seconds,
            deployment,
        )
        .await
    }
    async fn admit_workload(
        &self,
        record: &ExecutionStart,
        admission: &super::workload::WorkloadAdmission,
        lease_seconds: i64,
        deployment: &Deployment,
    ) -> Result<(), InferenceError> {
        crate::governance::admit_workload_for_deployment(
            self,
            record,
            admission,
            lease_seconds,
            deployment,
        )
        .await
    }
    async fn route_plan(
        &self,
        principal: &Principal,
        model: &str,
        candidates: &[Deployment],
        request_id: Uuid,
    ) -> Result<crate::routing::RoutePlan, InferenceError> {
        crate::routing::plan(self, principal, model, candidates, request_id).await
    }
    async fn route_plan_probing(
        &self,
        principal: &Principal,
        model: &str,
        candidates: &[Deployment],
        request_id: Uuid,
    ) -> Result<crate::routing::RoutePlan, InferenceError> {
        crate::routing::plan_probing(self, principal, model, candidates, request_id).await
    }
    async fn route_result(
        &self,
        deployment: Uuid,
        error: Option<InferenceError>,
    ) -> Result<(), InferenceError> {
        crate::routing::record_result(self, deployment, error).await
    }
    async fn image_input_priced(&self, deployments: &[Uuid]) -> Result<Vec<Uuid>, InferenceError> {
        crate::governance::image_input_priced(self, deployments).await
    }
    async fn route_probe_result(
        &self,
        deployment: Uuid,
        error: Option<InferenceError>,
        epoch: i64,
    ) -> Result<(), InferenceError> {
        crate::routing::record_probe_result(self, deployment, error, epoch).await
    }
    async fn route_unclaimed_result(
        &self,
        deployment: Uuid,
        error: Option<InferenceError>,
    ) -> Result<(), InferenceError> {
        crate::routing::record_unclaimed_result(self, deployment, error).await
    }
    async fn route_state(
        &self,
        deployment: Uuid,
    ) -> Result<crate::routing::RouteState, InferenceError> {
        crate::routing::route_state(self, deployment).await
    }
    async fn route_probe_claim(
        &self,
        deployment: Uuid,
        holder: Uuid,
        hold: std::time::Duration,
    ) -> Result<crate::routing::ProbeClaim, InferenceError> {
        crate::routing::claim_probe(self, deployment, holder, hold).await
    }
    async fn route_probe_close(&self, deployment: Uuid, epoch: i64) -> Result<(), InferenceError> {
        crate::routing::close_probe(self, deployment, epoch).await
    }
    async fn route_probe_release(
        &self,
        deployment: Uuid,
        epoch: i64,
    ) -> Result<(), InferenceError> {
        crate::routing::release_probe(self, deployment, epoch).await
    }
    async fn route_probe_renew(
        &self,
        deployment: Uuid,
        epoch: i64,
        hold: std::time::Duration,
    ) -> Result<bool, InferenceError> {
        crate::routing::renew_probe(self, deployment, epoch, hold).await
    }
    async fn realtime_window_output(
        &self,
        deployment: Uuid,
        cap: u32,
    ) -> Result<u32, InferenceError> {
        crate::governance::realtime::window_output(self, deployment, cap).await
    }
    async fn realtime_reserve_window(
        &self,
        principal: &Principal,
        session: Uuid,
        model: &str,
        window: super::realtime::ResponseBound,
        armed: Option<super::realtime::ResponseBound>,
    ) -> Result<(), InferenceError> {
        crate::governance::realtime::reserve_window(self, principal, session, model, window, armed)
            .await
    }
    async fn realtime_open_response(
        &self,
        session: Uuid,
        sequence: i32,
        window: super::realtime::ResponseBound,
    ) -> Result<(), InferenceError> {
        crate::governance::realtime::open_response(self, session, sequence, window).await
    }
    async fn realtime_settle_response(
        &self,
        session: Uuid,
        sequence: i32,
        status: Option<super::realtime::ResponseStatus>,
        usage: Option<super::realtime::RealtimeUsage>,
        window: super::realtime::ResponseBound,
    ) -> Result<(), InferenceError> {
        crate::governance::realtime::settle_response(self, session, sequence, status, usage, window)
            .await
    }
    async fn realtime_finish(
        &self,
        record: &super::realtime::RealtimeFinish,
    ) -> Result<(), InferenceError> {
        crate::governance::realtime::finish(self, record).await
    }
}

/// A failed read before admission (the eligible deployments here, the routing
/// plan in `crate::routing`): recorded as the `route_lookup` stage (#389).
pub(crate) fn route_lookup_storage(error: sqlx::Error) -> InferenceError {
    crate::db::accounting_failure::route_lookup_error(&error);
    InferenceError::Storage
}

impl Store {
    /// The candidates of `principal` for `model` and `purpose`.
    async fn cached_deployments(
        &self,
        principal: &Principal,
        model: &str,
        purpose: Purpose,
    ) -> Result<Vec<Deployment>, InferenceError> {
        // A name that can never match, and would break the query, is unknown
        // without one (PostgreSQL rejects NUL in text: a 5xx for a probe).
        if !super::types::model_name_is_queryable(model) {
            return Ok(Vec::new());
        }
        // Candidate planning only (admission re-checks every condition live):
        // the per-replica cache serves the eligible deployments of a key,
        // model and purpose while the catalog, access and key versions are
        // unchanged.
        use crate::cache::Lookup;
        let cache_key = (
            principal.workspace_id,
            principal.key_id,
            model.to_owned(),
            purpose,
        );
        let stamp = match self
            .caches
            .candidates
            .get(&self.caches.versions, &cache_key)
        {
            Lookup::Hit(list) => return Ok(list.as_ref().clone()),
            Lookup::Miss(stamp) => Some(stamp),
            Lookup::Bypass => None,
        };
        let deployments = self.live_deployments(principal, model, purpose).await?;
        if let Some(stamp) = stamp
            && !deployments.is_empty()
        {
            self.caches.candidates.insert(
                cache_key,
                std::sync::Arc::new(deployments.clone()),
                stamp,
            );
        }
        Ok(deployments)
    }

    /// The eligible deployments of `model` for the principal, read live
    /// (revalidation, catalog eligibility and the key's model restriction unless `purpose` is a guardrail
    /// detector call's, in one
    /// transaction). `Unauthenticated` when the key is no longer valid.
    pub(crate) async fn live_deployments(
        &self,
        principal: &Principal,
        model: &str,
        purpose: Purpose,
    ) -> Result<Vec<Deployment>, InferenceError> {
        let mut tx = crate::db::begin(&self.pool)
            .await
            .map_err(route_lookup_storage)?;
        // Candidate planning only: admission re-checks everything live under
        // its locks, so this reads without row locks (no MultiXacts on
        // authority rows in the hot path).
        let lineage = crate::auth::revalidate_admission(&mut tx, principal)
            .await
            .map(|opt| opt.map(|(lineage, _shared)| lineage))
            .map_err(route_lookup_storage)?;
        let Some(lineage) = lineage else {
            // The key is no longer valid (a stale key-cache hit, or revoked
            // since authentication): refuse it as authentication would.
            self.caches.forget_key(principal.key_id);
            return Err(InferenceError::Unauthenticated);
        };
        let deployments = sqlx::query_as::<_, Deployment>(&format!(r#"
            SELECT d.id,p.provider,d.upstream_model,p.credential_ref,p.endpoint,p.region,m.supported_protocols,d.image_input,d.document_input
            FROM models m JOIN deployments d ON d.model_id=m.id
            JOIN provider_connections p ON p.id=d.provider_connection_id
            WHERE m.public_name=$2 AND workspace_model_allowed($1,m.id) AND d.enabled AND p.enabled
              AND {}
            ORDER BY d.created_at,d.id LIMIT 257
        "#, key_model_allowed(purpose, "$1", "$3"))).bind(principal.workspace_id).bind(model).bind(lineage)
            .fetch_all(&mut *tx).await.map_err(route_lookup_storage)?;
        tx.commit().await.map_err(route_lookup_storage)?;
        if deployments.len() > crate::routing::MAX_CANDIDATES {
            return Err(InferenceError::Configuration);
        }
        Ok(deployments)
    }

    async fn start_unaccounted(&self, record: &ExecutionStart) -> Result<(), InferenceError> {
        sqlx::query(r#"INSERT INTO inference_executions
            (id, workspace_id, api_key_id, deployment_id, public_model, provider, streamed, state, root_request_id, attempt_number, upstream_model, client_session_id, client_app, guardrail_parent_request_id)
            VALUES ($1,$2,$3,$4,$5,$6,$7,'started',$8,$9,$10,$11,$12,$13)"#)
            .bind(record.id).bind(record.principal.workspace_id)
            .bind(record.principal.key_id).bind(record.deployment_id).bind(&record.model)
            .bind(&record.provider).bind(record.streamed).bind(record.root_request_id).bind(record.attempt_number)
            .bind(&record.upstream_model).bind(&record.client.session_id).bind(&record.client.app).bind(record.guardrail_parent.map(crate::inference::guardrails::DetectorParent::id)).execute(&self.pool).await
            .map_err(|error| {
                // A single statement on the pool (#389).
                crate::db::accounting_failure::pool_statement_error(&error);
                InferenceError::Storage
            })?;
        Ok(())
    }
}

/// The key's model restriction as SQL over `m` (the model), with the
/// workspace and the key's governance lineage as the placeholders
/// `workspace` and `lineage`: a key with a restriction may use only the
/// models it selected. A guardrail detector call leaves only this predicate
/// out (`Purpose::Guardrail`).
pub(crate) fn key_model_allowed(purpose: Purpose, workspace: &str, lineage: &str) -> String {
    match purpose {
        Purpose::Client => format!(
            "(NOT EXISTS(SELECT 1 FROM key_model_restrictions WHERE workspace_id={workspace} AND governance_key_id={lineage}) OR EXISTS(SELECT 1 FROM key_model_selections WHERE workspace_id={workspace} AND governance_key_id={lineage} AND model_id=m.id))"
        ),
        Purpose::Guardrail => "true".to_owned(),
    }
}
