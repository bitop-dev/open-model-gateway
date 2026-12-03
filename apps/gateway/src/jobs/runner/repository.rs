//! The inference repository of a batch's line attempts: admission transfers
//! each line's hold out of the batch's ceiling.
use super::*;

/// Repository of a gateway-run batch's line attempts: everything is the
/// normal store, except that admission transfers each line's hold out of
/// the batch's ceiling (`governance::batch::admit_line`).
///
/// `pins` carries each attempt's routing/pricing plan: an omitted-maximum
/// line's creation-time plan (`lines::LinePlan`), or an explicit-maximum
/// line's dispatch-time route, used for `candidate_deployments`/
/// `route_plan` and, at admission, the price. A line carrying a plan is
/// judged only against its pinned route.
///
/// `claimed` is a separate, narrower fact: whether
/// THIS attempt actually holds the scheduler's route-capacity claim
/// (`Runner`'s dispatch passed it a `Pin`). A plan alone is not a claim -
/// an omitted-maximum line whose pinned route was briefly ineligible at
/// dispatch still spawns ungated (no `Pin`) even though `pins` still
/// records its plan for routing/pricing. `admit`/`admit_embeddings`/
/// `admit_workload` refuse every attempt that is not in `claimed` (#243):
/// an ungated line may only be refused, never admitted, even if the live
/// catalog or an adapter's deterministic eligibility changes in its favour
/// between dispatch and here.
pub(super) struct LineRepository {
    pub(super) store: Store,
    pub(super) batch: LineContext,
    /// Attempt (execution id) → its routing/pricing plan (creation-time for
    /// an omitted maximum, dispatch-time route for an explicit maximum).
    pub(super) pins: Mutex<HashMap<Uuid, (Uuid, Option<Uuid>)>>,
    /// Attempts the scheduler actually claimed route capacity for at
    /// dispatch (a `Pin` was passed to `LineRun::execute`), distinct from
    /// merely carrying a plan in `pins`.
    pub(super) claimed: Mutex<HashSet<Uuid>>,
    /// The probe slot each attempt claimed before its route capacity:
    /// (route, epoch). Its plan hands it to the engine (`held_probe`).
    pub(super) probes: Mutex<HashMap<Uuid, (Uuid, i64)>>,
}
impl LineRepository {
    /// A line's attempt on its pinned route, planned as the engine sends it.
    /// An attempt that holds route capacity (`claimed`: a first attempt or a
    /// retry) uses the probe slot the line claimed at dispatch (renewed at the
    /// send), or else the route's circuit now: an open circuit sends nothing
    /// (`RouteCoolingDown`), nor does a drained route (`RouteDrained`), and a
    /// half-open one is used only as its probe
    /// (the engine claims; another holder's slot sends nothing either).
    ///
    /// An ungated attempt (a line pinned by its creation-time plan that no
    /// route could take at dispatch) is planned as before: admission refuses
    /// it whatever the route's state (`gated`, #243), so it never reaches a
    /// provider, and it neither claims a slot nor waits on a circuit.
    async fn pinned_plan(
        &self,
        deployment: Uuid,
        request_id: Uuid,
    ) -> Result<crate::routing::RoutePlan, InferenceError> {
        use crate::routing::{RoutePlan, RouteState};
        if !self.gated(request_id) {
            return Ok(RoutePlan::single(vec![deployment]));
        }
        // A slot is handed to the engine only for the route it was claimed
        // on; one claimed on another route stays the line's, and `unpin`
        // frees it on that route.
        let held_probe = self
            .probes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&request_id)
            .copied()
            .filter(|(route, _)| *route == deployment);
        let probes = match held_probe {
            Some(_) => Vec::new(),
            None => match self.store.route_state(deployment).await? {
                RouteState::Closed => Vec::new(),
                RouteState::HalfOpen => vec![deployment],
                RouteState::Open(seconds) => return Err(InferenceError::RouteCoolingDown(seconds)),
                RouteState::Drained(seconds) => return Err(InferenceError::RouteDrained(seconds)),
            },
        };
        Ok(RoutePlan {
            held_probe,
            probes,
            ..RoutePlan::single(vec![deployment])
        })
    }
    /// Record `execution`'s routing/pricing plan. `claimed` is `true` only
    /// when the scheduler itself claimed route capacity for this attempt at
    /// dispatch (`pin.is_some()` at the `LineRun::execute` call site), never
    /// merely because a creation-time plan exists. `probe` is the slot the
    /// line claimed at dispatch, with the route it was claimed on.
    pub(super) fn pin(
        &self,
        execution: Uuid,
        deployment: Uuid,
        price: Option<Uuid>,
        claimed: bool,
        probe: Option<(Uuid, i64)>,
    ) {
        self.pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(execution, (deployment, price));
        if claimed {
            self.claimed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(execution);
        }
        if let Some(probe) = probe {
            self.probes
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(execution, probe);
        }
    }
    /// The attempt ended. A probe slot it claimed and the engine did not end
    /// (the line stopped before its attempt was made) is freed in the
    /// background; for one the engine ended this is a fenced no-op.
    pub(super) fn unpin(&self, execution: Uuid) {
        self.pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&execution);
        self.claimed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&execution);
        let probe = self
            .probes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&execution);
        if let Some((route, epoch)) = probe
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let store = self.store.clone();
            runtime.spawn(async move {
                let release = crate::routing::release_probe(&store, route, epoch);
                let _ = tokio::time::timeout(std::time::Duration::from_millis(250), release).await;
            });
        }
    }
    /// Whether the scheduler actually claimed route capacity for `execution`
    /// at dispatch - never merely whether it carries a routing/pricing plan
    /// (those are different facts kept in `pins` and `claimed`).
    fn gated(&self, execution: Uuid) -> bool {
        self.claimed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&execution)
    }
    /// An ungated attempt reaching admission (#243): the runner's dispatch
    /// decision (`Runner::plan_route_inner`) found no route to claim for
    /// this line - every candidate deterministically rejected it, or none
    /// existed - so it proceeded expecting only the engine's own refusal.
    /// `candidate_deployments` below still returns every live deployment
    /// for it, unfiltered, so that refusal keeps its correct classification
    /// when truly nothing serves the line. But the live catalog and an
    /// adapter's deterministic eligibility can change before admission: if
    /// some candidate now accepts, admitting it here would execute the line
    /// on a route the scheduler never claimed capacity on, bypassing route
    /// windows, live-load gates, fair-share ordering and cross-runner route
    /// concurrency accounting (`batch_lines.deployment_id` stays NULL for
    /// it). An ungated line may only be refused, never admitted: refuse
    /// with an existing, already-classified, already-retryable denial (not
    /// a new error path) - the batch's own explicit retry policy, if any,
    /// gets its own bounded additional attempts, each independently and
    /// correctly refused the same way while still ungated.
    fn refuse_ungated(&self, record: &ExecutionStart, deployment: &Deployment) -> InferenceError {
        tracing::warn!(
            execution_id = %record.id,
            deployment_id = %deployment.id,
            "batch line admission refused: ungated attempt found an admissible route after dispatch (#243)"
        );
        InferenceError::Busy
    }
}
#[async_trait]
impl InferenceRepository for LineRepository {
    async fn residency_admits(
        &self,
        deployment: Uuid,
        planned: Option<&str>,
    ) -> Result<bool, InferenceError> {
        self.store.residency_admits(deployment, planned).await
    }
    // A batch line runs under its workspace's guardrails like an
    // interactive request (blocked lines get the interactive error body).
    async fn guardrails(
        &self,
        workspace_id: Uuid,
    ) -> Result<std::sync::Arc<crate::guardrails::enforce::Policy>, InferenceError> {
        self.store.guardrails(workspace_id).await
    }
    async fn record_guardrails(
        &self,
        record: &crate::inference::guardrails::GuardrailRecord<'_>,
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
    /// Batch lines never count tokens; the store's live read, never its cache.
    async fn live_candidates(
        &self,
        principal: &Principal,
        model: &str,
    ) -> Result<Vec<Deployment>, InferenceError> {
        self.store.live_candidates(principal, model).await
    }
    /// Every deployment of the model, unless this attempt is pinned to one
    /// route (an omitted-maximum line pinned at plan time, or an explicit-
    /// maximum line the scheduler already claimed capacity on): then only
    /// that route, so the engine's deterministic pre-admission check and
    /// its refusal classification judge the pin on its own route, matching
    /// `route_plan`'s existing pin enforcement below (#238).
    async fn candidate_deployments(
        &self,
        principal: &Principal,
        model: &str,
        request_id: Uuid,
    ) -> Result<Vec<Deployment>, InferenceError> {
        let deployments = self.store.deployments(principal, model).await?;
        let pinned = self
            .pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&request_id)
            .map(|p| p.0);
        Ok(match pinned {
            Some(d) => deployments.into_iter().filter(|dep| dep.id == d).collect(),
            None => deployments,
        })
    }
    async fn start(&self, _record: &ExecutionStart) -> Result<(), InferenceError> {
        // Every line attempt is admitted (never started unreserved).
        Err(InferenceError::Configuration)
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
    ) -> Result<crate::inference::repository::GenerationAdmission, InferenceError> {
        if !self.gated(record.id) {
            return Err(self.refuse_ungated(record, deployment));
        }
        let price = self
            .pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&record.id)
            .and_then(|p| p.1);
        crate::governance::batch::admit_line(
            &self.store,
            self.batch,
            record,
            &WorkloadAdmission {
                kind: crate::inference::types::WorkloadKind::Generation,
                output: crate::inference::workload::OutputReservation::Requested(
                    request.max_output_tokens,
                ),
                unit_ceilings: MeterUsage::default(),
                image_input: false,
            },
            lease_seconds,
            deployment,
            price,
            output_limit,
            forwards_cache_controls,
            Some(request),
        )
        .await
    }
    async fn admit_embeddings(
        &self,
        record: &ExecutionStart,
        _request: &EmbeddingRequest,
        lease_seconds: i64,
        deployment: &Deployment,
    ) -> Result<(), InferenceError> {
        if !self.gated(record.id) {
            return Err(self.refuse_ungated(record, deployment));
        }
        crate::governance::batch::admit_line(
            &self.store,
            self.batch,
            record,
            &WorkloadAdmission {
                kind: crate::inference::types::WorkloadKind::Embeddings,
                output: crate::inference::workload::OutputReservation::None,
                unit_ceilings: MeterUsage::default(),
                image_input: false,
            },
            lease_seconds,
            deployment,
            None,
            u32::MAX,
            false,
            None,
        )
        .await
        .map(|_| ())
    }
    async fn admit_workload(
        &self,
        record: &ExecutionStart,
        admission: &WorkloadAdmission,
        lease_seconds: i64,
        deployment: &Deployment,
    ) -> Result<(), InferenceError> {
        if !self.gated(record.id) {
            return Err(self.refuse_ungated(record, deployment));
        }
        crate::governance::batch::admit_line(
            &self.store,
            self.batch,
            record,
            admission,
            lease_seconds,
            deployment,
            None,
            u32::MAX,
            false,
            None,
        )
        .await
        .map(|_| ())
    }
    async fn route_plan(
        &self,
        principal: &Principal,
        model: &str,
        candidates: &[Deployment],
        request_id: Uuid,
    ) -> Result<crate::routing::RoutePlan, InferenceError> {
        // A scheduled line runs only on the route its capacity was claimed
        // on (one attempt, no failover); if that route no longer serves it,
        // the line fails like an interactive request to a missing model.
        let pinned = self
            .pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&request_id)
            .map(|p| p.0);
        match pinned {
            Some(d) if candidates.iter().any(|c| c.id == d) => {
                Ok(crate::routing::RoutePlan::single(vec![d]))
            }
            Some(_) => Err(InferenceError::ModelUnavailable),
            None => {
                self.store
                    .route_plan(principal, model, candidates, request_id)
                    .await
            }
        }
    }
    async fn route_plan_probing(
        &self,
        principal: &Principal,
        model: &str,
        candidates: &[Deployment],
        request_id: Uuid,
    ) -> Result<crate::routing::RoutePlan, InferenceError> {
        let pinned = self
            .pins
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&request_id)
            .map(|p| p.0);
        match pinned {
            Some(d) if candidates.iter().any(|c| c.id == d) => {
                self.pinned_plan(d, request_id).await
            }
            Some(_) => Err(InferenceError::ModelUnavailable),
            // An ungated attempt (admission refuses it, #243) never claims a
            // probe slot: it is planned as a caller that decides nothing.
            None if !self.gated(request_id) => {
                self.store
                    .route_plan(principal, model, candidates, request_id)
                    .await
            }
            None => {
                self.store
                    .route_plan_probing(principal, model, candidates, request_id)
                    .await
            }
        }
    }
    async fn route_result(
        &self,
        deployment: Uuid,
        error: Option<InferenceError>,
    ) -> Result<(), InferenceError> {
        self.store.route_result(deployment, error).await
    }
    async fn route_probe_result(
        &self,
        deployment: Uuid,
        error: Option<InferenceError>,
        epoch: i64,
    ) -> Result<(), InferenceError> {
        self.store
            .route_probe_result(deployment, error, epoch)
            .await
    }
    async fn route_state(
        &self,
        deployment: Uuid,
    ) -> Result<crate::routing::RouteState, InferenceError> {
        self.store.route_state(deployment).await
    }
    async fn route_probe_claim(
        &self,
        deployment: Uuid,
        holder: Uuid,
        hold: std::time::Duration,
    ) -> Result<crate::routing::ProbeClaim, InferenceError> {
        self.store.route_probe_claim(deployment, holder, hold).await
    }
    async fn route_probe_close(&self, deployment: Uuid, epoch: i64) -> Result<(), InferenceError> {
        self.store.route_probe_close(deployment, epoch).await
    }
    async fn route_probe_release(
        &self,
        deployment: Uuid,
        epoch: i64,
    ) -> Result<(), InferenceError> {
        self.store.route_probe_release(deployment, epoch).await
    }
    async fn route_probe_renew(
        &self,
        deployment: Uuid,
        epoch: i64,
        hold: std::time::Duration,
    ) -> Result<bool, InferenceError> {
        self.store.route_probe_renew(deployment, epoch, hold).await
    }
}

#[cfg(all(test, feature = "integration-tests"))]
mod pinned_plan_tests;
