//! One generation request through the route plan (`Engine::generate`): a
//! client's (`Engine::execute_protocol`) or a guardrail detector call's
//! (`Engine::try_judge`, #844). They differ only where a detector call must:
//! its permit is the guardrail pool's, its candidates and admission leave
//! out the key's model restriction, it carries no client labels, it runs no
//! guardrails itself, and its executions name their client request
//! (`ExecutionStart::guardrail_parent`).
use super::*;

/// What a generation request runs with.
pub(super) struct Generation {
    pub(super) permit: SharedPermit,
    pub(super) deadline: Instant,
    /// The client request a detector call judges for; `None` for a client's.
    pub(super) guardrail_parent: Option<super::guardrails::DetectorParent>,
}

impl Engine {
    pub(super) async fn generate(
        &self,
        call: Generation,
        principal: Principal,
        request: ChatRequest,
        request_id: Uuid,
        protocol: ApiProtocol,
    ) -> Result<ProviderOutput, InferenceError> {
        let (deadline, detector) = (call.deadline, call.guardrail_parent.is_some());
        // A detector call carries no client labels: it is found through its
        // client request's link, never in session views or filters.
        let labels = if detector {
            client::ClientMetadata::default()
        } else {
            client::current()
        };
        // Reserved before anything else: routing/admission/attempt/
        // settlement spans all name this as `parent`. Export never happens
        // without a later shared-workspace admission commit (#98).
        let mut telemetry = RequestTelemetry::new(
            self.recorder.as_ref(),
            request_id,
            operation_of(protocol),
            request.stream,
        );
        let routing_start = telemetry.active().then(telemetry::now_unix_nanos);
        let lookup =
            self.deployments_of(&principal, &request.model, request_id, detector, deadline);
        let deployments = lookup.await?;
        let (candidates, refused) = self.eligible_candidates(deployments, &request, protocol);
        if candidates.is_empty() {
            if refused.is_empty() {
                return Err(InferenceError::Unsupported);
            }
            return self
                .refuse(&principal, &request, &refused, request_id, deadline)
                .await;
        }
        // Guardrails, once per root request, before the route plan and any
        // admission: a refused input reserves nothing and reaches no provider.
        let op = guardrails::operation(protocol);
        // The workspace's output rules come from the same policy: the
        // delivered attempt's output is checked after it.
        let checked = self.guarded(detector, &principal, request, request_id, op, deadline);
        let (request, unadmitted, output) = checked
            .await
            .inspect_err(|&e| telemetry.finish(telemetry::Outcome::Error, Some(e)))?;
        let plan = timeout_at(
            deadline,
            self.repository
                .route_plan_probing(&principal, &request.model, &candidates, request_id),
        )
        .await
        .map_err(|_| InferenceError::Timeout)??;
        if !(1..=3).contains(&plan.max_attempts) {
            return Err(InferenceError::Configuration);
        }
        record_routing_span(&mut telemetry, routing_start, protocol);
        let streamed = request.stream;
        let scope = RequestScope {
            unadmitted: &unadmitted,
            principal,
            request: &request,
            request_id,
            deadline,
            labels: &labels,
            permit: &call.permit,
            plan: &plan,
            protocol,
            streamed,
            output: output.as_ref(),
            operation: op,
            guardrail_parent: call.guardrail_parent,
        };
        let (mut attempt, mut passed, mut failed_over) = (0, Passed::default(), None);
        for id in &plan.deployment_ids {
            if attempt == plan.max_attempts {
                break;
            }
            // An early return must still finish telemetry explicitly,
            // exactly like every other terminal path of an attempt
            // (`Engine::attempt`), so Drop never mislabels a real denial
            // `cancelled` with no `error.type`.
            let route = match self.route_of(&candidates, *id) {
                Ok(route) => self
                    .usable(&plan, *id, request_id, deadline, attempt > 0, &mut passed)
                    .await
                    .map(|probe| probe.map(|probe| (route, probe))),
                Err(error) => Err(error),
            };
            let (deployment, adapter, probe) = match route {
                Ok(Some(((deployment, adapter), probe))) => (deployment, adapter, probe),
                Ok(None) => continue,
                Err(error) => {
                    telemetry.finish(telemetry::Outcome::Error, Some(error));
                    return Err(error);
                }
            };
            let end = self.attempt(&scope, telemetry, attempt, deployment, adapter, probe);
            match after(end.await, &mut passed, &mut failed_over) {
                std::ops::ControlFlow::Continue((next, spent)) => {
                    (telemetry, attempt) = (next, attempt + usize::from(spent));
                }
                std::ops::ControlFlow::Break(result) => return result,
            }
        }
        let error = exhausted(passed, attempt, failed_over);
        telemetry.finish(telemetry::Outcome::Error, Some(error));
        Err(error)
    }

    /// The request's candidates, by `deadline`: a client's, or a detector
    /// call's, which leave out the key's model restriction
    /// (`InferenceRepository::guardrail_deployments`). None is
    /// `ModelUnavailable`.
    async fn deployments_of(
        &self,
        principal: &Principal,
        model: &str,
        request_id: Uuid,
        detector: bool,
        deadline: Instant,
    ) -> Result<Vec<Deployment>, InferenceError> {
        let deployments = if detector {
            self.repository.guardrail_deployments(principal, model)
        } else {
            self.repository
                .candidate_deployments(principal, model, request_id)
        };
        let deployments = timeout_at(deadline, deployments)
            .await
            .map_err(|_| InferenceError::Timeout)??;
        if deployments.is_empty() {
            return Err(InferenceError::ModelUnavailable);
        }
        Ok(deployments)
    }

    /// The request after its guardrail step: a client's runs it
    /// (`guard_generation`); a detector call runs none, being the
    /// guardrails' own work.
    async fn guarded(
        &self,
        detector: bool,
        principal: &Principal,
        request: ChatRequest,
        request_id: Uuid,
        operation: &'static str,
        deadline: Instant,
    ) -> Result<
        (
            ChatRequest,
            guardrails::Unadmitted,
            Option<output_check::OutputWatch>,
        ),
        InferenceError,
    > {
        if detector {
            return Ok((request, guardrails::Unadmitted::none(), None));
        }
        let (request, unadmitted, output, _) = self
            .guard_generation(principal, request, request_id, operation, deadline)
            .await?;
        Ok((request, unadmitted, output))
    }
}
