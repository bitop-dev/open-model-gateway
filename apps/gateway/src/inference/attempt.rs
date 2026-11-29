//! One request's route eligibility and its attempts: admission, the upstream
//! call, settlement of each outcome and the streamed-response tracker.
use super::hand_off::HandOff;
use super::*;
use tracing::Instrument;

impl Engine {
    /// Admits one attempt inside its `admission` phase group, then records
    /// the group. A timeout is `InferenceError::Timeout`.
    async fn admit(
        &self,
        scope: &RequestScope<'_>,
        telemetry: &mut RequestTelemetry,
        attempt: usize,
        execution_id: Uuid,
        deployment: &Deployment,
        adapter: &dyn crate::providers::ProviderAdapter,
    ) -> Result<repository::GenerationAdmission, InferenceError> {
        let RequestScope {
            principal,
            request,
            request_id,
            deadline,
            labels,
            streamed,
            ..
        } = *scope;
        let admission_group = begin_phase_group(telemetry);
        let execution_start = ExecutionStart {
            id: execution_id,
            root_request_id: request_id,
            attempt_number: (attempt + 1) as i32,
            principal,
            deployment_id: deployment.id,
            provider: deployment.provider.clone(),
            model: request.model.clone(),
            streamed,
            upstream_model: upstream_snapshot(&deployment.upstream_model),
            client: labels.clone(),
            route_residency: scope.plan.residency.clone(),
            guardrail_parent: None,
        };
        let admission_future = timeout_at(
            deadline,
            self.repository.admit(
                &execution_start,
                request,
                self.limits
                    .request_timeout
                    .as_secs()
                    .min(i64::MAX as u64 - 5) as i64
                    + 5,
                deployment,
                adapter.generation_output_limit(),
                adapter.forwards_cache_controls(),
            ),
        );
        let admission_result = match admission_group.as_ref().map(|(b, _, _)| b.clone()) {
            Some(buffer) => telemetry::with_phases(buffer, admission_future).await,
            None => admission_future.await,
        };
        end_phase_group(
            telemetry,
            admission_group,
            telemetry::SpanName::Admission,
            attempt + 1,
        );
        admission_result
            .map_err(|_| InferenceError::Timeout)
            .and_then(|admitted| admitted)
    }

    /// One attempt on `deployment`: admission, the upstream call and the
    /// settlement of its outcome. Gives the request's telemetry back when the
    /// upstream call failed, its settlement succeeded and the plan allows a
    /// failover; otherwise the request's result.
    pub(super) async fn attempt(
        &self,
        scope: &RequestScope<'_>,
        mut telemetry: RequestTelemetry,
        attempt: usize,
        deployment: &Deployment,
        adapter: Arc<dyn crate::providers::ProviderAdapter>,
        probe: Option<super::ProbeTicket>,
    ) -> AttemptEnd {
        let RequestScope {
            request,
            request_id,
            deadline,
            permit,
            plan,
            protocol,
            streamed,
            ..
        } = *scope;
        let execution_id = execution_for(attempt, request_id);
        let attempt_started = Instant::now();
        let attempt_wall_start = telemetry.active().then(telemetry::now_unix_nanos);
        let admission = match self
            .admit(
                scope,
                &mut telemetry,
                attempt,
                execution_id,
                deployment,
                &*adapter,
            )
            .await
        {
            Ok(admission) => admission,
            // Refused as drained since the plan was read: nothing was
            // admitted or sent, and the request goes on to its next route
            // with the same telemetry. A probe slot it held is freed as
            // `probe` drops.
            Err(InferenceError::RouteDrained(ends)) => return AttemptEnd::Skipped(telemetry, ends),
            Err(error) => {
                // The timeout and the admission's
                // own error (e.g. a team-workspace rate or budget
                // denial) both return here, before any
                // `ExecutionGuard`/settlement path exists for this
                // attempt - so, like every other terminal return in this
                // function, telemetry must be finished explicitly here
                // rather than left for Drop to mislabel `cancelled`.
                // A probe slot it held is freed as `probe` drops.
                telemetry.finish(telemetry::Outcome::Error, Some(error));
                return AttemptEnd::Return(Err(error));
            }
        };
        // Only an admitted attempt gets here (every refusal returned above).
        scope.unadmitted.admitted();
        // Logging-only correlation (#98): known only once a
        // shared-workspace admission has already committed for this
        // request; never for personal workspaces.
        let log_trace_id = telemetry
            .trace_from_eligibility()
            .map(hex::encode)
            .map(LogTraceId::from_provenance);
        let mut guard = ExecutionGuard::new(
            self.repository.clone(),
            execution_id,
            deployment.id,
            attempt_started,
            permit.clone(),
            log_trace_id,
            self.health_write_bound,
        );
        guard.probe = probe.and_then(super::ProbeTicket::into_epoch);
        let output = call_upstream(
            &mut guard, &*adapter, deployment, request, &admission, deadline, protocol,
        )
        .await;
        let span = AttemptSpan {
            number: attempt + 1,
            wall_start: attempt_wall_start,
            id: execution_id,
            provider: &deployment.provider,
            streamed,
        };
        match output {
            Err(error) => {
                let settled = span
                    .settle(&mut telemetry, &mut guard, Outcome::Failed, Some(error))
                    .await;
                let failing_over = settled.is_ok()
                    && attempt + 1 < plan.max_attempts
                    && attempt + 1 < plan.deployment_ids.len()
                    && (crate::routing::may_failover(plan, error)
                        || (guard.telemetry.nothing_sent
                            && crate::routing::may_fail_over_unsent(plan, error)));
                if failing_over {
                    return AttemptEnd::Failover(telemetry, error);
                }
                if let Err(settlement_error) = settled {
                    telemetry.finish(telemetry::Outcome::Error, Some(settlement_error));
                    return AttemptEnd::Return(Err(settlement_error));
                }
                telemetry.finish(telemetry::Outcome::Error, Some(error));
                AttemptEnd::Return(Err(error))
            }
            Ok(ProviderOutput::Complete(response)) if !streamed => AttemptEnd::Return(
                self.deliver_complete(scope, &mut telemetry, &mut guard, span, response)
                    .await,
            ),
            Ok(ProviderOutput::Stream(upstream)) if streamed => {
                AttemptEnd::Return(Ok(ProviderOutput::Stream(
                    self.deliver_stream(scope, upstream, guard, telemetry, span),
                )))
            }
            Ok(_) => AttemptEnd::Return(Err(settle_invalid_upstream(
                &mut telemetry,
                &mut guard,
                span,
            )
            .await)),
        }
    }

    /// The returned stream of an attempt: tracked, and read by the output
    /// check as it is forwarded.
    fn deliver_stream(
        &self,
        scope: &RequestScope<'_>,
        upstream: types::EventStream,
        guard: ExecutionGuard,
        telemetry: RequestTelemetry,
        span: AttemptSpan<'_>,
    ) -> types::EventStream {
        let check = self.output_check(scope);
        let permit = scope.permit.clone();
        track_stream(
            upstream,
            guard,
            telemetry,
            scope.deadline,
            permit,
            span,
            check,
        )
    }

    /// Settles a complete response and, once it is delivered, hands it to
    /// the output check (only a settled response is checked).
    async fn deliver_complete(
        &self,
        scope: &RequestScope<'_>,
        telemetry: &mut RequestTelemetry,
        guard: &mut ExecutionGuard,
        span: AttemptSpan<'_>,
        response: types::ChatResponse,
    ) -> Result<ProviderOutput, InferenceError> {
        let settled = settle_complete(telemetry, guard, span, response).await?;
        // Under a block rule the settled (and charged) response is decided
        // on before it is returned; a refusal withholds it.
        if let ProviderOutput::Complete(response) = &settled
            && let Some(check) = self.output_check(scope)
            && let Err(refused) = check.complete(response, scope.deadline).await
        {
            telemetry.finish(telemetry::Outcome::Error, Some(refused));
            return Err(refused);
        }
        telemetry.finish(telemetry::Outcome::Completed, None);
        Ok(settled)
    }

    /// Splits `deployments` into eligible candidates and refused routes.
    ///
    // Coarse protocol/capability gate (unchanged), then a pure,
    // deterministic per-candidate check (`ProviderAdapter::validate_chat_request`)
    // against the client's own request: a route that would refuse this
    // exact request deterministically is never durably admitted or
    // reserved for it. This is eligibility, not failover - a refusal here
    // consumes no attempt slot and produces no routing health
    // observation, and another authorized route may still accept the
    // same request.
    //
    // Validation depends only on the adapter and the client request, so it
    // runs once per adapter (provider id), not once per deployment: a model
    // with many routes on one provider must not multiply this unmetered,
    // pre-admission work.
    pub(super) fn eligible_candidates(
        &self,
        deployments: Vec<Deployment>,
        request: &ChatRequest,
        protocol: ApiProtocol,
    ) -> (Vec<Deployment>, Vec<(Deployment, InferenceError)>) {
        let mut candidates = Vec::new();
        let mut refused = Vec::new();
        let mut verdicts: std::collections::HashMap<String, Result<(), InferenceError>> =
            std::collections::HashMap::new();
        // The image gate (`ProviderAdapter::route_takes`) applies before the route
        // plan, so failover never lands an image on a route without it.
        for deployment in deployments {
            if !deployment
                .supported_protocols
                .iter()
                .any(|p| p == protocol.as_str())
            {
                continue;
            }
            let Some(adapter) = self.registry.get(&deployment.provider) else {
                continue;
            };
            if !(adapter.supports_protocol(protocol)
                && adapter.route_takes(&deployment, protocol, request))
            {
                continue;
            }
            let verdict = *verdicts
                .entry(deployment.provider.clone())
                .or_insert_with(|| match adapter.validate_chat_request(request) {
                    Ok(()) => Ok(()),
                    Err(e @ (InferenceError::InvalidRequest | InferenceError::InvalidField(_))) => {
                        Err(e)
                    }
                    Err(InferenceError::Unsupported) => Err(InferenceError::Unsupported),
                    // The contract allows only InvalidRequest/InvalidField/Unsupported. A
                    // nonconforming adapter is treated as a capability refusal,
                    // never silently admitted, and reported for the operator.
                    Err(other) => {
                        tracing::warn!(provider = %deployment.provider, error = ?other,
                            "adapter request validation returned an error outside its contract");
                        Err(InferenceError::Unsupported)
                    }
                });
            match verdict {
                Ok(()) => candidates.push(deployment),
                Err(error) => refused.push((deployment, error)),
            }
        }
        (candidates, refused)
    }

    /// The error for a request every capable route refused. Report the refusal kind
    /// only from routes the routing policy would actually use (residency,
    /// operator-disabled routes and cooldown applied by the ordinary,
    /// read-only planner), so an unusable route cannot change the
    /// caller's error. Planning errors (nothing routable) surface as they
    /// would for a valid request. Nothing is admitted or recorded here.
    pub(super) async fn refuse(
        &self,
        principal: &Principal,
        request: &ChatRequest,
        refused: &[(Deployment, InferenceError)],
        request_id: Uuid,
        deadline: Instant,
    ) -> Result<ProviderOutput, InferenceError> {
        let refused_deployments: Vec<_> = refused.iter().map(|(d, _)| d.clone()).collect();
        let usable = timeout_at(
            deadline,
            self.repository
                .route_plan(principal, &request.model, &refused_deployments, request_id),
        )
        .await
        .map_err(|_| InferenceError::Timeout)??;
        let invalid = refused.iter().find(|(d, error)| {
            matches!(
                error,
                InferenceError::InvalidRequest | InferenceError::InvalidField(_)
            ) && usable.deployment_ids.contains(&d.id)
        });
        Err(invalid.map_or(InferenceError::Unsupported, |(_, error)| *error))
    }
}

/// What every attempt of one request shares.
#[derive(Clone, Copy)]
pub(super) struct RequestScope<'a> {
    /// Cleared when an attempt is admitted (guardrail rows of a request
    /// never admitted count toward the key's bound).
    pub(super) unadmitted: &'a super::guardrails::Unadmitted,
    pub(super) principal: Principal,
    pub(super) request: &'a ChatRequest,
    pub(super) request_id: Uuid,
    pub(super) deadline: Instant,
    pub(super) labels: &'a client::ClientMetadata,
    pub(super) permit: &'a SharedPermit,
    pub(super) plan: &'a crate::routing::RoutePlan,
    pub(super) protocol: ApiProtocol,
    pub(super) streamed: bool,
    /// The workspace's output rules, when it has any.
    pub(super) output: Option<&'a super::output_check::OutputWatch>,
    /// `guardrail_events.operation` of the request.
    pub(super) operation: &'static str,
}

/// How one attempt ended: failed with a failover allowed (the request's
/// telemetry comes back for the next attempt), or with the request's result.
#[expect(
    clippy::large_enum_variant,
    reason = "returned by value once per attempt, like the Result it wraps; boxing would allocate per request"
)]
pub(super) enum AttemptEnd {
    /// The attempt failed with this error and the next route may be tried.
    Failover(RequestTelemetry, InferenceError),
    /// Admission refused the route as drained (`routing::drain`), for about
    /// this many seconds: nothing was admitted or sent, and no attempt is
    /// spent.
    Skipped(RequestTelemetry, Option<u32>),
    Return(Result<ProviderOutput, InferenceError>),
}

/// Records the `routing` span from `start` to now when telemetry is active.
pub(super) fn record_routing_span(
    telemetry: &mut RequestTelemetry,
    routing_start: Option<u64>,
    protocol: ApiProtocol,
) {
    if let Some(start) = routing_start
        && let Some(trace) = telemetry.trace()
    {
        match telemetry::Span::new(
            telemetry::SpanName::Routing,
            trace,
            telemetry.root(),
            start,
            telemetry::now_unix_nanos(),
        ) {
            Some(mut span) => {
                span.attribute(telemetry::Attribute::Route(route_of(protocol)));
                telemetry.record(span);
            }
            // Counted, never a silent, uncounted loss.
            None => telemetry.drop_invalid(),
        }
    }
}

/// Calls the upstream for one admitted attempt with the admission's output
/// cap, recording any usage evidence on `guard`. A deadline timeout is
/// `InferenceError::Timeout` and is not a health observation.
async fn call_upstream(
    guard: &mut ExecutionGuard,
    adapter: &dyn crate::providers::ProviderAdapter,
    deployment: &Deployment,
    request: &ChatRequest,
    admission: &repository::GenerationAdmission,
    deadline: Instant,
    protocol: ApiProtocol,
) -> Result<ProviderOutput, InferenceError> {
    // This clone belongs only to this attempt. A failover resolves its
    // own default from its own immutable price, never from this cap.
    let mut attempt_request = request.clone();
    attempt_request.max_output_tokens = admission.max_output_tokens;
    // The dispatch scope is outermost, so a timeout that drops the adapter
    // call still reports whether it had built a request.
    let ((output, invalid_body_usage), nothing_sent) = super::dispatch::observe(async {
        // The adapter call itself is evaluated inside the scope too, so a
        // request built before its future is first polled is still seen.
        evidence::capture(timeout_at(
            deadline,
            adapter.execute_protocol(deployment, attempt_request, protocol),
        ))
        .await
    })
    .await;
    // Only a failure can be "nothing sent": a returned response or stream
    // came from the provider.
    guard.telemetry.nothing_sent = nothing_sent && !matches!(output, Ok(Ok(_)));
    // A body that failed validation still fails, but its valid usage
    // object is retained as observed evidence (the hold is kept).
    if let Some(observed) = invalid_body_usage.filter(|u| valid_usage(*u)) {
        guard.usage = observed;
    }
    match output {
        Ok(result) => result,
        Err(_) => {
            guard.health_observation = false;
            Err(InferenceError::Timeout)
        }
    }
}

/// What [`settle_attempt`] records about one attempt besides its outcome.
#[derive(Clone, Copy)]
struct AttemptSpan<'a> {
    number: usize,
    wall_start: Option<u64>,
    id: Uuid,
    provider: &'a str,
    streamed: bool,
}

impl AttemptSpan<'_> {
    /// Settles a streamed attempt that ends in `error` (failed, with what the
    /// provider reported) and returns the error the client sees: settlement's
    /// own if it failed.
    async fn fail(
        self,
        telemetry: &mut RequestTelemetry,
        guard: &mut ExecutionGuard,
        error: InferenceError,
    ) -> InferenceError {
        let settled = self
            .settle(telemetry, guard, Outcome::Failed, Some(error))
            .await;
        let error = settled.err().unwrap_or(error);
        telemetry.finish(telemetry::Outcome::Error, Some(error));
        error
    }
    async fn settle(
        self,
        telemetry: &mut RequestTelemetry,
        guard: &mut ExecutionGuard,
        outcome: Outcome,
        error: Option<InferenceError>,
    ) -> Result<(), InferenceError> {
        settle_attempt(
            telemetry,
            guard,
            outcome,
            error,
            self.number,
            self.wall_start,
            self.id,
            self.provider,
            self.streamed,
        )
        .await
    }
}

/// Settles a non-streamed attempt that returned a complete response:
/// invalid usage fails the attempt; otherwise it succeeds with the
/// response's usage and finish reason.
async fn settle_complete(
    telemetry: &mut RequestTelemetry,
    guard: &mut ExecutionGuard,
    span: AttemptSpan<'_>,
    response: types::ChatResponse,
) -> Result<ProviderOutput, InferenceError> {
    if !valid_usage(response.usage) {
        return Err(settle_invalid_upstream(telemetry, guard, span).await);
    }
    guard.usage = response.usage;
    guard.telemetry.finish_reason = Some(response.finish_reason.into());
    let settled = span
        .settle(telemetry, guard, Outcome::Succeeded, None)
        .await;
    match settled {
        // Finished by the caller, once the response is delivered.
        Ok(()) => Ok(ProviderOutput::Complete(response)),
        Err(error) => {
            telemetry.finish(telemetry::Outcome::Error, Some(error));
            Err(error)
        }
    }
}

/// Fails an attempt whose upstream output was invalid, and returns the error
/// the caller sees: settlement's own error if settlement failed, else
/// `InvalidUpstream`.
async fn settle_invalid_upstream(
    telemetry: &mut RequestTelemetry,
    guard: &mut ExecutionGuard,
    span: AttemptSpan<'_>,
) -> InferenceError {
    let settled = span
        .settle(
            telemetry,
            guard,
            Outcome::Failed,
            Some(InferenceError::InvalidUpstream),
        )
        .await;
    let returned = settled.err().unwrap_or(InferenceError::InvalidUpstream);
    telemetry.finish(telemetry::Outcome::Error, Some(returned));
    returned
}

/// Wraps a streamed attempt's upstream events: validates their order and
/// usage, records the first token, and settles the attempt exactly once at
/// `Done` or the first error.
fn track_stream(
    upstream: types::EventStream,
    guard: ExecutionGuard,
    telemetry: RequestTelemetry,
    deadline: Instant,
    permit: SharedPermit,
    span: AttemptSpan<'_>,
    check: Option<super::output_check::OutputCheck>,
) -> types::EventStream {
    // From here on the caller holds a response stream: a failure is never a
    // rejection before processing (see `AttemptTelemetry::stream_returned`).
    let mut guard = guard;
    guard.telemetry.stream_returned = true;
    // The watchdog drops transport at the deadline even if a slow
    // downstream never polls the returned stream again.
    let mut upstream = deadline_stream::DeadlineStream::new(upstream, deadline, Some(permit));
    // The generator outlives `span`'s borrow, so it owns the provider id.
    let streaming_provider = span.provider.to_owned();
    let (number, wall_start, id, streamed) = (span.number, span.wall_start, span.id, span.streamed);
    let tracked = async_stream::stream! {
        // Capturing guard and telemetry outside the generator
        // accounts for drops even before the first poll: both
        // finish/export or drop-count exactly once via their
        // own Drop.
        let mut guard = guard;
        let mut telemetry = telemetry;
        // The output check reads each event the client receives and starts
        // when it is dropped: at `Done`, at the first error, or with this
        // stream (a client drop), never holding the upstream or the permit.
        let mut check = check;
        // Events released from a hold, forwarded before anything else; then
        // `Done` when the attempt is already settled (`settled_done`).
        let mut pending: Option<super::output_hold::Released> = None;
        let mut settled_done = false;
        let mut finished_choice = false;
        let mut reported_usage = false;
        loop {
            if let Some(released) = pending.as_mut() {
                match released.next() {
                    Ok(Some(event)) => { yield Ok(event); continue; }
                    Ok(None) if settled_done => {
                        telemetry.finish(telemetry::Outcome::Completed, None);
                        yield Ok(ChatEvent::Done);
                        break;
                    }
                    Ok(None) => pending = None,
                    // Past the deadline: what the client had not read is
                    // gone. The deadline is the request's, not the route's.
                    Err(late) if settled_done => {
                        telemetry.finish(telemetry::Outcome::Error, Some(late));
                        yield Err(late);
                        break;
                    }
                    Err(late) => {
                        guard.health_observation = false;
                        upstream.close();
                        let span = AttemptSpan { number, wall_start, id, provider: &streaming_provider, streamed };
                        yield Err(span.fail(&mut telemetry, &mut guard, late).await);
                        break;
                    }
                }
            }
            let (polled, invalid_body_usage) = evidence::capture(timeout_at(deadline, upstream.next())).await;
            if let Some(observed) = invalid_body_usage.filter(|u| !reported_usage && valid_usage(*u)) {
                guard.usage = observed;
            }
            let next = match polled {
                Ok(Some(item)) => item,
                Ok(None) => Err(InferenceError::InvalidUpstream),
                Err(_) => Err(InferenceError::Timeout),
            };
            if matches!(next,Err(InferenceError::Timeout)) && Instant::now()>=deadline {guard.health_observation=false;}
            let item = match next {
                Ok(ChatEvent::MessagesBlock(_)) if finished_choice => Err(InferenceError::InvalidUpstream),
                Ok(ChatEvent::MessagesBlock(value)) => {
                    let text = value["delta"]["thinking"].as_str().or_else(|| value["content_block"]["thinking"].as_str());
                    guard.first_token(text, &[]);
                    Ok(ChatEvent::MessagesBlock(value))
                }
                Ok(ChatEvent::Reasoning(_) | ChatEvent::Delta { .. }) if finished_choice => Err(InferenceError::InvalidUpstream),
                Ok(ChatEvent::Reasoning(text)) => { guard.first_token(Some(&text), &[]); Ok(ChatEvent::Reasoning(text)) }
                Ok(ChatEvent::Delta { text, tool_calls }) => { guard.first_token(text.as_deref(), &tool_calls); Ok(ChatEvent::Delta { text, tool_calls }) }
                Ok(ChatEvent::Finish(_)) if finished_choice => Err(InferenceError::InvalidUpstream),
                Ok(ChatEvent::Finish(reason)) => { finished_choice = true; guard.telemetry.finish_reason = Some(reason.into()); Ok(ChatEvent::Finish(reason)) }
                Ok(ChatEvent::Usage(usage)) if reported_usage || !valid_usage(usage) => Err(InferenceError::InvalidUpstream),
                Ok(ChatEvent::Usage(usage)) => { reported_usage = true; guard.usage = usage; Ok(ChatEvent::Usage(usage)) }
                Ok(ChatEvent::Done) if !finished_choice => Err(InferenceError::InvalidUpstream),
                other => other,
            };
            match item {
                Ok(ChatEvent::Done) => {
                    // Held output is decided on after settlement (the
                    // attempt is charged and no longer counts toward its
                    // key's requests at once), then released or refused.
                    let mut held = check.take_if(|c| c.holding());
                    drop(check.take());
                    // The upstream ended: its transport goes now, held or not.
                    upstream.close();
                    let settled = AttemptSpan { number, wall_start, id, provider: &streaming_provider, streamed }.settle(&mut telemetry, &mut guard, Outcome::Succeeded, None).await;
                    let released = super::output_hold::conclude_settled(&settled, held.as_mut(), deadline).await;
                    drop(held);
                    match settled {
                        Ok(()) => match released {
                            Some(Err(refused)) => {
                                telemetry.finish(telemetry::Outcome::Error, Some(refused));
                                yield Err(refused);
                            }
                            // The released events (their held bytes kept until
                            // they are sent, or the deadline), then `Done`.
                            // Telemetry finishes when they are, or at the
                            // deadline.
                            released => {
                                pending = released.and_then(Result::ok);
                                settled_done = true;
                                if pending.is_some() { continue; }
                                telemetry.finish(telemetry::Outcome::Completed, None);
                                yield Ok(ChatEvent::Done);
                            }
                        },
                        Err(error) => {
                            telemetry.finish(telemetry::Outcome::Error, Some(error));
                            yield Err(error);
                        }
                    }
                    break;
                }
                Ok(event) => match check.as_mut() {
                    Some(hold) if hold.holding() => match hold.hold(event, deadline) {
                        super::output_hold::Step::Kept => {}
                        super::output_hold::Step::Release(released) => pending = Some(released),
                        // Cut like a cancelled stream: the upstream is
                        // dropped and the attempt settles with what the
                        // provider reported (the rest unknown, its hold kept).
                        // The decision is recorded before the error is sent.
                        super::output_hold::Step::Stop(stopped) => {
                            upstream.close();
                            let refused = stopped.recorded().await;
                            let span = AttemptSpan { number, wall_start, id, provider: &streaming_provider, streamed };
                            yield Err(span.fail(&mut telemetry, &mut guard, refused).await);
                            break;
                        }
                    },
                    watched => {
                        if let Some(check) = watched {
                            check.observe(&event);
                        }
                        yield Ok(event)
                    }
                },
                Err(error) => {
                    drop(check.take());
                    let span = AttemptSpan { number, wall_start, id, provider: &streaming_provider, streamed };
                    yield Err(span.fail(&mut telemetry, &mut guard, error).await);
                    break;
                }
            }
        }
    };
    Box::pin(tracked)
}

impl ExecutionGuard {
    /// Writes this attempt's outcome and usage and returns the write's
    /// result. The outcome and usage are final when this is called, so the
    /// write must finish whether or not the request is still there to wait
    /// for it.
    ///
    /// - The write is polled by the request itself, with no task of its own
    ///   on the normal path. Dropping the request (a client disconnect)
    ///   while it is in flight hands the unfinished write to a spawned task
    ///   ([`HandOff`]) that polls it to its end. Upstream work is unaffected:
    ///   it ended before this was called, and a drop before that point takes
    ///   the cancellation path in `Drop` instead.
    /// - The write has exactly one owner at any time: the request until it
    ///   finishes or is dropped, then the spawned task. `finish` has set
    ///   `finished`, so `Drop` queues no second settlement. The failure
    ///   metric, log line and operational event of a failed write are emitted
    ///   by the write itself, once, with or without a waiting request.
    /// - `SETTLEMENT_DEADLINE` starts when the write is built and travels
    ///   with it, so a stuck write ends as `Storage` after 3 s whoever polls
    ///   it, and releases its connection.
    /// - The write holds the request's concurrency permit until it ends, so
    ///   detached writes are bounded by `EngineLimits::max_concurrent` and by
    ///   the deadline. Closing the pool at a graceful shutdown waits only for
    ///   writes that already hold a connection, like the cancellation
    ///   settlement; one still queued on the settlement gate or waiting for a
    ///   connection gets `PoolClosed` and is left to reconciliation.
    /// - It runs in the request's span, so a failure is logged with the same
    ///   fields while the span is alive.
    pub(super) async fn settle_to_completion(
        &self,
        outcome: Outcome,
        error: Option<InferenceError>,
        phases: Option<Arc<Mutex<telemetry::PhaseBuffer>>>,
    ) -> Result<(), InferenceError> {
        let record = self.record(outcome, error);
        let attempt_telemetry = self.telemetry_now();
        let repository = self.repository.clone();
        let (id, trace, permit) = (self.id, self.log_trace_id.clone(), self._permit.clone());
        let settlement = timeout(SETTLEMENT_DEADLINE, async move {
            let settle = repository.finish_attempt(&record, &attempt_telemetry);
            match phases {
                Some(buffer) => telemetry::with_phases(buffer, settle).await,
                None => settle.await,
            }
        });
        let settlement = crate::db::accounting_failure::explicit_settlement(settlement);
        #[cfg(test)]
        let settlement = crate::db::diagnostics::settlement(
            self.diagnostics.clone(),
            crate::db::diagnostics::Stage::ExplicitSettlement,
            settlement,
        );
        HandOff::new(
            async move {
                let _permit = permit;
                let result = settlement
                    .await
                    .map_err(|_| {
                        // A write that fails fast counts itself as held inside
                        // `finish_attempt`; one that times out never gets that far.
                        crate::metrics::METRICS
                            .observe_settlement(crate::metrics::Settlement::Held);
                        InferenceError::Storage
                    })
                    .and_then(|result| result);
                if result.is_err() {
                    report_unsettled(id, trace);
                }
                result
            }
            .in_current_span(),
        )
        .await
    }
}

/// A settlement that did not complete leaves the reservation for
/// reconciliation. Only generation finalization may carry a trace id, from
/// the shared-admission-proven provenance; the value is already the opaque
/// type, never re-minted here.
fn report_unsettled(id: Uuid, trace: Option<LogTraceId>) {
    tracing::error!(execution_id = %id, trace_id = trace.as_ref().map(LogTraceId::as_str), "inference finalization failed; reconciliation required");
    crate::ops_log::emit(crate::ops_log::OpsEvent::FinalizationNeedsReconciliation {
        finalizer: crate::ops_log::Finalizer::GenerationFinish,
        trace,
    });
}

/// An attempt's execution id: the first attempt's is the request's own.
fn execution_for(attempt: usize, request_id: Uuid) -> Uuid {
    if attempt == 0 {
        request_id
    } else {
        Uuid::now_v7()
    }
}
