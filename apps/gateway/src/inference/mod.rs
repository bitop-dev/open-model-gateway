mod attempt;
pub mod audio;
pub mod client;
pub mod count;
mod deadline_stream;
pub mod dispatch;
mod embeddings;
pub mod error;
pub(crate) mod evidence;
use evidence::valid_usage;
mod guardrail_share;
pub mod guardrails;
mod hand_off;
pub mod image_buffer;
pub mod image_edits;
pub mod images;
pub mod json_weight;
mod output_check;
pub mod realtime;
pub mod repository;
mod request_telemetry;
pub mod scheduling;
pub mod types;
pub mod workload;
pub mod workload_types;

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
type SharedPermit = Arc<Mutex<Option<guardrail_share::Held>>>;

use futures_util::StreamExt;
use tokio::{
    sync::Semaphore,
    time::{Instant, timeout, timeout_at},
};
use uuid::Uuid;

use crate::{auth::Principal, providers::ProviderRegistry, telemetry};
use attempt::{AttemptEnd, RequestScope, record_routing_span};
use error::InferenceError;
use repository::{AttemptTelemetry, ExecutionFinish, ExecutionStart, InferenceRepository, Outcome};
use request_telemetry::*;
use types::{ApiProtocol, ChatEvent, ChatRequest, Deployment, ProviderOutput, Usage};

/// Opaque proof that a trace id came from this module's own
/// shared-admission-proven `log_trace_id` provenance (#98, #294): computed
/// only right after a shared-workspace admission has already committed for
/// this request (see the call site below), never for a personal workspace
/// or while telemetry is disabled. No crate-wide raw constructor: the
/// private `from_provenance` is reachable only from this module and its
/// submodules, never from `ops_log`, `leases`, `jobs` or any other module.
/// `as_str` is read-only and does not let a caller mint a new value from it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogTraceId(String);
impl LogTraceId {
    fn from_provenance(hex: String) -> Self {
        Self(hex)
    }
    /// Test fixtures only: compiled out of every production build, so this
    /// is never a production forgery path.
    #[cfg(test)]
    pub(crate) fn for_test(hex: &str) -> Self {
        Self(hex.to_owned())
    }
    /// Read-only: the existing hexadecimal value, for stderr diagnostics and
    /// the wire `traceId` field. Never lets a caller mint a new value.
    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy)]
pub struct EngineLimits {
    pub max_concurrent: usize,
    pub request_timeout: Duration,
    pub workloads: workload::WorkloadLimits,
    pub audio: audio::AudioLimits,
    /// Token counts this process admits per key per UTC minute (`count`).
    pub counts_per_key_per_minute: u32,
    /// Provider-backed token counts this process admits per provider
    /// connection credential per UTC minute (`count`).
    pub counts_per_connection_per_minute: u32,
    /// Token counts this process runs at once, from a pool separate from
    /// generation's `max_concurrent` (`count`).
    pub count_concurrency: usize,
    pub image_input: image_buffer::ImageInputLimits,
    /// `POST /v1/images/edits` (`image_edits::ImageEditLimits`).
    pub image_edits: image_edits::ImageEditLimits,
    /// How much of a delivered attempt's output the output rules read
    /// (`GATEWAY_GUARDRAIL_MAX_OUTPUT_BYTES`).
    pub guardrail_max_output_bytes: usize,
    /// Inserts of output decisions this process runs at once: one in ten of
    /// the database pool's connections, at least one.
    pub guardrail_output_records: usize,
    /// Guardrail detector calls this process runs at once, from a pool
    /// separate from `max_concurrent` (`Engine::detect`): the client request
    /// a detector inspects already holds a permit of that one.
    pub guardrail_concurrency: usize,
}
/// Default of [`EngineLimits::guardrail_concurrency`]
/// (`GATEWAY_GUARDRAIL_MAX_CONCURRENT`).
pub const GUARDRAIL_CONCURRENCY: usize = 32;
/// [`EngineLimits::guardrail_concurrency`] from `GATEWAY_GUARDRAIL_MAX_CONCURRENT`:
/// an integer from 1 to 10,000, [`GUARDRAIL_CONCURRENCY`] when unset.
pub fn guardrail_concurrency(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<usize> {
    const NAME: &str = "GATEWAY_GUARDRAIL_MAX_CONCURRENT";
    let Some(value) = get(NAME) else {
        return Ok(GUARDRAIL_CONCURRENCY);
    };
    value
        .parse::<usize>()
        .ok()
        .filter(|n| (1..=10_000).contains(n) && value.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| anyhow::anyhow!("{NAME} must be an integer from 1 to 10000"))
}
impl Default for EngineLimits {
    fn default() -> Self {
        Self {
            max_concurrent: 128,
            request_timeout: Duration::from_secs(120),
            workloads: workload::WorkloadLimits::default(),
            audio: audio::AudioLimits::default(),
            counts_per_key_per_minute: count::COUNTS_PER_KEY_PER_MINUTE,
            counts_per_connection_per_minute: count::COUNTS_PER_CONNECTION_PER_MINUTE,
            count_concurrency: count::COUNT_CONCURRENCY,
            image_input: image_buffer::ImageInputLimits::default(),
            image_edits: image_edits::ImageEditLimits::default(),
            guardrail_max_output_bytes: crate::guardrails::output::DEFAULT_MAX_OUTPUT_BYTES,
            guardrail_output_records: 1,
            guardrail_concurrency: GUARDRAIL_CONCURRENCY,
        }
    }
}

#[derive(Clone)]
pub struct Engine {
    repository: Arc<dyn InferenceRepository>,
    registry: ProviderRegistry,
    capacity: Arc<Semaphore>,
    /// Detector calls' pool ([`EngineLimits::guardrail_concurrency`]) and each workspace's share.
    guardrail_capacity: Arc<Semaphore>,
    guardrail_shares: Arc<guardrail_share::Shares>,
    /// The interactive repository, which detector calls go through
    /// (`Engine::detect`), also from an engine with another repository
    /// (`with_repository`, gateway-run batch lines).
    detector_repository: Arc<dyn InferenceRepository>,
    limits: EngineLimits,
    /// Realtime session limits (`Engine::with_realtime_limits`).
    realtime: realtime::RealtimeLimits,
    /// Bounded trace recorder (`Engine::with_telemetry`); None disables
    /// tracing, in which case the request path never allocates a
    /// RequestTelemetry context or hashes a request id.
    recorder: Option<telemetry::Recorder>,
    /// Token-count windows, concurrency and clock of this process (`count`).
    counts: Arc<count::Counts>,
    /// Inserts of output decisions running at once (`output_check`).
    output_records: Arc<Semaphore>,
    /// Whether the guardrail step applies its per-key bound (not to
    /// gateway-run batch lines: their batch was accepted with a bounded line
    /// count, and a clean line never fails because others were refused).
    per_key_bound: bool,
    /// How long a request waits for its routing-health observation
    /// ([`HEALTH_WRITE_BOUND`]; only tests change it).
    health_write_bound: Duration,
}

/// The routing-health observation of an attempt is advisory: its request
/// waits for it at most this long, so a slow database never delays a reply.
/// A write that took longer is abandoned by the request; a statement already
/// on the server may still commit after the reply, and one not yet sent never
/// happens.
const HEALTH_WRITE_BOUND: Duration = Duration::from_millis(250);

impl Engine {
    /// How long a half-open route's probe slot is held at most: the
    /// request's own timeout and its settlement deadline.
    pub(crate) fn probe_hold(&self) -> Duration {
        self.limits.request_timeout + SETTLEMENT_DEADLINE
    }
    /// [`route_use`] for this engine's attempts, within the request's
    /// deadline: the probe slot it holds for `id` (held at most until the
    /// deadline and the settlement deadline), or `None` (the wait noted in
    /// `passed`) while the route cannot be used. `live` for an attempt after
    /// the first, whose plan is no longer fresh.
    async fn usable(
        &self,
        plan: &crate::routing::RoutePlan,
        id: Uuid,
        holder: Uuid,
        deadline: tokio::time::Instant,
        live: bool,
        passed: &mut Passed,
    ) -> Result<Option<Option<ProbeTicket>>, InferenceError> {
        let hold =
            deadline.saturating_duration_since(tokio::time::Instant::now()) + SETTLEMENT_DEADLINE;
        let used = timeout_at(
            deadline,
            route_use(&self.repository, plan, id, holder, hold, live),
        )
        .await
        .map_err(|_| InferenceError::Timeout)?;
        Ok(match used {
            RouteUse::Go(probe) => Some(probe),
            RouteUse::Busy(seconds) => {
                passed.cool(seconds);
                None
            }
            RouteUse::Drained(seconds) => {
                passed.drain(seconds);
                None
            }
        })
    }
    pub fn new(
        repository: Arc<dyn InferenceRepository>,
        registry: ProviderRegistry,
        limits: EngineLimits,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            limits.max_concurrent > 0
                && limits.max_concurrent <= Semaphore::MAX_PERMITS
                && !limits.request_timeout.is_zero()
                && limits.workloads.validate()
                && limits.audio.validate()
                && limits.counts_per_key_per_minute > 0
                && limits.counts_per_connection_per_minute > 0
                && limits.count_concurrency > 0
                && limits.count_concurrency <= Semaphore::MAX_PERMITS
                && (1..=Semaphore::MAX_PERMITS).contains(&limits.guardrail_output_records)
                && limits.guardrail_concurrency > 0
                && limits.guardrail_concurrency <= Semaphore::MAX_PERMITS,
            "invalid inference limits"
        );
        Ok(Self {
            detector_repository: repository.clone(),
            repository,
            registry,
            capacity: Arc::new(Semaphore::new(limits.max_concurrent)),
            guardrail_capacity: Arc::new(Semaphore::new(limits.guardrail_concurrency)),
            guardrail_shares: guardrail_share::Shares::new(limits.guardrail_concurrency),
            limits,
            realtime: realtime::RealtimeLimits::default(),
            recorder: None,
            counts: Arc::new(count::Counts::new(limits.count_concurrency)),
            output_records: Arc::new(Semaphore::new(limits.guardrail_output_records)),
            per_key_bound: true,
            health_write_bound: HEALTH_WRITE_BOUND,
        })
    }

    /// Concurrency permits not held by a request, a session or a detached
    /// write that still carries one.
    #[cfg(all(test, feature = "integration-tests"))]
    pub(crate) fn available_capacity(&self) -> usize {
        self.capacity.available_permits()
    }

    /// Attaches the bounded trace recorder (#98). None disables tracing for
    /// every request through this engine.
    pub fn with_telemetry(mut self, recorder: Option<telemetry::Recorder>) -> Self {
        self.recorder = recorder;
        self
    }

    /// The same engine (adapters, limits, deadlines) with another repository
    /// and its own capacity, for background work such as gateway-run batch
    /// lines (`jobs::runner`), whose admission differs from interactive
    /// requests but whose execution path must not.
    pub fn with_repository(
        &self,
        repository: Arc<dyn InferenceRepository>,
        max_concurrent: usize,
    ) -> Self {
        Self {
            repository,
            registry: self.registry.clone(),
            capacity: Arc::new(Semaphore::new(
                max_concurrent.clamp(1, Semaphore::MAX_PERMITS),
            )),
            guardrail_capacity: self.guardrail_capacity.clone(),
            guardrail_shares: self.guardrail_shares.clone(),
            detector_repository: self.detector_repository.clone(),
            limits: self.limits,
            realtime: self.realtime,
            // Background work (gateway-run batch lines) is out of scope for
            // interactive-generation tracing: never wrapped in telemetry,
            // same as every other non-interactive admission path.
            recorder: None,
            counts: self.counts.clone(),
            // Batch lines' output rows share the process's insert bound.
            output_records: self.output_records.clone(),
            per_key_bound: false,
            health_write_bound: self.health_write_bound,
        }
    }

    /// A test that reads a route's health right after a request ended makes
    /// the request wait this long for its observation instead of
    /// [`HEALTH_WRITE_BOUND`]: the request (a stream: its end) then finishes
    /// only after the observation committed, so the test reads the event
    /// itself rather than racing the advisory bound on a loaded host.
    #[cfg(all(test, feature = "integration-tests"))]
    pub(crate) fn with_health_write_bound(mut self, bound: Duration) -> Self {
        self.health_write_bound = bound;
        self
    }

    pub async fn execute(
        &self,
        principal: Principal,
        request: ChatRequest,
        request_id: Uuid,
    ) -> Result<ProviderOutput, InferenceError> {
        self.execute_protocol(principal, request, request_id, ApiProtocol::ChatCompletions)
            .await
    }

    pub async fn execute_protocol(
        &self,
        principal: Principal,
        request: ChatRequest,
        request_id: Uuid,
        protocol: ApiProtocol,
    ) -> Result<ProviderOutput, InferenceError> {
        let permit = guardrail_share::pooled(&self.capacity)?;
        let started = Instant::now();
        let deadline = started + self.limits.request_timeout;
        let labels = client::current();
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
        let deployments = timeout_at(
            deadline,
            self.repository
                .candidate_deployments(&principal, &request.model, request_id),
        )
        .await
        .map_err(|_| InferenceError::Timeout)??;
        if deployments.is_empty() {
            return Err(InferenceError::ModelUnavailable);
        }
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
        let checked = self.guard_generation(&principal, request, request_id, op, deadline);
        let (request, unadmitted, output, _) = checked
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
            permit: &permit,
            plan: &plan,
            protocol,
            streamed,
            output: output.as_ref(),
            operation: op,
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

    /// A planned route and its adapter; a plan naming a route that is not a
    /// candidate, or a provider with no adapter, is a configuration error.
    fn route_of<'a>(
        &self,
        candidates: &'a [Deployment],
        id: Uuid,
    ) -> Result<(&'a Deployment, Arc<dyn crate::providers::ProviderAdapter>), InferenceError> {
        let deployment = candidates
            .iter()
            .find(|d| d.id == id)
            .ok_or(InferenceError::Configuration)?;
        let adapter = self
            .registry
            .get(&deployment.provider)
            .ok_or(InferenceError::Configuration)?;
        Ok((deployment, adapter))
    }
}

/// The configured upstream model id as stored (1..=512 characters), else none.
fn upstream_snapshot(model: &str) -> Option<String> {
    (1..=512)
        .contains(&model.chars().count())
        .then(|| model.to_owned())
}

/// Settles one attempt's durable write (wrapping its real phase boundaries
/// as a `settlement` span, via [`begin_phase_group`]/[`end_phase_group`])
/// and records its `upstream.attempt` span, regardless of whether the
/// settlement write itself succeeded. Returns settlement's own result
/// unchanged so the caller can decide whether to fail over or return.
#[allow(clippy::too_many_arguments)]
async fn settle_attempt(
    telemetry: &mut RequestTelemetry,
    guard: &mut ExecutionGuard,
    outcome: Outcome,
    error: Option<InferenceError>,
    attempt_number: usize,
    attempt_wall_start: Option<u64>,
    attempt_id: Uuid,
    provider: &str,
    streamed: bool,
) -> Result<(), InferenceError> {
    let telemetry_outcome = match outcome {
        Outcome::Succeeded => telemetry::Outcome::Completed,
        Outcome::Failed => telemetry::Outcome::Error,
        Outcome::Cancelled => telemetry::Outcome::Cancelled,
    };
    let usage = guard.usage;
    let timings = guard.telemetry_now();
    // Captured here, before settlement's own (possibly slow, up to its 3s
    // timeout) write: `upstream.attempt` ends at the terminal upstream
    // outcome, never inflated by settlement's own duration. `settlement`
    // is recorded separately below with its own real
    // start/end from `begin_phase_group`/`end_phase_group`.
    let attempt_end = telemetry::now_unix_nanos();
    let group = begin_phase_group(telemetry);
    let buffer = group.as_ref().map(|(b, _, _)| b.clone());
    let result = guard.finish(outcome, error, buffer).await;
    end_phase_group(
        telemetry,
        group,
        telemetry::SpanName::Settlement,
        attempt_number,
    );
    if let Some(start) = attempt_wall_start
        && let Some(span) = attempt_span(
            telemetry,
            start,
            attempt_end,
            attempt_number,
            provider,
            streamed,
            attempt_id,
            telemetry_outcome,
            error,
            usage,
            &timings,
        )
    {
        telemetry.record(span);
    }
    result
}

/// How long a settlement may take: the one the request waits for and the
/// detached one of a cancelled request alike.
pub(crate) const SETTLEMENT_DEADLINE: Duration = Duration::from_secs(3);

/// A probe slot an attempt holds before its `ExecutionGuard` owns it. If the
/// attempt ends first (refused at admission, or the request dropped while it
/// was admitted), dropping the ticket frees the slot for the next request;
/// the guard takes the epoch over once it exists ([`Self::into_epoch`]).
pub(crate) struct ProbeTicket {
    repository: Arc<dyn InferenceRepository>,
    deployment: Uuid,
    holder: Uuid,
    epoch: Option<i64>,
}
impl ProbeTicket {
    /// A slot claimed outside the engine (a batch line, at dispatch) that its
    /// claimer frees if it ends before the engine takes it over.
    pub(crate) fn held(
        repository: Arc<dyn InferenceRepository>,
        deployment: Uuid,
        holder: Uuid,
        epoch: i64,
    ) -> Self {
        Self {
            repository,
            deployment,
            holder,
            epoch: Some(epoch),
        }
    }
    /// The slot's epoch, now the guard's to end.
    pub(crate) fn into_epoch(mut self) -> Option<i64> {
        self.epoch.take()
    }
}
impl Drop for ProbeTicket {
    fn drop(&mut self) {
        if let Some(epoch) = self.epoch.take() {
            let _ = end_probe_in_background(
                self.repository.clone(),
                self.deployment,
                epoch,
                false,
                self.holder,
            );
        }
    }
}

/// End a probe slot in the background, bounded like the advisory health
/// write: close the circuit (a stream's first content) or free the slot.
/// Both are fenced by `epoch`, so a slot that ended otherwise (a decision,
/// its expiry, a newer claim) is left alone; a write that never lands leaves
/// the slot to end at its expiry.
fn end_probe_in_background(
    repository: Arc<dyn InferenceRepository>,
    deployment: Uuid,
    epoch: i64,
    close: bool,
    execution_id: Uuid,
) -> Option<tokio::task::JoinHandle<()>> {
    let runtime = tokio::runtime::Handle::try_current().ok()?;
    Some(runtime.spawn(async move {
        let write = async {
            if close {
                repository.route_probe_close(deployment, epoch).await
            } else {
                repository.route_probe_release(deployment, epoch).await
            }
        };
        if !matches!(timeout(Duration::from_millis(250), write).await, Ok(Ok(()))) {
            tracing::warn!(execution_id = %execution_id, "routing probe update failed");
        }
    }))
}
struct ExecutionGuard {
    repository: Arc<dyn InferenceRepository>,
    id: Uuid,
    deployment_id: Uuid,
    started: Instant,
    /// Upstream dispatch (after admission): the origin of attempt timings.
    dispatched: Instant,
    usage: Usage,
    telemetry: AttemptTelemetry,
    finished: bool,
    health_observation: bool,
    /// How long `finish` waits for the routing-health observation.
    health_write_bound: Duration,
    /// The epoch of the half-open route's probe slot this attempt holds
    /// (`routing::claim_probe`); `None` once freed or when it holds none.
    probe: Option<i64>,
    /// The background close of the probe's circuit at its first content: the
    /// health write waits for it, so a later failure is an ordinary one.
    probe_closing: Option<tokio::task::JoinHandle<()>>,
    _permit: SharedPermit,
    /// The request's correlation id (#98), for the reconciliation log lines
    /// below only: `Some` only once a shared-workspace admission has
    /// already committed for this request, `None` for a personal workspace
    /// (never logged) or while telemetry is disabled. Never affects
    /// accounting; `x-request-id` is unchanged.
    log_trace_id: Option<LogTraceId>,
    #[cfg(test)]
    diagnostics: Option<crate::db::diagnostics::Handle>,
}
fn millis(d: Duration) -> u64 {
    d.as_millis().min(u64::MAX as u128) as u64
}
impl ExecutionGuard {
    /// Created right after durable admission, immediately before dispatch.
    fn new(
        repository: Arc<dyn InferenceRepository>,
        id: Uuid,
        deployment_id: Uuid,
        started: Instant,
        permit: SharedPermit,
        log_trace_id: Option<LogTraceId>,
        health_write_bound: Duration,
    ) -> Self {
        Self {
            repository,
            id,
            deployment_id,
            started,
            dispatched: Instant::now(),
            usage: Usage::default(),
            telemetry: AttemptTelemetry::default(),
            finished: false,
            health_observation: true,
            health_write_bound,
            probe: None,
            probe_closing: None,
            _permit: permit,
            log_trace_id,
            #[cfg(test)]
            diagnostics: crate::db::diagnostics::current(),
        }
    }
    /// Streams: the first delta carrying text or a tool call sets time to first token.
    /// It is also a probe's first content: the route is serving, so its circuit
    /// closes at once (`routing::close_probe`). An event without content (a
    /// role, a start or a keep-alive) does neither.
    fn first_token(&mut self, text: Option<&str>, tool_calls: &[types::ToolCallDelta]) {
        if self.telemetry.time_to_first_token_ms.is_none()
            && (text.is_some_and(|t| !t.is_empty()) || !tool_calls.is_empty())
        {
            self.telemetry.time_to_first_token_ms = Some(millis(self.dispatched.elapsed()));
            if let Some(epoch) = self.probe
                && self.probe_closing.is_none()
            {
                // The epoch stays: `finish` or `Drop` still frees a slot the
                // close did not end (a fenced no-op once it did).
                self.probe_closing = self.end_probe(epoch, true);
            }
        }
    }
    /// End this attempt's probe slot (`end_probe_in_background`).
    fn end_probe(&self, epoch: i64, close: bool) -> Option<tokio::task::JoinHandle<()>> {
        end_probe_in_background(
            self.repository.clone(),
            self.deployment_id,
            epoch,
            close,
            self.id,
        )
    }
    /// Telemetry as of now: generation time ends when the attempt finishes.
    fn telemetry_now(&self) -> AttemptTelemetry {
        AttemptTelemetry {
            generation_ms: self
                .telemetry
                .generation_ms
                .or(Some(millis(self.dispatched.elapsed()))),
            ..self.telemetry
        }
    }
    fn record(&self, outcome: Outcome, error: Option<InferenceError>) -> ExecutionFinish {
        ExecutionFinish {
            id: self.id,
            outcome,
            error,
            usage: self.usage,
            elapsed_ms: self.started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        }
    }
    async fn finish(
        &mut self,
        outcome: Outcome,
        error: Option<InferenceError>,
        phases: Option<Arc<Mutex<telemetry::PhaseBuffer>>>,
    ) -> Result<(), InferenceError> {
        // Marked before the write starts: from here the settlement write is the
        // only owner of this attempt's accounting, and `Drop` never settles it.
        self.finished = true;
        let result = self.settle_to_completion(outcome, error, phases).await;
        // The probe's circuit closed at its first content before this result
        // is recorded (bounded: the close is).
        if let Some(closing) = self.probe_closing.take() {
            let _ = closing.await;
        }
        // Health is advisory; a failed health write never discards a durably accounted response.
        // The probe's result is recorded as the probe's (it decides).
        let (repository, deployment, probe) =
            (self.repository.clone(), self.deployment_id, self.probe);
        let write = async move {
            match probe {
                Some(epoch) => {
                    repository
                        .route_probe_result(deployment, error, epoch)
                        .await
                }
                None => repository.route_result(deployment, error).await,
            }
        };
        if self.health_observation
            && outcome != Outcome::Cancelled
            && !matches!(timeout(self.health_write_bound, write).await, Ok(Ok(())))
        {
            tracing::warn!(execution_id=%self.id, trace_id = self.log_trace_id.as_ref().map(LogTraceId::as_str), "routing health update failed");
        }
        // A probe the health write decided has no slot left; one it did not
        // decide (no health signal, cancelled, or a write that failed) frees it.
        if let Some(epoch) = self.probe.take() {
            let _ = self.end_probe(epoch, false);
        }
        result
    }
}
impl Drop for ExecutionGuard {
    fn drop(&mut self) {
        if let Some(epoch) = self.probe.take() {
            let _ = self.end_probe(epoch, false);
        }
        if self.finished {
            return;
        }
        let repository = self.repository.clone();
        let record = self.record(Outcome::Cancelled, None);
        let telemetry = self.telemetry_now();
        let log_trace_id = self.log_trace_id.clone();
        // A detector call's permit and workspace share stay held until its
        // cancellation settles (`Engine::try_detect`); a client's go back now.
        let held = self
            ._permit
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take_if(|h| h.1.is_some());
        // Network work is dropped synchronously. Only best-effort accounting is detached.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let execution_id = record.id;
            // Construct only the future here; its unchanged deadline starts inside the owner task.
            let settlement = async move {
                timeout(
                    SETTLEMENT_DEADLINE,
                    repository.finish_attempt(&record, &telemetry),
                )
                .await
            };
            let settlement = crate::db::accounting_failure::cancellation_settlement(settlement);
            #[cfg(test)]
            let settlement = crate::db::diagnostics::settlement(
                self.diagnostics.clone(),
                crate::db::diagnostics::Stage::CancellationSettlement,
                settlement,
            );
            runtime.spawn(async move {
                let _held = held;
                let finished = settlement.await;
                if finished.is_err() {
                    crate::metrics::METRICS.observe_settlement(crate::metrics::Settlement::Held);
                }
                if !matches!(finished, Ok(Ok(()))) {
                    tracing::error!(execution_id = %execution_id, trace_id = log_trace_id.as_ref().map(LogTraceId::as_str), "cancelled inference finalization failed; reconciliation required");
                    // Cancellation never carries a trace id (#294): only the
                    // explicit `finish` path above is generation-finalization-proven.
                    crate::ops_log::emit(crate::ops_log::OpsEvent::FinalizationNeedsReconciliation {
                        finalizer: crate::ops_log::Finalizer::GenerationCancel,
                        trace: None,
                    });
                }
            });
        }
    }
}

#[cfg(all(test, feature = "integration-tests"))]
pub(crate) mod admission_validation_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod count_db_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod detector_call_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod drain_e2e_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod guardrail_db_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod guardrail_inner_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod guardrail_limits_db_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod guardrail_output_db_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod guardrail_redact_db_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod guardrail_unread_db_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod residency_race_tests;
mod route_use;
#[cfg(all(test, feature = "integration-tests"))]
mod systemone_guard_tests;
use route_use::after;
pub(crate) use route_use::{Passed, RouteUse, exhausted, route_use};
#[cfg(all(test, feature = "integration-tests"))]
mod probe_e2e_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod settlement_disconnect_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod steering_tests;
#[cfg(test)]
mod telemetry_tests;
#[cfg(test)]
mod tests;
#[cfg(all(test, feature = "integration-tests"))]
mod unsent_tests;
