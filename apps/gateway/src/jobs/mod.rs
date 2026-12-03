//! Async jobs: video generation and batches (see `docs/async-jobs.md` and
//! `docs/batches.md`).
//!
//! Batches (0021) run any model: [`batch`] validates the gateway input file
//! and admits the batch; [`native`] runs it on a provider batch API when every
//! line routes to one deployment whose adapter supports it; otherwise
//! [`runner`] executes each line through the inference engine with its own
//! reservation.
//!
//! A job is **one upstream attempt** with one durable execution and
//! reservation, admitted through the ordinary `governance` functions when the
//! job is created and settled through `governance::finish` when the provider
//! reports a terminal state (by the background poller or a client read).
//! Settlement is idempotent; unknown usage keeps the hold. The job table
//! (`async_jobs`, migration 0016) holds metadata only: never prompts, batch
//! lines, outputs, metadata values or messages.
//!
//! Ownership: a job belongs to the creating workspace. Every lookup filters
//! by the principal's workspace, so another workspace's id is "not found".
//! Client ids are gateway ids; upstream ids never leave the gateway.
pub mod batch;
pub(crate) mod content_bounds;
pub(crate) mod fence;
pub(crate) mod io;
pub(crate) mod lines;
pub mod native;
pub mod plan;
pub mod poller;
pub mod runner;
pub mod schedule;
mod store;
pub mod types;
pub mod video;
mod video_delete;
pub mod video_output;
mod video_route;

use gateway_datetime_compat::UtcInstant;
use std::{
    sync::{Arc, OnceLock},
    time::Duration,
};

use gateway_datetime_compat::SignedDuration as TimeDelta;
use uuid::Uuid;

use crate::{
    auth::Principal,
    billing::MeterUsage,
    filestore::{FileStorage, FileStoreRuntime},
    inference::{
        Engine,
        error::InferenceError,
        repository::{ExecutionFinish, ExecutionStart, InferenceRepository, Outcome},
        types::{ApiProtocol, Deployment, Usage},
        workload::WorkloadAdmission,
    },
    providers::{ProviderAdapter, ProviderRegistry},
    store::Store,
};
pub use store::{BatchMode, JobRow};
pub(crate) use store::{NewBatch, insert_batch};
/// Columns of [`JobRow`] (management reads).
pub(crate) fn job_columns() -> &'static str {
    store::JOB_COLUMNS
}
use types::*;

/// The mark of a job whose provider id the server gave another job too.
pub(crate) const UPSTREAM_ID_REUSED: &str = "upstream_id_reused";
/// Video jobs are polled (and their lease kept) for at most this long.
pub const VIDEO_POLL_WINDOW: TimeDelta = TimeDelta::hours(6);
/// Batches: the 24 h completion window plus finalization.
pub const BATCH_POLL_WINDOW: TimeDelta = TimeDelta::hours(26);
/// Lease grace beyond the poll deadline before reconciliation marks the
/// reservation unknown (hold retained).
pub(crate) const LEASE_GRACE: TimeDelta = TimeDelta::minutes(10);
/// Upstream deadline of one job call (create, retrieve, cancel, delete).
const CALL_TIMEOUT: Duration = Duration::from_secs(60);
/// Deadline of one streamed batch upload.
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Server configuration of async jobs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobLimits {
    /// `GATEWAY_JOB_POLL_INTERVAL_SECONDS` (default 30, `0` disables, ≤ 3600).
    pub poll_interval: Option<Duration>,
    /// `GATEWAY_MAX_BODY_BYTES_VIDEOS` (default 2 MiB, 1 KiB–64 MiB).
    pub video_body_bytes: usize,
    /// `GATEWAY_MAX_BATCH_FILE_BYTES` (default 200 MiB, 1 KiB–512 MiB).
    pub batch_file_bytes: u64,
    /// `GATEWAY_BATCH_MAX_OUTPUT_SCAN_BYTES` (default 1 GiB, 1 MiB–16 GiB).
    pub output_scan_bytes: u64,
    /// `GATEWAY_BATCH_WORKERS` (default 4, 0 disables the gateway-run
    /// runner, ≤ 256): lines executing at once across all gateway-run batches.
    pub batch_workers: usize,
    /// `GATEWAY_BATCH_CONCURRENCY` (default 2, 1–64): lines of one batch
    /// executing at once.
    pub batch_concurrency: usize,
    /// `GATEWAY_JOB_POLL_CONCURRENCY` (default 4, 1–32): provider jobs one
    /// process refreshes at once.
    pub poll_concurrency: usize,
}
const MIB: u64 = 1024 * 1024;
impl Default for JobLimits {
    fn default() -> Self {
        Self {
            poll_interval: Some(Duration::from_secs(30)),
            video_body_bytes: 2 * MIB as usize,
            batch_file_bytes: 200 * MIB,
            output_scan_bytes: 1024 * MIB,
            batch_workers: 4,
            batch_concurrency: 2,
            poll_concurrency: 4,
        }
    }
}
impl JobLimits {
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let mut limits = Self::default();
        let int = |name: &str| -> anyhow::Result<Option<u64>> {
            get(name)
                .map(|v| {
                    v.trim()
                        .parse::<u64>()
                        .map_err(|_| anyhow::anyhow!("{name} must be a non-negative integer"))
                })
                .transpose()
        };
        if let Some(n) = int("GATEWAY_JOB_POLL_INTERVAL_SECONDS")? {
            anyhow::ensure!(
                n <= 3600,
                "GATEWAY_JOB_POLL_INTERVAL_SECONDS must be 0..=3600"
            );
            limits.poll_interval = (n > 0).then(|| Duration::from_secs(n));
        }
        if let Some(n) = int("GATEWAY_MAX_BODY_BYTES_VIDEOS")? {
            anyhow::ensure!(
                (1024..=64 * MIB).contains(&n),
                "GATEWAY_MAX_BODY_BYTES_VIDEOS out of range"
            );
            limits.video_body_bytes = n as usize;
        }
        if let Some(n) = int("GATEWAY_MAX_BATCH_FILE_BYTES")? {
            anyhow::ensure!(
                (1024..=512 * MIB).contains(&n),
                "GATEWAY_MAX_BATCH_FILE_BYTES out of range"
            );
            limits.batch_file_bytes = n;
        }
        if let Some(n) = int("GATEWAY_BATCH_MAX_OUTPUT_SCAN_BYTES")? {
            anyhow::ensure!(
                (MIB..=16 * 1024 * MIB).contains(&n),
                "GATEWAY_BATCH_MAX_OUTPUT_SCAN_BYTES out of range"
            );
            limits.output_scan_bytes = n;
        }
        if let Some(n) = int("GATEWAY_BATCH_WORKERS")? {
            anyhow::ensure!(n <= 256, "GATEWAY_BATCH_WORKERS must be 0..=256");
            limits.batch_workers = n as usize;
        }
        if let Some(n) = int("GATEWAY_BATCH_CONCURRENCY")? {
            anyhow::ensure!(
                (1..=64).contains(&n),
                "GATEWAY_BATCH_CONCURRENCY must be 1..=64"
            );
            limits.batch_concurrency = n as usize;
        }
        if let Some(n) = int("GATEWAY_JOB_POLL_CONCURRENCY")? {
            anyhow::ensure!(
                (1..=32).contains(&n),
                "GATEWAY_JOB_POLL_CONCURRENCY must be 1..=32"
            );
            limits.poll_concurrency = n as usize;
        }
        Ok(limits)
    }
}
static LIMITS: OnceLock<JobLimits> = OnceLock::new();
/// Set the process configuration once at startup (before serving).
pub fn configure(limits: JobLimits) -> anyhow::Result<()> {
    LIMITS
        .set(limits)
        .map_err(|_| anyhow::anyhow!("job limits already configured"))
}
pub fn limits() -> JobLimits {
    LIMITS.get().copied().unwrap_or_default()
}

/// Job operation failure: unknown/foreign ids are `NotFound`, operations
/// invalid for the job's state are `Conflict` (code, message).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobError {
    NotFound,
    Conflict(&'static str, &'static str),
    /// A client error with a specific code and fixed message (HTTP 400).
    Invalid(&'static str, &'static str),
    /// A client error naming the request parameter it is about (HTTP 400):
    /// code, message, parameter.
    InvalidParameter(
        &'static str,
        &'static str,
        crate::inference::error::FieldName,
    ),
    /// The object exists but its content is gone for good (HTTP 410): code,
    /// message, and the reason code when there is one.
    Gone(&'static str, &'static str, Option<&'static str>),
    /// Visible but not the caller's to change: delete or cancel needs the
    /// creating user, a workspace owner/admin or a service-account key (HTTP 403).
    Forbidden(&'static str, &'static str),
    Inference(InferenceError),
}
impl From<InferenceError> for JobError {
    fn from(e: InferenceError) -> Self {
        Self::Inference(e)
    }
}
impl From<sqlx::Error> for JobError {
    fn from(_: sqlx::Error) -> Self {
        Self::Inference(InferenceError::Storage)
    }
}
pub type JobResult<T> = Result<T, JobError>;

/// The job service: storage, adapters and deadlines; batches also need the
/// file store (inputs, results) and the engine (gateway-run lines).
#[derive(Clone)]
pub struct Jobs {
    pub(crate) store: Store,
    pub(crate) registry: ProviderRegistry,
    pub(crate) limits: JobLimits,
    pub(crate) files: Option<FileStorage>,
    pub(crate) engine: Option<Engine>,
    /// Approved local endpoints: batch scheduling reads server load signals
    /// only from their origins (pinned addresses).
    pub(crate) approvals: Option<Arc<crate::providers::local::endpoints::ApprovedEndpoints>>,
    /// Video output downloads at once: half the poll slots, at least one
    /// (`video_output::refresh_output`).
    pub(crate) downloads: Arc<tokio::sync::Semaphore>,
    /// Test-only counters proving `plan::every_candidate_route_refuses`'s
    /// model-level lookups are memoized at most once per scan (#238
    /// follow-up), not once per explicit-maximum line. Never read outside
    /// tests; production builds never allocate or touch this.
    #[cfg(test)]
    pub(crate) plan_lookup_counts: Arc<plan::PlanLookupCounts>,
    /// Test-only count of batch dispatch backoffs (`RunState::rate_limited`),
    /// so tests assert "no backoff happened" deterministically instead of by
    /// wall-clock time (#243). Never read outside tests.
    #[cfg(test)]
    pub(crate) rate_limit_pauses: Arc<std::sync::atomic::AtomicUsize>,
    /// Test-only pause between a finishing run's result files and recording
    /// the batch as finished. Never used outside tests.
    #[cfg(test)]
    pub(crate) finalize_hold: Arc<FinalizeHold>,
    /// Test-only: the next finished line of a run turns it soft-lost.
    #[cfg(test)]
    pub(crate) soft_loss: Arc<std::sync::atomic::AtomicBool>,
    /// Test-only age after which a run's buffered results are flushed as a
    /// segment (the production age is the runner's `SEGMENT_AGE`; `None`
    /// keeps it). A test that asserts results are not yet flushed while a
    /// later line waits for a plan sets an age no planning delay can reach.
    #[cfg(test)]
    pub(crate) segment_age: Option<std::time::Duration>,
    /// Test-only lease term and renewal period of a poller claim (the
    /// production values are [`poller::PollLease::DEFAULT`]).
    #[cfg(test)]
    pub(crate) poll_lease: poller::PollLease,
    /// Test-only pause of the next native collection after it recorded its
    /// results and before it settles. Never used outside tests.
    #[cfg(test)]
    pub(crate) settle_hold: Arc<FinalizeHold>,
    /// Test-only grace of a started native submission (the production value
    /// is [`native::SUBMIT_GRACE`]).
    #[cfg(test)]
    pub(crate) submit_grace: TimeDelta,
    /// Test-only count of poller claim statements.
    #[cfg(test)]
    pub(crate) claim_statements: Arc<std::sync::atomic::AtomicUsize>,
    /// Test-only: this many next poller claims come back empty.
    #[cfg(test)]
    pub(crate) empty_claims: Arc<std::sync::atomic::AtomicUsize>,
    /// Test-only count of native finishes counted in the batch metrics.
    #[cfg(test)]
    pub(crate) finish_metrics: Arc<std::sync::atomic::AtomicUsize>,
    /// Test-only counts of lease renewals by outcome (`poller::Renewal`).
    #[cfg(test)]
    pub(crate) renewal_counts: Arc<[std::sync::atomic::AtomicUsize; 3]>,
    /// Test-only pause of the next poller claim before its statement.
    #[cfg(test)]
    pub(crate) claim_hold: Arc<FinalizeHold>,
    /// Test-only: the poller claim statement with this number (1-based,
    /// counted in `claim_statements`) fails; 0 for none.
    #[cfg(test)]
    pub(crate) failing_claim: Arc<std::sync::atomic::AtomicUsize>,
    /// Test-only: this many next poller refreshes panic.
    #[cfg(test)]
    pub(crate) panicking_refreshes: Arc<std::sync::atomic::AtomicUsize>,
    /// Test-only create grace of a video without a provider id (the
    /// production value is [`video::VIDEO_CREATE_GRACE`]).
    #[cfg(test)]
    pub(crate) video_create_grace: TimeDelta,
}
/// The next finishing run waits here once armed (tests).
#[cfg(test)]
#[derive(Default)]
pub(crate) struct FinalizeHold {
    armed: std::sync::atomic::AtomicBool,
    reached: tokio::sync::Notify,
    go: tokio::sync::Notify,
}
#[cfg(test)]
impl FinalizeHold {
    #[cfg(feature = "integration-tests")]
    pub(crate) fn arm(&self) {
        self.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    #[cfg(feature = "integration-tests")]
    pub(crate) async fn reached(&self) {
        self.reached.notified().await;
    }
    #[cfg(feature = "integration-tests")]
    pub(crate) fn release(&self) {
        self.go.notify_one();
    }
    pub(crate) async fn pause(&self) {
        if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.reached.notify_one();
            self.go.notified().await;
        }
    }
}
impl Jobs {
    pub fn new(store: Store, engine: &Engine) -> Self {
        let mut jobs = Self::with(store, engine.registry().clone(), limits());
        jobs.engine = Some(engine.clone());
        jobs
    }
    pub fn with(store: Store, registry: ProviderRegistry, limits: JobLimits) -> Self {
        Self {
            store,
            registry,
            limits,
            files: None,
            engine: None,
            approvals: None,
            downloads: Arc::new(tokio::sync::Semaphore::new(
                (limits.poll_concurrency.max(1) / 2).max(1),
            )),
            #[cfg(test)]
            plan_lookup_counts: Arc::new(plan::PlanLookupCounts::default()),
            #[cfg(test)]
            rate_limit_pauses: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            finalize_hold: Arc::default(),
            #[cfg(test)]
            soft_loss: Arc::default(),
            #[cfg(test)]
            segment_age: None,
            #[cfg(test)]
            poll_lease: poller::PollLease::DEFAULT,
            #[cfg(test)]
            settle_hold: Arc::default(),
            #[cfg(test)]
            submit_grace: native::SUBMIT_GRACE,
            #[cfg(test)]
            claim_statements: Arc::default(),
            #[cfg(test)]
            empty_claims: Arc::default(),
            #[cfg(test)]
            finish_metrics: Arc::default(),
            #[cfg(test)]
            renewal_counts: Arc::default(),
            #[cfg(test)]
            claim_hold: Arc::default(),
            #[cfg(test)]
            failing_claim: Arc::default(),
            #[cfg(test)]
            panicking_refreshes: Arc::default(),
            #[cfg(test)]
            video_create_grace: video::VIDEO_CREATE_GRACE,
        }
    }
    /// Attach the approved local endpoints (batch scheduling load signals).
    pub fn with_approvals(
        mut self,
        approvals: crate::providers::local::endpoints::ApprovedEndpoints,
    ) -> Self {
        self.approvals = Some(Arc::new(approvals));
        self
    }
    /// Attach the file store (batch inputs and results).
    pub fn with_files(mut self, runtime: Option<FileStoreRuntime>) -> Self {
        self.files = runtime.map(|r| FileStorage::new(self.store.clone(), r));
        self
    }
    /// Attach the engine that runs gateway-run batch lines.
    pub fn with_engine(mut self, engine: Engine) -> Self {
        self.engine = Some(engine);
        self
    }
    pub(crate) fn files(&self) -> JobResult<&FileStorage> {
        self.files.as_ref().ok_or(JobError::Invalid(
            "batch_files_disabled",
            "Batches need the gateway file store with batch files allowed",
        ))
    }

    /// Route a new job: live catalog/key filtering, protocol and adapter
    /// capability gating, then the route plan's first candidate (async jobs
    /// never fail over: a job is one attempt).
    pub(crate) async fn select(
        &self,
        principal: &Principal,
        model: &str,
        protocol: ApiProtocol,
        request_id: Uuid,
        supports: impl Fn(&dyn ProviderAdapter, &Deployment) -> bool,
    ) -> Result<(Deployment, Arc<dyn ProviderAdapter>), InferenceError> {
        let deployments = self.store.deployments(principal, model).await?;
        if deployments.is_empty() {
            return Err(InferenceError::ModelUnavailable);
        }
        let candidates: Vec<_> = deployments
            .into_iter()
            .filter(|d| {
                d.supported_protocols.iter().any(|p| p == protocol.as_str())
                    && self
                        .registry
                        .get(&d.provider)
                        .is_some_and(|a| a.supports_protocol(protocol) && supports(a.as_ref(), d))
            })
            .collect();
        if candidates.is_empty() {
            return Err(InferenceError::Unsupported);
        }
        let plan = self
            .store
            .route_plan(principal, model, &candidates, request_id)
            .await?;
        // The plan's health may be up to `HEALTH_TTL` old: each route is read
        // again (its drain as it is now) before it is chosen, and a drained
        // one is passed over, as an interactive request passes over a route
        // admission refuses as drained.
        let mut drained = None;
        let mut chosen = None;
        for id in &plan.deployment_ids {
            self.store.caches.forget_health(*id);
            match crate::routing::route_state(&self.store, *id).await? {
                crate::routing::RouteState::Drained(seconds) => {
                    drained = Some(match (drained.flatten(), seconds) {
                        (Some(a), Some(b)) => Some(std::cmp::min(a, b)),
                        (a, b) => a.or(b),
                    });
                }
                _ => {
                    chosen = Some(*id);
                    break;
                }
            }
        }
        let id = match (chosen, drained) {
            (Some(id), _) => id,
            (None, Some(seconds)) => return Err(InferenceError::RouteDrained(seconds)),
            (None, None) => return Err(InferenceError::ModelUnavailable),
        };
        let target = candidates
            .into_iter()
            .find(|d| d.id == id)
            .ok_or(InferenceError::Configuration)?;
        let adapter = self
            .registry
            .get(&target.provider)
            .ok_or(InferenceError::Configuration)?;
        Ok((target, adapter))
    }

    /// Durable admission of one job attempt (execution + reservation), with a
    /// short lease that is extended once the provider accepted the job.
    pub(crate) async fn admit(
        &self,
        principal: Principal,
        execution: Uuid,
        model: &str,
        target: &Deployment,
        admission: &WorkloadAdmission,
        video: Option<&crate::governance::VideoCheck>,
    ) -> Result<Attempt, InferenceError> {
        let upstream_model = (1..=512)
            .contains(&target.upstream_model.chars().count())
            .then(|| target.upstream_model.clone());
        // Covers the create call; extended to the poll deadline on acceptance.
        let lease_seconds = CALL_TIMEOUT.as_secs() as i64 + 60;
        let start = ExecutionStart {
            id: execution,
            root_request_id: execution,
            attempt_number: 1,
            principal,
            deployment_id: target.id,
            provider: target.provider.clone(),
            model: model.to_owned(),
            streamed: false,
            upstream_model,
            client: crate::inference::client::current(),
            // One attempt, never failed over: the model's required
            // residency is still checked at admission.
            route_residency: None,
            guardrail_parent: None,
        };
        let admitted_at = match video {
            Some(check) => {
                crate::governance::admit_video_for_deployment_at(
                    &self.store,
                    &start,
                    admission,
                    lease_seconds,
                    target,
                    check,
                )
                .await?
            }
            None => {
                crate::governance::admit_workload_for_deployment_at(
                    &self.store,
                    &start,
                    admission,
                    lease_seconds,
                    target,
                )
                .await?
            }
        };
        Ok(Attempt {
            store: self.store.clone(),
            id: execution,
            admitted_at,
            started: std::time::Instant::now(),
            done: false,
        })
    }

    /// The pinned deployment of an existing job. Client-initiated calls and
    /// polling require the connection to still be enabled (an operator's
    /// kill switch); the provider kind must not have changed.
    pub(crate) async fn target(
        &self,
        job: &JobRow,
    ) -> Result<(Deployment, Arc<dyn ProviderAdapter>), InferenceError> {
        // The server answered another job's create with this job's id: what
        // it holds behind the id may be another workspace's video, so it is
        // never asked about it again (`store::record_video_upstream`). The
        // mark is read again with the deployment, in the statement before
        // the call, never only from `job`, which may predate it.
        if job.error_code.as_deref() == Some(UPSTREAM_ID_REUSED) {
            return Err(InferenceError::InvalidUpstream);
        }
        let target = store::target(&self.store, job.id, job.deployment_id)
            .await
            .map_err(|_| InferenceError::Storage)?;
        let Some(target) = target else {
            let now = store::reload(&self.store, job.id)
                .await
                .map_err(|_| InferenceError::Storage)?;
            return Err(if now.error_code.as_deref() == Some(UPSTREAM_ID_REUSED) {
                InferenceError::InvalidUpstream
            } else {
                InferenceError::ModelUnavailable
            });
        };
        let target = Some(target)
            .filter(|d| d.provider == job.provider)
            .ok_or(InferenceError::ModelUnavailable)?;
        let adapter = self
            .registry
            .get(&target.provider)
            .ok_or(InferenceError::Configuration)?;
        Ok((target, adapter))
    }

    /// Record a terminal observation's accounting exactly once. A replay of an
    /// identical finish is success. A reservation that is no longer pending
    /// (lease expired, reconciled) is left untouched.
    pub(crate) async fn settle(&self, job: &JobRow, finish: Settlement) -> JobResult<()> {
        if job.settled_at.is_some() {
            return Ok(());
        }
        let pending = store::reservation_pending(&self.store, job.execution_id).await?;
        if pending {
            let elapsed = (UtcInstant::now() - job.created_at)
                .whole_milliseconds()
                .max(0) as u64;
            let record = ExecutionFinish {
                id: job.execution_id,
                outcome: finish.outcome,
                error: finish.error,
                usage: finish.usage,
                elapsed_ms: elapsed,
            };
            // The durable upstream id proves acceptance for videos and native/
            // legacy batches. Submission errors have no id and may still be
            // explicit pre-processing rejections; preserve that distinction.
            if job.upstream_id.is_some() {
                crate::governance::finish_accepted_job(&self.store, &record).await?;
            } else {
                crate::governance::finish(&self.store, &record).await?;
            }
        } else {
            tracing::warn!(job_id = %job.id, "job reservation no longer pending; settlement left to reconciliation");
        }
        store::mark_settled(&self.store, job.id).await?;
        Ok(())
    }
}

/// Accounting of a terminal job observation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Settlement {
    pub outcome: Outcome,
    pub error: Option<InferenceError>,
    pub usage: Usage,
}

/// Meter usage of a non-text job: every non-video meter is a semantic zero,
/// one upstream request, and the observed video duration (or unknown).
pub(crate) fn video_meters(video_ms: Option<u64>) -> MeterUsage {
    MeterUsage {
        output_images: Some(0),
        input_characters: Some(0),
        input_audio_seconds_ms: Some(0),
        output_audio_seconds_ms: Some(0),
        search_units: Some(0),
        requests: Some(1),
        output_video_seconds_ms: video_ms,
    }
}
/// Request-derived unit ceilings (`requests`, video ms; other meters 0).
pub(crate) fn unit_ceilings(requests: u64, video_ms: u64) -> MeterUsage {
    MeterUsage {
        requests: Some(requests),
        output_video_seconds_ms: Some(video_ms),
        ..video_meters(Some(video_ms))
    }
}

/// An admitted attempt whose upstream create call is in flight. Dropping it
/// unfinished (client disconnect) records a cancelled attempt; the hold is
/// kept because the provider may still have accepted the job.
pub(crate) struct Attempt {
    store: Store,
    id: Uuid,
    pub(crate) admitted_at: UtcInstant,
    started: std::time::Instant,
    done: bool,
}
impl Attempt {
    fn record(&self, outcome: Outcome, error: Option<InferenceError>) -> ExecutionFinish {
        ExecutionFinish {
            id: self.id,
            outcome,
            error,
            usage: Usage::default(),
            elapsed_ms: self.started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        }
    }
    /// The provider did not accept the job: record the failed attempt. Says
    /// whether it was recorded.
    pub(crate) async fn fail(mut self, error: InferenceError) -> (InferenceError, bool) {
        self.done = true;
        let record = self.record(Outcome::Failed, Some(error));
        let recorded = crate::governance::finish(&self.store, &record)
            .await
            .is_ok();
        if !recorded {
            tracing::error!(execution_id = %self.id, "job attempt finalization failed; reconciliation required");
            // Job events remain uncorrelated (#294): no trace id.
            crate::ops_log::emit(crate::ops_log::OpsEvent::FinalizationNeedsReconciliation {
                finalizer: crate::ops_log::Finalizer::JobFail,
                trace: None,
            });
        }
        (error, recorded)
    }
    /// The job failed before any request to the provider was sent (its
    /// record could not be written, or its create built no request): a known
    /// zero (`governance::settlement`, `nothing_sent`).
    /// Says whether the attempt was recorded.
    pub(crate) async fn fail_unsent(mut self, error: InferenceError) -> (InferenceError, bool) {
        self.done = true;
        let record = self.record(Outcome::Failed, Some(error));
        let telemetry = crate::inference::repository::AttemptTelemetry {
            nothing_sent: true,
            ..Default::default()
        };
        let recorded = crate::governance::finish_with_telemetry(&self.store, &record, &telemetry)
            .await
            .is_ok();
        if !recorded {
            tracing::error!(execution_id = %self.id, "job attempt finalization failed; reconciliation required");
            crate::ops_log::emit(crate::ops_log::OpsEvent::FinalizationNeedsReconciliation {
                finalizer: crate::ops_log::Finalizer::JobFail,
                trace: None,
            });
        }
        (error, recorded)
    }
    /// The provider accepted the job; settlement follows its terminal state.
    pub(crate) fn accepted(mut self) {
        self.done = true;
    }
}
impl Drop for Attempt {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let store = self.store.clone();
        let record = self.record(Outcome::Cancelled, None);
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                if crate::governance::finish(&store, &record).await.is_err() {
                    tracing::error!(execution_id = %record.id, "cancelled job attempt finalization failed; reconciliation required");
                    crate::ops_log::emit(crate::ops_log::OpsEvent::FinalizationNeedsReconciliation {
                        finalizer: crate::ops_log::Finalizer::JobCancel,
                        trace: None,
                    });
                }
            });
        }
    }
}

/// Bounded upstream call.
pub(crate) async fn call<T>(
    future: impl std::future::Future<Output = Result<T, InferenceError>>,
) -> Result<T, InferenceError> {
    tokio::time::timeout(CALL_TIMEOUT, future)
        .await
        .map_err(|_| InferenceError::Timeout)?
}

#[cfg(all(test, feature = "integration-tests"))]
mod batch_tests;
#[cfg(all(test, feature = "integration-tests"))]
pub(crate) mod db_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod provider_cost_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod residency_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod schedule_db_tests;
#[cfg(test)]
mod tests;
#[cfg(all(test, feature = "integration-tests"))]
mod video_contract_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod video_output_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod video_routing_tests;
