//! Durable per-attempt accounting. Lock order: [`locks`] (catalog lock, then
//! scoped authority locks, then the reservation row, then totals/counter rows
//! in primary-key order). Admission and settlement never take the
//! installation row.
use crate::{
    billing::{
        self, BillingUsage, CachePricing, CacheRate, CostBreakdown, MeterUsage, MeterVariant,
        v3::{MaxUnits, PriceLines},
    },
    inference::{
        error::{InferenceError, LimitScope},
        repository::{ExecutionFinish, ExecutionStart, Outcome},
        types::{ApiProtocol, ChatRequest, Deployment, EmbeddingRequest, Usage, WorkloadKind},
        workload::{OutputReservation, WorkloadAdmission},
    },
    store::Store,
};
use gateway_datetime_compat::UtcInstant;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;
type Tx<'a> = Transaction<'a, Postgres>;
fn storage(error: sqlx::Error) -> InferenceError {
    storage_at(crate::db::accounting_failure::storage_error, error)
}
/// As [`storage`], for a failed start of an accounting transaction (#389).
fn begin_storage(error: sqlx::Error) -> InferenceError {
    storage_at(crate::db::accounting_failure::begin_error, error)
}
/// As [`storage`], for a statement run straight on the pool, outside a
/// transaction: without a connection it is a failed start (#389).
fn pool_storage(error: sqlx::Error) -> InferenceError {
    storage_at(crate::db::accounting_failure::pool_statement_error, error)
}
fn storage_at(signal: fn(&sqlx::Error), error: sqlx::Error) -> InferenceError {
    #[cfg(test)]
    crate::db::diagnostics::observe_sqlx(crate::db::diagnostics::Stage::GovernanceStorage, &error);
    // A deadlock victim may be re-run (`locks::retry_deadlocks`), which
    // reports the failure itself once the re-runs are used up (#389).
    if !locks::note(&error) {
        signal(&error);
    }
    InferenceError::Storage
}
/// A private submodule so [`SharedEligibilityCommitted`]'s own tuple field
/// (and therefore `SharedEligibilityCommitted(())` construction) is scoped
/// to this submodule alone, not to the whole `governance` module tree.
/// A private field on a struct defined directly
/// in `governance.rs` would be constructible from *every* submodule
/// declared there (`batch`, `jobs`, `locks`, `pressure`, `rates`, `totals`,
/// `realtime`): Rust grants a private item's defining module *and all of
/// that module's descendants* access, and those submodules are all
/// descendants of `governance`. Nesting one level down shrinks that
/// descendant set to `proof` itself, which has none.
mod proof {
    /// Proof, for [`crate::telemetry::mark_shared`], that this exact
    /// module's own commit branch of `admit_unobserved` resolved
    /// shared-workspace trace eligibility. The struct's *type name* is
    /// `pub(crate)` only so it can be re-exported from `governance` (see
    /// below) and named in `telemetry::mark_shared`'s signature; its
    /// unnamed tuple field has ordinary default (private) visibility,
    /// which Rust scopes to this `proof` submodule alone (it has no
    /// descendants), so `SharedEligibilityCommitted(())` can only ever be
    /// written here. `committed_shared` is `pub(super)` - the narrowest
    /// visibility that still lets `governance.rs`'s `admit_unobserved`
    /// (this module's parent) call it - and is the one place that does.
    pub(crate) struct SharedEligibilityCommitted(());
    pub(super) fn committed_shared() -> SharedEligibilityCommitted {
        SharedEligibilityCommitted(())
    }
}
pub(crate) use proof::SharedEligibilityCommitted;
/// Bounded in-process queues in front of the governance transactions, one for
/// admissions and one for settlements/reconciliation. Letting every
/// concurrent request hold a pooled connection while it waits for its locks
/// starves authentication, routing and settlement of connections (the load
/// test saw 503s and unsettled streams at 200 concurrent requests on a
/// 10-connection pool). Admissions of different scopes run in parallel, so
/// up to two fifths of the pool may admit and three tenths settle; at least
/// three tenths stays free for authentication, routing, management reads,
/// readiness checks and background loops.
/// Other callers wait here without a connection. Settlements never queue
/// behind admissions in-process, so holds are released promptly.
pub struct LockGates {
    /// Shared fairly between workspaces (`gate`, #876).
    admission: gate::FairGate,
    settlement: tokio::sync::Semaphore,
}
impl LockGates {
    pub(crate) fn for_pool(max_connections: u32) -> Self {
        let pool = max_connections as usize;
        // Reserve at least 30% of the pool for auth, routing, UI, health checks,
        // and background loops while keeping settlement permits >= 30% so
        // settlements do not queue in process under load.
        let (admission, settlement) = (pool * 2 / 5, pool * 3 / 10);
        Self {
            admission: gate::FairGate::new(admission.max(1)),
            settlement: tokio::sync::Semaphore::new(settlement.max(1)),
        }
    }
}
/// When an admission that starts queueing now must have its rows:
/// [`ADMISSION_LOCK_WAIT`] from the start of its wait for the replica's
/// admission gate, which the gate and the row lock share (the row lock gets
/// at least [`ADMISSION_LOCK_FLOOR`]).
fn admission_deadline(store: &Store) -> tokio::time::Instant {
    tokio::time::Instant::now() + store.admission_lock_wait
}
/// The replica's admission gate for an admission of `workspace`, waited for
/// until `deadline` (shared fairly between workspaces: `gate`); past it the
/// admission is shed (`ScopeBusy`) before it has a connection or a lock.
async fn admission_gate(
    store: &Store,
    workspace: Uuid,
    deadline: tokio::time::Instant,
) -> Result<gate::GatePermit<'_>, InferenceError> {
    store
        .lock_gates
        .admission
        .acquire(workspace, deadline)
        .await
        .ok_or_else(|| {
            crate::metrics::METRICS.observe_admission_shed();
            InferenceError::ScopeBusy
        })
}
/// What is left of an admission's bound for its row lock, and at least
/// [`ADMISSION_LOCK_FLOOR`]: a wait the bound does not cover (a pool
/// connection, or the catalog and authority locks a management change held)
/// never leaves the row lock no time, so the admissions released together
/// behind such a change are not shed by ordinary contention among
/// themselves.
fn remaining(deadline: tokio::time::Instant) -> std::time::Duration {
    deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .max(ADMISSION_LOCK_FLOOR)
}
/// The least time an admission's row lock may wait (see [`remaining`]).
const ADMISSION_LOCK_FLOOR: std::time::Duration = std::time::Duration::from_millis(250);
async fn gate(semaphore: &tokio::sync::Semaphore) -> tokio::sync::SemaphorePermit<'_> {
    // Never closed; an error would mean a bug, and failing open is safe here
    // because the database lock still serializes the work.
    semaphore
        .acquire()
        .await
        .expect("installation lock gate is never closed")
}
/// Lock prefix of a new admission (or admission-like growth) of `principal`:
/// the shared catalog and authority locks (`locks::admission`). Returns the
/// authority-lock wait, also observed as
/// `gateway_scope_lock_wait_seconds{lock="authority"}`.
async fn admission_prefix(
    tx: &mut Tx<'_>,
    principal: &crate::auth::Principal,
) -> Result<std::time::Duration, InferenceError> {
    let wait = crate::metrics::METRICS.scope_lock_wait("authority", "admission");
    locks::admission(tx, principal).await.map_err(storage)?;
    Ok(wait.elapsed())
}

/// How long an admission waits, from when it starts queueing for the
/// replica's admission gate, for that gate and the rows it must lock before
/// it writes anything: its scope's totals and counter rows (`lock_rows` with
/// counters; the row lock gets what is left, at least
/// [`ADMISSION_LOCK_FLOOR`]). Past it the
/// admission ends as [`InferenceError::ScopeBusy`] with nothing written. Its
/// pool connection is waited for as before (the pool's acquire timeout):
/// the gate already keeps admissions to their share of the pool, and an
/// abandoned acquire would keep queueing.
/// Below the 3 s settlement deadline (`inference::SETTLEMENT_DEADLINE`), so a
/// stall sheds new work before the settlements queued behind it run out of
/// time, and above the waits of ordinary contention at a scope's ceiling.
/// Only the lock wait is bounded, not the admission, and never a
/// settlement's or a management change's wait.
pub(crate) const ADMISSION_LOCK_WAIT: std::time::Duration = std::time::Duration::from_millis(1500);

/// A lock wait of an admission that ran out of [`ADMISSION_LOCK_WAIT`] is a
/// shed admission, never an accounting failure.
fn shed_or_storage(error: sqlx::Error) -> InferenceError {
    if locks::is_lock_timeout(&error) {
        crate::metrics::METRICS.observe_admission_shed();
        InferenceError::ScopeBusy
    } else {
        storage(error)
    }
}
/// Live authorization of `principal` after [`admission_prefix`]: its key
/// lineage, or `Unauthenticated` when the key is no longer valid (revoked,
/// disabled, expired, or its user, membership, service account or workspace
/// no longer active: exactly the conditions under which live authentication
/// refuses the key), in which case this replica's cached entries of the key
/// are dropped at once. Model availability is checked separately
/// (`ModelUnavailable`). It reads without row locks: the shared authority
/// locks exclude concurrent revocation.
/// Returns the key lineage and whether the admitting workspace is shared
/// (`team`/`project`): the only source of trace-export eligibility
/// (`admit_unobserved`'s commit branch), live-revalidated here under this
/// transaction's authority locks, never cached or client-asserted.
async fn authorize(
    store: &Store,
    tx: &mut Tx<'_>,
    principal: &crate::auth::Principal,
) -> Result<(Uuid, bool), InferenceError> {
    match crate::auth::revalidate_admission(tx, principal)
        .await
        .map_err(storage)?
    {
        Some(lineage) => Ok(lineage),
        None => {
            store.caches.forget_key(principal.key_id);
            Err(InferenceError::Unauthenticated)
        }
    }
}
/// Lock the totals rows (and for an `admission`, with its deadline, the
/// minute and in-flight rows) the next writes change, in canonical order.
/// Returns the wait, observed as
/// `gateway_scope_lock_wait_seconds{lock="rows"}` with path `admission`
/// (counter rows: new consumption) or `settlement`.
async fn lock_rows(
    tx: &mut Tx<'_>,
    touches: &[locks::Touch],
    admission: Option<tokio::time::Instant>,
) -> Result<std::time::Duration, InferenceError> {
    let path = if admission.is_some() {
        "admission"
    } else {
        "settlement"
    };
    let wait = crate::metrics::METRICS.scope_lock_wait("rows", path);
    // An admission waits until its deadline; a settlement as long as it must.
    match admission {
        Some(deadline) => locks::rows(tx, touches, true, Some(remaining(deadline)))
            .await
            .map_err(shed_or_storage)?,
        None => locks::rows(tx, touches, false, None)
            .await
            .map_err(storage)?,
    }
    Ok(wait.elapsed())
}
/// The shared catalog lock: catalog writers (deployments, providers, models,
/// prices) hold it exclusively, so it fences catalog configuration.
async fn catalog_lock(tx: &mut Tx<'_>) -> Result<(), InferenceError> {
    sqlx::query("SELECT pg_advisory_xact_lock_shared(72419502)")
        .execute(&mut **tx)
        .await
        .map_err(storage)?;
    Ok(())
}
/// Budget consumption of one scope (a workspace, or one key lineage inside it)
/// in the current window of a period: settled actual plus active
/// pending/unknown holds by admission time, and whether unresolved
/// unbounded/unpriced usage makes the sum a lower bound. Read from the
/// maintained totals (migration 0015) that admission also uses.
pub(crate) use totals::budget_consumption;
/// Admission entry points, reservation bounds and limit enforcement.
mod admission;
/// Batch admission, line admission and closing (`crate::jobs::batch`, 0021).
pub mod batch;
/// The admission gate, shared fairly between workspaces (#876).
mod gate;
#[cfg(test)]
mod gate_tests;
/// Lease extension and bound preview for async jobs (`crate::jobs`).
pub mod jobs;
/// Canonical lock order, authority scope locks and the admission setting.
pub mod locks;
/// Budget periods and the applicable policy and budget rows.
mod policy;
#[cfg(test)]
mod policy_property_tests;
pub mod pressure;
/// Price versions, bounds and cost arithmetic.
mod pricing;
/// A video charged its provider's reported cost (OpenRouter, #52).
mod provider_figure;
/// Maintained per-scope, per-minute rate and in-flight counters.
pub mod rates;
/// Expired-lease and evidence-backed reconciliation.
mod reconcile;
/// Settlement, valuation and ledger writes of one attempt.
mod settlement;
/// Maintained per-scope, per-period budget totals and their consistency check.
pub mod totals;
/// Video admission: the route's options and video rate (#52).
mod video;
use admission::{EnvelopeTransfer, LimitMode, enforce_limits, reservation_bounds};
pub use admission::{
    admit, admit_embeddings_for_deployment, admit_for_deployment, admit_generation,
    admit_video_for_deployment, admit_workload_for_deployment,
};
pub(crate) use admission::{
    admit_video_for_deployment_at, admit_workload_for_deployment_at, generation_bound,
};
pub(crate) use policy::BUDGETS;
pub use policy::BudgetPeriod;
use policy::{Budget, POLICIES, Policy};
#[cfg(test)]
use pricing::cost;
use pricing::{
    PRICE_COLUMNS, Price, checked_cost, latest_price, price_version, require_native_cache_price,
};
pub use pricing::{image_input_priced, price_meters};
pub use reconcile::{ReconcilingActor, reconcile_expired, resolve_usage};
use settlement::{
    billing_json, cache_bound_violated, ledger, meter_evidence, pinned_value, reservation,
    usage_values, workload_usage,
};
pub use settlement::{finish, finish_with_telemetry};
pub(crate) use settlement::{finish_accepted_job, validate_token_usage};
pub use video::{
    ReportedSizeRate, VideoCheck, pinned_video_size_rate, video_route_priced,
    video_route_prices_tokens,
};
/// Whether the route of an admission `row` (its `required_residency` and
/// `route_residency` columns, read under the shared catalog lock) still has
/// the residency the attempt was planned for: the residency the model
/// requires now, if any, and the one its plan was made for (`planned`,
/// `ExecutionStart::route_residency`), if any. A failover attempt thus never
/// leaves the first attempt's residency, whatever changed after the plan.
pub(crate) fn residency_admits(
    row: &sqlx::postgres::PgRow,
    planned: Option<&str>,
) -> Result<bool, InferenceError> {
    let required: Option<String> =
        sqlx::Row::try_get(row, "required_residency").map_err(storage)?;
    let route: String = sqlx::Row::try_get(row, "route_residency").map_err(storage)?;
    Ok(required.is_none_or(|r| r == route) && planned.is_none_or(|p| p == route))
}

/// [`residency_admits`] plus liveness (`d.enabled AND p.enabled`) and drain
/// (`routing::drain::ROUTE_DRAINED`) for a path that sends without an
/// admission (a provider token count): read under the shared catalog lock, as
/// admission reads them. Returns `Ok(())` when the route may serve the count,
/// `Err(ModelUnavailable)` when it is missing, disabled or violates residency,
/// and `Err(RouteDrained(_))` when it is drained.
pub async fn route_residency_admits(
    store: &Store,
    deployment: Uuid,
    planned: Option<&str>,
) -> Result<(), InferenceError> {
    let mut tx = crate::db::begin(&store.pool).await.map_err(begin_storage)?;
    catalog_lock(&mut tx).await?;
    let row = sqlx::query(&format!(
        "SELECT {} AS drained,{} AS drain_retry_after,{} AS required_residency,{} AS route_residency FROM deployments d JOIN provider_connections p ON p.id=d.provider_connection_id JOIN models m ON m.id=d.model_id WHERE d.id=$1 AND d.enabled AND p.enabled",
        crate::routing::drain::ROUTE_DRAINED,
        crate::routing::drain::DRAIN_RETRY_AFTER.as_str(),
        crate::routing::REQUIRED_RESIDENCY,
        crate::routing::ROUTE_RESIDENCY,
    ))
    .bind(deployment)
    .fetch_optional(&mut *tx)
    .await
    .map_err(storage)?;
    let outcome = match row {
        Some(row) => {
            if !residency_admits(&row, planned)? {
                Err(InferenceError::ModelUnavailable)
            } else if sqlx::Row::try_get::<bool, _>(&row, "drained").map_err(storage)? {
                let retry = sqlx::Row::try_get::<Option<i32>, _>(&row, "drain_retry_after")
                    .map_err(storage)?;
                Err(InferenceError::RouteDrained(retry.map(i32::unsigned_abs)))
            } else {
                Ok(())
            }
        }
        None => Err(InferenceError::ModelUnavailable),
    };
    // Nothing was written: ending the transaction only releases the shared
    // catalog lock.
    tx.rollback().await.map_err(storage)?;
    outcome
}

#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), expect(clippy::too_many_lines, reason = "#499"))]
async fn admit_unobserved(
    store: &Store,
    record: &ExecutionStart,
    mut workload: WorkloadAdmission,
    lease_seconds: i64,
    expected: Option<&Deployment>,
    output_limit: u32,
    forwards_cache_controls: bool,
    generation_request: Option<&ChatRequest>,
    video: Option<&VideoCheck>,
    timer: &mut crate::metrics::PhaseTimer,
) -> Result<
    (
        crate::inference::repository::GenerationAdmission,
        UtcInstant,
    ),
    InferenceError,
> {
    if !(1..=86_400).contains(&lease_seconds) {
        return Err(InferenceError::Configuration);
    }
    let workspace = record.principal.workspace_id;
    let key = record.principal.key_id;
    let deadline = admission_deadline(store);
    let _queued = admission_gate(store, workspace, deadline).await?;
    timer.phase("queue");
    crate::telemetry::mark_phase(crate::telemetry::SpanName::AdmissionQueue);
    let mut tx = crate::db::begin(&store.pool).await.map_err(begin_storage)?;
    timer.phase("connect");
    crate::telemetry::mark_phase(crate::telemetry::SpanName::AdmissionConnect);
    // Catalog configuration (deployments, providers, models and their
    // append-only prices) changes only under the exclusive catalog lock, so
    // once it is held shared the latest price and the reservation bounds are
    // fixed for this transaction. Authorization, entitlement and policies
    // change under the exclusive authority locks of their scope, held from
    // here to commit. Bound errors are reported after the checks below, in
    // the former order. The latest price id is read with the deployment
    // check below and its immutable row comes from the price cache (one
    // round trip less).
    let mut lock_wait = admission_prefix(&mut tx, &record.principal).await?;
    timer.phase("locks");
    // The shared catalog and authority locks are taken together
    // (locks::admission): one real boundary, named for its dominant role
    // (authority locks of workspace type, workspace, user and key lineage).
    crate::telemetry::mark_phase(crate::telemetry::SpanName::AdmissionAuthorityLocks);
    let (lineage, shared) = authorize(store, &mut tx, &record.principal).await?;
    // The deployment check also reads the admission clock and the latest
    // price id (one round trip).
    // A drained route is refused here, under the shared catalog lock a
    // drain change takes exclusively: once a drain commits, no attempt is
    // admitted on it, whatever plan the request carries (`routing::drain`).
    let sql = format!(
        "SELECT d.id,p.provider,d.upstream_model,p.credential_ref,p.endpoint,p.region,m.supported_protocols,clock_timestamp() AS admission_now,(SELECT x.id FROM deployment_prices x WHERE x.deployment_id=d.id ORDER BY x.created_at DESC,x.id DESC LIMIT 1) AS latest_price_id,{} AS drained,{} AS drain_retry_after,{} AS required_residency,{} AS route_residency FROM deployments d JOIN provider_connections p ON p.id=d.provider_connection_id JOIN models m ON m.id=d.model_id WHERE d.id=$2 AND m.public_name=$3 AND workspace_model_allowed($1,m.id) AND d.enabled AND p.enabled AND {}",
        crate::routing::drain::ROUTE_DRAINED,
        crate::routing::drain::DRAIN_RETRY_AFTER.as_str(),
        crate::routing::REQUIRED_RESIDENCY,
        crate::routing::ROUTE_RESIDENCY,
        // A guardrail detector call (`ExecutionStart::guardrail_parent`, a
        // `DetectorParent` only the guardrails' model stage makes) leaves out
        // only the key's model restriction.
        crate::inference::repository::key_model_allowed(
            match record.guardrail_parent {
                Some(_) => crate::inference::repository::Purpose::Guardrail,
                None => crate::inference::repository::Purpose::Client,
            },
            "$1",
            "$4"
        ),
    );
    let row = sqlx::query(&sql)
        .bind(workspace)
        .bind(record.deployment_id)
        .bind(&record.model)
        .bind(lineage)
        .fetch_optional(&mut *tx)
        .await
        .map_err(storage)?
        .ok_or(InferenceError::ModelUnavailable)?;
    // Residency is read again here, under the shared catalog lock its
    // writers take exclusively, so a change committed after the plan
    // refuses the attempt before its execution, hold or upstream call
    // (#893).
    if !residency_admits(&row, record.route_residency.as_deref())? {
        return Err(InferenceError::ModelUnavailable);
    }
    if sqlx::Row::try_get::<bool, _>(&row, "drained").map_err(storage)? {
        let retry =
            sqlx::Row::try_get::<Option<i32>, _>(&row, "drain_retry_after").map_err(storage)?;
        return Err(InferenceError::RouteDrained(retry.map(i32::unsigned_abs)));
    }
    let current = <Deployment as sqlx::FromRow<_>>::from_row(&row).map_err(storage)?;
    let database_now: UtcInstant = sqlx::Row::try_get(&row, "admission_now").map_err(storage)?;
    let price =
        match sqlx::Row::try_get::<Option<Uuid>, _>(&row, "latest_price_id").map_err(storage)? {
            Some(id) => Some(price_version(&mut tx, id, record.deployment_id).await?),
            None => None,
        };
    let admission = match workload.output {
        OutputReservation::Requested(requested) if workload.kind == WorkloadKind::Generation => {
            generation_bound(
                price.as_ref().map(|p| p.output_token_limit),
                requested,
                output_limit,
            )
        }
        _ => Ok(crate::inference::repository::GenerationAdmission {
            max_output_tokens: None,
        }),
    };
    if current.provider != record.provider
        || expected.is_some_and(|e| {
            current.id != e.id
                || current.provider != e.provider
                || current.upstream_model != e.upstream_model
                || current.credential_ref != e.credential_ref
                || current.endpoint != e.endpoint
                || current.region != e.region
                || current.supported_protocols != e.supported_protocols
        })
    {
        return Err(InferenceError::Configuration);
    }
    if workload.kind != WorkloadKind::Generation
        && !current
            .supported_protocols
            .iter()
            .any(|p| ApiProtocol::parse(p).is_some_and(|p| p.workload() == workload.kind))
    {
        return Err(InferenceError::Configuration);
    }
    // An image edit is admitted only on a price that values its image input
    // tokens, checked on the price pinned here, under the shared catalog
    // lock: one published since the edit was planned (a v1/v2 price, or a v3
    // price without the line) refuses it before anything is written or sent.
    if workload.image_input && !price.as_ref().is_some_and(Price::rates_image_input) {
        return Err(InferenceError::ImageEditNotPriced);
    }
    if let Some(check) = video {
        video::admit_check(&mut tx, current.id, price.as_ref(), check).await?;
    }
    // Only an adapter that forwards these hints to the live, validated
    // deployment (`current.provider == record.provider`, the adapter's id)
    // gets them priced: check its immutable pinned price under the catalog
    // lock, before any execution, reservation, counters or totals are
    // written. Other adapters drop or refuse the hints.
    if forwards_cache_controls
        && let Some(options) = generation_request.and_then(|r| r.messages_options.as_deref())
    {
        require_native_cache_price(price.as_ref(), &options.cache_controls)?;
    }
    let now = store.admission_override().unwrap_or(database_now);
    let lease = now
        .checked_add_signed(gateway_datetime_compat::SignedDuration::seconds(
            lease_seconds,
        ))
        .ok_or(InferenceError::Configuration)?;
    let admission = admission?;
    if workload.kind == WorkloadKind::Generation {
        workload.output = OutputReservation::Requested(admission.max_output_tokens);
    }
    let (tokens, held) = reservation_bounds(price.as_ref(), &workload)?;
    if held.is_none()
        && forwards_cache_controls
        && generation_request.is_some_and(|r| {
            r.messages_options
                .as_ref()
                .is_some_and(|o| !o.cache_controls.is_empty())
        })
    {
        // A cache-enabled native request needs a finite conservative hold even
        // without a budget; unrelated unknown cache rates cannot erase it.
        return Err(InferenceError::InvalidField("cache_control"));
    }
    // A pricing-v3 price that cannot bound this attempt (a possibly-used meter
    // without a line, an explicit unknown, or no `max_units`) is refused under
    // any budget with `price_unbounded`. v1/v2 keep their legacy
    // configuration error.
    let v3_unbounded = price.as_ref().is_some_and(|p| p.pricing_version == 3) && held.is_none();
    // Async jobs (video, batch) are exempt from requests/tokens-per-minute
    // limits and are counted by "jobs at once"; budgets apply in full.
    let job = matches!(workload.kind, WorkloadKind::Videos | WorkloadKind::Batches);
    timer.phase("read");
    crate::telemetry::mark_phase(crate::telemetry::SpanName::AdmissionRead);
    // Hold this workspace's and lineage's totals and counter rows (the ones
    // the write below changes) before reading them.
    lock_wait += lock_rows(
        &mut tx,
        &[locks::Touch {
            workspace,
            api_key: key,
            at: now,
        }],
        Some(deadline),
    )
    .await?;
    timer.phase("lock_rows");
    crate::telemetry::mark_phase(crate::telemetry::SpanName::AdmissionTotalsLocks);
    enforce_limits(
        &mut tx,
        workspace,
        lineage,
        now,
        if job {
            LimitMode::Job
        } else {
            LimitMode::Interactive
        },
        tokens,
        held,
        v3_unbounded,
    )
    .await?;
    timer.phase("limits");
    crate::telemetry::mark_phase(crate::telemetry::SpanName::AdmissionLimits);
    // An async batch records its request count (0016) for settlement checks.
    let request_count = match workload.output {
        OutputReservation::Batch { requests, .. } => {
            Some(i32::try_from(requests).map_err(|_| InferenceError::Configuration)?)
        }
        _ => None,
    };
    // Execution, reservation and ledger hold in one statement (the totals and
    // counter triggers fire at its end); the hold row is what `ledger` writes
    // for a hold without usage.
    let written = sqlx::query("WITH e AS (INSERT INTO inference_executions(id,workspace_id,api_key_id,deployment_id,public_model,provider,streamed,state,started_at,root_request_id,attempt_number,workload_kind,cost_center_id,cost_center_name,cost_center_code,upstream_model,client_session_id,client_app,guardrail_parent_request_id) SELECT $1,w.id,$3,$4,$5,$6,$7,'started',$8,$9,$10,$11,w.cost_center_id,c.name,c.code,$12,$13,$14,$22 FROM workspaces w LEFT JOIN cost_centers c ON c.id=w.cost_center_id WHERE w.id=$2 RETURNING id),
      r AS (INSERT INTO governance_reservations(execution_id,workspace_id,api_key_id,deployment_id,price_id,admitted_at,minute_start,month_start,lease_expires_at,state,reserved_tokens,held_microusd,unbounded_cost,request_count,image_edit) SELECT e.id,$2,$3,$4,$15,$8,date_trunc('minute',$8::timestamptz,'UTC'),date_trunc('month',$8::timestamptz,'UTC'),$16,'pending',$17,$18,$19,$20,$23 FROM e RETURNING execution_id)
      INSERT INTO monetary_ledger(id,execution_id,kind,amount_microusd,admitted_at) SELECT $21,execution_id,'hold',$18,$8 FROM r")
        .bind(record.id).bind(workspace).bind(key).bind(record.deployment_id).bind(&record.model).bind(&record.provider).bind(record.streamed).bind(now).bind(record.root_request_id).bind(record.attempt_number).bind(workload.kind.as_str()).bind(&record.upstream_model).bind(&record.client.session_id).bind(&record.client.app)
        .bind(price.as_ref().map(|p|p.id)).bind(lease).bind(tokens).bind(held).bind(held.is_none()).bind(request_count).bind(Uuid::now_v7()).bind(record.guardrail_parent.map(crate::inference::guardrails::DetectorParent::id)).bind(workload.image_input)
        .execute(&mut *tx).await.map_err(storage)?.rows_affected();
    if written != 1 {
        return Err(InferenceError::Storage);
    }
    timer.phase("write");
    crate::telemetry::mark_phase(crate::telemetry::SpanName::AdmissionWrite);
    tx.commit().await.map_err(storage)?;
    timer.phase("commit");
    crate::telemetry::mark_phase(crate::telemetry::SpanName::AdmissionCommit);
    // The only production trigger of trace-export eligibility: a committed
    // admission for a shared (team/project) workspace, carrying the public
    // alias admission itself resolved (record.model matched m.public_name
    // above). Never personal, never client text, never before this commit
    // has actually succeeded.
    if shared {
        crate::telemetry::mark_shared(
            proof::committed_shared(),
            record.root_request_id,
            &record.model,
        );
    }
    // Per-scope ceiling signal (`admission_ceiling` alerts): committed
    // interactive admissions (the ones `rate_minute_counters` counts) that
    // waited at least 10 ms for their scope locks.
    if !job {
        pressure::record(now, workspace, lineage, lock_wait);
    }
    Ok((admission, now))
}
#[cfg(all(test, feature = "integration-tests"))]
mod accounting_failure_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod anthropic_cache_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod audio_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod cache_capability_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod generation_defaults_tests;
/// Test helper: replace one scope's whole budget set with `amount` for `period` (or none).
#[cfg(all(test, feature = "integration-tests"))]
pub(crate) async fn set_test_budget(
    pool: &sqlx::PgPool,
    layer: &str,
    kind: Option<&str>,
    workspace: Option<Uuid>,
    key: Option<Uuid>,
    period: &str,
    amount: Option<i64>,
) {
    sqlx::query("DELETE FROM policy_budgets WHERE layer=$1 AND kind IS NOT DISTINCT FROM $2 AND workspace_id IS NOT DISTINCT FROM $3 AND governance_key_id IS NOT DISTINCT FROM $4").bind(layer).bind(kind).bind(workspace).bind(key).execute(pool).await.unwrap();
    if let Some(amount) = amount {
        sqlx::query("INSERT INTO policy_budgets(layer,kind,workspace_id,governance_key_id,period,amount_microusd) VALUES($1,$2,$3,$4,$5,$6)").bind(layer).bind(kind).bind(workspace).bind(key).bind(period).bind(amount).execute(pool).await.unwrap();
    }
}
#[cfg(test)]
mod diagnostic_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod image_tests;
/// #132: dedicated lock-stall measurements (ignored; run alone).
#[cfg(all(test, feature = "integration-tests"))]
mod lock_stall_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod locks_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod partition_pruning_tests;
#[cfg(test)]
mod period_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod rates_tests;
/// Realtime session accounting: per-response windows on one reservation.
pub mod realtime;
/// Operator resolution of a finished realtime session's unknown responses.
pub mod realtime_resolution;
#[cfg(all(test, feature = "integration-tests"))]
mod realtime_resolution_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod realtime_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod reconcile_token_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod safety_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod telemetry_tests;
#[cfg(test)]
pub(crate) mod tests;
#[cfg(all(test, feature = "integration-tests"))]
mod totals_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod transition_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod v3_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod workload_tests;

pub(crate) use pricing::entirely_free_price;
