use sqlx::{PgConnection, PgPool, migrate::Migrator};

pub static MIGRATOR: Migrator = sqlx::migrate!("./enterprise_migrations");
/// The one reviewed runtime-role allowlist; `grants apply`, staging and the Helm Job all run it.
pub const RUNTIME_GRANTS_SQL: &str = include_str!("../../../deploy/staging/runtime-grants.sql");
/// ACL assertions and rollback-only runtime probes run by `grants verify`.
pub const VERIFY_PRIVILEGES_SQL: &str =
    include_str!("../../../deploy/staging/verify-privileges.sql");

/// `/health/ready` inputs; `Default` is "database unreachable".
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Readiness {
    pub database: bool,
    /// Migration family/lineage/checksums exactly match this binary.
    pub schema: bool,
}

/// Next-due time and schedule id of the scheduler's last keyset page (per process).
pub(crate) type ReportScanFrontier = (gateway_datetime_compat::UtcInstant, uuid::Uuid);

/// Cloneable handle to shared gateway state. Clones increment one `Arc`
/// refcount rather than cloning each pool, cache, and semaphore individually.
#[derive(Clone)]
pub struct Store(std::sync::Arc<StoreInner>);

impl std::ops::Deref for Store {
    type Target = StoreInner;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[doc(hidden)]
#[derive(Clone)]
pub struct StoreInner {
    pub(crate) pool: PgPool,
    /// Immutable operator policy, injected once at startup; empty by default.
    pub(crate) provider_secrets: std::sync::Arc<crate::providers::secrets::EnvSecrets>,
    pub(crate) smtp_secrets: std::sync::Arc<crate::providers::secrets::EnvSecrets>,
    pub(crate) alert_webhooks: std::sync::Arc<crate::config::AlertWebhookPolicy>,
    /// In-process queues in front of the installation lock (see
    /// `governance::LockGate`): waiters queue here instead of holding pooled
    /// connections, so authentication and settlement are not starved.
    pub(crate) lock_gates: std::sync::Arc<crate::governance::LockGates>,
    /// Bounded per-process alert dispatch history, shared across ticks/clones.
    /// Advisory scheduling only: no recipient or durable lease authority.
    pub(crate) alert_dispatch:
        std::sync::Arc<std::sync::Mutex<std::collections::HashMap<uuid::Uuid, std::time::Instant>>>,
    /// Advisory report scan frontier; reset on restart/failover. No authority
    /// or claim ownership depends on this per-process keyset cursor.
    pub(crate) report_dispatch: std::sync::Arc<std::sync::Mutex<Option<ReportScanFrontier>>>,
    pub(crate) report_calendar_scan:
        std::sync::Arc<std::sync::Mutex<Option<crate::scheduled_reports::CalendarScanKey>>>,
    /// How long an admission waits for its gate and rows
    /// (`governance::ADMISSION_LOCK_WAIT`; only tests of other properties
    /// under deliberately extreme bursts lengthen it).
    pub(crate) admission_lock_wait: std::time::Duration,
    /// Optional reporting replica (`GATEWAY_REPORTING_DATABASE_URL`) for
    /// reports, usage and logs only; see [`crate::reporting`].
    pub(crate) reporting: Option<PgPool>,
    /// Replay lag beyond which the reporting replica is skipped.
    pub(crate) reporting_max_lag: std::time::Duration,
    /// Per-replica caches of pre-admission reads (`crate::cache`), shared by
    /// every clone; bypassed until change notifications are started.
    pub(crate) caches: std::sync::Arc<crate::cache::Caches>,
    /// This replica's background work leases (`crate::leases`); `None`
    /// outside `serve` (CLI one-shot commands and tests are not leased).
    pub(crate) leases: Option<std::sync::Arc<crate::leases::Leases>>,
    /// Audit export (#106), when the operator configured a destination.
    pub(crate) audit_export: Option<std::sync::Arc<crate::audit_export::Exporter>>,
    /// Subject exports building at once on this replica (#74).
    pub(crate) export_slots: std::sync::Arc<tokio::sync::Semaphore>,
    /// Video settlements made under a writer's hold on this replica
    /// (`jobs::video`, `Jobs::settle_as`): at most one at once, because each
    /// keeps one pool connection while its settlement takes others.
    pub(crate) video_settle_slots: std::sync::Arc<tokio::sync::Semaphore>,
    /// Bounded trace recorder (`Store::with_traces`, #98); `None` disables
    /// tracing, including the independent background roots this store's own
    /// maintenance jobs (`rate_prune`, `lock_wait_prune`) record.
    pub(crate) traces: Option<crate::telemetry::Recorder>,
    /// Test-only pinned admission instant shared by every clone of this store.
    /// Production builds have no override: admission always reads the
    /// database clock (see [`Store::admission_now`]).
    #[cfg(any(test, feature = "integration-tests"))]
    admission_clock: std::sync::Arc<std::sync::OnceLock<gateway_datetime_compat::UtcInstant>>,
}

// Keep this inventory in step with future enterprise migrations. Preflight rejects
// unrelated public relations; checksum validation is lineage validation, not a
// claim that every function/index/constraint is tamper-proof schema attestation.
const ENTERPRISE_RELATIONS: &[&str] = &[
    "_sqlx_migrations",
    "installation",
    "users",
    "oidc_identities",
    "platform_role_grants",
    "effective_platform_roles",
    "cost_centers",
    "workspaces",
    "oidc_group_mappings",
    "workspace_membership_grants",
    "effective_workspace_memberships",
    "oidc_login_attempts",
    "browser_sessions",
    "workspace_invitations",
    "service_accounts",
    "api_keys",
    "provider_connections",
    "models",
    "deployments",
    "catalogs",
    "catalog_models",
    "workspace_type_catalogs",
    "workspace_catalog_overrides",
    "workspace_catalog_override_items",
    "workspace_model_grants",
    "key_model_restrictions",
    "key_model_selections",
    "deployment_prices",
    "workspace_type_policies",
    "workspace_platform_policy_overrides",
    "workspace_local_policies",
    "key_policies",
    "policy_budgets",
    "inference_executions",
    "governance_reservations",
    "monetary_ledger",
    "routing_policies",
    "deployment_routing",
    "deployment_health",
    "audit_events",
    "configuration_changes",
    "configuration_bulk_operations",
    "configuration_bulk_items",
    "access_request_notification_reads",
    "workspace_templates",
    "workspace_template_versions",
    "workspace_template_applications",
    "access_review_campaigns",
    "access_review_items",
    "access_review_assignments",
    "access_review_decisions",
    "access_review_notification_reads",
    "access_review_schedules",
    "access_review_schedule_runs",
    // 0092 guardrails
    "guardrail_rule_sets",
    "guardrail_rules",
    // 0095 guardrail decisions (its month partitions: PARTITIONED_RELATIONS)
    "guardrail_events",
    "installation_settings",
    // 0011 alerts
    "alert_rules",
    "alert_events",
    "alert_deliveries",
    "alert_reads",
    "alert_recipient_outbox",
    // 0061/0063 scheduled reports (#102): configuration and fenced generation.
    "report_schedules",
    "report_schedule_recipients",
    "report_generation_claims",
    "report_runs",
    "report_snapshots",
    "report_generation_outcomes",
    // 0057 platform alert webhooks (#45)
    "alert_webhook_destinations",
    "alert_webhook_outbox",
    // 0014 SCIM
    "scim_users",
    "scim_groups",
    "scim_group_members",
    "scim_state",
    // 0015 budget totals
    "budget_totals",
    // 0016 async jobs
    "async_jobs",
    "async_job_files",
    // 0017 realtime
    "realtime_responses",
    // 0019 file store
    "stored_files",
    // 0020 Files API storage usage
    "storage_usage_hours",
    "storage_usage_progress",
    // 0021 batch engine
    "batch_lines",
    "batch_segments",
    // 0022 batch scheduling
    "deployment_batch_scheduling",
    "deployment_batch_signals",
    "batch_route_waits",
    // 0024 rate counters
    "rate_minute_counters",
    "inflight_counters",
    // 0027 scoped admission adds functions and triggers only.
    // 0028 change notifications (per-replica cache invalidation)
    "config_versions",
    // 0029 work leases (singleton background jobs)
    "work_leases",
    // 0030/0031 monthly history partitions: the registry (partitions
    // themselves are accepted through PARTITIONED_RELATIONS)
    "history_partitions",
    // 0032 hourly usage rollups
    "usage_rollups_hourly",
    "usage_rollup_hours",
    "usage_rollup_progress",
    "usage_rollup_dirty",
    // 0033 archived history months
    "archived_partitions",
    "archived_budget_contributions",
    // 0034 history parent checks add triggers only; 0035 sets storage
    // parameters only.
    // 0036 per-scope lock waits (admission_ceiling alerts)
    "admission_lock_waits",
    // 0044 audit export (#106)
    "audit_export_state",
    "audit_export_queue",
    // 0045 legal holds (#75)
    "legal_holds",
    // 0051 admin API tokens, storage and lifecycle
    "admin_api_tokens",
    // 0052 admin API token authentication and audit
    "admin_token_attempts",
    // 0064 provider-reported cost reconciliation (#48)
    "provider_cost_imports",
    "provider_cost_lines",
    "provider_cost_mappings",
    "provider_cost_bindings",
    "provider_reconciliations",
    // 0066 self-service membership requests (#83). UUID defaults create no
    // sequences; functions/triggers/indexes are not relation-preflight inputs.
    "access_requests",
    "access_request_applications",
];
/// Partitioned parents (0030/0031). Any partition of one of these in
/// `public` (`pg_class.relispartition`; month partitions are created ahead of
/// time by `omg_ensure_partitions`) is an enterprise relation. Detached
/// archived partitions live in schema `omg_archive`, which preflight ignores.
pub const PARTITIONED_RELATIONS: &[&str] = &[
    "inference_executions",
    "governance_reservations",
    "monetary_ledger",
    "audit_events",
    "storage_usage_hours",
    "guardrail_events",
];
/// Relations that a later migration drops: accepted only before an explicit
/// upgrade (`migrate`), never by readiness or serve on a current schema.
/// `installation_policy` is dropped by 0026 (installation limits removed).
const RETIRED_RELATIONS: &[&str] = &["installation_policy"];

/// Takes the session lock that serializes `migrate` and `grants apply`, polling
/// `pg_try_advisory_lock` instead of blocking in `pg_advisory_lock`. A blocked
/// lock statement is a running transaction, and a migration that builds an index
/// CONCURRENTLY (0054) waits for every transaction older than it: a second
/// migrator parked in a blocking lock call would wait on the first, which waits
/// on it, a deadlock. A poller holds no transaction between attempts.
async fn migration_lock(connection: &mut PgConnection) -> sqlx::Result<()> {
    loop {
        let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock(72419503)")
            .fetch_one(&mut *connection)
            .await?;
        if acquired {
            return Ok(());
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Indexes that a no-transaction migration builds with `CREATE INDEX CONCURRENTLY
/// IF NOT EXISTS` (the migration file is their only definition). A failed
/// no-transaction migration is not recorded, so `migrate` reruns it, but an
/// interrupted build leaves an INVALID index of the same name that `IF NOT
/// EXISTS` would skip. [`drop_invalid_concurrent_indexes`] removes such a
/// leftover first.
const CONCURRENT_INDEXES: &[&str] = &[
    "api_keys_workspace_created",
    "alert_deliveries_pending_bucket",
    "alert_deliveries_generation_window",
    "alert_webhook_outbox_completed",
];

/// Before the migrations run, drops any [`CONCURRENT_INDEXES`] entry that is
/// invalid, with a standalone `DROP INDEX CONCURRENTLY` (never inside a
/// transaction and never an ACCESS EXCLUSIVE lock on the table, unlike plain
/// `DROP INDEX`: key authentication reads `api_keys` on every request). Like the
/// concurrent build it waits for older transactions. The caller holds the
/// migration lock.
async fn drop_invalid_concurrent_indexes(connection: &mut PgConnection) -> sqlx::Result<()> {
    for name in CONCURRENT_INDEXES {
        let invalid: bool = sqlx::query_scalar("SELECT EXISTS(SELECT FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relname=$1 AND NOT i.indisvalid)")
            .bind(name)
            .fetch_one(&mut *connection)
            .await?;
        if invalid {
            tracing::warn!(
                index = name,
                "dropping an invalid index left by an interrupted concurrent build"
            );
            // One statement, simple protocol: it cannot run inside a transaction block.
            sqlx::raw_sql(&format!("DROP INDEX CONCURRENTLY IF EXISTS public.{name}"))
                .execute(&mut *connection)
                .await?;
        }
    }
    Ok(())
}

fn lineage_matches(
    applied: &[(i64, Vec<u8>, bool)],
    expected: &[(i64, &[u8])],
    full: bool,
) -> bool {
    !applied.is_empty()
        && applied.len() <= expected.len()
        && (!full || applied.len() == expected.len())
        && applied
            .iter()
            .zip(expected)
            .all(|(row, migration)| row.0 == migration.0 && row.1 == migration.1 && row.2)
}

async fn preflight(connection: &mut PgConnection, initializing: bool) -> anyhow::Result<()> {
    // Read-only detection precedes even creation of SQLx's migration tracking table.
    // A partition is identified by its root parent (also in `public`).
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT c.relname,CASE WHEN c.relispartition THEN (SELECT r.relname FROM pg_class r
           WHERE r.oid=pg_partition_root(c.oid) AND r.relnamespace=c.relnamespace) END
         FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
         WHERE n.nspname='public' AND c.relkind IN ('r','p','v','m','S','f') ORDER BY c.relname",
    )
    .fetch_all(&mut *connection)
    .await?;
    let relations: Vec<String> = rows
        .into_iter()
        .filter(|(_, root)| {
            !root
                .as_deref()
                .is_some_and(|r| PARTITIONED_RELATIONS.contains(&r))
        })
        .map(|(name, _)| name)
        .collect();
    if relations.is_empty() {
        anyhow::ensure!(
            initializing,
            "Enterprise installation is not initialized; run the explicit migrate command"
        );
        return Ok(());
    }
    anyhow::ensure!(
        relations.iter().all(|n| {
            ENTERPRISE_RELATIONS.contains(&n.as_str())
                || (initializing && RETIRED_RELATIONS.contains(&n.as_str()))
        }),
        "Unexpected public relations; refusing an unrelated or legacy database before DDL"
    );
    anyhow::ensure!(
        relations.iter().any(|n| n == "installation")
            && !relations.iter().any(|n| n == "organizations"),
        "Database is not a fresh enterprise installation; legacy/nonempty databases are rejected before DDL"
    );
    let family: Vec<String> =
        sqlx::query_scalar("SELECT schema_family FROM installation WHERE singleton")
            .fetch_all(&mut *connection)
            .await?;
    anyhow::ensure!(
        family == ["enterprise_v1"],
        "Unexpected installation schema family"
    );
    let applied = sqlx::query_as::<_, (i64, Vec<u8>, bool)>(
        "SELECT version,checksum,success FROM _sqlx_migrations ORDER BY version",
    )
    .fetch_all(&mut *connection)
    .await?;
    anyhow::ensure!(
        lineage_matches(
            &applied,
            &MIGRATOR
                .iter()
                .map(|m| (m.version, m.checksum.as_ref()))
                .collect::<Vec<_>>(),
            !initializing
        ),
        "Enterprise migration lineage is missing, dirty, changed, or unexpected"
    );
    Ok(())
}

impl Store {
    pub fn new(pool: PgPool) -> Self {
        let gates = crate::governance::LockGates::for_pool(pool.options().get_max_connections());
        Self(std::sync::Arc::new(StoreInner {
            pool,
            provider_secrets: Default::default(),
            smtp_secrets: Default::default(),
            alert_webhooks: Default::default(),
            lock_gates: std::sync::Arc::new(gates),
            alert_dispatch: Default::default(),
            report_dispatch: Default::default(),
            report_calendar_scan: Default::default(),
            admission_lock_wait: crate::governance::ADMISSION_LOCK_WAIT,
            reporting: None,
            reporting_max_lag: std::time::Duration::from_secs(30),
            caches: std::sync::Arc::new(crate::cache::Caches::new()),
            leases: None,
            audit_export: None,
            export_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(2)),
            video_settle_slots: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            traces: None,
            #[cfg(any(test, feature = "integration-tests"))]
            admission_clock: Default::default(),
        }))
    }

    pub(crate) fn inner_mut(&mut self) -> &mut StoreInner {
        std::sync::Arc::make_mut(&mut self.0)
    }

    /// Attach the startup-validated reference allowlists. The resolver keeps
    /// its reserved-name filter even for callers that bypass startup validation.
    pub fn with_secret_allowlists(
        mut self,
        providers: crate::providers::secrets::EnvSecrets,
        smtp: crate::providers::secrets::EnvSecrets,
    ) -> Self {
        let inner = self.inner_mut();
        inner.provider_secrets = std::sync::Arc::new(providers);
        inner.smtp_secrets = std::sync::Arc::new(smtp);
        self
    }

    /// Dedicated operator-owned webhook approval and signing-reference policy.
    pub fn with_alert_webhooks(mut self, policy: crate::config::AlertWebhookPolicy) -> Self {
        self.inner_mut().alert_webhooks = std::sync::Arc::new(policy);
        self
    }

    /// A longer admission wait bound, for a test of another property whose
    /// bursts on one scope exceed what the production bound admits.
    #[cfg(all(test, feature = "integration-tests"))]
    pub(crate) fn with_admission_lock_wait(mut self, wait: std::time::Duration) -> Self {
        self.inner_mut().admission_lock_wait = wait;
        self
    }
    /// This replica's caches (`crate::cache`).
    pub fn caches(&self) -> &crate::cache::Caches {
        &self.caches
    }

    /// Enable the per-replica caches: poll `config_versions` every second
    /// through the pool and LISTEN on `listen` (a dedicated session pool;
    /// `None` polls only). Runs until the returned task is aborted.
    pub fn start_change_notifications(
        &self,
        listen: Option<PgPool>,
    ) -> tokio::task::JoinHandle<()> {
        crate::notify::start(self.pool.clone(), listen, self.caches.versions.clone())
    }

    /// Run singleton background jobs under `leases` (serve).
    pub fn with_leases(mut self, leases: std::sync::Arc<crate::leases::Leases>) -> Self {
        self.inner_mut().leases = Some(leases);
        self
    }

    /// Attach the configured audit exporter (#106).
    pub fn with_audit_export(
        mut self,
        exporter: std::sync::Arc<crate::audit_export::Exporter>,
    ) -> Self {
        self.inner_mut().audit_export = Some(exporter);
        self
    }

    /// The configured audit exporter, if any.
    pub fn audit_export(&self) -> Option<&std::sync::Arc<crate::audit_export::Exporter>> {
        self.audit_export.as_ref()
    }

    /// Attach the bounded trace recorder (#98). `None` disables tracing,
    /// including this store's own background-root spans.
    pub fn with_traces(mut self, traces: Option<crate::telemetry::Recorder>) -> Self {
        self.inner_mut().traces = traces;
        self
    }

    /// The configured trace recorder, if any.
    pub fn traces(&self) -> Option<&crate::telemetry::Recorder> {
        self.traces.as_ref()
    }

    /// This replica's work leases, if background work is leased (serve).
    pub fn leases(&self) -> Option<&std::sync::Arc<crate::leases::Leases>> {
        self.leases.as_ref()
    }

    /// The database pool (tests and tools).
    #[cfg(any(test, feature = "integration-tests"))]
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// The instant admission evaluates per-minute rate windows, budget
    /// periods and leases at: the database clock, so every replica agrees.
    pub(crate) async fn admission_now(
        &self,
        conn: &mut PgConnection,
    ) -> sqlx::Result<gateway_datetime_compat::UtcInstant> {
        #[cfg(any(test, feature = "integration-tests"))]
        if let Some(at) = self.admission_clock.get() {
            return Ok(*at);
        }
        sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(conn)
            .await
    }

    /// The pinned test admission instant, if any (never in production
    /// builds): admission reads the database clock in one of its own
    /// statements and lets this override it, like [`Store::admission_now`].
    pub(crate) fn admission_override(&self) -> Option<gateway_datetime_compat::UtcInstant> {
        #[cfg(any(test, feature = "integration-tests"))]
        if let Some(at) = self.admission_clock.get() {
            return Some(*at);
        }
        None
    }

    /// Tests only: freeze admission time (for this store and all its clones)
    /// at the current database time and return it. Every later admission
    /// then evaluates the same UTC minute however slowly the test runs, so
    /// per-minute rate assertions cannot straddle a minute boundary. Leases
    /// and budget periods use the same instant. Freezing twice is an error.
    #[cfg(any(test, feature = "integration-tests"))]
    pub async fn freeze_admission_clock(
        &self,
    ) -> anyhow::Result<gateway_datetime_compat::UtcInstant> {
        let now = sqlx::query_scalar("SELECT clock_timestamp()")
            .fetch_one(&self.pool)
            .await?;
        self.admission_clock
            .set(now)
            .map_err(|_| anyhow::anyhow!("admission clock is already frozen"))?;
        Ok(now)
    }

    /// Tests only: pin admission time (for this store and all its clones) at
    /// `at`, e.g. either side of a minute boundary. Pinning twice is an error.
    #[cfg(any(test, feature = "integration-tests"))]
    pub fn pin_admission_clock(
        &self,
        at: gateway_datetime_compat::UtcInstant,
    ) -> anyhow::Result<()> {
        self.admission_clock
            .set(at)
            .map_err(|_| anyhow::anyhow!("admission clock is already frozen"))
    }

    /// Require a fully initialized current installation, including on serve/bootstrap.
    /// This read-only check neither initializes nor upgrades anything.
    pub async fn preflight_enterprise(&self) -> anyhow::Result<()> {
        preflight(&mut *self.pool.acquire().await?, false).await
    }

    /// Read-only: an initialized installation whose lineage is a recognized
    /// prefix of this binary's (before an explicit upgrade), or current.
    pub async fn preflight_upgrade(&self) -> anyhow::Result<()> {
        let mut connection = self.pool.acquire().await?;
        let initialized: bool =
            sqlx::query_scalar("SELECT to_regclass('public.installation') IS NOT NULL")
                .fetch_one(&mut *connection)
                .await?;
        anyhow::ensure!(initialized, "Enterprise installation is not initialized");
        preflight(&mut connection, true).await
    }

    /// Explicit operator initialization/upgrade only. A matching nonempty enterprise
    /// migration prefix may upgrade; dirty/changed/unrecognized/legacy lineages may not.
    /// Serialize preflight and DDL on the same connection.
    pub async fn migrate_enterprise(&self) -> anyhow::Result<()> {
        // Detached connection closes on drop, including cancellation/panic. Neither our
        // session lock nor SQLx's migration lock can leak back into the runtime pool.
        let mut connection = self.pool.acquire().await?.detach();
        migration_lock(&mut connection).await?;
        let result = async {
            preflight(&mut connection, true).await?;
            drop_invalid_concurrent_indexes(&mut connection).await?;
            MIGRATOR.run(&mut connection).await?;
            Ok(())
        }
        .await;
        sqlx::query("SELECT pg_advisory_unlock(72419503)")
            .execute(&mut connection)
            .await?;
        result
    }

    /// Applies the reviewed runtime-role allowlist (`deploy/staging/runtime-grants.sql`,
    /// embedded in the binary) as the migrator, after every migration. Serialized with
    /// `migrate` by the same session lock; an error closes the detached connection,
    /// which releases the lock and rolls back the file's single transaction.
    /// Requires the exact schema of this binary: an older binary's allowlist would
    /// silently revoke runtime access to newer tables.
    pub async fn apply_runtime_grants(&self) -> anyhow::Result<()> {
        let mut connection = self.pool.acquire().await?.detach();
        migration_lock(&mut connection).await?;
        preflight(&mut connection, false).await?;
        sqlx::raw_sql(RUNTIME_GRANTS_SQL)
            .execute(&mut connection)
            .await?;
        sqlx::query("SELECT pg_advisory_unlock(72419503)")
            .execute(&mut connection)
            .await?;
        Ok(())
    }

    /// Runs `deploy/staging/verify-privileges.sql`: ACL assertions plus rollback-only
    /// probes as `gateway_runtime` (the connecting role must be allowed to `SET ROLE` to it).
    pub async fn verify_runtime_grants(&self) -> anyhow::Result<()> {
        let mut connection = self.pool.acquire().await?.detach();
        sqlx::raw_sql(VERIFY_PRIVILEGES_SQL)
            .execute(&mut connection)
            .await?;
        Ok(())
    }

    /// Readiness checks the family AND exact checksums; it cannot initialize anything.
    pub async fn is_ready(&self) -> bool {
        let checks = self.readiness().await;
        checks.database && checks.schema
    }

    /// Database reachability and exact schema lineage, reported separately.
    pub async fn readiness(&self) -> Readiness {
        let Ok(mut connection) = self.pool.acquire().await else {
            return Readiness::default();
        };
        let Ok(installed) =
            sqlx::query_scalar::<_, bool>("SELECT to_regclass('public.installation') IS NOT NULL")
                .fetch_one(&mut *connection)
                .await
        else {
            return Readiness::default();
        };
        Readiness {
            database: true,
            schema: installed && preflight(&mut connection, false).await.is_ok(),
        }
    }
}

#[cfg(test)]
#[path = "store_lineage_tests.rs"]
mod lineage_tests;

#[cfg(all(test, feature = "integration-tests"))]
#[path = "store_tests.rs"]
mod tests;
