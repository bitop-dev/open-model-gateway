//! Work leases for singleton background jobs (migrations 0029 and 0109).
//!
//! Every replica runs one [`Leases`] task that takes or renews each lease row
//! every [`RENEW`] (term [`TTL`]). A job runs only on the replica whose term
//! is current, and every job transaction starts with [`Fence::check`]
//! (`omg_lease_fence`): it fails unless the term is still current and
//! unexpired in the database, and holds the lease row `FOR KEY SHARE` until
//! commit. Same-term renewal updates only `expires_at` (`FOR NO KEY UPDATE`),
//! so a holder's in-flight fenced jobs never block its own lease renewals;
//! takeover updates key columns (`epoch`, `holder`, part of
//! `work_leases_term_key`), which takes `FOR UPDATE` and therefore waits for
//! every running job transaction so a paused former leader can never commit
//! work after its term ended. A replica that dies stops renewing; another
//! takes over once the term expires (at most `TTL + RENEW` later). Graceful
//! shutdown releases the terms at once.
//!
//! Locally a term is trusted until `TTL - MARGIN` after the renewal request
//! was sent, which is never later than the database expiry.
//!
//! Queues (expired-reservation reconciliation, async-job polling, gateway-run
//! batch lines, alert deliveries) are not leased: every replica claims work
//! with `FOR UPDATE SKIP LOCKED` (or per-batch runner leases).
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// Term length in the database.
pub const TTL: Duration = Duration::from_secs(30);
/// Renewal interval.
pub const RENEW: Duration = Duration::from_secs(10);
/// A term is trusted locally until this long before its nominal end.
const MARGIN: Duration = Duration::from_secs(3);

/// The seeded leases (`work_leases.name`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Lease {
    /// Alert rule evaluation (deliveries are a `SKIP LOCKED` queue).
    Alerts,
    /// Settled execution detail compaction (hourly).
    Compaction,
    /// Expired/abandoned stored-file sweeper (every minute).
    FileSweep,
    /// Account lifecycle cleanup (every minute).
    Lifecycle,
    /// Rate-counter pruning (every minute) and storage-usage hours (5 min).
    Maintenance,
    /// The installation-wide `gateway_reservations_held` gauge.
    Metrics,
    /// Future history partitions and the partitions_missing alert (0030, hourly).
    Partitions,
    /// Hourly usage rollups (0032, every minute).
    Rollups,
    /// History parent consistency check and the history_orphans alert (0034, hourly).
    HistoryVerify,
    /// Audit export deliveries (0044, #106).
    AuditExport,
    /// Scheduled aggregate report generation (0061/0063, #102); never SMTP.
    ReportScheduler,
}

impl Lease {
    pub const ALL: [Self; 11] = [
        Self::Alerts,
        Self::Compaction,
        Self::FileSweep,
        Self::Lifecycle,
        Self::Maintenance,
        Self::Metrics,
        Self::Partitions,
        Self::Rollups,
        Self::HistoryVerify,
        Self::AuditExport,
        Self::ReportScheduler,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Alerts => "alerts",
            Self::Compaction => "compaction",
            Self::FileSweep => "file_sweep",
            Self::Lifecycle => "lifecycle",
            Self::Maintenance => "maintenance",
            Self::Metrics => "metrics",
            Self::Partitions => "partitions",
            Self::Rollups => "rollups",
            Self::HistoryVerify => "history_verify",
            Self::AuditExport => "audit_export",
            Self::ReportScheduler => "report_scheduler",
        }
    }
    fn index(self) -> usize {
        self as usize
    }
}

/// One current term: the fencing token of every job transaction it runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fence {
    pub lease: Lease,
    pub holder: Uuid,
    pub epoch: i64,
}

impl Fence {
    /// First statement of a job transaction: fail unless this term is still
    /// current, and hold the lease row (`FOR KEY SHARE`) until commit.
    pub async fn check(&self, tx: &mut Transaction<'_, Postgres>) -> Result<(), sqlx::Error> {
        sqlx::query("SELECT omg_lease_fence($1,$2,$3)")
            .bind(self.lease.as_str())
            .bind(self.holder)
            .bind(self.epoch)
            .execute(&mut **tx)
            .await?;
        Ok(())
    }

    /// Record a completed run (fenced); whether this term recorded it.
    pub async fn complete(&self, pool: &PgPool) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar("SELECT omg_lease_complete($1,$2,$3)")
            .bind(self.lease.as_str())
            .bind(self.holder)
            .bind(self.epoch)
            .fetch_one(pool)
            .await
    }
}

/// Fence `tx` when running under a lease (`None`: an explicit operator
/// command, which is not leased).
pub async fn fence(
    tx: &mut Transaction<'_, Postgres>,
    fence: Option<&Fence>,
) -> Result<(), sqlx::Error> {
    match fence {
        Some(f) => f.check(tx).await,
        None => Ok(()),
    }
}

/// Whether `error` is a fencing failure (the term ended; SQLSTATE 55006).
pub fn is_fenced(error: &sqlx::Error) -> bool {
    matches!(error, sqlx::Error::Database(e) if e.code().as_deref() == Some("55006"))
}

#[derive(Clone, Copy)]
struct Term {
    epoch: i64,
    trusted_until: Instant,
}

/// This replica's lease terms.
pub struct Leases {
    holder: Uuid,
    ttl: Duration,
    margin: Duration,
    terms: [Mutex<Option<Term>>; Lease::ALL.len()],
    excluded: Vec<Lease>,
}

impl Default for Leases {
    fn default() -> Self {
        Self::new()
    }
}

/// Upper bound on PostgreSQL lock waits during a single lease acquire/renew.
/// Shorter than [`ACQUIRE_TIMEOUT`] so a blocked takeover terminates cleanly
/// with SQLSTATE 55P03 and returns a reusable connection to the pool rather
/// than timing out client-side and closing the connection.
const ACQUIRE_LOCK_TIMEOUT: &str = "2000ms";
/// Client-side upper bound on a single lease acquire/renew round-trip.
const ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum concurrent lease acquires per renewal pass so one blocked lease
/// never stalls the remaining leases while keeping pool usage bounded.
const RENEW_CONCURRENCY: usize = 4;
/// Upper bound on one lease release in [`Leases::release_all`].
const RELEASE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

impl Leases {
    pub fn new() -> Self {
        Self::with_ttl(TTL)
    }

    /// Custom term length (tests); the margin scales with it.
    pub fn with_ttl(ttl: Duration) -> Self {
        Self {
            holder: Uuid::new_v4(),
            ttl: ttl.max(Duration::from_secs(1)),
            margin: MARGIN.min(ttl / 10),
            terms: Default::default(),
            excluded: Vec::new(),
        }
    }

    /// Never take `lease` on this replica (it can't do that work: for example
    /// audit export without a configured destination).
    pub fn without(mut self, lease: Lease) -> Self {
        self.excluded.push(lease);
        self
    }

    /// This replica's holder id.
    pub fn holder(&self) -> Uuid {
        self.holder
    }

    /// The current term of `lease`, if this replica holds it.
    pub fn held(&self, lease: Lease) -> Option<Fence> {
        let term = (*self.terms[lease.index()]
            .lock()
            .unwrap_or_else(|e| e.into_inner()))?;
        (term.trusted_until > Instant::now()).then_some(Fence {
            lease,
            holder: self.holder,
            epoch: term.epoch,
        })
    }

    /// Take or renew every lease once. Returns how many this replica holds.
    pub async fn renew_once(&self, pool: &PgPool) -> usize {
        self.renew(pool, || false).await
    }

    async fn acquire_one(&self, pool: &PgPool, lease: Lease) -> Result<Option<i64>, sqlx::Error> {
        let is_report = lease == Lease::ReportScheduler;
        let sql = if is_report {
            "SELECT omg_lease_acquire($1,$2,$3) FROM set_config('lock_timeout',$4,true) AS lt,set_config('gateway.report_tzdb',$5,true) AS tz"
        } else {
            "SELECT omg_lease_acquire($1,$2,$3) FROM set_config('lock_timeout',$4,true)"
        };
        let query = sqlx::query_scalar(sql)
            .bind(lease.as_str())
            .bind(self.holder)
            .bind(self.ttl.as_secs().clamp(1, 3600) as i32)
            .bind(ACQUIRE_LOCK_TIMEOUT);
        let query = if is_report {
            query.bind(crate::scheduled_reports::calendar::TZDB_VERSION)
        } else {
            query
        };
        tokio::time::timeout(ACQUIRE_TIMEOUT, query.fetch_one(pool))
            .await
            .unwrap_or(Err(sqlx::Error::PoolTimedOut))
    }

    /// [`Leases::renew_once`], sending no further acquire once `stopping`.
    async fn renew(&self, pool: &PgPool, stopping: impl Fn() -> bool) -> usize {
        use futures::stream::{FuturesUnordered, StreamExt};

        let concurrency =
            (pool.options().get_max_connections() as usize / 4).clamp(1, RENEW_CONCURRENCY);
        let mut pending = Lease::ALL
            .into_iter()
            .filter(|l| !self.excluded.contains(l));
        let mut in_flight = FuturesUnordered::new();
        let mut held = 0;

        loop {
            while in_flight.len() < concurrency && !stopping() {
                let Some(lease) = pending.next() else {
                    break;
                };
                in_flight.push(async move {
                    // Observed takeover/expiry only: a graceful `release_all` never
                    // goes through this comparison.
                    let was_held = self.held(lease).is_some();
                    let sent = Instant::now();
                    let acquired = self.acquire_one(pool, lease).await;
                    let mut slot = self.terms[lease.index()]
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let lease_held = match acquired {
                        Ok(Some(epoch)) => {
                            if slot.is_none_or(|t| t.epoch != epoch) {
                                crate::metrics::METRICS.observe_lease_term(lease.as_str());
                                tracing::info!(
                                    lease = lease.as_str(),
                                    epoch,
                                    "work lease term started"
                                );
                            }
                            *slot = Some(Term {
                                epoch,
                                trusted_until: sent + self.ttl - self.margin,
                            });
                            true
                        }
                        // Another replica's term is current.
                        Ok(None) => {
                            *slot = None;
                            false
                        }
                        // Unknown or lock timeout: keep trusting any still-unexpired
                        // local term until its deadline.
                        Err(_) => slot.is_some_and(|t| t.trusted_until > Instant::now()),
                    };
                    let now_held = slot.is_some_and(|t| t.trusted_until > Instant::now());
                    crate::metrics::METRICS.set_lease_held(lease.as_str(), now_held);
                    if was_held && !now_held {
                        crate::ops_log::emit(crate::ops_log::OpsEvent::LeaseLost { lease });
                    }
                    lease_held
                });
            }
            match in_flight.next().await {
                Some(lease_held) => held += usize::from(lease_held),
                None => break,
            }
        }
        held
    }

    /// End every term this replica holds (shutdown, or a failed start-up).
    /// Release every term this process holds. Each release is bounded by
    /// [`RELEASE_TIMEOUT`]; a term not released in time ends at its expiry.
    pub async fn release_all(&self, pool: &PgPool) {
        for lease in Lease::ALL {
            let term = self.terms[lease.index()]
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            if let Some(term) = term {
                let release = sqlx::query("SELECT omg_lease_release($1,$2,$3)")
                    .bind(lease.as_str())
                    .bind(self.holder)
                    .bind(term.epoch)
                    .execute(pool);
                if !matches!(
                    tokio::time::timeout(RELEASE_TIMEOUT, release).await,
                    Ok(Ok(_))
                ) {
                    // The term still ends at its expiry.
                    tracing::warn!(
                        lease = lease.as_str(),
                        "work lease not released; it ends at expiry"
                    );
                }
                crate::metrics::METRICS.set_lease_held(lease.as_str(), false);
            }
        }
    }

    /// Renew every `every` (the first time at once) until
    /// [`Renewal::stop`], or until the returned handle is dropped.
    pub fn start(self: Arc<Self>, pool: PgPool, every: Duration) -> Renewal {
        let (stop, mut stopped) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = tick.tick() => {}
                    // A stop, or the handle dropped.
                    _ = stopped.changed() => return,
                }
                self.renew(&pool, || {
                    *stopped.borrow() || stopped.has_changed().is_err()
                })
                .await;
            }
        });
        Renewal { task, stop }
    }
}

/// The renewal task of [`Leases::start`]. Dropping it stops renewing, so
/// the terms end within one term: keep it until [`Renewal::stop`].
#[must_use = "dropping the handle stops renewing the leases"]
pub struct Renewal {
    task: tokio::task::JoinHandle<()>,
    stop: tokio::sync::watch::Sender<bool>,
}

impl Renewal {
    /// Stop renewing: no further acquire is sent, and those in flight, if
    /// any, are waited for (each is bounded by its own timeout) and its term
    /// recorded. Only then may [`Leases::release_all`] run. Were the task
    /// dropped mid-acquire instead, the statement it already sent could
    /// still run at the server after the release, on another connection,
    /// and take a new term this process never learns of, held until it
    /// expires (an acquire of a released term starts the next one). An
    /// acquire that timed out is the remaining case: its outcome is unknown,
    /// and such a term ends at its expiry.
    pub async fn stop(self) {
        let _ = self.stop.send(true);
        let _ = self.task.await;
    }
}

/// Run one tick of a singleton job if this replica holds `lease`: `job`
/// receives the fence for its transactions. Fencing failures (the term ended
/// mid-run) are expected and reported as `fenced`.
#[cfg_attr(not(test), expect(clippy::cognitive_complexity, reason = "#499"))]
pub async fn run_singleton<T, F, Fut>(
    leases: &Leases,
    lease: Lease,
    job: crate::ops_log::Job,
    timeout: Duration,
    work: F,
) -> Option<T>
where
    F: FnOnce(Fence) -> Fut,
    Fut: std::future::Future<Output = Result<T, sqlx::Error>>,
{
    let fence = leases.held(lease)?;
    match tokio::time::timeout(timeout, work(fence)).await {
        Ok(Ok(value)) => {
            crate::metrics::METRICS.observe_background_run(job.as_str(), "ok");
            Some(value)
        }
        Ok(Err(error)) if is_fenced(&error) => {
            crate::metrics::METRICS.observe_background_run(job.as_str(), "fenced");
            tracing::info!(
                job = job.as_str(),
                "work lease term ended during a run; nothing committed"
            );
            None
        }
        Ok(Err(_)) => {
            crate::metrics::METRICS.observe_background_run(job.as_str(), "failed");
            tracing::warn!(
                job = job.as_str(),
                "background job run incomplete; retrying next interval"
            );
            crate::ops_log::emit(crate::ops_log::OpsEvent::BackgroundJobFailed {
                job,
                failure: crate::ops_log::BackgroundFailure::Error,
            });
            None
        }
        Err(_) => {
            crate::metrics::METRICS.observe_background_run(job.as_str(), "failed");
            tracing::warn!(
                job = job.as_str(),
                "background job run incomplete; retrying next interval"
            );
            crate::ops_log::emit(crate::ops_log::OpsEvent::BackgroundJobFailed {
                job,
                failure: crate::ops_log::BackgroundFailure::Timeout,
            });
            None
        }
    }
}

#[cfg(all(test, feature = "integration-tests"))]
#[path = "leases/tests.rs"]
mod tests;
