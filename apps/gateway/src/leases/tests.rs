//! Work leases (scale plan P5, migration 0029) on real PostgreSQL with three
//! simulated replicas (three holders on separate connections): election,
//! handover after a holder dies, fencing of a stale leader, no duplicate
//! singleton runs, and `SKIP LOCKED` queues shared without duplicates.
use super::*;
use crate::{
    governance::tests::db::{fixture, request},
    store::Store,
};
use std::sync::atomic::{AtomicUsize, Ordering};

const SHORT: Duration = Duration::from_secs(2);

async fn replica(pool: &PgPool) -> Store {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect_with((*pool.connect_options()).clone())
        .await
        .unwrap();
    Store::new(pool)
}

fn holders(n: usize) -> Vec<Arc<Leases>> {
    holders_with_ttl(n, SHORT)
}

fn holders_with_ttl(n: usize, ttl: Duration) -> Vec<Arc<Leases>> {
    (0..n).map(|_| Arc::new(Leases::with_ttl(ttl))).collect()
}

/// Server sessions still running a lease acquire.
async fn acquires_running(pool: &PgPool, sleeping: bool) -> i64 {
    sqlx::query_scalar(
        "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND state='active' \
         AND query LIKE 'SELECT omg_lease_acquire%' AND (NOT $1 OR wait_event='PgSleep')",
    )
    .bind(sleeping)
    .fetch_one(pool)
    .await
    .unwrap()
}

/// Waits (bounded) until `ready` holds.
async fn until<F: std::future::Future<Output = bool>>(what: &str, ready: impl Fn() -> F) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready().await {
        assert!(Instant::now() < deadline, "timed out waiting: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A renewal already sent when renewing stops ends before the release, so
/// no term outlives it (#885). The renewal task's first renewal runs at
/// once, so a start-up that fails just after taking the leases stops it
/// mid-renewal; dropped there, the acquire it had sent could run at the
/// server after the release and take a new term nobody releases. Here each
/// acquire is held at the server before it locks its row, so a release that
/// did not wait for it would run first.
#[dbtest::test]
async fn a_renewal_in_flight_when_renewing_stops_never_outlives_the_release(pool: PgPool) {
    let leases = Arc::new(Leases::with_ttl(Duration::from_secs(60)));
    assert_eq!(leases.renew_once(&pool).await, Lease::ALL.len());
    // Statement level, so the delay comes before any row is locked; for
    // acquires only, so a release is not delayed.
    sqlx::raw_sql(
        r#"CREATE FUNCTION test_delay_lease_acquire() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN IF current_query() LIKE '%omg_lease_acquire%' THEN PERFORM pg_sleep(0.5); END IF; RETURN NULL; END $$;
           CREATE TRIGGER test_delay_lease_acquire BEFORE UPDATE ON work_leases
             FOR EACH STATEMENT EXECUTE FUNCTION test_delay_lease_acquire();"#,
    )
    .execute(&pool)
    .await
    .unwrap();
    let renewal = leases
        .clone()
        .start(pool.clone(), Duration::from_secs(3600));
    until("at least one renewal is held at the server", || {
        let pool = pool.clone();
        async move { acquires_running(&pool, true).await >= 1 }
    })
    .await;
    renewal.stop().await;
    leases.release_all(&pool).await;
    until("no acquire runs at the server", || {
        let pool = pool.clone();
        async move { acquires_running(&pool, false).await == 0 }
    })
    .await;
    let current: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM work_leases WHERE expires_at>clock_timestamp() ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(
        current.is_empty(),
        "terms outlived the release: {current:?}"
    );
}

/// Concurrent elections: every lease has exactly one holder; renewals keep
/// the holder and its epoch.
#[dbtest::test]
async fn exactly_one_of_three_replicas_holds_each_lease(pool: PgPool) {
    // Exercise unexpired renewal even under load; expiry and fencing have separate tests.
    let replicas = holders_with_ttl(3, Duration::from_secs(60));
    let stores = [
        replica(&pool).await,
        replica(&pool).await,
        replica(&pool).await,
    ];
    for _ in 0..3 {
        let counts = futures::future::join_all(
            replicas
                .iter()
                .zip(&stores)
                .map(|(l, s)| l.renew_once(&s.pool)),
        )
        .await;
        assert_eq!(counts.iter().sum::<usize>(), Lease::ALL.len(), "{counts:?}");
    }
    for lease in Lease::ALL {
        let held: Vec<Fence> = replicas.iter().filter_map(|r| r.held(lease)).collect();
        assert_eq!(held.len(), 1, "{lease:?}");
        let (holder, epoch): (Uuid, i64) =
            sqlx::query_as("SELECT holder,epoch FROM work_leases WHERE name=$1")
                .bind(lease.as_str())
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!((holder, epoch), (held[0].holder, held[0].epoch));
        assert_eq!(epoch, 1, "renewal keeps the term");
    }
}

/// [`SHORT`] as a database-timestamp difference.
fn term() -> gateway_datetime_compat::SignedDuration {
    gateway_datetime_compat::SignedDuration::try_from(SHORT).unwrap()
}

/// Whether the database's clock has not yet reached `instant`. Expiry is the
/// database's decision (`omg_lease_acquire` compares against
/// `clock_timestamp()`), so the test reads the same clock rather than timing
/// the test process, whose pace under load says nothing about the term.
async fn db_before(pool: &PgPool, instant: gateway_datetime_compat::UtcInstant) -> bool {
    sqlx::query_scalar("SELECT clock_timestamp() < $1")
        .bind(instant)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// Block inside the database until its clock has reached `instant`.
async fn wait_db_until(pool: &PgPool, instant: gateway_datetime_compat::UtcInstant) {
    while db_before(pool, instant).await {
        sqlx::query(
            "SELECT pg_sleep(GREATEST(EXTRACT(EPOCH FROM ($1 - clock_timestamp())), 0.001))",
        )
        .bind(instant)
        .execute(pool)
        .await
        .unwrap();
    }
}

/// One `work_leases` row as the database recorded it: (name, holder, epoch,
/// acquired_at, expires_at).
type LeaseRow = (
    String,
    Option<Uuid>,
    i64,
    Option<gateway_datetime_compat::UtcInstant>,
    gateway_datetime_compat::UtcInstant,
);

async fn lease_rows(pool: &PgPool) -> Vec<LeaseRow> {
    sqlx::query_as("SELECT name,holder,epoch,acquired_at,expires_at FROM work_leases ORDER BY name")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// No lease changed hands before its original term ended. Compares every row
/// with `original`; a row whose holder or epoch changed must have been
/// acquired (database `acquired_at`) no earlier than that lease's original
/// `expires_at`. Unlike a check on how the clock stands after an attempt, this
/// reads the acquisition time the database itself recorded, so an early
/// acquisition of any lease is caught however late the check runs. Call it
/// right after every attempt, before another attempt can overwrite the row.
async fn assert_no_early_takeover(pool: &PgPool, original: &[LeaseRow], when: &str) {
    let now = lease_rows(pool).await;
    assert_eq!(now.len(), original.len(), "{when}: lease set changed");
    for (was, is) in original.iter().zip(&now) {
        assert_eq!(was.0, is.0, "{when}: lease set changed");
        if (was.1, was.2) == (is.1, is.2) {
            continue;
        }
        let acquired =
            is.3.unwrap_or_else(|| panic!("{when}: {} changed hands without acquired_at", is.0));
        assert!(
            acquired >= was.4,
            "{when}: lease {} was taken at {acquired} before its term ended at {}",
            is.0,
            was.4
        );
    }
}

/// A holder that dies (stops renewing) loses its leases once the term
/// expires; another replica takes over with a larger epoch, and the former
/// holder's fenced writes fail.
#[dbtest::test]
async fn a_dead_holder_is_replaced_after_expiry_and_fenced(pool: PgPool) {
    let replicas = holders(3);
    let store = replica(&pool).await;
    assert_eq!(replicas[0].renew_once(&pool).await, Lease::ALL.len());
    let old = replicas[0].held(Lease::Maintenance).unwrap();
    // The old term as the database recorded it: every timing assertion below
    // is made on these database timestamps, not on how fast this process ran.
    let (old_acquired, old_expires): (
        gateway_datetime_compat::UtcInstant,
        gateway_datetime_compat::UtcInstant,
    ) = sqlx::query_as("SELECT acquired_at,expires_at FROM work_leases WHERE name='maintenance'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(old_expires >= old_acquired + term());
    // Every lease's original term, for all leases (not just maintenance).
    let original = lease_rows(&pool).await;
    assert_eq!(original.len(), Lease::ALL.len());
    for row in &original {
        assert_eq!(row.1, Some(replicas[0].holder()), "{}", row.0);
    }
    // Each lease has its own expiry: a survivor may acquire an expired lease
    // while maintenance is still current. Check every lease's recorded
    // acquisition time against its own original expiry after each attempt,
    // so a delayed check cannot excuse an early acquisition.
    for survivor in [1, 2] {
        replicas[survivor].renew_once(&pool).await;
        assert_no_early_takeover(&pool, &original, "before expiry").await;
    }
    // Replica 0 dies. The survivors keep trying; one takes over once the
    // database clock is past the expiry (never earlier). The attempt count is
    // only a retry budget for the takeover to happen eventually, not a bound on
    // how soon it must.
    wait_db_until(&pool, old_expires).await;
    let mut attempts = 0;
    let survivor = loop {
        attempts += 1;
        assert!(attempts <= 20, "no takeover");
        replicas[1].renew_once(&pool).await;
        assert_no_early_takeover(&pool, &original, "after expiry").await;
        replicas[2].renew_once(&pool).await;
        assert_no_early_takeover(&pool, &original, "after expiry").await;
        if let Some(i) = (1..3).find(|i| replicas[*i].held(Lease::Maintenance).is_some()) {
            break i;
        }
    };
    // The new term began no earlier than the old one's expiry, i.e. at least a
    // full term after the old one began (database time, no tolerance needed).
    let new_acquired: gateway_datetime_compat::UtcInstant =
        sqlx::query_scalar("SELECT acquired_at FROM work_leases WHERE name='maintenance'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(
        new_acquired >= old_expires,
        "{new_acquired} < {old_expires}"
    );
    assert!(
        new_acquired - old_acquired >= term(),
        "{:?}",
        new_acquired - old_acquired
    );
    let new = replicas[survivor].held(Lease::Maintenance).unwrap();
    assert_eq!(new.epoch, old.epoch + 1);
    assert_ne!(new.holder, old.holder);
    // Its local view expired too (trusted until TTL - margin).
    assert!(replicas[0].held(Lease::Maintenance).is_none());
    // Fencing: the stale term cannot run job transactions or record runs.
    let error = crate::governance::rates::prune_fenced(&store, 10, Some(&old))
        .await
        .unwrap_err();
    assert!(is_fenced(&error), "{error:?}");
    assert!(!old.complete(&pool).await.unwrap());
    crate::governance::rates::prune_fenced(&store, 10, Some(&new))
        .await
        .unwrap();
    assert!(new.complete(&pool).await.unwrap());
    let recorded: Option<i64> =
        sqlx::query_scalar("SELECT last_completed_epoch FROM work_leases WHERE name='maintenance'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(recorded, Some(new.epoch));
}

/// A job transaction holds its term: a takeover waits until the running job
/// commits, and the paused former leader cannot start another transaction.
#[dbtest::test]
async fn a_takeover_waits_for_the_running_job_transaction(pool: PgPool) {
    let replicas = holders(2);
    assert_eq!(replicas[0].renew_once(&pool).await, Lease::ALL.len());
    let fence = replicas[0].held(Lease::Lifecycle).unwrap();
    let mut job = pool.begin().await.unwrap();
    fence.check(&mut job).await.unwrap();
    // The term expires while the job transaction is still open.
    tokio::time::sleep(SHORT + Duration::from_millis(200)).await;
    let other = replicas[1].clone();
    let pool2 = pool.clone();
    let takeover = tokio::spawn(async move { other.renew_once(&pool2).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!takeover.is_finished(), "takeover must wait for the job");
    sqlx::query("SELECT 1").execute(&mut *job).await.unwrap();
    job.commit().await.unwrap();
    assert_eq!(takeover.await.unwrap(), Lease::ALL.len());
    assert_eq!(
        replicas[1].held(Lease::Lifecycle).unwrap().epoch,
        fence.epoch + 1
    );
    let mut late = pool.begin().await.unwrap();
    let error = fence.check(&mut late).await.unwrap_err();
    assert!(is_fenced(&error), "{error:?}");
}

/// Singleton ticks on three replicas: every tick runs exactly once in total,
/// including across a handover; release hands over at once.
#[dbtest::test]
async fn singleton_jobs_run_once_per_tick_across_three_replicas(pool: PgPool) {
    let replicas = holders(3);
    let stores = [
        replica(&pool).await,
        replica(&pool).await,
        replica(&pool).await,
    ];
    let runs = Arc::new(AtomicUsize::new(0));
    let mut stopped: Option<usize> = None;
    for tick in 0..6 {
        // A stopped replica no longer renews (its lease task ended).
        futures::future::join_all(
            replicas
                .iter()
                .zip(&stores)
                .enumerate()
                .filter(|(i, _)| Some(*i) != stopped)
                .map(|(_, (l, s))| l.renew_once(&s.pool)),
        )
        .await;
        if tick == 3 {
            // The current holder shuts down gracefully: immediate handover.
            let holder = replicas
                .iter()
                .position(|r| r.held(Lease::Lifecycle).is_some())
                .unwrap();
            replicas[holder].release_all(&stores[holder].pool).await;
            stopped = Some(holder);
            futures::future::join_all(
                replicas
                    .iter()
                    .zip(&stores)
                    .enumerate()
                    .filter(|(i, _)| *i != holder)
                    .map(|(_, (l, s))| l.renew_once(&s.pool)),
            )
            .await;
            assert!(replicas[holder].held(Lease::Lifecycle).is_none());
            assert!(replicas.iter().any(|r| r.held(Lease::Lifecycle).is_some()));
        }
        let before = runs.load(Ordering::SeqCst);
        futures::future::join_all(replicas.iter().zip(&stores).map(|(l, s)| {
            let runs = runs.clone();
            let store = s.clone();
            async move {
                run_singleton(
                    l,
                    Lease::Lifecycle,
                    crate::ops_log::Job::Lifecycle,
                    Duration::from_secs(5),
                    |fence| async move {
                        let mut tx = store.pool.begin().await?;
                        fence.check(&mut tx).await?;
                        runs.fetch_add(1, Ordering::SeqCst);
                        tx.commit().await
                    },
                )
                .await
            }
        }))
        .await;
        assert_eq!(runs.load(Ordering::SeqCst) - before, 1, "tick {tick}");
    }
    let epoch: i64 = sqlx::query_scalar("SELECT epoch FROM work_leases WHERE name='lifecycle'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(epoch, 2, "one handover");
}

/// The real lifecycle job on three replicas at once: a due account is
/// cleaned exactly once (one audit event), and nothing-due ticks take no
/// installation lock.
#[dbtest::test]
async fn lifecycle_cleanup_runs_once_with_three_replicas(pool: PgPool) {
    let f = fixture(pool.clone()).await;
    sqlx::query("UPDATE users SET disabled_at=now(),cleanup_due_at=now()-interval '1 minute',disable_reason='admin_suspension' WHERE id=$1")
        .bind(f.other)
        .execute(&pool)
        .await
        .unwrap();
    let replicas = holders(3);
    let stores = [
        replica(&pool).await,
        replica(&pool).await,
        replica(&pool).await,
    ];
    futures::future::join_all(
        replicas
            .iter()
            .zip(&stores)
            .map(|(l, s)| l.renew_once(&s.pool)),
    )
    .await;
    let cleaned: Vec<Option<u64>> =
        futures::future::join_all(replicas.iter().zip(&stores).map(|(l, s)| {
            let store = s.clone();
            async move {
                run_singleton(
                    l,
                    Lease::Lifecycle,
                    crate::ops_log::Job::Lifecycle,
                    Duration::from_secs(10),
                    |fence| async move {
                        crate::lifecycle::cleanup_inactive_accounts_fenced(&store, Some(&fence))
                            .await
                    },
                )
                .await
            }
        }))
        .await;
    assert_eq!(cleaned.iter().flatten().copied().collect::<Vec<_>>(), [1]);
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action='user.cleaned' AND resource_id=$1",
    )
    .bind(f.other)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(events, 1);
    // Nothing due: a cheap check, no lock and no fence needed.
    assert_eq!(
        crate::lifecycle::cleanup_inactive_accounts_fenced(&stores[0], None)
            .await
            .unwrap(),
        0
    );
}

/// The expired-lease queue on three replicas at once: every expired
/// reservation is reconciled exactly once (`FOR UPDATE SKIP LOCKED`), the
/// replicas share the work, and the totals stay exact.
#[dbtest::test]
async fn skip_locked_reconciliation_is_shared_without_duplicates(pool: PgPool) {
    let f = fixture(pool.clone()).await;
    f.price(1_000_000).await;
    let n = 150;
    for _ in 0..n {
        crate::governance::admit(&f.store, &f.start(), &request(), 1)
            .await
            .unwrap();
    }
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let stores = [
        replica(&pool).await,
        replica(&pool).await,
        replica(&pool).await,
    ];
    let counts: Vec<u64> = futures::future::join_all(stores.iter().map(|s| async move {
        let mut total = 0;
        loop {
            let n = crate::governance::reconcile_expired(s, 20).await.unwrap();
            total += n;
            if n == 0 {
                break total;
            }
        }
    }))
    .await;
    assert_eq!(counts.iter().sum::<u64>(), n, "{counts:?}");
    let (unknown, ledger): (i64, i64) = sqlx::query_as(
        "SELECT (SELECT count(*) FROM governance_reservations WHERE state='unknown'),(SELECT count(*) FROM monetary_ledger WHERE kind='unknown')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!((unknown, ledger), (n as i64, n as i64));
    let mut tx = pool.begin().await.unwrap();
    let report = crate::governance::totals::verify_in(&mut tx).await.unwrap();
    assert!(report.consistent(), "{report:#?}");
}

/// The stored-file sweeper claims through `SKIP LOCKED` row leases: two
/// sweeps at once never claim the same file.
#[dbtest::test]
async fn concurrent_file_sweeps_claim_disjoint_rows(pool: PgPool) {
    let f = fixture(pool.clone()).await;
    for _ in 0..40 {
        sqlx::query("INSERT INTO stored_files(id,object_key,purpose,workspace_id,created_by_api_key_id,backend,encryption_key_id,created_at) VALUES($1,'user_file/'||$2::text||'/'||$1::text,'user_file',$2,$3,'local','k1',now()-interval '2 days')")
            .bind(Uuid::new_v4())
            .bind(f.principal.workspace_id)
            .bind(f.principal.key_id)
            .execute(&pool)
            .await
            .unwrap();
    }
    let runtime = crate::filestore::FileStoreRuntime::off();
    let stores = [replica(&pool).await, replica(&pool).await];
    let reports = futures::future::join_all(
        stores
            .iter()
            .map(|s| crate::filestore::sweep::sweep_once(s, &runtime, 1000)),
    )
    .await;
    let claimed: u64 = reports.iter().map(|r| r.as_ref().unwrap().claimed).sum();
    assert_eq!(claimed, 40);
}

/// #106: a replica that can't do a lease's work never takes it, so the
/// replicas that can (audit export with a destination) always do.
#[dbtest::test]
async fn an_excluded_lease_goes_to_a_replica_that_can_do_the_work(pool: PgPool) {
    let (without, with) = (
        Arc::new(Leases::with_ttl(SHORT).without(Lease::AuditExport)),
        Arc::new(Leases::with_ttl(SHORT)),
    );
    let (a, b) = (replica(&pool).await, replica(&pool).await);
    // The excluded replica renews first and still never takes it.
    without.renew_once(&a.pool).await;
    with.renew_once(&b.pool).await;
    assert!(without.held(Lease::AuditExport).is_none());
    assert!(with.held(Lease::AuditExport).is_some());
    assert_eq!(
        Lease::ALL
            .iter()
            .filter(|l| without.held(**l).is_some())
            .count()
            + Lease::ALL
                .iter()
                .filter(|l| with.held(**l).is_some())
                .count(),
        Lease::ALL.len(),
        "every lease still has exactly one holder"
    );
}

/// Same-term lease renewal must never block on the holder's own in-flight
/// `omg_lease_fence` transactions (both READ COMMITTED and REPEATABLE READ).
#[dbtest::test]
#[allow(clippy::disallowed_methods)] // Explicit tx isolation for fence lock tests.
async fn a_long_fenced_job_does_not_block_its_holders_lease_renewal(pool: PgPool) {
    let leases = Leases::with_ttl(Duration::from_secs(10));
    assert_eq!(leases.renew_once(&pool).await, Lease::ALL.len());
    let alerts_fence = leases.held(Lease::Alerts).unwrap();
    let rollups_fence = leases.held(Lease::Rollups).unwrap();
    let before: Vec<(String, i64, gateway_datetime_compat::UtcInstant)> =
        sqlx::query_as("SELECT name,epoch,expires_at FROM work_leases ORDER BY name")
            .fetch_all(&pool)
            .await
            .unwrap();

    // Hold both a READ COMMITTED fence (alerts) and a REPEATABLE READ fence
    // (rollups, matching `rollups::roll_hour`) open across a renewal pass.
    let mut alerts_tx = pool.begin().await.unwrap();
    alerts_fence.check(&mut alerts_tx).await.unwrap();
    let mut rollups_tx = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
        .await
        .unwrap();
    rollups_fence.check(&mut rollups_tx).await.unwrap();

    tokio::time::sleep(Duration::from_millis(50)).await;
    let started = Instant::now();
    let held = leases.renew_once(&pool).await;
    let elapsed = started.elapsed();

    assert_eq!(held, Lease::ALL.len(), "all leases must renew");
    assert!(
        elapsed < Duration::from_secs(2),
        "same-term renewal blocked on own fence: {elapsed:?}"
    );
    let after: Vec<(String, i64, gateway_datetime_compat::UtcInstant)> =
        sqlx::query_as("SELECT name,epoch,expires_at FROM work_leases ORDER BY name")
            .fetch_all(&pool)
            .await
            .unwrap();
    for (was, is) in before.iter().zip(&after) {
        assert_eq!(was.0, is.0);
        assert_eq!(
            was.1, is.1,
            "same-term renewal must keep epoch for {}",
            is.0
        );
        assert!(
            is.2 > was.2,
            "same-term renewal must extend expires_at for {} ({} <= {})",
            is.0,
            is.2,
            was.2
        );
    }

    alerts_tx.commit().await.unwrap();
    rollups_tx.commit().await.unwrap();
}

/// A single lease blocked on takeover after expiry must not stall the
/// remaining leases in `Lease::ALL`, and its lock wait must terminate cleanly
/// within PostgreSQL's `lock_timeout` rather than hitting the 5s client timeout.
#[dbtest::test]
#[allow(clippy::disallowed_methods)] // Dedicated tx held open across concurrent renewal.
async fn a_blocked_lease_takeover_does_not_stall_other_leases_and_bounds_lock_wait(pool: PgPool) {
    let replicas = holders(2);
    let store1 = replica(&pool).await;
    assert_eq!(replicas[0].renew_once(&pool).await, Lease::ALL.len());
    // `Alerts` is first in `Lease::ALL`: a serial loop would stall all 10
    // following leases behind it.
    let alerts_fence = replicas[0].held(Lease::Alerts).unwrap();
    let mut job = pool.begin().await.unwrap();
    alerts_fence.check(&mut job).await.unwrap();

    let max_expires: gateway_datetime_compat::UtcInstant =
        sqlx::query_scalar("SELECT max(expires_at) FROM work_leases")
            .fetch_one(&pool)
            .await
            .unwrap();
    wait_db_until(&pool, max_expires).await;

    let other = replicas[1].clone();
    let pool1 = store1.pool.clone();
    let started = Instant::now();
    let takeover = tokio::spawn(async move { other.renew_once(&pool1).await });

    // While `Alerts` is still blocked on `job`, every other lease must already
    // be acquired by replica 1 without waiting for `Alerts`'s lock_timeout.
    until(
        "the other 10 leases are acquired while alerts is blocked",
        || {
            let pool = pool.clone();
            let holder = replicas[1].holder();
            async move {
                let count: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM work_leases WHERE name<>'alerts' AND holder=$1",
                )
                .bind(holder)
                .fetch_one(&pool)
                .await
                .unwrap();
                count == (Lease::ALL.len() - 1) as i64
            }
        },
    )
    .await;
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "other leases stalled behind blocked alerts lease: {:?}",
        started.elapsed()
    );

    // Let `renew_once` finish while `job` stays open: `Alerts` must terminate
    // via SQL `lock_timeout` (< 5s client timeout) without taking over.
    let held = takeover.await.unwrap();
    let total = started.elapsed();
    assert_eq!(held, Lease::ALL.len() - 1);
    assert!(
        total < Duration::from_secs(4),
        "blocked takeover waited past SQL lock_timeout: {total:?}"
    );
    let (holder, epoch): (Option<Uuid>, i64) =
        sqlx::query_as("SELECT holder,epoch FROM work_leases WHERE name='alerts'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (holder, epoch),
        (Some(alerts_fence.holder), alerts_fence.epoch)
    );

    // Once the old job commits, replica 1 takes over `Alerts` cleanly and the
    // stale fence is refused.
    job.commit().await.unwrap();
    assert_eq!(replicas[1].renew_once(&store1.pool).await, Lease::ALL.len());
    assert_eq!(
        replicas[1].held(Lease::Alerts).unwrap().epoch,
        alerts_fence.epoch + 1
    );
    let mut late = pool.begin().await.unwrap();
    let err = alerts_fence.check(&mut late).await.unwrap_err();
    assert!(is_fenced(&err), "{err:?}");
}

/// Strict fencing safety holds for REPEATABLE READ jobs, graceful release
/// during an in-flight job, direct SQL term updates, and report calendar cutover.
#[dbtest::test]
#[allow(clippy::disallowed_methods)] // Explicit transactions for lock ordering checks.
async fn strict_fencing_blocks_takeover_release_and_calendar_cutover_until_commit(pool: PgPool) {
    let replicas = holders(2);
    assert_eq!(replicas[0].renew_once(&pool).await, Lease::ALL.len());

    // 1. Graceful release while a REPEATABLE READ job is in-flight expires the
    //    term immediately (no self-block) yet takeover still waits for commit.
    let rollups_fence = replicas[0].held(Lease::Rollups).unwrap();
    let mut rr_job = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
        .await
        .unwrap();
    rollups_fence.check(&mut rr_job).await.unwrap();

    let released: bool = sqlx::query_scalar("SELECT omg_lease_release('rollups',$1,$2)")
        .bind(rollups_fence.holder)
        .bind(rollups_fence.epoch)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(released);

    // Direct SQL term takeover (even bypassing omg_lease_acquire) must block.
    let mut direct = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout='150ms'")
        .execute(&mut *direct)
        .await
        .unwrap();
    let direct_err = sqlx::query(
        "UPDATE work_leases SET epoch=epoch+1,holder=$1,expires_at=clock_timestamp()+interval '30s' WHERE name='rollups'",
    )
    .bind(replicas[1].holder())
    .execute(&mut *direct)
    .await
    .unwrap_err();
    assert_eq!(
        direct_err.as_database_error().unwrap().code().as_deref(),
        Some("55P03"),
        "direct SQL term update bypassed in-flight fence: {direct_err:?}"
    );
    direct.rollback().await.unwrap();

    // `omg_lease_acquire` takeover must also wait for `rr_job`.
    let mut takeover_tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout='150ms'")
        .execute(&mut *takeover_tx)
        .await
        .unwrap();
    let acquire_err = sqlx::query("SELECT omg_lease_acquire('rollups',$1,30)")
        .bind(replicas[1].holder())
        .execute(&mut *takeover_tx)
        .await
        .unwrap_err();
    assert_eq!(
        acquire_err.as_database_error().unwrap().code().as_deref(),
        Some("55P03"),
        "takeover bypassed in-flight REPEATABLE READ fence: {acquire_err:?}"
    );
    takeover_tx.rollback().await.unwrap();

    rr_job.commit().await.unwrap();

    // After commit, replica 1 takes over and a stale REPEATABLE READ fence fails.
    let new_epoch: Option<i64> = sqlx::query_scalar("SELECT omg_lease_acquire('rollups',$1,30)")
        .bind(replicas[1].holder())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(new_epoch, Some(rollups_fence.epoch + 1));
    let mut stale_rr = pool
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ")
        .await
        .unwrap();
    let err = rollups_fence.check(&mut stale_rr).await.unwrap_err();
    assert!(is_fenced(&err), "{err:?}");
    stale_rr.rollback().await.unwrap();

    // 2. A report calendar-pin cutover (`UPDATE work_leases SET report_tzdb=...`)
    //    must wait for an in-flight `report_scheduler` fence.
    let report_fence = replicas[0].held(Lease::ReportScheduler).unwrap();
    let mut report_job = pool.begin().await.unwrap();
    report_fence.check(&mut report_job).await.unwrap();
    let mut cutover = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout='150ms'")
        .execute(&mut *cutover)
        .await
        .unwrap();
    let cutover_err = sqlx::query(
        "UPDATE work_leases SET report_tzdb='2026g',expires_at='-infinity' WHERE name='report_scheduler'",
    )
    .execute(&mut *cutover)
    .await
    .unwrap_err();
    assert_eq!(
        cutover_err.as_database_error().unwrap().code().as_deref(),
        Some("55P03"),
        "calendar cutover bypassed in-flight report_scheduler fence: {cutover_err:?}"
    );
    cutover.rollback().await.unwrap();
    report_job.commit().await.unwrap();
}

/// Upgrading an existing database across migration 0108 installs
/// `work_leases_term_key`, preserves live lease state, and decouples
/// same-term renewal from in-flight fences.
#[sqlx::test(migrations = false)]
#[allow(clippy::disallowed_methods)] // Dedicated tx held open across renewal after upgrade.
async fn work_lease_0108_upgrade_preserves_state_and_enables_nonblocking_renewal(pool: PgPool) {
    let all = &crate::store::MIGRATOR;
    sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(
            all.iter().filter(|m| m.version < 108).cloned().collect(),
        ),
        ignore_missing: false,
        locking: true,
        no_tx: false,
    }
    .run(&pool)
    .await
    .unwrap();

    let leases = Leases::with_ttl(Duration::from_secs(30));
    assert_eq!(leases.renew_once(&pool).await, Lease::ALL.len());
    let before = leases.held(Lease::Rollups).unwrap();

    let store = Store::new(pool.clone());
    assert!(!store.is_ready().await);
    store.migrate_enterprise().await.unwrap();
    assert!(store.is_ready().await);

    let has_term_key: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM pg_constraint WHERE conrelid='public.work_leases'::regclass AND conname='work_leases_term_key' AND contype='u' AND convalidated)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(has_term_key);

    // Existing term is preserved and can now renew while fenced.
    let mut job = pool.begin().await.unwrap();
    before.check(&mut job).await.unwrap();
    assert_eq!(leases.renew_once(&pool).await, Lease::ALL.len());
    assert_eq!(leases.held(Lease::Rollups).unwrap().epoch, before.epoch);
    job.commit().await.unwrap();
}
