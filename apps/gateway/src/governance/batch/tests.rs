use super::*;
use crate::{
    governance::tests::db::{fixture, request},
    inference::error::LimitScope,
    jobs::{BATCH_POLL_WINDOW, BatchMode, NewBatch, types::BatchEndpoint},
};
use gateway_datetime_compat::{SignedDuration, UtcInstant};
use sqlx::PgPool;
use std::collections::BTreeMap;

async fn deployment(pool: &PgPool, id: Uuid) -> Deployment {
    sqlx::query_as("SELECT d.id,p.provider,d.upstream_model,p.credential_ref,p.endpoint,p.region,m.supported_protocols FROM deployments d JOIN provider_connections p ON p.id=d.provider_connection_id JOIN models m ON m.id=d.model_id WHERE d.id=$1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn stored_file(pool: &PgPool, workspace: Uuid, api_key: Uuid) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO stored_files(id,object_key,purpose,workspace_id,created_by_api_key_id,backend,encryption_key_id) VALUES($1,'batch_input/'||$2::text||'/'||$1::text,'batch_input',$2,$3,'memory','memory')")
        .bind(id)
        .bind(workspace)
        .bind(api_key)
        .execute(pool)
        .await
        .unwrap();
    id
}

async fn ensure_partition(pool: &PgPool, at: UtcInstant) {
    sqlx::query("SELECT count(*) FROM omg_ensure_partitions(0,$1)")
        .bind(at)
        .execute(pool)
        .await
        .unwrap();
}

fn pinned_store(pool: &PgPool, at: UtcInstant) -> Store {
    let store = Store::new(pool.clone());
    store.pin_admission_clock(at).unwrap();
    store
}

async fn submit_gateway_batch(
    store: &Store,
    f: &crate::governance::tests::db::Fixture,
    dep: &Deployment,
    lines: u32,
) -> (Uuid, BatchFence, i64) {
    let input = stored_file(&f.store.pool, f.principal.workspace_id, f.principal.key_id).await;
    let work = stored_file(&f.store.pool, f.principal.workspace_id, f.principal.key_id).await;
    let record = f.start();
    let mut outputs = BTreeMap::new();
    outputs.insert(10, lines);
    let group = LineGroup {
        deployment: dep.clone(),
        model: record.model.clone(),
        protocol: ApiProtocol::ChatCompletions,
        outputs,
        price_id: None,
    };
    let job = NewBatch {
        id: Uuid::new_v4(),
        workspace_id: f.principal.workspace_id,
        api_key_id: f.principal.key_id,
        user_id: f.principal.user_id,
        deployment_id: dep.id,
        execution_id: record.id,
        public_model: &record.model,
        provider: &record.provider,
        poll_window: BATCH_POLL_WINDOW,
        endpoint: BatchEndpoint::ChatCompletions,
        mode: BatchMode::Gateway,
        input_file_id: input,
        work_file_id: work,
        retry_limit: 0,
        requests: i32::try_from(lines).unwrap(),
        window_hours: 24,
    };
    let (hold, job_row) = admit_batch(store, &record, &[group], &job)
        .await
        .unwrap()
        .expect("committed");
    let runner = Uuid::new_v4();
    sqlx::query("UPDATE async_jobs SET runner_id=$2,runner_epoch=1,runner_lease_until=clock_timestamp()+interval '1 hour' WHERE id=$1")
        .bind(job_row.id)
        .bind(runner)
        .execute(&f.store.pool)
        .await
        .unwrap();
    let fence = BatchFence {
        job: job_row.id,
        runner,
        epoch: 1,
    };
    (record.id, fence, hold.held_microusd)
}

async fn admit_one_line(
    store: &Store,
    f: &crate::governance::tests::db::Fixture,
    dep: &Deployment,
    envelope: Uuid,
    fence: BatchFence,
) -> Result<crate::inference::repository::GenerationAdmission, InferenceError> {
    let req = request();
    admit_line(
        store,
        LineContext { envelope, fence },
        &f.start(),
        &WorkloadAdmission {
            kind: WorkloadKind::Generation,
            output: OutputReservation::Requested(req.max_output_tokens),
            unit_ceilings: MeterUsage::default(),
            image_input: false,
        },
        30,
        dep,
        None,
        u32::MAX,
        false,
        Some(&req),
    )
    .await
}

async fn bucket_used(
    pool: &PgPool,
    scope_kind: &str,
    scope_id: Uuid,
    period: BudgetPeriod,
    at: UtcInstant,
) -> i64 {
    sqlx::query_scalar("SELECT coalesce((SELECT (settled_microusd+held_microusd)::bigint FROM budget_totals WHERE scope_kind=$1 AND scope_id=$2 AND period=$3 AND period_start=$4),0)")
        .bind(scope_kind)
        .bind(scope_id)
        .bind(period.as_str())
        .bind(period.bucket_start(at))
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn assert_cross_period_refused(pool: PgPool, period: BudgetPeriod, key_scoped: bool) {
    let f = fixture(pool).await;
    f.price(1_000_000).await; // 100 input + 10 output = 110 micro-USD per line/request.
    let dep = deployment(&f.store.pool, f.deployment).await;
    let line_hold = 110;
    if key_scoped {
        set_test_budget(
            &f.store.pool,
            "key",
            None,
            Some(f.principal.workspace_id),
            Some(f.principal.key_id),
            period.as_str(),
            Some(line_hold),
        )
        .await;
    } else {
        set_test_budget(
            &f.store.pool,
            "local",
            None,
            Some(f.principal.workspace_id),
            None,
            period.as_str(),
            Some(line_hold),
        )
        .await;
    }

    let boundary: UtcInstant = sqlx::query_scalar("SELECT date_trunc($1,now(),'UTC')")
        .bind(period.as_str())
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    let t1 = boundary - SignedDuration::minutes(5);
    let t2 = boundary + SignedDuration::minutes(5);
    ensure_partition(&f.store.pool, t1).await;
    ensure_partition(&f.store.pool, t2).await;

    let store_p1 = pinned_store(&f.store.pool, t1);
    let store_p2 = pinned_store(&f.store.pool, t2);

    // Period 1: admit a batch consuming Period 1's entire budget.
    let (envelope, fence, held) = submit_gateway_batch(&store_p1, &f, &dep, 1).await;
    assert_eq!(held, line_hold);

    // Period 2: interactive request consumes Period 2's entire budget.
    admit(&store_p2, &f.start(), &request(), 30).await.unwrap();

    // Period 2: a line of Period 1's batch must NOT bypass Period 2's budget
    // via a cross-period envelope transfer.
    let expected_scope = if key_scoped {
        LimitScope::ApiKey
    } else {
        LimitScope::Workspace
    };
    assert_eq!(
        admit_one_line(&store_p2, &f, &dep, envelope, fence).await,
        Err(InferenceError::BudgetExceeded(expected_scope)),
        "{period:?} (key_scoped={key_scoped}) must refuse cross-period overspend"
    );

    // Period 2 stays at 1x budget (not 2x), and Period 1's envelope is untouched.
    let (scope_kind, scope_id) = if key_scoped {
        ("key", f.principal.key_id)
    } else {
        ("workspace", f.principal.workspace_id)
    };
    assert_eq!(
        bucket_used(&f.store.pool, scope_kind, scope_id, period, t2).await,
        line_hold
    );
    assert_eq!(
        bucket_used(&f.store.pool, scope_kind, scope_id, period, t1).await,
        line_hold
    );
    let env_held: i64 = sqlx::query_scalar(
        "SELECT held_microusd FROM governance_reservations WHERE execution_id=$1",
    )
    .bind(envelope)
    .fetch_one(&f.store.pool)
    .await
    .unwrap();
    assert_eq!(env_held, line_hold);
    assert!(totals::verify(&f.store).await.unwrap().consistent());
}

#[dbtest::test]
async fn cross_day_batch_line_cannot_bypass_day_2_budget(pool: PgPool) {
    assert_cross_period_refused(pool, BudgetPeriod::Day, false).await;
}

#[dbtest::test]
async fn cross_week_batch_line_cannot_bypass_week_2_budget(pool: PgPool) {
    assert_cross_period_refused(pool, BudgetPeriod::Week, false).await;
}

#[dbtest::test]
async fn cross_month_batch_line_cannot_bypass_month_2_budget(pool: PgPool) {
    assert_cross_period_refused(pool, BudgetPeriod::Month, false).await;
}

#[dbtest::test]
async fn cross_day_batch_line_cannot_bypass_key_budget(pool: PgPool) {
    assert_cross_period_refused(pool, BudgetPeriod::Day, true).await;
}

#[dbtest::test]
async fn cross_day_batch_line_uses_available_period_2_headroom_and_stops_at_limit(pool: PgPool) {
    let f = fixture(pool).await;
    f.price(1_000_000).await;
    let dep = deployment(&f.store.pool, f.deployment).await;
    let line_hold = 110;
    set_test_budget(
        &f.store.pool,
        "local",
        None,
        Some(f.principal.workspace_id),
        None,
        "day",
        Some(line_hold * 2),
    )
    .await;

    let midnight: UtcInstant = sqlx::query_scalar("SELECT date_trunc('day',now(),'UTC')")
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    let t1 = midnight - SignedDuration::minutes(5);
    let t2 = midnight + SignedDuration::minutes(5);
    ensure_partition(&f.store.pool, t1).await;
    ensure_partition(&f.store.pool, t2).await;

    let store_p1 = pinned_store(&f.store.pool, t1);
    let store_p2 = pinned_store(&f.store.pool, t2);

    // Day 1: 2-line batch fills Day 1's 220 micro-USD budget.
    let (envelope, fence, held) = submit_gateway_batch(&store_p1, &f, &dep, 2).await;
    assert_eq!(held, line_hold * 2);

    // Day 2: 1 interactive request consumes half of Day 2's budget (110 of 220).
    admit(&store_p2, &f.start(), &request(), 30).await.unwrap();

    // Line 1 fits in Day 2's remaining 110 headroom.
    admit_one_line(&store_p2, &f, &dep, envelope, fence)
        .await
        .unwrap();
    assert_eq!(
        bucket_used(
            &f.store.pool,
            "workspace",
            f.principal.workspace_id,
            BudgetPeriod::Day,
            t2,
        )
        .await,
        line_hold * 2
    );
    // Line 2 would push Day 2 to 330 > 220 and must be refused.
    assert_eq!(
        admit_one_line(&store_p2, &f, &dep, envelope, fence).await,
        Err(InferenceError::BudgetExceeded(LimitScope::Workspace))
    );
    assert_eq!(
        bucket_used(
            &f.store.pool,
            "workspace",
            f.principal.workspace_id,
            BudgetPeriod::Day,
            t2,
        )
        .await,
        line_hold * 2
    );
    assert!(totals::verify(&f.store).await.unwrap().consistent());
}

#[dbtest::test]
async fn same_period_and_lifetime_transfers_credit_envelope_hold(pool: PgPool) {
    let f = fixture(pool).await;
    f.price(1_000_000).await;
    let dep = deployment(&f.store.pool, f.deployment).await;
    let line_hold = 110;
    // Stack Day, Month, and Lifetime budgets all equal to 1x line_hold.
    for period in ["day", "month", "lifetime"] {
        set_test_budget(
            &f.store.pool,
            "local",
            None,
            Some(f.principal.workspace_id),
            None,
            period,
            Some(line_hold),
        )
        .await;
    }

    // Same-day admission: all three periods share the same bucket and credit
    // the envelope transfer.
    let month_start: UtcInstant = sqlx::query_scalar("SELECT date_trunc('month',now(),'UTC')")
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    let d1_a = month_start + SignedDuration::hours(1);
    let d1_b = month_start + SignedDuration::hours(2);
    ensure_partition(&f.store.pool, d1_a).await;

    let store_a = pinned_store(&f.store.pool, d1_a);
    let store_b = pinned_store(&f.store.pool, d1_b);
    let (env1, fence1, _) = submit_gateway_batch(&store_a, &f, &dep, 1).await;
    admit_one_line(&store_b, &f, &dep, env1, fence1)
        .await
        .unwrap();
    assert_eq!(
        bucket_used(
            &f.store.pool,
            "workspace",
            f.principal.workspace_id,
            BudgetPeriod::Day,
            d1_b,
        )
        .await,
        line_hold
    );
    assert_eq!(
        bucket_used(
            &f.store.pool,
            "workspace",
            f.principal.workspace_id,
            BudgetPeriod::Lifetime,
            d1_b,
        )
        .await,
        line_hold
    );
    assert!(totals::verify(&f.store).await.unwrap().consistent());
}

#[dbtest::test]
async fn cross_day_same_month_and_lifetime_transfer_credits_only_matching_periods(pool: PgPool) {
    let f = fixture(pool).await;
    f.price(1_000_000).await;
    let dep = deployment(&f.store.pool, f.deployment).await;
    let line_hold = 110;
    // Day = 110, Month = 110, Lifetime = 110.
    for period in ["day", "month", "lifetime"] {
        set_test_budget(
            &f.store.pool,
            "local",
            None,
            Some(f.principal.workspace_id),
            None,
            period,
            Some(line_hold),
        )
        .await;
    }

    // Two instants in the same UTC month on consecutive UTC days (day 2 23:55
    // and day 3 00:05).
    let month_start: UtcInstant = sqlx::query_scalar("SELECT date_trunc('month',now(),'UTC')")
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    let t1 = month_start + SignedDuration::days(2) - SignedDuration::minutes(5);
    let t2 = month_start + SignedDuration::days(2) + SignedDuration::minutes(5);
    ensure_partition(&f.store.pool, t1).await;

    let store_t1 = pinned_store(&f.store.pool, t1);
    let store_t2 = pinned_store(&f.store.pool, t2);

    let (envelope, fence, _) = submit_gateway_batch(&store_t1, &f, &dep, 1).await;
    // Day 3 has 0 used so Day check passes (0 + 110 <= 110); Month and
    // Lifetime share the same bucket as the envelope so they credit the
    // transfer (110 + (110 - 110) <= 110) instead of double-counting.
    admit_one_line(&store_t2, &f, &dep, envelope, fence)
        .await
        .unwrap();
    assert_eq!(
        bucket_used(
            &f.store.pool,
            "workspace",
            f.principal.workspace_id,
            BudgetPeriod::Day,
            t1,
        )
        .await,
        0
    );
    assert_eq!(
        bucket_used(
            &f.store.pool,
            "workspace",
            f.principal.workspace_id,
            BudgetPeriod::Day,
            t2,
        )
        .await,
        line_hold
    );
    assert_eq!(
        bucket_used(
            &f.store.pool,
            "workspace",
            f.principal.workspace_id,
            BudgetPeriod::Month,
            t2,
        )
        .await,
        line_hold
    );
    assert_eq!(
        bucket_used(
            &f.store.pool,
            "workspace",
            f.principal.workspace_id,
            BudgetPeriod::Lifetime,
            t2,
        )
        .await,
        line_hold
    );
    assert!(totals::verify(&f.store).await.unwrap().consistent());
}

#[dbtest::test]
async fn cross_month_lifetime_only_transfer_still_succeeds(pool: PgPool) {
    let f = fixture(pool).await;
    f.price(1_000_000).await;
    let dep = deployment(&f.store.pool, f.deployment).await;
    let line_hold = 110;
    set_test_budget(
        &f.store.pool,
        "local",
        None,
        Some(f.principal.workspace_id),
        None,
        "lifetime",
        Some(line_hold),
    )
    .await;

    let month_start: UtcInstant = sqlx::query_scalar("SELECT date_trunc('month',now(),'UTC')")
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
    let t1 = month_start - SignedDuration::minutes(5);
    let t2 = month_start + SignedDuration::minutes(5);
    ensure_partition(&f.store.pool, t1).await;
    ensure_partition(&f.store.pool, t2).await;

    let store_t1 = pinned_store(&f.store.pool, t1);
    let store_t2 = pinned_store(&f.store.pool, t2);

    let (envelope, fence, _) = submit_gateway_batch(&store_t1, &f, &dep, 1).await;
    admit_one_line(&store_t2, &f, &dep, envelope, fence)
        .await
        .unwrap();
    assert_eq!(
        bucket_used(
            &f.store.pool,
            "workspace",
            f.principal.workspace_id,
            BudgetPeriod::Lifetime,
            t2,
        )
        .await,
        line_hold
    );
    assert!(totals::verify(&f.store).await.unwrap().consistent());
}
