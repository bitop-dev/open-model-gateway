//! Partition-pruning and cross-month boundary tests for hot history UPDATEs
//! (`reconcile`, `batch`, `jobs`, `maintenance`).
use super::*;
use crate::{
    governance::tests::db::{amounts, done, fixture, request},
    jobs::{BATCH_POLL_WINDOW, BatchMode, NewBatch, fence::BatchFence, types::BatchEndpoint},
};
use gateway_datetime_compat::{SignedDuration, UtcInstant};
use serde_json::Value;
use sqlx::PgPool;
use std::collections::{BTreeMap, BTreeSet};

/// Ensure at least 8 future monthly partitions exist (9+ total including legacy)
/// and return a UTC month boundary separating two distinct monthly partitions.
async fn setup_monthly_partitions(pool: &PgPool) -> (UtcInstant, i64) {
    sqlx::query("SELECT count(*) FROM omg_ensure_partitions(8, clock_timestamp())")
        .execute(pool)
        .await
        .unwrap();
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_inherits h JOIN pg_class p ON p.oid=h.inhparent WHERE p.relnamespace='public'::regnamespace AND p.relname='governance_reservations'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    assert!(count >= 7, "expected >=7 partitions, found {count}");
    // legacy_upper is the first monthly partition boundary; omg_next_month(legacy_upper)
    // separates the first and second monthly partitions.
    let boundary: UtcInstant = sqlx::query_scalar(
        "SELECT omg_next_month(legacy_upper) FROM history_partitions WHERE parent='governance_reservations'",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    (boundary, count)
}

/// Collect every child partition name matching `prefix` actually executed
/// (`Actual Loops > 0`) in an `EXPLAIN (ANALYZE, FORMAT JSON)` plan tree.
pub(crate) fn executed_partitions(plan: &Value, prefix: &str) -> BTreeSet<String> {
    fn walk(node: &Value, prefix: &str, out: &mut BTreeSet<String>) {
        if let Some(rel) = node["Relation Name"].as_str()
            && rel.starts_with(prefix)
            && node["Actual Loops"].as_i64().unwrap_or(1) > 0
        {
            out.insert(rel.to_owned());
        }
        if let Some(children) = node["Plans"].as_array() {
            for child in children {
                walk(child, prefix, out);
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(&plan[0]["Plan"], prefix, &mut out);
    out
}

fn pinned_store(pool: &PgPool, at: UtcInstant) -> Store {
    let store = Store::new(pool.clone());
    store.pin_admission_clock(at).unwrap();
    store
}

#[dbtest::test]
async fn reconcile_expired_updates_across_month_boundary_with_partition_pruning(pool: PgPool) {
    let (boundary, total_parts) = setup_monthly_partitions(&pool).await;
    let month_a = boundary - SignedDuration::seconds(1);
    let month_b = boundary + SignedDuration::seconds(1);
    let f = fixture(pool.clone()).await;
    f.price(1_000_000).await;

    let a = f.start();
    admit(&pinned_store(&pool, month_a), &a, &request(), 30)
        .await
        .unwrap();
    let b = f.start();
    admit(&pinned_store(&pool, month_b), &b, &request(), 30)
        .await
        .unwrap();

    // EXPLAIN inside a rolled-back transaction: single-month prunes to 1 partition;
    // two-month cross-boundary prunes to 2 partitions (out of total_parts >= 7).
    {
        let mut tx = pool.begin().await.unwrap();
        let plan_one_res: Value = sqlx::query_scalar(&format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {}",
            reconcile::RECONCILE_RESERVATIONS_SQL
        ))
        .bind(vec![a.id])
        .bind(vec![month_a])
        .bind(month_a)
        .bind(month_a)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        let touched = executed_partitions(&plan_one_res, "governance_reservations_p");
        assert_eq!(
            touched.len(),
            1,
            "single-month reconcile reservation UPDATE must touch 1 of {total_parts} partitions: {touched:?}"
        );
        let plan_one_exec: Value = sqlx::query_scalar(&format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {}",
            reconcile::RECONCILE_EXECUTIONS_SQL
        ))
        .bind(vec![a.id])
        .bind(vec![month_a])
        .bind(month_a)
        .bind(month_a)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        let touched = executed_partitions(&plan_one_exec, "inference_executions_p");
        assert_eq!(
            touched.len(),
            1,
            "single-month reconcile execution UPDATE must touch 1 of {total_parts} partitions: {touched:?}"
        );
        tx.rollback().await.unwrap();
    }
    {
        let mut tx = pool.begin().await.unwrap();
        let plan_two_res: Value = sqlx::query_scalar(&format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {}",
            reconcile::RECONCILE_RESERVATIONS_SQL
        ))
        .bind(vec![a.id, b.id])
        .bind(vec![month_a, month_b])
        .bind(month_a)
        .bind(month_b)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        let touched = executed_partitions(&plan_two_res, "governance_reservations_p");
        assert_eq!(
            touched.len(),
            2,
            "cross-month reconcile reservation UPDATE must touch 2 of {total_parts} partitions: {touched:?}"
        );
        let plan_two_exec: Value = sqlx::query_scalar(&format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {}",
            reconcile::RECONCILE_EXECUTIONS_SQL
        ))
        .bind(vec![a.id, b.id])
        .bind(vec![month_a, month_b])
        .bind(month_a)
        .bind(month_b)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        let touched = executed_partitions(&plan_two_exec, "inference_executions_p");
        assert_eq!(
            touched.len(),
            2,
            "cross-month reconcile execution UPDATE must touch 2 of {total_parts} partitions: {touched:?}"
        );
        tx.rollback().await.unwrap();
    }

    // Expire both leases and reconcile end-to-end across the month boundary.
    sqlx::query("UPDATE governance_reservations SET lease_expires_at=clock_timestamp()-interval '1 minute' WHERE execution_id=ANY($1)")
        .bind(vec![a.id, b.id])
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(reconcile_expired(&f.store, 10).await.unwrap(), 2);
    for (id, at) in [(a.id, month_a), (b.id, month_b)] {
        assert_eq!(amounts(&f, id).await.0, "unknown");
        let exec_state: String = sqlx::query_scalar(
            "SELECT state FROM inference_executions WHERE id=$1 AND started_at=$2",
        )
        .bind(id)
        .bind(at)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(exec_state, "cancelled");
        let ledger_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM monetary_ledger WHERE execution_id=$1 AND admitted_at=$2 AND kind='unknown'",
        )
        .bind(id)
        .bind(at)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(ledger_count, 1);
    }
}

#[dbtest::test]
async fn batch_envelope_transfer_and_close_prune_partitions_across_month_boundary(pool: PgPool) {
    let (boundary, total_parts) = setup_monthly_partitions(&pool).await;
    let month_a = boundary - SignedDuration::seconds(1);
    let month_b = boundary + SignedDuration::seconds(1);
    let f = fixture(pool.clone()).await;
    f.price(1_000_000).await;
    let dep: Deployment = sqlx::query_as("SELECT d.id,p.provider,d.upstream_model,p.credential_ref,p.endpoint,p.region,m.supported_protocols FROM deployments d JOIN provider_connections p ON p.id=d.provider_connection_id JOIN models m ON m.id=d.model_id WHERE d.id=$1")
        .bind(f.deployment)
        .fetch_one(&pool)
        .await
        .unwrap();

    let input = Uuid::new_v4();
    let work = Uuid::new_v4();
    for fid in [input, work] {
        sqlx::query("INSERT INTO stored_files(id,object_key,purpose,workspace_id,created_by_api_key_id,backend,encryption_key_id) VALUES($1,'batch_input/'||$2::text||'/'||$1::text,'batch_input',$2,$3,'memory','memory')")
            .bind(fid)
            .bind(f.principal.workspace_id)
            .bind(f.principal.key_id)
            .execute(&pool)
            .await
            .unwrap();
    }
    let env_record = f.start();
    let mut outputs = BTreeMap::new();
    outputs.insert(10u32, 2u32);
    let group = batch::LineGroup {
        deployment: dep.clone(),
        model: env_record.model.clone(),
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
        execution_id: env_record.id,
        public_model: &env_record.model,
        provider: &env_record.provider,
        poll_window: BATCH_POLL_WINDOW,
        endpoint: BatchEndpoint::ChatCompletions,
        mode: BatchMode::Gateway,
        input_file_id: input,
        work_file_id: work,
        retry_limit: 0,
        requests: 2,
        window_hours: 24,
    };
    let (hold, job_row) =
        batch::admit_batch(&pinned_store(&pool, month_a), &env_record, &[group], &job)
            .await
            .unwrap()
            .expect("committed");
    let runner = Uuid::new_v4();
    sqlx::query("UPDATE async_jobs SET runner_id=$2,runner_epoch=1,runner_lease_until=clock_timestamp()+interval '1 hour' WHERE id=$1")
        .bind(job_row.id)
        .bind(runner)
        .execute(&pool)
        .await
        .unwrap();
    let fence = BatchFence {
        job: job_row.id,
        runner,
        epoch: 1,
    };

    // EXPLAIN transfer and close UPDATEs inside rolled-back tx: each prunes to 1 partition.
    {
        let mut tx = pool.begin().await.unwrap();
        let p1: Value = sqlx::query_scalar(&format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {}",
            batch::ENVELOPE_TRANSFER_UPDATE_SQL
        ))
        .bind(env_record.id)
        .bind(1_i64)
        .bind(month_a)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(
            executed_partitions(&p1, "governance_reservations_p").len(),
            1,
            "envelope transfer UPDATE must touch 1 of {total_parts} partitions"
        );
        let p2: Value = sqlx::query_scalar(&format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {}",
            batch::CLOSE_RESERVATION_UPDATE_SQL
        ))
        .bind(env_record.id)
        .bind(month_a)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(
            executed_partitions(&p2, "governance_reservations_p").len(),
            1,
            "close_batch reservation UPDATE must touch 1 of {total_parts} partitions"
        );
        let p3: Value = sqlx::query_scalar(&format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {}",
            batch::CLOSE_EXECUTION_UPDATE_SQL
        ))
        .bind(env_record.id)
        .bind(5_i64)
        .bind("succeeded")
        .bind(month_a)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(
            executed_partitions(&p3, "inference_executions_p").len(),
            1,
            "close_batch execution UPDATE must touch 1 of {total_parts} partitions"
        );
        tx.rollback().await.unwrap();
    }

    // Admit a line in month B transferring hold from month A's envelope, then close the batch.
    let req = request();
    batch::admit_line(
        &pinned_store(&pool, month_b),
        batch::LineContext {
            envelope: env_record.id,
            fence,
        },
        &f.start(),
        &WorkloadAdmission {
            kind: WorkloadKind::Generation,
            output: OutputReservation::Requested(req.max_output_tokens),
            unit_ceilings: MeterUsage::default(),
            image_input: false,
        },
        30,
        &dep,
        None,
        u32::MAX,
        false,
        Some(&req),
    )
    .await
    .unwrap();
    assert!(
        amounts(&f, env_record.id).await.1.unwrap() < hold.held_microusd,
        "month A envelope hold must decrease after month B line transfer"
    );
    assert!(
        batch::close_batch(&f.store, env_record.id, 10, batch::EnvelopeEnd::Succeeded)
            .await
            .unwrap()
    );
    assert_eq!(amounts(&f, env_record.id).await.0, "settled");
}

#[dbtest::test]
async fn accept_job_extends_lease_across_month_boundary_with_partition_pruning(pool: PgPool) {
    let (boundary, total_parts) = setup_monthly_partitions(&pool).await;
    let month_a = boundary - SignedDuration::seconds(1);
    let month_b = boundary + SignedDuration::hours(2);
    let f = fixture(pool.clone()).await;
    f.price(1_000_000).await;
    sqlx::query("UPDATE models SET supported_protocols=ARRAY['batches'] WHERE id=$1")
        .bind(f.model)
        .execute(&pool)
        .await
        .unwrap();
    let dep: Deployment = sqlx::query_as("SELECT d.id,p.provider,d.upstream_model,p.credential_ref,p.endpoint,p.region,m.supported_protocols FROM deployments d JOIN provider_connections p ON p.id=d.provider_connection_id JOIN models m ON m.id=d.model_id WHERE d.id=$1")
        .bind(f.deployment)
        .fetch_one(&pool)
        .await
        .unwrap();

    let start = f.start();
    let admitted_at = admit_workload_for_deployment_at(
        &pinned_store(&pool, month_a),
        &start,
        &WorkloadAdmission {
            kind: WorkloadKind::Batches,
            output: OutputReservation::Batch {
                requests: 1,
                output_tokens: 10,
                max_line_output: 10,
            },
            unit_ceilings: MeterUsage {
                requests: Some(1),
                ..MeterUsage::default()
            },
            image_input: false,
        },
        30,
        &dep,
    )
    .await
    .unwrap();
    assert_eq!(admitted_at, month_a);

    {
        let mut tx = pool.begin().await.unwrap();
        let plan: Value = sqlx::query_scalar(&format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {}",
            jobs::ACCEPT_JOB_LEASE_SQL
        ))
        .bind(start.id)
        .bind(month_b)
        .bind(admitted_at)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(
            executed_partitions(&plan, "governance_reservations_p").len(),
            1,
            "accept_job lease UPDATE must touch 1 of {total_parts} partitions"
        );
        tx.rollback().await.unwrap();
    }

    jobs::accept_job(&f.store, start.id, admitted_at, month_b, async |_| Ok(()))
        .await
        .unwrap();
    let lease: UtcInstant = sqlx::query_scalar(
        "SELECT lease_expires_at FROM governance_reservations WHERE execution_id=$1 AND admitted_at=$2",
    )
    .bind(start.id)
    .bind(admitted_at)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(lease, month_b);
}

#[dbtest::test]
async fn compact_history_redacts_across_month_boundary_with_partition_pruning(pool: PgPool) {
    let (boundary, total_parts) = setup_monthly_partitions(&pool).await;
    let month_a = boundary - SignedDuration::seconds(1);
    let month_b = boundary + SignedDuration::seconds(1);
    let f = fixture(pool.clone()).await;
    f.price(1_000_000).await;

    let a = f.start();
    admit(&pinned_store(&pool, month_a), &a, &request(), 30)
        .await
        .unwrap();
    finish(&f.store, &done(a.id, Some(2), Some(3)))
        .await
        .unwrap();
    let b = f.start();
    admit(&pinned_store(&pool, month_b), &b, &request(), 30)
        .await
        .unwrap();
    finish(&f.store, &done(b.id, Some(2), Some(3)))
        .await
        .unwrap();

    sqlx::query("UPDATE inference_executions SET completed_at=now()-interval '90 days',client_app='cli',error_code='upstream_timeout' WHERE id=ANY($1)")
        .bind(vec![a.id, b.id])
        .execute(&pool)
        .await
        .unwrap();

    {
        let mut tx = pool.begin().await.unwrap();
        let plan_one: Value = sqlx::query_scalar(&format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {}",
            crate::maintenance::COMPACT_UPDATE_SQL
        ))
        .bind(vec![a.id])
        .bind(vec![month_a])
        .bind(month_a)
        .bind(month_a)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(
            executed_partitions(&plan_one, "inference_executions_p").len(),
            1,
            "single-month compaction UPDATE must touch 1 of {total_parts} partitions"
        );
        let plan_two: Value = sqlx::query_scalar(&format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {}",
            crate::maintenance::COMPACT_UPDATE_SQL
        ))
        .bind(vec![a.id, b.id])
        .bind(vec![month_a, month_b])
        .bind(month_a)
        .bind(month_b)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(
            executed_partitions(&plan_two, "inference_executions_p").len(),
            2,
            "cross-month compaction UPDATE must touch 2 of {total_parts} partitions"
        );
        tx.rollback().await.unwrap();
    }

    assert_eq!(
        crate::maintenance::compact_history(&f.store, 30, 100)
            .await
            .unwrap(),
        2
    );
    let redacted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM inference_executions WHERE id=ANY($1) AND details_redacted_at IS NOT NULL AND client_app IS NULL AND error_code IS NULL",
    )
    .bind(vec![a.id, b.id])
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(redacted, 2);
}
