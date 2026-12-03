//! Bounded backlog queries for audit export gauges and status.
use crate::store::Store;
use serde_json::{Value, json};

/// Maximum rows scanned per backlog check via `audit_export_queue_order`.
/// Below this cap the exact count and oldest enqueue time are returned;
/// at or above it, `pg_class.reltuples` (floored by the cap) avoids
/// full-table scans during SIEM outages while keeping oldest-age accurate.
pub(super) const SCAN_CAP: i64 = 10_000;
/// `start` runs every 2s; polling every 15 ticks amortizes backlog scans to 30s.
pub(super) const POLL_TICKS: u64 = 15;
/// Per-query server timeout so backlog checks never pin a pooled connection.
pub(super) const STATEMENT_TIMEOUT_MS: i64 = 1_000;

pub(super) const BACKLOG_QUERY_SQL: &str = "WITH sample AS (SELECT enqueued_at FROM audit_export_queue ORDER BY event_created_at,event_id LIMIT $1) SELECT CASE WHEN count(*)<$1 THEN count(*) ELSE greatest(count(*),coalesce((SELECT reltuples::bigint FROM pg_class WHERE oid='audit_export_queue'::regclass AND reltuples>0),count(*))) END,extract(epoch FROM now()-min(enqueued_at))::float8 FROM sample";

pub(super) const STATUS_QUERY_SQL: &str = "WITH sample AS (SELECT enqueued_at FROM audit_export_queue ORDER BY event_created_at,event_id LIMIT $1), backlog AS (SELECT CASE WHEN count(*)<$1 THEN count(*) ELSE greatest(count(*),coalesce((SELECT reltuples::bigint FROM pg_class WHERE oid='audit_export_queue'::regclass AND reltuples>0),count(*))) END AS queued,min(enqueued_at) AS oldest_queued_at FROM sample) SELECT jsonb_build_object('enabled',s.enabled,'enabled_at',s.enabled_at,'destination_host',s.destination_host,'queued',b.queued,'oldest_queued_at',b.oldest_queued_at,'last_success_at',s.last_success_at,'last_error',s.last_error,'last_error_at',s.last_error_at,'retrying',s.attempts>0,'next_attempt_at',CASE WHEN s.attempts>0 THEN s.next_attempt_at END,'delivered_total',s.delivered_total::text,'next_seq',s.next_seq::text,'last_heartbeat_at',s.last_heartbeat_at) FROM audit_export_state s,backlog b";

pub(super) async fn query_backlog(
    store: &Store,
    cap: i64,
    timeout_ms: i64,
) -> Result<(i64, Option<f64>), sqlx::Error> {
    let mut tx = crate::db::begin(&store.pool).await?;
    sqlx::query("SELECT set_config('statement_timeout',$1,true)")
        .bind(format!("{timeout_ms}ms"))
        .execute(&mut *tx)
        .await?;
    let row = sqlx::query_as::<_, (i64, Option<f64>)>(BACKLOG_QUERY_SQL)
        .bind(cap)
        .fetch_one(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(row)
}

pub(super) async fn status_with_cap(
    store: &Store,
    cap: i64,
    schema: &str,
) -> Result<Value, sqlx::Error> {
    let mut v: Value = sqlx::query_scalar(STATUS_QUERY_SQL)
        .bind(cap)
        .fetch_one(&store.pool)
        .await?;
    v["schema"] = json!(schema);
    Ok(v)
}

#[cfg(all(test, feature = "integration-tests"))]
mod tests {
    use super::*;
    use sqlx::{Connection, PgPool};
    use uuid::Uuid;

    fn has_bounded_limit(node: &Value, cap: i64) -> bool {
        if node["Node Type"].as_str() == Some("Limit")
            && node["Actual Rows"].as_i64().is_some_and(|rows| rows <= cap)
        {
            return true;
        }
        node["Plans"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|child| has_bounded_limit(child, cap))
    }

    #[dbtest::test]
    async fn backlog_query_is_exact_below_cap_and_bounded_above_cap(pool: PgPool) {
        let store = Store::new(pool.clone());
        let (queued, oldest) = query_backlog(&store, 10, STATEMENT_TIMEOUT_MS)
            .await
            .unwrap();
        assert_eq!((queued, oldest), (0, None));
        let st = status_with_cap(&store, 10, super::super::SCHEMA)
            .await
            .unwrap();
        assert_eq!(st["queued"], json!(0));
        assert!(st["oldest_queued_at"].is_null());

        // Insert 5 queued rows, oldest 10 minutes ago.
        let mut ids = Vec::new();
        for i in 0..5i64 {
            let id = Uuid::new_v4();
            ids.push(id);
            sqlx::query("INSERT INTO audit_export_queue(event_id,event_created_at,enqueued_at) VALUES($1,now()-make_interval(mins=>$2),now()-make_interval(mins=>$2))")
                .bind(id)
                .bind((10 - i) as i32)
                .execute(&pool)
                .await
                .unwrap();
        }

        // Below cap: exact count and exact oldest age.
        let (queued, oldest) = query_backlog(&store, 10, STATEMENT_TIMEOUT_MS)
            .await
            .unwrap();
        assert_eq!(queued, 5);
        assert!(oldest.is_some_and(|age| age >= 590.0), "oldest={oldest:?}");

        // Above cap (cap=3) after ANALYZE: bounded scan of 3 rows still reports
        // accurate oldest age and reltuples estimate (>= cap).
        sqlx::query("ANALYZE audit_export_queue")
            .execute(&pool)
            .await
            .unwrap();
        let (queued, oldest) = query_backlog(&store, 3, STATEMENT_TIMEOUT_MS)
            .await
            .unwrap();
        assert_eq!(queued, 5);
        assert!(oldest.is_some_and(|age| age >= 590.0), "oldest={oldest:?}");

        let st = status_with_cap(&store, 3, super::super::SCHEMA)
            .await
            .unwrap();
        assert_eq!(st["queued"], json!(5));
        assert!(st["oldest_queued_at"].is_string());

        // EXPLAIN confirms the sample CTE stops at LIMIT cap (<= 3 rows).
        let plan: Value = sqlx::query_scalar(&format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {BACKLOG_QUERY_SQL}"
        ))
        .bind(3_i64)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(
            has_bounded_limit(&plan[0]["Plan"], 3),
            "expected bounded Limit (<= 3 rows) in {plan}"
        );

        // Drain down to 1 row without re-analyzing: below cap returns exact 1,
        // never stale reltuples=5.
        sqlx::query("DELETE FROM audit_export_queue WHERE event_id = ANY($1)")
            .bind(&ids[..4])
            .execute(&pool)
            .await
            .unwrap();
        let (queued, oldest) = query_backlog(&store, 3, STATEMENT_TIMEOUT_MS)
            .await
            .unwrap();
        assert_eq!(queued, 1);
        assert!(oldest.is_some_and(|age| age >= 350.0), "oldest={oldest:?}");
    }

    #[dbtest::test]
    async fn backlog_query_enforces_statement_timeout(pool: PgPool) {
        let store = Store::new(pool.clone());
        let mut blocker = sqlx::PgConnection::connect_with(&pool.connect_options())
            .await
            .unwrap();
        sqlx::raw_sql("BEGIN; LOCK TABLE audit_export_queue IN ACCESS EXCLUSIVE MODE")
            .execute(&mut blocker)
            .await
            .unwrap();
        let err = query_backlog(&store, SCAN_CAP, 50)
            .await
            .expect_err("statement_timeout must abort blocked backlog query");
        sqlx::query("ROLLBACK").execute(&mut blocker).await.unwrap();
        blocker.close().await.unwrap();
        let code = match &err {
            sqlx::Error::Database(db) => db.code(),
            _ => None,
        };
        assert_eq!(code.as_deref(), Some("57014"), "unexpected error: {err}");
    }
}
