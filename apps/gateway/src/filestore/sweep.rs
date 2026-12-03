//! Retention sweeper and metadata/store verification.
//!
//! The sweeper removes objects whose file expired (explicit `expires_at` or the
//! purpose group's current retention), whose deletion is pending, or whose upload
//! never committed within a day. It also removes public batch results that have
//! been committed for a day without being linked to a job, and stored video
//! outputs committed two hours ago that no job names (a copy whose job was
//! deleted, or whose claim ended, before it was recorded).
//! Replica-safe without holding row locks across
//! network I/O: a short transaction claims rows (`last_delete_attempt_at` acts as
//! a 5-minute lease), the objects are deleted (idempotent), then each row is
//! marked deleted or its failure recorded (`delete_attempts`, `last_delete_error`).
use std::time::Duration;

use serde::Serialize;
use uuid::Uuid;

use super::{FileStoreRuntime, ObjectKey, files::RETENTION_SQL};
use crate::store::Store;

// These indexable bounds keep the candidate scan away from linked results
// whose ordinary retention is still in the future. The exact retention check
// below adds calendar days in the database time zone. Allow up to 48 hours
// for offset changes before rechecking it, including date-line shifts.
// Scalar settings lookups let PostgreSQL use the cutoffs as index bounds.
const CANDIDATE_PREFILTER: &str = "(
    (f.committed_at IS NULL AND f.created_at < now()-interval '1 day')
    OR f.expires_at <= now()
    OR (f.api_purpose='batch_output' AND NOT f.batch_result_linked AND f.committed_at < now()-interval '1 day')
    OR (f.purpose='video_output' AND f.created_at > now()-interval '1 day' AND f.committed_at < now()-interval '2 hours')
    OR (f.purpose IN ('batch_input','batch_output') AND f.created_at <= now()-make_interval(hours => 24*(SELECT file_batch_retention_days FROM installation_settings WHERE singleton)-48))
    OR (f.purpose='video_output' AND f.created_at <= now()-make_interval(hours => 24*(SELECT file_video_retention_days FROM installation_settings WHERE singleton)-48))
    OR (f.purpose='user_file' AND f.created_at <= now()-make_interval(hours => 24*(SELECT file_user_files_retention_days FROM installation_settings WHERE singleton)-48))
    OR (f.purpose='export' AND f.created_at <= now()-make_interval(hours => 24*(SELECT file_export_retention_days FROM installation_settings WHERE singleton)-48))
)";

/// One sweep's outcome.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct SweepReport {
    pub claimed: u64,
    pub deleted: u64,
    pub failed: u64,
}

/// Claims and deletes up to `limit` (1..=1000) due objects.
pub async fn sweep_once(
    db: &Store,
    runtime: &FileStoreRuntime,
    limit: i64,
) -> Result<SweepReport, sqlx::Error> {
    sweep_once_fenced(db, runtime, limit, None).await
}

/// [`sweep_once`] whose claim transaction is fenced to a `file_sweep` lease
/// term (claims are also 5-minute row leases, so a former leader's claimed
/// rows are simply retried later).
pub async fn sweep_once_fenced(
    db: &Store,
    runtime: &FileStoreRuntime,
    limit: i64,
    fence: Option<&crate::leases::Fence>,
) -> Result<SweepReport, sqlx::Error> {
    let limit = limit.clamp(1, 1000);
    let eligible = eligibility_sql();
    let mut tx = crate::db::begin(&db.pool).await?;
    crate::leases::fence(&mut tx, fence).await?;
    let candidates: Vec<Uuid> = sqlx::query_scalar(&format!(
        "SELECT f.id FROM stored_files f CROSS JOIN installation_settings s
         WHERE s.singleton AND f.deleted_at IS NULL
           AND (f.last_delete_attempt_at IS NULL OR f.last_delete_attempt_at < now()-interval '5 minutes')
           AND {CANDIDATE_PREFILTER} AND {eligible}
         ORDER BY f.created_at,f.id LIMIT $1 FOR UPDATE OF f SKIP LOCKED"
    ))
    .bind(limit)
    .fetch_all(&mut *tx)
    .await?;
    let due = claim_locked_candidates(&mut tx, &candidates).await?;
    tx.commit().await?;
    let mut report = SweepReport {
        claimed: due.len() as u64,
        ..SweepReport::default()
    };
    for (id, object_key, backend) in due {
        // A hold placed after the claim still saves the file (#75).
        let held: bool = sqlx::query_scalar(&format!(
            "SELECT f.committed_at IS NOT NULL AND {} FROM stored_files f WHERE f.id=$1",
            crate::legal_holds::file_held("f")
        ))
        .bind(id)
        .fetch_one(&db.pool)
        .await?;
        if held {
            continue;
        }
        let outcome = match (runtime.store(), ObjectKey::parse(&object_key)) {
            (None, _) => Err("store_off"),
            (Some(_), _) if backend != runtime.backend_name() => Err("backend_mismatch"),
            (Some(_), Err(_)) => Err("invalid_key"),
            (Some(store), Ok(key)) => store.delete(&key).await.map_err(|e| e.code()),
        };
        match outcome {
            Ok(()) => {
                sqlx::query("UPDATE stored_files SET deleted_at=clock_timestamp(),filename=NULL,content_type=NULL WHERE id=$1 AND deleted_at IS NULL")
                    .bind(id)
                    .execute(&db.pool)
                    .await?;
                report.deleted += 1;
            }
            Err(code) => {
                sqlx::query("UPDATE stored_files SET delete_attempts=delete_attempts+1,last_delete_error=$2 WHERE id=$1 AND deleted_at IS NULL")
                    .bind(id)
                    .bind(code)
                    .execute(&db.pool)
                    .await?;
                report.failed += 1;
            }
        }
    }
    Ok(report)
}

fn eligibility_sql() -> String {
    // Unlinked results can be left by a crash after committing the objects.
    // Age them from commit, so time spent streaming does not use up the grace
    // period. Internal batch work files and segments have no API purpose. A
    // video output is recorded on its job within seconds of its commit (a
    // download is cut at 25 minutes before it), so two hours unnamed is an
    // orphan; a job that names it keeps it to its retention. The rule looks
    // back one day only: a sweep every minute removes each orphan long before
    // that, and one missed (the sweeper down all day) goes at its retention.
    // Unbounded, every sweep would probe each live video output.
    let held = crate::legal_holds::file_held("f");
    format!(
        "((f.committed_at IS NULL AND (f.created_at < now()-interval '1 day' OR f.expires_at <= now())) OR
          ((f.expires_at <= now() OR f.created_at + make_interval(days => {RETENTION_SQL}) <= now()
            OR (f.api_purpose='batch_output' AND f.committed_at < now()-interval '1 day'
                AND NOT EXISTS(SELECT 1 FROM async_jobs j WHERE j.output_file_id=f.id)
                AND NOT EXISTS(SELECT 1 FROM async_jobs j WHERE j.error_file_id=f.id))
            OR (f.purpose='video_output' AND f.created_at > now()-interval '1 day'
                AND f.committed_at < now()-interval '2 hours'
                AND NOT EXISTS(SELECT 1 FROM async_jobs j WHERE j.output_file_id=f.id)))
           AND NOT {held}))"
    )
}

/// Recheck eligibility in a fresh READ COMMITTED snapshot. The caller holds
/// the candidate file locks, which batch finalization also takes before
/// writing its links. A link may have committed while selection was in flight.
pub(crate) async fn claim_locked_candidates(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    candidates: &[Uuid],
) -> Result<Vec<(Uuid, String, String)>, sqlx::Error> {
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let eligible = eligibility_sql();
    sqlx::query_as(&format!(
        "UPDATE stored_files f SET last_delete_attempt_at=clock_timestamp()
         FROM installation_settings s WHERE s.singleton AND f.id=ANY($1) AND {eligible}
         RETURNING f.id,f.object_key,f.backend"
    ))
    .bind(candidates)
    .fetch_all(&mut **tx)
    .await
}

/// Background sweeper: every minute, while a store is configured.
pub fn start(db: Store, runtime: FileStoreRuntime) -> Option<tokio::task::JoinHandle<()>> {
    runtime.store()?;
    Some(tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let swept =
                match db.leases() {
                    // One replica sweeps (the `file_sweep` lease holder).
                    Some(leases) => crate::leases::run_singleton(
                        leases,
                        crate::leases::Lease::FileSweep,
                        crate::ops_log::Job::FileSweep,
                        Duration::from_secs(50),
                        |fence| {
                            let (db, runtime) = (db.clone(), runtime.clone());
                            async move { sweep_once_fenced(&db, &runtime, 200, Some(&fence)).await }
                        },
                    )
                    .await,
                    None => match tokio::time::timeout(
                        Duration::from_secs(50),
                        sweep_once(&db, &runtime, 200),
                    )
                    .await
                    {
                        Ok(Ok(r)) => Some(r),
                        _ => {
                            tracing::warn!("stored file sweep incomplete; retrying next interval");
                            None
                        }
                    },
                };
            if let Some(r) = swept
                && r.claimed > 0
            {
                tracing::info!(
                    deleted = r.deleted,
                    failed = r.failed,
                    "expired stored files swept"
                );
            }
        }
    }))
}

/// Read-only comparison of metadata with the store.
#[derive(Debug, Default, Serialize)]
pub struct VerifyReport {
    pub backend: &'static str,
    pub checked: u64,
    pub ok: u64,
    /// Committed, undeleted files whose object is missing.
    pub missing: Vec<String>,
    /// Objects whose size does not match the recorded plaintext size.
    pub size_mismatch: Vec<String>,
    /// Files recorded under another backend than the configured one.
    pub backend_mismatch: u64,
    /// Files encrypted under a key id that is no longer configured.
    pub unknown_key_ids: Vec<String>,
    /// Uploads that never committed and are older than a day (sweeper will remove).
    pub stale_pending: u64,
    /// Undeleted rows with failed delete attempts.
    pub delete_failures: u64,
    /// Store errors while checking (key → error code).
    pub errors: Vec<(String, &'static str)>,
    /// Undeleted files per encryption key id (for rotation).
    pub by_key_id: std::collections::BTreeMap<String, u64>,
    /// The key new objects are encrypted under.
    pub active_key_id: Option<String>,
    /// Configured decrypt-only keys that live files still need (#35): run
    /// `files rekey --from <id> --to <active>` before removing one.
    pub retired_key_ids_in_use: Vec<String>,
}

impl VerifyReport {
    pub fn consistent(&self) -> bool {
        self.missing.is_empty()
            && self.size_mismatch.is_empty()
            && self.backend_mismatch == 0
            && self.unknown_key_ids.is_empty()
            && self.errors.is_empty()
    }
}

/// Checks up to `limit` committed, undeleted files against the store.
pub async fn verify(
    db: &Store,
    runtime: &FileStoreRuntime,
    limit: i64,
) -> anyhow::Result<VerifyReport> {
    let store = runtime
        .store()
        .ok_or_else(|| anyhow::anyhow!("no file store is configured (GATEWAY_FILE_STORE=off)"))?;
    let mut report = VerifyReport {
        backend: runtime.backend_name(),
        ..VerifyReport::default()
    };
    let (stale, failures): (i64, i64) = sqlx::query_as("SELECT count(*) FILTER(WHERE committed_at IS NULL AND created_at < now()-interval '1 day'),count(*) FILTER(WHERE delete_attempts>0) FROM stored_files WHERE deleted_at IS NULL")
        .fetch_one(&db.pool)
        .await?;
    report.stale_pending = stale as u64;
    report.delete_failures = failures as u64;
    let rows: Vec<(String, String, String, i64)> = sqlx::query_as("SELECT object_key,backend,encryption_key_id,size_bytes FROM stored_files WHERE deleted_at IS NULL AND committed_at IS NOT NULL ORDER BY created_at,id LIMIT $1")
        .bind(limit.clamp(1, 1_000_000))
        .fetch_all(&db.pool)
        .await?;
    for (object_key, backend, key_id, size) in rows {
        report.checked += 1;
        if backend != runtime.backend_name() {
            report.backend_mismatch += 1;
            continue;
        }
        if !runtime.knows_key(&key_id) && !report.unknown_key_ids.contains(&key_id) {
            report.unknown_key_ids.push(key_id);
        }
        let Ok(key) = ObjectKey::parse(&object_key) else {
            report.errors.push((object_key, "invalid_key"));
            continue;
        };
        match store.head(&key).await {
            Ok(None) => report.missing.push(object_key),
            Ok(Some(info)) if i64::try_from(info.size).ok() != Some(size) => {
                report.size_mismatch.push(object_key)
            }
            Ok(Some(_)) => report.ok += 1,
            Err(e) => report.errors.push((object_key, e.code())),
        }
    }
    // Rotation decisions need every file, not just the first `limit`.
    let counts: Vec<(String, i64)> = sqlx::query_as("SELECT encryption_key_id,count(*) FROM stored_files WHERE deleted_at IS NULL AND committed_at IS NOT NULL GROUP BY 1")
        .fetch_all(&db.pool)
        .await?;
    report.by_key_id = counts.into_iter().map(|(id, n)| (id, n as u64)).collect();
    report.active_key_id = runtime.active_key_id().map(str::to_owned);
    report.retired_key_ids_in_use = report
        .by_key_id
        .keys()
        .filter(|id| runtime.knows_key(id) && Some(id.as_str()) != runtime.active_key_id())
        .cloned()
        .collect();
    Ok(report)
}
