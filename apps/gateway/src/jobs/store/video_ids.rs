//! A video's provider id, recorded once per upstream account (#52).
use uuid::Uuid;

use super::{JOB_COLUMNS, JobRow, Result, job_settlement};
use crate::{jobs::types::UpstreamId, store::Store};

/// The upstream account of the job aliased `$j`, as SQL: the canonical base
/// URL of its connection (see [`record_video_upstream`]).
macro_rules! upstream_account {
    ($j:literal) => {
        concat!("(SELECT CASE WHEN p.provider='openai' THEN 'https://api.openai.com/v1' WHEN p.provider='openrouter' THEN 'https://openrouter.ai/api/v1' ELSE coalesce(nullif(rtrim(p.endpoint,'/'),''),'provider:'||p.provider) END FROM deployments d JOIN provider_connections p ON p.id=d.provider_connection_id WHERE d.id=", $j, ".deployment_id)")
    };
}
#[cfg(all(test, feature = "integration-tests"))]
pub(crate) use upstream_account;

/// Fill in the provider id of a video recorded before its create (#662).
/// `None` when the row is no longer a queued video without an id (the
/// create-grace rule already failed it), or when another job of the same
/// upstream account already has that id. The account is the server's
/// canonical base URL (an approved local base without its trailing
/// slashes, as `ApprovedEndpoints` compares it; OpenAI's fixed base),
/// whatever connection record or credential reaches it: two records may
/// name one server, and one server's ids are one namespace. One upstream object is
/// never reachable through two jobs (their routes may serve different
/// workspaces): the id is not recorded for this job, which ends `failed`
/// `upstream_id_reused` (hold kept), and every earlier job with that id is
/// marked `upstream_id_reused` (and ended `failed` if still running, its
/// hold kept), after which the gateway never contacts the server for it
/// again ([`super::Jobs::target`]); the server may have put another
/// workspace's video behind it. The check runs under an advisory
/// lock of (account, id), so two creates answered with one id cannot both
/// record it. The provider has accepted the job at this point, so a failure
/// is counted at `job_settlement`.
pub(crate) async fn record_video_upstream(
    store: &Store,
    id: Uuid,
    upstream: &UpstreamId,
) -> Result<Option<JobRow>> {
    const ACCOUNT: &str = upstream_account!("j");
    let mut tx = crate::db::begin(&store.pool)
        .await
        .map_err(job_settlement)?;
    sqlx::query(&format!("SELECT pg_advisory_xact_lock(hashtextextended('video_upstream:'||{ACCOUNT}||':'||$2,0)) FROM async_jobs j WHERE j.id=$1"))
        .bind(id).bind(upstream.as_str())
        .execute(&mut *tx).await.map_err(job_settlement)?;
    // Every job of the account holding the id, deleted ones too: a delete
    // asks the server to delete its copy after the job is marked deleted,
    // so an id given out again meanwhile would have that request remove the
    // new holder's video. A deleted job is not marked (`others_live`).
    let others: Vec<(Uuid, bool)> = sqlx::query_as(&format!("SELECT o.id,o.deleted_at IS NULL FROM async_jobs o JOIN async_jobs j ON j.id=$1 WHERE o.upstream_id=$2 AND o.id<>$1 AND o.kind='video' AND {} = {ACCOUNT}", upstream_account!("o")))
        .bind(id).bind(upstream.as_str())
        .fetch_all(&mut *tx).await.map_err(job_settlement)?;
    let others_live: Vec<Uuid> = others
        .iter()
        .filter(|(_, live)| *live)
        .map(|(id, _)| *id)
        .collect();
    let recorded: Option<JobRow> = if others.is_empty() {
        sqlx::query_as(&format!("UPDATE async_jobs SET upstream_id=$2 WHERE id=$1 AND kind='video' AND upstream_id IS NULL AND state='queued' RETURNING {JOB_COLUMNS}"))
            .bind(id).bind(upstream.as_str())
            .fetch_optional(&mut *tx).await.map_err(job_settlement)?
    } else {
        // Pre-lock affected jobs in id order and their inflight_counters rows
        // in primary-key order (scope_kind, scope_id) so the row-level counter
        // trigger never acquires inflight_counters locks out of canonical order.
        let mut affected = others_live.clone();
        affected.push(id);
        affected.sort_unstable();
        affected.dedup();
        sqlx::query("SELECT id FROM async_jobs WHERE id=ANY($1) ORDER BY id FOR NO KEY UPDATE")
            .bind(&affected)
            .execute(&mut *tx)
            .await
            .map_err(job_settlement)?;
        sqlx::query(
            "INSERT INTO inflight_counters(scope_kind,scope_id) \
             SELECT DISTINCT s.kind,s.id \
             FROM async_jobs j JOIN api_keys k ON k.id=j.api_key_id \
             CROSS JOIN LATERAL (VALUES('workspace',j.workspace_id),('key',k.governance_key_id)) s(kind,id) \
             WHERE j.id=ANY($1) AND j.state IN('queued','in_progress') \
             ORDER BY 1,2 ON CONFLICT DO NOTHING",
        )
        .bind(&affected)
        .execute(&mut *tx)
        .await
        .map_err(job_settlement)?;
        sqlx::query(
            "WITH scopes AS ( \
               SELECT DISTINCT s.kind,s.id \
               FROM async_jobs j JOIN api_keys k ON k.id=j.api_key_id \
               CROSS JOIN LATERAL (VALUES('workspace',j.workspace_id),('key',k.governance_key_id)) s(kind,id) \
               WHERE j.id=ANY($1) AND j.state IN('queued','in_progress') \
             ) \
             SELECT 1 FROM inflight_counters t \
             JOIN scopes s ON t.scope_kind=s.kind AND t.scope_id=s.id \
             ORDER BY t.scope_kind,t.scope_id FOR NO KEY UPDATE OF t",
        )
        .bind(&affected)
        .execute(&mut *tx)
        .await
        .map_err(job_settlement)?;
        // Marked for good, and ended if still running (its hold is kept: no
        // settlement is ever read from the server for it).
        sqlx::query("UPDATE async_jobs SET error_code='upstream_id_reused',state=CASE WHEN state IN('queued','in_progress') THEN 'failed' ELSE state END,completed_at=CASE WHEN state IN('queued','in_progress') THEN coalesce(completed_at,clock_timestamp()) ELSE completed_at END WHERE id=ANY($1)")
            .bind(&others_live)
            .execute(&mut *tx).await.map_err(job_settlement)?;
        // This job too: the server's answer gives it no object of its own.
        sqlx::query("UPDATE async_jobs SET state='failed',upstream_status='failed',error_code='upstream_id_reused',completed_at=clock_timestamp() WHERE id=$1 AND kind='video' AND upstream_id IS NULL AND state='queued'")
            .bind(id)
            .execute(&mut *tx).await.map_err(job_settlement)?;
        None
    };
    tx.commit().await.map_err(job_settlement)?;
    Ok(recorded)
}

#[cfg(test)]
mod tests {
    use sqlx::PgPool;
    use uuid::Uuid;

    /// The lookup of an id among an account's video jobs has its own index
    /// (0101): by the id, over video jobs only.
    #[dbtest::test]
    async fn the_id_lookup_has_a_partial_index_of_video_jobs(pool: PgPool) {
        let definition: String =
            sqlx::query_scalar("SELECT pg_get_indexdef('async_jobs_video_upstream_id'::regclass)")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            definition,
            "CREATE INDEX async_jobs_video_upstream_id ON public.async_jobs USING btree (upstream_id) WHERE (kind = 'video'::text)"
        );
    }

    /// One server is one account, whatever connection record or credential
    /// name reaches it: the approved base with or without its trailing slash
    /// and under two credential names is one account; another base, or
    /// another provider without an endpoint, is another.
    #[dbtest::test]
    async fn an_account_is_its_server_whatever_record_or_credential_names_it(pool: PgPool) {
        let model = Uuid::new_v4();
        sqlx::query("INSERT INTO models(id,public_name,supported_protocols) VALUES($1,'company/clip',ARRAY['videos'])")
            .bind(model).execute(&pool).await.unwrap();
        let mut routes = Vec::new();
        for (provider, endpoint, credential) in [
            (
                "openai_compatible",
                Some("http://gpu.internal:8000/v1"),
                "none",
            ),
            (
                "openai_compatible",
                Some("http://gpu.internal:8000/v1/"),
                "env:CLIP_A",
            ),
            (
                "openai_compatible",
                Some("http://gpu.internal:8000/v1//"),
                "env:CLIP_B",
            ),
            ("vllm", Some("http://gpu.internal:8000/v1"), "none"),
            (
                "openai_compatible",
                Some("http://gpu.internal:9000/v1"),
                "none",
            ),
            ("openai", None, "env:OPENAI_API_KEY"),
            (
                "openai",
                Some("https://api.openai.com/v1/"),
                "env:OPENAI_OTHER",
            ),
            ("openrouter", None, "env:OPENROUTER_API_KEY"),
            (
                "openrouter",
                Some("https://openrouter.ai/api/v1"),
                "env:OPENROUTER_OTHER",
            ),
        ] {
            let (connection, route) = (Uuid::new_v4(), Uuid::new_v4());
            sqlx::query("INSERT INTO provider_connections(id,name,provider,credential_ref,endpoint,enabled) VALUES($1,$2,$3,$4,$5,true)")
                .bind(connection).bind(format!("c{}", routes.len())).bind(provider).bind(credential).bind(endpoint)
                .execute(&pool).await.unwrap();
            sqlx::query("INSERT INTO deployments(id,model_id,provider_connection_id,upstream_model,enabled) VALUES($1,$2,$3,'clip',true)")
                .bind(route).bind(model).bind(connection).execute(&pool).await.unwrap();
            routes.push(route);
        }
        let accounts: Vec<String> = sqlx::query_scalar(concat!(
            "SELECT ",
            upstream_account!("j"),
            " FROM unnest($1::uuid[]) WITH ORDINALITY AS j(deployment_id,n) ORDER BY n"
        ))
        .bind(&routes)
        .fetch_all(&pool)
        .await
        .unwrap();
        let base = "http://gpu.internal:8000/v1";
        assert_eq!(
            accounts,
            [
                base,
                base,
                base,
                base,
                "http://gpu.internal:9000/v1",
                "https://api.openai.com/v1",
                "https://api.openai.com/v1",
                "https://openrouter.ai/api/v1",
                "https://openrouter.ai/api/v1"
            ]
        );
    }

    #[dbtest::test]
    async fn reused_upstream_id_locks_inflight_counters_in_pk_order(pool: PgPool) {
        use crate::jobs::types::UpstreamId;
        use crate::store::Store;

        // Create two distinct workspaces and keys whose UUIDs are ordered so
        // the incoming job's inflight_counters key precedes the earlier job's
        // key; updating `others_live` first without pre-locking inflight_counters
        // in primary-key order would acquire locks in reverse order.
        let (ws_lo, ws_hi) = {
            let mut pair = [Uuid::new_v4(), Uuid::new_v4()];
            pair.sort();
            (pair[0], pair[1])
        };
        let (key_lo, key_hi) = {
            let mut pair = [Uuid::new_v4(), Uuid::new_v4()];
            pair.sort();
            (pair[0], pair[1])
        };
        let model = Uuid::new_v4();
        let conn = Uuid::new_v4();
        let dep = Uuid::new_v4();
        sqlx::query("INSERT INTO models(id,public_name,supported_protocols) VALUES($1,'company/vid',ARRAY['videos'])")
            .bind(model)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO provider_connections(id,name,provider,credential_ref,enabled) VALUES($1,'vid','openai','env:TEST',true)")
            .bind(conn)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query("INSERT INTO deployments(id,model_id,provider_connection_id,upstream_model,enabled) VALUES($1,$2,$3,'sora',true)")
            .bind(dep)
            .bind(model)
            .bind(conn)
            .execute(&pool)
            .await
            .unwrap();
        for (ws, name, key, hex_byte) in [(ws_lo, "lo", key_lo, "aa"), (ws_hi, "hi", key_hi, "bb")]
        {
            sqlx::query("INSERT INTO workspaces(id,kind,name) VALUES($1,'team',$2)")
                .bind(ws)
                .bind(name)
                .execute(&pool)
                .await
                .unwrap();
            let sa = Uuid::new_v4();
            sqlx::query("INSERT INTO service_accounts(id,workspace_id,name) VALUES($1,$2,$3)")
                .bind(sa)
                .bind(ws)
                .bind(name)
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("INSERT INTO api_keys(id,workspace_id,governance_key_id,service_account_id,name,secret_hash,expires_at) VALUES($1,$2,$1,$3,$4,decode(repeat($5,32),'hex'),now()+interval '30 days')")
                .bind(key)
                .bind(ws)
                .bind(sa)
                .bind(name)
                .bind(hex_byte)
                .execute(&pool)
                .await
                .unwrap();
        }
        let insert_video = |ws: Uuid, key: Uuid, upstream: Option<&'static str>| {
            let pool = pool.clone();
            async move {
                let exec = Uuid::now_v7();
                let job = Uuid::now_v7();
                sqlx::query("INSERT INTO inference_executions(id,workspace_id,api_key_id,deployment_id,public_model,provider,streamed,state,root_request_id,workload_kind) VALUES($1,$2,$3,$4,'company/vid','openai',false,'started',$1,'videos')")
                    .bind(exec).bind(ws).bind(key).bind(dep).execute(&pool).await.unwrap();
                sqlx::query("INSERT INTO governance_reservations(execution_id,workspace_id,api_key_id,deployment_id,admitted_at,minute_start,month_start,lease_expires_at,state,held_microusd) SELECT id,workspace_id,api_key_id,deployment_id,started_at,date_trunc('minute',started_at,'UTC'),date_trunc('month',started_at,'UTC'),started_at+interval '1 hour','pending',100 FROM inference_executions WHERE id=$1")
                    .bind(exec).execute(&pool).await.unwrap();
                sqlx::query("INSERT INTO async_jobs(id,kind,workspace_id,api_key_id,deployment_id,execution_id,public_model,provider,upstream_id,poll_deadline_at,video_seconds,video_size,submit_started_at) VALUES($1,'video',$2,$3,$4,$5,'company/vid','openai',$6,now()+interval '2 hours',4,'1280x720',CASE WHEN $6::text IS NULL THEN clock_timestamp() END)")
                    .bind(job).bind(ws).bind(key).bind(dep).bind(exec).bind(upstream).execute(&pool).await.unwrap();
                job
            }
        };
        let earlier_hi = insert_video(ws_hi, key_hi, Some("vid_dup_1")).await;
        let incoming_lo = insert_video(ws_lo, key_lo, None).await;

        // Hold ('key', key_lo) — the lowest PK row — in another tx, then start
        // record_video_upstream. If record_video_upstream locks inflight_counters
        // in PK order up front, it blocks on ('key', key_lo) BEFORE locking
        // ('workspace', ws_hi), so a canonical locker holding ('key', key_lo) can
        // still lock ('workspace', ws_hi) without deadlocking!
        let mut canonical = crate::db::begin(&pool).await.unwrap();
        let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *canonical)
            .await
            .unwrap();
        sqlx::query("SELECT 1 FROM inflight_counters WHERE scope_kind='key' AND scope_id=$1 FOR NO KEY UPDATE")
            .bind(key_lo)
            .execute(&mut *canonical)
            .await
            .unwrap();

        let store = Store::new(pool.clone());
        let task = tokio::spawn(async move {
            let upstream = UpstreamId::parse("vid_dup_1").unwrap();
            super::record_video_upstream(&store, incoming_lo, &upstream).await
        });

        // Wait until record_video_upstream is blocked on canonical's ('key', key_lo) lock.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let blocked: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)))",
                )
                .bind(holder_pid)
                .fetch_one(&pool)
                .await
                .unwrap();
                if blocked {
                    break;
                }
                assert!(!task.is_finished(), "record_video_upstream finished without waiting on key_lo");
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("record_video_upstream never blocked on ('key', key_lo)");

        // Now canonical acquires ('workspace', ws_hi) — higher in PK order than
        // ('key', key_lo). If record_video_upstream already locked ws_hi out of
        // order, this deadlocks (40P01) or times out!
        sqlx::query("SET LOCAL lock_timeout='2s'")
            .execute(&mut *canonical)
            .await
            .unwrap();
        sqlx::query("SELECT 1 FROM inflight_counters WHERE scope_kind='workspace' AND scope_id=$1 FOR NO KEY UPDATE")
            .bind(ws_hi)
            .execute(&mut *canonical)
            .await
            .expect("canonical lock order deadlocked against out-of-order inflight_counters lock");
        canonical.commit().await.unwrap();

        let recorded = task.await.unwrap().unwrap();
        assert!(recorded.is_none());
        let states: Vec<(Uuid, String, Option<String>)> = sqlx::query_as(
            "SELECT id,state,error_code FROM async_jobs WHERE id=ANY($1) ORDER BY id",
        )
        .bind(vec![earlier_hi, incoming_lo])
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(states.len(), 2);
        for (_, state, code) in states {
            assert_eq!(state, "failed");
            assert_eq!(code.as_deref(), Some("upstream_id_reused"));
        }
        let jobs: i64 = sqlx::query_scalar(
            "SELECT coalesce(sum(jobs),0)::bigint FROM inflight_counters WHERE scope_id=ANY($1)",
        )
        .bind(vec![ws_lo, ws_hi, key_lo, key_hi])
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(jobs, 0);
    }
}
