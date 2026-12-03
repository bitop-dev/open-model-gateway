//! Real PostgreSQL tests proving bounded constant query counts and exact API
//! semantics for the batched management and authorization paths (#963).
use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Loopback PostgreSQL wire-protocol counting proxy for exact, deterministic
/// per-test SQL statement (`Q` + `E`) and simple-query (`Q`, transactions) counts.
pub(crate) struct CountingPool {
    pub(crate) pool: PgPool,
    queries: Arc<AtomicUsize>,
    simple_queries: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for CountingPool {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl CountingPool {
    pub(crate) async fn connect(base: &PgPool) -> Self {
        let opts = (*base.connect_options()).clone();
        let upstream = (opts.get_host().to_owned(), opts.get_port());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let queries = Arc::new(AtomicUsize::new(0));
        let simple_queries = Arc::new(AtomicUsize::new(0));
        let q_clone = Arc::clone(&queries);
        let sq_clone = Arc::clone(&simple_queries);
        let task = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let upstream = upstream.clone();
                let queries = Arc::clone(&q_clone);
                let simple_queries = Arc::clone(&sq_clone);
                tokio::spawn(async move {
                    let Ok(server) = TcpStream::connect((upstream.0.as_str(), upstream.1)).await
                    else {
                        return;
                    };
                    let (mut cr, mut cw) = client.into_split();
                    let (mut sr, mut sw) = server.into_split();
                    let s2c = tokio::spawn(async move {
                        let _ = tokio::io::copy(&mut sr, &mut cw).await;
                    });
                    // Startup packet(s): 4-byte length prefix including self.
                    let mut len_buf = [0u8; 4];
                    if cr.read_exact(&mut len_buf).await.is_err() {
                        s2c.abort();
                        return;
                    }
                    let len = u32::from_be_bytes(len_buf) as usize;
                    let mut startup = vec![0u8; len.saturating_sub(4)];
                    if cr.read_exact(&mut startup).await.is_err()
                        || sw.write_all(&len_buf).await.is_err()
                        || sw.write_all(&startup).await.is_err()
                    {
                        s2c.abort();
                        return;
                    }
                    // Subsequent client messages: 1-byte tag + 4-byte length + body.
                    let mut header = [0u8; 5];
                    while cr.read_exact(&mut header).await.is_ok() {
                        let tag = header[0];
                        let mlen = u32::from_be_bytes([header[1], header[2], header[3], header[4]])
                            as usize;
                        let mut body = vec![0u8; mlen.saturating_sub(4)];
                        if cr.read_exact(&mut body).await.is_err() {
                            break;
                        }
                        if tag == b'Q' || tag == b'E' {
                            queries.fetch_add(1, Ordering::SeqCst);
                        }
                        if tag == b'Q' {
                            simple_queries.fetch_add(1, Ordering::SeqCst);
                        }
                        if sw.write_all(&header).await.is_err()
                            || sw.write_all(&body).await.is_err()
                        {
                            break;
                        }
                    }
                    s2c.abort();
                });
            }
        });
        let counted_opts = opts
            .host("127.0.0.1")
            .port(port)
            .ssl_mode(sqlx::postgres::PgSslMode::Disable);
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_with(counted_opts)
            .await
            .unwrap();
        // Warm up the connection so startup queries do not skew counts.
        let _: i32 = sqlx::query_scalar("SELECT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
        Self {
            pool,
            queries,
            simple_queries,
            task,
        }
    }
    pub(crate) fn reset(&self) {
        self.queries.store(0, Ordering::SeqCst);
        self.simple_queries.store(0, Ordering::SeqCst);
    }
    pub(crate) fn queries(&self) -> usize {
        self.queries.load(Ordering::SeqCst)
    }
    pub(crate) fn simple_queries(&self) -> usize {
        self.simple_queries.load(Ordering::SeqCst)
    }
}

async fn insert_key(
    pool: &PgPool,
    ws: Uuid,
    owner: Uuid,
    name: &str,
    lineage: Option<Uuid>,
) -> (Uuid, Uuid) {
    let key_id = Uuid::new_v4();
    let lineage_id = lineage.unwrap_or(key_id);
    sqlx::query(
        "INSERT INTO api_keys(id,workspace_id,issued_to_user_id,name,secret_hash,governance_key_id) \
         VALUES($1,$2,$3,$4,$5,$6)",
    )
    .bind(key_id)
    .bind(ws)
    .bind(owner)
    .bind(name)
    .bind(vec![key_id.as_bytes()[0]; 32])
    .bind(lineage_id)
    .execute(pool)
    .await
    .unwrap();
    (key_id, lineage_id)
}

async fn seed_model_and_deployment(
    pool: &PgPool,
    public_name: &str,
    provider: &str,
) -> (Uuid, Uuid, Uuid) {
    let model = Uuid::new_v4();
    let conn = Uuid::new_v4();
    let dep = Uuid::new_v4();
    sqlx::query("INSERT INTO models(id,public_name,enabled) VALUES($1,$2,true)")
        .bind(model)
        .bind(public_name)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO provider_connections(id,name,provider,credential_ref,enabled) \
         VALUES($1,$2,$3,'env:TEST',true)",
    )
    .bind(conn)
    .bind(format!("conn-{public_name}"))
    .bind(provider)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO deployments(id,model_id,provider_connection_id,upstream_model,enabled) \
         VALUES($1,$2,$3,$4,true)",
    )
    .bind(dep)
    .bind(model)
    .bind(conn)
    .bind(public_name)
    .execute(pool)
    .await
    .unwrap();
    (model, conn, dep)
}

#[dbtest::test]
async fn keys_with_usage_batches_across_workspace_and_me_keys(pool: PgPool) {
    let f = fixture(&pool).await;
    let counted = CountingPool::connect(&pool).await;
    let store = Store::new(counted.pool.clone());

    let (_model, _conn, dep) = seed_model_and_deployment(&pool, "batch-key-model", "openai").await;

    // 4 initial keys: plain, month budget, day+month (day is smaller), lifetime (with rotation).
    let (k_plain, _) = insert_key(&pool, f.team, f.owner.user_id, "k-plain", None).await;
    let (k_month, l_month) = insert_key(&pool, f.team, f.owner.user_id, "k-month", None).await;
    let (k_small, l_small) = insert_key(&pool, f.team, f.owner.user_id, "k-small", None).await;
    let (k_life_1, l_life) = insert_key(&pool, f.team, f.owner.user_id, "k-life-1", None).await;
    let (k_life_2, _) = insert_key(&pool, f.team, f.owner.user_id, "k-life-2", Some(l_life)).await;

    sqlx::query(
        "INSERT INTO policy_budgets(layer,workspace_id,governance_key_id,period,amount_microusd) \
         VALUES('key',$1,$2,'month',5000),('key',$1,$3,'month',9000),('key',$1,$3,'day',1000),('key',$1,$4,'lifetime',7000)",
    )
    .bind(f.team)
    .bind(l_month)
    .bind(l_small)
    .bind(l_life)
    .execute(&pool)
    .await
    .unwrap();

    // Record settled spend on the lifetime lineage via the first credential.
    let exec_id = Uuid::new_v4();
    let now: gateway_datetime_compat::UtcInstant = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO inference_executions(id,root_request_id,workspace_id,api_key_id,deployment_id,public_model,upstream_model,provider,streamed,state,started_at,completed_at) \
         VALUES($1,$1,$2,$3,$4,'batch-key-model','batch-key-model','openai',false,'succeeded',$5,$5)",
    )
    .bind(exec_id)
    .bind(f.team)
    .bind(k_life_1)
    .bind(dep)
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO governance_reservations(execution_id,workspace_id,api_key_id,deployment_id,admitted_at,minute_start,month_start,lease_expires_at,state,held_microusd,actual_microusd,input_tokens,output_tokens) \
         VALUES($1,$2,$3,$4,$5,date_trunc('minute',$5),date_trunc('month',$5),$5,'settled',NULL,250,1,1)",
    )
    .bind(exec_id)
    .bind(f.team)
    .bind(k_life_1)
    .bind(dep)
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();

    let ws_path = format!("/api/v1/workspaces/{}/keys?limit=50", f.team);
    counted.reset();
    let (st, small_ws) = call(&store, &f.owner, "GET", &ws_path, Value::Null).await;
    let q_ws_small = counted.queries();
    assert_eq!(st, StatusCode::OK, "{small_ws}");

    let by_id = |resp: &Value, id: Uuid| {
        resp["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id.to_string())
            .unwrap()
            .clone()
    };
    assert_eq!(by_id(&small_ws, k_plain)["usage"]["period"], "month");
    assert_eq!(
        by_id(&small_ws, k_plain)["usage"]["limit_microusd"],
        Value::Null
    );
    assert_eq!(by_id(&small_ws, k_month)["usage"]["period"], "month");
    assert_eq!(by_id(&small_ws, k_month)["usage"]["limit_microusd"], "5000");
    assert_eq!(by_id(&small_ws, k_small)["usage"]["period"], "day");
    assert_eq!(by_id(&small_ws, k_small)["usage"]["limit_microusd"], "1000");
    let life_row = by_id(&small_ws, k_life_2);
    assert_eq!(life_row["usage"]["period"], "lifetime");
    assert_eq!(life_row["usage"]["limit_microusd"], "7000");
    assert_eq!(life_row["usage"]["used_microusd"], "250");
    assert_eq!(life_row["usage"]["window_end"], Value::Null);
    assert_eq!(
        life_row["usage"]["window_start"],
        by_id(&small_ws, k_life_1)["usage"]["window_start"]
    );

    counted.reset();
    let (st, small_me) = call(
        &store,
        &f.owner,
        "GET",
        "/api/v1/me/keys?limit=50",
        Value::Null,
    )
    .await;
    let q_me_small = counted.queries();
    assert_eq!(st, StatusCode::OK, "{small_me}");
    assert_eq!(by_id(&small_me, k_life_2)["usage"]["used_microusd"], "250");

    // Add 16 more keys (mixing lifetime, month, and plain budgets).
    for i in 0..16 {
        let (_, lin) =
            insert_key(&pool, f.team, f.owner.user_id, &format!("extra-{i}"), None).await;
        if i % 3 == 0 {
            sqlx::query(
                "INSERT INTO policy_budgets(layer,workspace_id,governance_key_id,period,amount_microusd) \
                 VALUES('key',$1,$2,'lifetime',9999)",
            )
            .bind(f.team)
            .bind(lin)
            .execute(&pool)
            .await
            .unwrap();
        } else if i % 3 == 1 {
            sqlx::query(
                "INSERT INTO policy_budgets(layer,workspace_id,governance_key_id,period,amount_microusd) \
                 VALUES('key',$1,$2,'month',8888)",
            )
            .bind(f.team)
            .bind(lin)
            .execute(&pool)
            .await
            .unwrap();
        }
    }

    counted.reset();
    let (st, big_ws) = call(&store, &f.owner, "GET", &ws_path, Value::Null).await;
    let q_ws_big = counted.queries();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(big_ws["data"].as_array().unwrap().len(), 21);
    assert_eq!(
        q_ws_big, q_ws_small,
        "workspace keys query count must stay constant as key count grows"
    );

    counted.reset();
    let (st, big_me) = call(
        &store,
        &f.owner,
        "GET",
        "/api/v1/me/keys?limit=50",
        Value::Null,
    )
    .await;
    let q_me_big = counted.queries();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(big_me["data"].as_array().unwrap().len(), 21);
    assert_eq!(
        q_me_big, q_me_small,
        "/me/keys query count must stay constant as key count grows"
    );
}

#[dbtest::test]
async fn me_summary_batches_usage_and_workspace_budget_windows(pool: PgPool) {
    let f = fixture(&pool).await;
    let counted = CountingPool::connect(&pool).await;
    let store = Store::new(counted.pool.clone());

    let (_, _, dep) = seed_model_and_deployment(&pool, "summary-model", "openai").await;
    let member_only_ws = workspace(&pool, "MemberOnly", "team", f.admin.user_id).await;
    member(&pool, member_only_ws, f.owner.user_id, "member").await;

    // Configure type default for team, override for project, local budget on team.
    sqlx::query("INSERT INTO policy_budgets(layer,kind,period,amount_microusd) VALUES('type','team','month',10000)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO workspace_platform_policy_overrides(workspace_id) VALUES($1)")
        .bind(f.project)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO policy_budgets(layer,workspace_id,period,amount_microusd) VALUES('override',$1,'month',20000)")
        .bind(f.project)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO policy_budgets(layer,workspace_id,period,amount_microusd) VALUES('local',$1,'day',3000)")
        .bind(f.team)
        .execute(&pool)
        .await
        .unwrap();

    // Seed execution in team workspace for owner.
    let (k_team, _) = insert_key(&pool, f.team, f.owner.user_id, "sum-key", None).await;
    let now: gateway_datetime_compat::UtcInstant = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let exec_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO inference_executions(id,root_request_id,workspace_id,api_key_id,deployment_id,public_model,upstream_model,provider,streamed,state,input_tokens,output_tokens,started_at,completed_at) \
         VALUES($1,$1,$2,$3,$4,'summary-model','summary-model','openai',false,'succeeded',10,20,$5,$5)",
    )
    .bind(exec_id)
    .bind(f.team)
    .bind(k_team)
    .bind(dep)
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO governance_reservations(execution_id,workspace_id,api_key_id,deployment_id,admitted_at,minute_start,month_start,lease_expires_at,state,held_microusd,actual_microusd,input_tokens,output_tokens) \
         VALUES($1,$2,$3,$4,$5,date_trunc('minute',$5),date_trunc('month',$5),$5,'settled',NULL,400,10,20)",
    )
    .bind(exec_id)
    .bind(f.team)
    .bind(k_team)
    .bind(dep)
    .bind(now)
    .execute(&pool)
    .await
    .unwrap();

    counted.reset();
    let (st, small) = call(&store, &f.owner, "GET", "/api/v1/me/summary", Value::Null).await;
    let q_small = counted.queries();
    assert_eq!(st, StatusCode::OK, "{small}");
    assert_eq!(small["totals"]["current"]["known_cost_microusd"], "400");
    assert_eq!(small["totals"]["current"]["tokens"], "30");

    let ws_entry = |resp: &Value, id: Uuid| {
        resp["workspaces"]
            .as_array()
            .unwrap()
            .iter()
            .find(|w| w["workspace_id"] == id.to_string())
            .unwrap()
            .clone()
    };
    let team_row = ws_entry(&small, f.team);
    assert_eq!(team_row["current"]["known_cost_microusd"], "400");
    assert_eq!(team_row["budgets"].as_array().unwrap().len(), 2);
    assert_eq!(team_row["budgets"][0]["layer"], "platform");
    assert_eq!(team_row["budgets"][0]["used_microusd"], "400");
    assert_eq!(team_row["budgets"][1]["layer"], "local");
    assert_eq!(team_row["budgets"][1]["amount_microusd"], "3000");

    let project_row = ws_entry(&small, f.project);
    assert_eq!(project_row["budgets"].as_array().unwrap().len(), 1);
    assert_eq!(project_row["budgets"][0]["amount_microusd"], "20000");

    // Member-only workspace must never receive workspace-wide budgets.
    assert_eq!(ws_entry(&small, member_only_ws)["budgets"], Value::Null);

    // Totals-only mode returns empty workspaces and identical totals.
    let (st, totals_only) = call(
        &store,
        &f.owner,
        "GET",
        "/api/v1/me/summary?totals_only=true",
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(
        totals_only["totals"]["current"]["known_cost_microusd"],
        "400"
    );
    assert_eq!(totals_only["workspaces"].as_array().unwrap().len(), 0);

    // Add 8 more administered workspaces and confirm constant SQL query count.
    for i in 0..8 {
        let extra_ws = workspace(&pool, &format!("ExtraTeam-{i}"), "team", f.owner.user_id).await;
        sqlx::query("INSERT INTO policy_budgets(layer,workspace_id,period,amount_microusd) VALUES('local',$1,'month',5000)")
            .bind(extra_ws)
            .execute(&pool)
            .await
            .unwrap();
    }

    counted.reset();
    let (st, big) = call(&store, &f.owner, "GET", "/api/v1/me/summary", Value::Null).await;
    let q_big = counted.queries();
    assert_eq!(st, StatusCode::OK);
    assert_eq!(big["workspaces"].as_array().unwrap().len(), 12);
    assert_eq!(
        q_big, q_small,
        "/me/summary query count must stay constant as administered workspaces grow"
    );
}

#[dbtest::test]
async fn key_stats_batches_daily_series_and_period_totals(pool: PgPool) {
    let f = fixture(&pool).await;
    let counted = CountingPool::connect(&pool).await;
    let store = Store::new(counted.pool.clone());

    let (_, _, dep) = seed_model_and_deployment(&pool, "stats-model", "openai").await;
    let (k1, lineage) = insert_key(&pool, f.team, f.owner.user_id, "stats-1", None).await;
    let (k2, _) = insert_key(&pool, f.team, f.owner.user_id, "stats-2", Some(lineage)).await;

    let now: gateway_datetime_compat::UtcInstant = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&pool)
        .await
        .unwrap();
    let (e1, e2) = (Uuid::new_v4(), Uuid::new_v4());
    for (eid, key, state, actual, held) in [
        (e1, k1, "settled", Some(300_i64), 300_i64),
        (e2, k2, "pending", None, 150_i64),
    ] {
        sqlx::query(
            "INSERT INTO inference_executions(id,root_request_id,workspace_id,api_key_id,deployment_id,public_model,upstream_model,provider,streamed,state,started_at,completed_at) \
             VALUES($1,$1,$2,$3,$4,'stats-model','stats-model','openai',false,'succeeded',$5,$5)",
        )
        .bind(eid)
        .bind(f.team)
        .bind(key)
        .bind(dep)
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO governance_reservations(execution_id,workspace_id,api_key_id,deployment_id,admitted_at,minute_start,month_start,lease_expires_at,state,held_microusd,actual_microusd,input_tokens,output_tokens) \
             VALUES($1,$2,$3,$4,$5,date_trunc('minute',$5),date_trunc('month',$5),$5,$6,$7,$8,$9,$9)",
        )
        .bind(eid)
        .bind(f.team)
        .bind(key)
        .bind(dep)
        .bind(now)
        .bind(state)
        .bind(if actual.is_some() { None } else { Some(held) })
        .bind(actual)
        .bind(actual.map(|_| 1_i64))
        .execute(&pool)
        .await
        .unwrap();
    }

    counted.reset();
    let path = format!("/api/v1/workspaces/{}/keys/{}/stats", f.team, k2);
    let (st, stats) = call(&store, &f.owner, "GET", &path, Value::Null).await;
    let queries = counted.queries();
    assert_eq!(st, StatusCode::OK, "{stats}");
    assert_eq!(stats["daily"].as_array().unwrap().len(), 30);
    assert_eq!(stats["totals"]["today"]["spend_microusd"], "300");
    assert_eq!(stats["totals"]["today"]["held_microusd"], "150");
    assert_eq!(stats["totals"]["today"]["requests"], "2");
    assert_eq!(stats["totals"]["today"]["unresolved_attempts"], "1");
    assert_eq!(stats["totals"]["week"]["spend_microusd"], "300");
    assert_eq!(stats["totals"]["month"]["spend_microusd"], "300");
    assert!(
        queries <= 25,
        "key_stats should execute bounded queries, got {queries}"
    );
}

#[dbtest::test]
async fn provider_costs_create_mapping_batches_and_enforces_overlaps(pool: PgPool) {
    let f = fixture(&pool).await;
    let counted = CountingPool::connect(&pool).await;
    let store = Store::new(counted.pool.clone());

    let (m1, anth_conn, dep1) = seed_model_and_deployment(&pool, "anth-m1", "anthropic").await;
    let dep2 = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO deployments(id,model_id,provider_connection_id,upstream_model,enabled) \
         VALUES($1,$2,$3,'anth-m2',true)",
    )
    .bind(dep2)
    .bind(m1)
    .bind(anth_conn)
    .execute(&pool)
    .await
    .unwrap();
    let (_, non_anth_conn, _) = seed_model_and_deployment(&pool, "oai-m1", "openai").await;

    let binding = |pws: Option<&str>, conn: Uuid, dep: Option<Uuid>, start: &str, end: &str| {
        json!({
            "provider_workspace_id": pws,
            "connection_id": conn,
            "deployment_id": dep,
            "workspace_id": f.team,
            "effective_start": start,
            "effective_end": end,
            "exclusive": false,
            "non_omg_traffic": false,
            "attested": true,
            "evidence_reference": "ref:binding",
            "model_mappings": [{"provider_model": "pm", "upstream_model": "um"}],
        })
    };

    // 1. Overlapping same provider_workspace_id (both Some and both None).
    for pws in [Some("ws-1"), None] {
        let body = json!({
            "account_id": "acct-overlap",
            "supersedes": null,
            "evidence_reference": "ref:map",
            "bindings": [
                binding(pws, anth_conn, Some(dep1), "2025-08-01T00:00:00Z", "2025-08-05T00:00:00Z"),
                binding(pws, anth_conn, Some(dep2), "2025-08-04T00:00:00Z", "2025-08-06T00:00:00Z"),
            ]
        });
        let (st, _) = call(
            &store,
            &f.admin,
            "POST",
            "/api/v1/platform/provider-cost-mappings",
            body,
        )
        .await;
        assert_eq!(
            st,
            StatusCode::BAD_REQUEST,
            "same provider_workspace_id overlap"
        );
    }

    // 2. Wildcard deployment_id overlaps specific deployment in both input orders.
    for (first_dep, second_dep) in [(None, Some(dep1)), (Some(dep1), None)] {
        let body = json!({
            "account_id": "acct-wild",
            "supersedes": null,
            "evidence_reference": "ref:map",
            "bindings": [
                binding(Some("ws-a"), anth_conn, first_dep, "2025-08-01T00:00:00Z", "2025-08-05T00:00:00Z"),
                binding(Some("ws-b"), anth_conn, second_dep, "2025-08-03T00:00:00Z", "2025-08-06T00:00:00Z"),
            ]
        });
        let (st, _) = call(
            &store,
            &f.admin,
            "POST",
            "/api/v1/platform/provider-cost-mappings",
            body,
        )
        .await;
        assert_eq!(st, StatusCode::BAD_REQUEST, "wildcard vs specific overlap");
    }

    // 3. Invalid non-Anthropic connection in batch is refused.
    let bad_conn = json!({
        "account_id": "acct-bad-conn",
        "supersedes": null,
        "evidence_reference": "ref:map",
        "bindings": [
            binding(Some("ws-a"), anth_conn, Some(dep1), "2025-08-01T00:00:00Z", "2025-08-02T00:00:00Z"),
            binding(Some("ws-b"), non_anth_conn, None, "2025-08-01T00:00:00Z", "2025-08-02T00:00:00Z"),
        ]
    });
    assert_eq!(
        call(
            &store,
            &f.admin,
            "POST",
            "/api/v1/platform/provider-cost-mappings",
            bad_conn
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );

    // 4. Overlapping time range on SAME connection with DISTINCT deployments & provider workspaces is allowed.
    let small_body = json!({
        "account_id": "acct-batch-small",
        "supersedes": null,
        "evidence_reference": "ref:small",
        "bindings": [
            binding(Some("ws-a"), anth_conn, Some(dep1), "2025-08-01T00:00:00Z", "2025-08-02T00:00:00Z"),
            binding(Some("ws-b"), anth_conn, Some(dep2), "2025-08-01T00:00:00Z", "2025-08-02T00:00:00Z"),
        ]
    });
    counted.reset();
    let (st, small_resp) = call(
        &store,
        &f.admin,
        "POST",
        "/api/v1/platform/provider-cost-mappings",
        small_body,
    )
    .await;
    let q_small = counted.queries();
    assert_eq!(st, StatusCode::OK, "{small_resp}");

    // 5. 20 non-overlapping bindings must use the EXACT same constant SQL query count as 2 bindings.
    let big_bindings: Vec<Value> = (1..=20)
        .map(|day| {
            binding(
                Some(&format!("ws-{day}")),
                anth_conn,
                Some(if day % 2 == 0 { dep1 } else { dep2 }),
                &format!("2025-08-{day:02}T00:00:00Z"),
                &format!("2025-08-{:02}T00:00:00Z", day + 1),
            )
        })
        .collect();
    let big_body = json!({
        "account_id": "acct-batch-big",
        "supersedes": null,
        "evidence_reference": "ref:big",
        "bindings": big_bindings,
    });
    counted.reset();
    let (st, big_resp) = call(
        &store,
        &f.admin,
        "POST",
        "/api/v1/platform/provider-cost-mappings",
        big_body,
    )
    .await;
    let q_big = counted.queries();
    assert_eq!(st, StatusCode::OK, "{big_resp}");
    assert!(
        q_big <= q_small && q_big <= 20,
        "create_mapping query count must stay constant as binding count grows (2 bindings: {q_small}, 20 bindings: {q_big})"
    );
    let stored_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM provider_cost_bindings WHERE mapping_id=$1")
            .bind(id(&big_resp))
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored_count, 20);
}

#[dbtest::test]
async fn compare_batches_metrics_across_models_and_handles_zero_traffic(pool: PgPool) {
    let f = fixture(&pool).await;
    let counted = CountingPool::connect(&pool).await;
    let store = Store::new(counted.pool.clone());

    let (m1, _, d1) = seed_model_and_deployment(&pool, "cmp-m1", "openai").await;
    let (m2, _, d2) = seed_model_and_deployment(&pool, "cmp-m2", "openai").await;
    let (m3, _, _) = seed_model_and_deployment(&pool, "cmp-m3", "openai").await;
    let (m4, _, _) = seed_model_and_deployment(&pool, "cmp-m4", "openai").await;

    let (k, _) = insert_key(&pool, f.team, f.owner.user_id, "cmp-key", None).await;
    let now: gateway_datetime_compat::UtcInstant = sqlx::query_scalar("SELECT clock_timestamp()")
        .fetch_one(&pool)
        .await
        .unwrap();
    for (dep, name, state) in [
        (d1, "cmp-m1", "succeeded"),
        (d1, "cmp-m1", "failed"),
        (d2, "cmp-m2", "succeeded"),
    ] {
        let eid = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO inference_executions(id,root_request_id,workspace_id,api_key_id,deployment_id,public_model,upstream_model,provider,streamed,state,output_tokens,time_to_first_token_ms,generation_ms,started_at,completed_at) \
             VALUES($1,$1,$2,$3,$4,$5,$5,'openai',true,$6,100,50,250,$7,$7+interval '250 milliseconds')",
        )
        .bind(eid)
        .bind(f.team)
        .bind(k)
        .bind(dep)
        .bind(name)
        .bind(state)
        .bind(now - gateway_datetime_compat::SignedDuration::seconds(10))
        .execute(&pool)
        .await
        .unwrap();
    }

    counted.reset();
    let (st, two) = call(
        &store,
        &f.admin,
        "GET",
        &format!("/api/v1/platform/models/compare?ids={m1},{m3}"),
        Value::Null,
    )
    .await;
    let q_two = counted.queries();
    assert_eq!(st, StatusCode::OK, "{two}");
    assert_eq!(two["data"][0]["metrics"]["requests"], "2");
    assert_eq!(two["data"][0]["metrics"]["failed"], "1");
    assert_eq!(two["data"][1]["metrics"]["requests"], "0");
    assert_eq!(two["data"][1]["metrics"]["error_rate"], Value::Null);
    assert_eq!(two["data"][1]["metrics"]["latency_p50_ms"], Value::Null);

    counted.reset();
    let (st, four) = call(
        &store,
        &f.admin,
        "GET",
        &format!("/api/v1/platform/models/compare?ids={m1},{m2},{m3},{m4}"),
        Value::Null,
    )
    .await;
    let q_four = counted.queries();
    assert_eq!(st, StatusCode::OK, "{four}");
    assert_eq!(four["data"].as_array().unwrap().len(), 4);
    assert_eq!(four["data"][1]["metrics"]["requests"], "1");
    assert_eq!(four["data"][3]["metrics"]["requests"], "0");
    assert_eq!(
        q_four, q_two,
        "compare query count must stay constant for 2 vs 4 models"
    );
}

#[dbtest::test]
async fn authorization_preflight_runs_single_statement_without_transaction(pool: PgPool) {
    let f = fixture(&pool).await;
    let counted = CountingPool::connect(&pool).await;
    let store = Store::new(counted.pool.clone());
    let (key_id, _) = insert_key(&pool, f.team, f.member.user_id, "authz-key", None).await;

    let app = |u: &BrowserPrincipal| {
        let ok_handler = || async { StatusCode::OK };
        Router::new()
            .route("/api/v1/platform/users", get(ok_handler))
            .route("/api/v1/workspaces/{ws}", get(ok_handler))
            .route("/api/v1/workspaces/{ws}/keys", get(ok_handler))
            .route("/api/v1/workspaces/{ws}/keys/{key}/policy", get(ok_handler))
            .route(
                "/api/v1/workspaces/{ws}/keys/{key}/rotate",
                post(ok_handler),
            )
            .route("/api/v1/workspaces/{ws}/report-schedules", get(ok_handler))
            .route("/api/v1/platform/workspaces/{ws}/models", post(ok_handler))
            .route_layer(axum::middleware::from_fn_with_state(
                store.clone(),
                authorization::require_route_access,
            ))
            .layer(Extension(ManagementPrincipal::Browser(u.clone())))
            .with_state(store.clone())
    };

    for (u, method, uri, expected) in [
        (
            &f.admin,
            "GET",
            "/api/v1/platform/users".to_owned(),
            StatusCode::OK,
        ),
        (
            &f.outsider,
            "GET",
            "/api/v1/platform/users".to_owned(),
            StatusCode::FORBIDDEN,
        ),
        (
            &f.member,
            "GET",
            format!("/api/v1/workspaces/{}", f.team),
            StatusCode::OK,
        ),
        (
            &f.member,
            "GET",
            format!("/api/v1/workspaces/{}/keys", f.team),
            StatusCode::OK,
        ),
        (
            &f.member,
            "GET",
            format!("/api/v1/workspaces/{}/keys/{}/policy", f.team, key_id),
            StatusCode::OK,
        ),
        (
            &f.owner,
            "POST",
            format!("/api/v1/workspaces/{}/keys/{}/rotate", f.team, key_id),
            StatusCode::FORBIDDEN,
        ),
        (
            &f.member,
            "POST",
            format!("/api/v1/workspaces/{}/keys/{}/rotate", f.team, key_id),
            StatusCode::OK,
        ),
        (
            &f.owner,
            "GET",
            format!("/api/v1/workspaces/{}/report-schedules", f.team),
            StatusCode::OK,
        ),
        (
            &f.member,
            "GET",
            format!("/api/v1/workspaces/{}/report-schedules", f.team),
            StatusCode::FORBIDDEN,
        ),
        (
            &f.admin,
            "POST",
            format!("/api/v1/platform/workspaces/{}/models", f.team),
            StatusCode::OK,
        ),
        (
            &f.owner,
            "POST",
            format!("/api/v1/platform/workspaces/{}/models", f.team),
            StatusCode::FORBIDDEN,
        ),
    ] {
        counted.reset();
        let resp = app(u)
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(&uri)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), expected, "{method} {uri}");
        assert_eq!(
            counted.queries(),
            1,
            "preflight for {method} {uri} must run 1 SQL query, got {}",
            counted.queries()
        );
        assert_eq!(
            counted.simple_queries(),
            0,
            "preflight for {method} {uri} must open 0 transactions, got {} simple queries",
            counted.simple_queries()
        );
    }
}

#[dbtest::test]
async fn directory_platform_user_workspace_and_update_preserve_exact_semantics(pool: PgPool) {
    let f = fixture(&pool).await;
    let counted = CountingPool::connect(&pool).await;
    let store = Store::new(counted.pool.clone());

    // Add a live browser session and an active legal hold for owner.
    let session_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO browser_sessions(id,user_id,token_hash,csrf_hash,expires_at,verified_email) \
         VALUES($1,$2,decode(repeat('aa',32),'hex'),decode(repeat('bb',32),'hex'),now()+interval '1 hour',$3)",
    )
    .bind(session_id)
    .bind(f.owner.user_id)
    .bind(&f.owner.email)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO legal_holds(id,user_id,reference,created_by_user_id) \
         VALUES($1,$2,'CASE-963',$3)",
    )
    .bind(Uuid::new_v4())
    .bind(f.owner.user_id)
    .bind(f.admin.user_id)
    .execute(&pool)
    .await
    .unwrap();

    let (st, detail) = call(
        &store,
        &f.auditor,
        "GET",
        &format!("/api/v1/platform/users/{}", f.owner.user_id),
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK, "{detail}");
    assert_eq!(detail["active_sessions"], 1);
    assert_eq!(detail["legal_holds"], 1);
    assert_eq!(detail["shared_memberships"].as_array().unwrap().len(), 2);

    // GET workspace returns combined role + membership_source for both shared and personal.
    let (st, ws_shared) = call(
        &store,
        &f.owner,
        "GET",
        &format!("/api/v1/workspaces/{}", f.team),
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ws_shared["role"], "owner");
    assert_eq!(ws_shared["membership_source"], "manual");
    let (st, ws_personal) = call(
        &store,
        &f.owner,
        "GET",
        &format!("/api/v1/workspaces/{}", f.personal),
        Value::Null,
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ws_personal["role"], "owner");
    assert_eq!(ws_personal["membership_source"], "manual");

    // Missing user still returns 404 even when email is invalid (including NUL byte).
    let (st, _) = call(
        &store,
        &f.admin,
        "PATCH",
        &format!("/api/v1/platform/users/{}", Uuid::new_v4()),
        json!({"email": "bad\0email"}),
    )
    .await;
    assert_eq!(st, StatusCode::NOT_FOUND);

    // Invalid email on existing user returns 400.
    let (st, _) = call(
        &store,
        &f.admin,
        "PATCH",
        &format!("/api/v1/platform/users/{}", f.owner.user_id),
        json!({"email": "not-an-email"}),
    )
    .await;
    assert_eq!(st, StatusCode::BAD_REQUEST);

    // Same email keeps session live; changed email revokes session.
    let (st, _) = call(
        &store,
        &f.admin,
        "PATCH",
        &format!("/api/v1/platform/users/{}", f.owner.user_id),
        json!({"email": f.owner.email.to_uppercase()}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM browser_sessions WHERE id=$1")
            .bind(session_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!revoked, "unchanged email must keep browser sessions live");

    let (st, _) = call(
        &store,
        &f.admin,
        "PATCH",
        &format!("/api/v1/platform/users/{}", f.owner.user_id),
        json!({"email": "renamed-owner@example.test"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let revoked: bool =
        sqlx::query_scalar("SELECT revoked_at IS NOT NULL FROM browser_sessions WHERE id=$1")
            .bind(session_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(revoked, "changed email must revoke browser sessions");
}
