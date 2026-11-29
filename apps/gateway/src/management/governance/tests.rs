use super::*;
#[test]
fn strict_exact_money_and_required_nullable_fields() {
    for s in ["", "-1", "+1", "1.0", "1e6", "9223372036854775808"] {
        assert!(money(s, false).is_err());
    }
    assert_eq!(
        money("9007199254740993", false).unwrap(),
        9_007_199_254_740_993
    );
    assert!(serde_json::from_value::<policies::Policy>(json!({"requests_per_minute":1})).is_err());
    assert!(
        serde_json::from_value::<prices::Price>(json!({"input_microusd_per_million":1})).is_err()
    );
}
#[test]
fn holds_exact_route_and_token_policies() {
    use crate::route_policy::{Access, ROUTES, TokenPolicy, TokenScope};
    for (path, access, token) in [
        (
            "/api/v1/workspaces/{ws}/holds",
            Access::WorkspaceMetadata,
            TokenPolicy::Denied,
        ),
        (
            "/api/v1/platform/holds",
            Access::PlatformRead,
            TokenPolicy::Scope(TokenScope::PlatformRead),
        ),
    ] {
        let r = ROUTES
            .iter()
            .find(|r| r.path == path && r.methods == "GET")
            .expect("hold queue route must be declared exactly");
        assert_eq!(r.access, access);
        assert_eq!(r.token_policy, token);
    }
}
#[cfg(feature = "integration-tests")]
mod db {
    #[path = "batch_envelope_paging_tests.rs"]
    mod batch_envelope_paging_tests;
    #[path = "batch_envelope_tests.rs"]
    mod batch_envelope_tests;
    #[path = "free_price_tests.rs"]
    mod free_price_tests;
    #[path = "price_suggestion_http_tests.rs"]
    mod price_suggestion_http_tests;
    #[path = "reconcile_usage_tests.rs"]
    mod reconcile_usage_tests;
    use super::*;
    use crate::{
        auth::NewApiKey,
        governance::tests::db::{Fixture, billing, done, fixture, rates, request as chat},
    };
    use axum::{
        body::{Body, to_bytes},
        http::{Request, header},
    };

    use gateway_datetime_compat::UtcInstant;
    use sqlx::PgPool;
    use tower::ServiceExt;
    fn user(id: Uuid, admin: bool) -> BrowserPrincipal {
        BrowserPrincipal {
            user_id: id,
            email: "synthetic@test.invalid".into(),
            platform_admin: admin,
            platform_auditor: false,
        }
    }
    fn policy() -> Value {
        json!({"requests_per_minute":10,"tokens_per_minute":null,"concurrent_requests":null,"monthly_budget_microusd":null})
    }
    fn price() -> Value {
        json!({"input_microusd_per_million":"1000000","output_microusd_per_million":"1000000","input_token_limit":100,"output_token_limit":50,"pricing_version":2,"cache_pricing":rates()})
    }
    fn range() -> String {
        let date = UtcInstant::now().date_naive();
        format!(
            "start_date={}&end_date={}",
            date.with_day(1).unwrap(),
            date.checked_add_signed(gateway_datetime_compat::SignedDuration::days(1))
                .unwrap()
        )
    }
    async fn response(
        f: &Fixture,
        u: &BrowserPrincipal,
        method: &str,
        path: &str,
        body: Value,
    ) -> Response {
        routes()
            .merge(platform_routes())
            .merge(resources::platform_routes())
            .merge(crate::management::logs::routes())
            .merge(crate::management::drain::routes())
            .route(
                "/api/v1/workspaces/{ws}/keys/{key}",
                axum::routing::get(crate::management::keys::key),
            )
            .route(
                "/api/v1/workspaces/{ws}/keys/{key}/stats",
                axum::routing::get(crate::management::keys::key_stats),
            )
            .layer(Extension(crate::identity::ManagementPrincipal::Browser(
                u.clone(),
            )))
            .layer(Extension(u.clone()))
            .with_state(f.store.clone())
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap()
    }
    async fn call(
        f: &Fixture,
        u: &BrowserPrincipal,
        method: &str,
        path: &str,
        body: Value,
    ) -> (StatusCode, Value) {
        let r = response(f, u, method, path, body).await;
        let captured = crate::management::openapi::responses::capture(method, path, r).await;
        (
            captured.status,
            serde_json::from_slice(&captured.bytes).unwrap_or(Value::Null),
        )
    }
    async fn member_key(f: &Fixture) -> Uuid {
        let k = NewApiKey::generate().unwrap();
        sqlx::query("INSERT INTO api_keys(id,workspace_id,issued_to_user_id,name,secret_hash) VALUES($1,$2,$3,'member',$4)").bind(k.id).bind(f.team.workspace_id).bind(f.other).bind(k.digest.as_slice()).execute(&f.store.pool).await.unwrap();
        k.id
    }
    async fn execution(
        f: &Fixture,
        key: Uuid,
        workspace: Uuid,
        model: &str,
        state: &str,
        actual: Option<i64>,
        held: Option<i64>,
    ) -> Uuid {
        let id = Uuid::new_v4();
        let price = if actual.is_some() {
            Some(f.price(1_000_000).await)
        } else {
            None
        };
        sqlx::query("INSERT INTO inference_executions(id,workspace_id,api_key_id,deployment_id,public_model,provider,streamed,state,root_request_id,attempt_number,input_tokens,output_tokens) VALUES($1,$2,$3,$4,$5,'openai',false,'succeeded',$1,1,$6,CASE WHEN $6::bigint IS NOT NULL THEN 0 END)").bind(id).bind(workspace).bind(key).bind(f.deployment).bind(model).bind(actual).execute(&f.store.pool).await.unwrap();
        sqlx::query("INSERT INTO governance_reservations(execution_id,workspace_id,api_key_id,deployment_id,admitted_at,minute_start,month_start,lease_expires_at,state,actual_microusd,held_microusd,unbounded_cost,price_id,input_tokens,output_tokens) SELECT $1,$2,$3,$4,e.started_at,date_trunc('minute',e.started_at,'UTC'),date_trunc('month',e.started_at,'UTC'),now()-interval '1 day',$5,$6,$7,$8,$9,$6,CASE WHEN $6::bigint IS NOT NULL THEN 0 END FROM inference_executions e WHERE e.id=$1").bind(id).bind(workspace).bind(key).bind(f.deployment).bind(state).bind(actual).bind(held).bind(held.is_none()&&actual.is_none()).bind(price).execute(&f.store.pool).await.unwrap();
        id
    }
    #[dbtest::test]
    async fn policy_roles_privacy_scope_and_transactional_audit(pool: PgPool) {
        let f = fixture(pool).await;
        let admin = user(f.owner, true);
        let member = user(f.other, false);
        let ws = f.team.workspace_id;
        let p = format!("/api/v1/workspaces/{ws}/policy");
        assert_eq!(
            call(&f, &member, "PUT", &p, policy()).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            call(&f, &admin, "PUT", &p, policy()).await.0,
            StatusCode::OK
        );
        assert_eq!(
            call(&f, &member, "GET", &p, Value::Null).await.0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &f,
                &member,
                "GET",
                &format!("/api/v1/workspaces/{}/policy", f.principal.workspace_id),
                Value::Null
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM audit_events WHERE action='policy.local_updated'"
            )
            .fetch_one(&f.store.pool)
            .await
            .unwrap(),
            1
        );
        sqlx::query("UPDATE platform_role_grants SET role='user' WHERE user_id=$1")
            .bind(f.owner)
            .execute(&f.store.pool)
            .await
            .unwrap();
        assert_eq!(
            call(
                &f,
                &admin,
                "PUT",
                "/api/v1/platform/workspace-types/team/policy",
                policy()
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
    }
    #[dbtest::test]
    async fn platform_override_audit_excludes_all_personal_updates_and_resets(pool: PgPool) {
        let f = fixture(pool).await;
        let admin = user(f.owner, true);
        sqlx::query("UPDATE platform_role_grants SET role='auditor' WHERE user_id=$1")
            .bind(f.other)
            .execute(&f.store.pool)
            .await
            .unwrap();
        let mut auditor = user(f.other, false);
        auditor.platform_auditor = true;
        let foreign_personal = Uuid::new_v4();
        sqlx::query("INSERT INTO workspaces(id,name,kind,owner_user_id) VALUES($1,'Foreign personal','personal',$2)")
            .bind(foreign_personal).bind(f.other).execute(&f.store.pool).await.unwrap();
        for ws in [
            f.principal.workspace_id,
            foreign_personal,
            f.team.workspace_id,
        ] {
            let path = format!("/api/v1/platform/workspaces/{ws}/policy");
            assert_eq!(
                call(&f, &admin, "PUT", &path, policy()).await.0,
                StatusCode::OK
            );
            assert_eq!(
                call(&f, &admin, "DELETE", &path, Value::Null).await.0,
                StatusCode::OK
            );
            let stored: Vec<(Uuid, Uuid)> = sqlx::query_as("SELECT workspace_id,resource_id FROM audit_events WHERE resource_id=$1 AND action IN('policy.override_updated','policy.override_reset')")
                .bind(ws).fetch_all(&f.store.pool).await.unwrap();
            assert_eq!(stored, vec![(ws, ws); 2]);
        }
        let (status, audit) =
            call(&f, &auditor, "GET", "/api/v1/platform/audit", Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        // #86: the fixture's deployment insert is captured as a System
        // `deployment.*` history event; this test is about policy overrides.
        let events: Vec<&Value> = audit["data"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|event| {
                event["action"]
                    .as_str()
                    .is_some_and(|a| a.starts_with("policy."))
            })
            .collect();
        assert_eq!(events.len(), 2);
        assert!(audit["data"].as_array().unwrap().iter().all(|event| {
            event["action"]
                .as_str()
                .is_some_and(|a| a.starts_with("policy.") || a.starts_with("deployment."))
        }));
        for action in ["policy.override_updated", "policy.override_reset"] {
            assert!(events.iter().any(|event| event["action"] == action
                && event["workspace_id"] == f.team.workspace_id.to_string()
                && event["resource_id"] == f.team.workspace_id.to_string()));
        }
        assert!(
            !audit
                .to_string()
                .contains(&f.principal.workspace_id.to_string())
        );
        assert!(!audit.to_string().contains(&foreign_personal.to_string()));
    }
    #[dbtest::test]
    async fn v1_inclusive_settlement_reports_only_aggregate_legacy_cost(pool: PgPool) {
        let f = fixture(pool).await;
        f.price(1_000_000).await;
        let mut ids = Vec::new();
        for raw in [
            json!({"input_tokens":6,"output_tokens":2}),
            json!({"input_tokens":6,"output_tokens":2,"cache_read_input_tokens":4,"cache_creation_input_tokens":10}),
        ] {
            let start = f.start();
            crate::governance::admit(&f.store, &start, &chat(), 30)
                .await
                .unwrap();
            let mut record = done(start.id, None, None);
            record.usage = crate::providers::metering::anthropic(&raw).unwrap();
            crate::governance::finish(&f.store, &record).await.unwrap();
            ids.push(start.id);
        }
        let admin = user(f.owner, true);
        let path = format!(
            "/api/v1/workspaces/{}/cost-report?{}",
            f.principal.workspace_id,
            range()
        );
        let (status, report) = call(&f, &admin, "GET", &path, Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(report["totals"]["known_cost_microusd"], "22");
        assert_eq!(report["totals"]["held_microusd"], "110");
        assert_eq!(report["totals"]["unresolved_attempts"], "1");
        assert_eq!(report["cost_components"]["legacy_microusd"], "22");
        for (category, value) in report["cost_components"].as_object().unwrap() {
            if category != "legacy_microusd" {
                assert_eq!(value, "0", "{category}");
            }
        }
        let path = format!(
            "/api/v1/workspaces/{}/costs?{}",
            f.principal.workspace_id,
            range()
        );
        let (_, details) = call(&f, &admin, "GET", &path, Value::Null).await;
        let rows = details["data"].as_array().unwrap();
        for (id, expected) in ids.into_iter().zip([Value::Null, json!("22")]) {
            let row = rows.iter().find(|row| row["id"] == id.to_string()).unwrap();
            assert_eq!(row["cost_microusd"], expected);
            assert!(row["cost_components"].is_null());
            assert_eq!(row["input_tokens"], "6");
        }
    }
    #[dbtest::test]
    async fn key_and_cross_workspace_resources_never_leak(pool: PgPool) {
        let f = fixture(pool).await;
        let member = user(f.other, false);
        let own = member_key(&f).await;
        let ws = f.team.workspace_id;
        assert_eq!(
            call(
                &f,
                &member,
                "GET",
                &format!("/api/v1/workspaces/{ws}/keys/{}/policy", f.team.key_id),
                Value::Null
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(
                &f,
                &member,
                "GET",
                &format!("/api/v1/workspaces/{ws}/keys/{own}/policy"),
                Value::Null
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &f,
                &member,
                "GET",
                &format!("/api/v1/workspaces/{ws}/keys/{}/policy", f.principal.key_id),
                Value::Null
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
        let admin = user(f.owner, true);
        let private = Uuid::new_v4();
        sqlx::query("INSERT INTO workspaces(id,name,kind,owner_user_id) VALUES($1,'Other personal','personal',$2)").bind(private).bind(f.other).execute(&f.store.pool).await.unwrap();
        for suffix in ["costs", "policy", "cost-report", "usage-export"] {
            assert_eq!(
                call(
                    &f,
                    &admin,
                    "GET",
                    &format!("/api/v1/workspaces/{private}/{suffix}?{}", range()),
                    Value::Null
                )
                .await
                .0,
                StatusCode::NOT_FOUND
            );
        }
    }
    #[dbtest::test]
    async fn pricing_append_only_and_authority_rechecked(pool: PgPool) {
        let f = fixture(pool).await;
        let p = format!("/api/v1/platform/deployments/{}/prices", f.deployment);
        let admin = user(f.owner, true);
        assert_eq!(
            call(&f, &user(f.other, false), "POST", &p, price()).await.0,
            StatusCode::FORBIDDEN
        );
        let (status, value) = call(&f, &admin, "POST", &p, price()).await;
        assert_eq!(status, StatusCode::OK);
        let id = Uuid::parse_str(value["id"].as_str().unwrap()).unwrap();
        assert!(
            sqlx::query("UPDATE deployment_prices SET input_token_limit=200 WHERE id=$1")
                .bind(id)
                .execute(&f.store.pool)
                .await
                .is_err()
        );
        sqlx::query("UPDATE platform_role_grants SET role='auditor' WHERE user_id=$1")
            .bind(f.other)
            .execute(&f.store.pool)
            .await
            .unwrap();
        assert_eq!(
            call(&f, &user(f.other, false), "GET", &p, Value::Null)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            call(&f, &user(f.other, false), "POST", &p, price()).await.0,
            StatusCode::FORBIDDEN
        );
        let legacy = json!({"input_microusd_per_million":"1","output_microusd_per_million":"1","input_token_limit":100,"output_token_limit":0});
        assert_eq!(call(&f, &admin, "POST", &p, legacy).await.0, StatusCode::OK);
        let (_, prices) = call(&f, &admin, "GET", &p, Value::Null).await;
        assert_eq!(prices["data"][0]["pricing_version"], 1);
    }
    #[dbtest::test]
    async fn malformed_bodies_money_and_pagination_bounded(pool: PgPool) {
        let f = fixture(pool).await;
        let u = user(f.owner, true);
        let p = format!("/api/v1/platform/deployments/{}/prices", f.deployment);
        for mut b in [price(), price(), price(), price()] {
            b["input_microusd_per_million"] = json!("-1");
            assert_eq!(call(&f, &u, "POST", &p, b).await.0, StatusCode::BAD_REQUEST);
        }
        let mut b = price();
        b["pricing_version"] = json!(2);
        b["cache_pricing"] = Value::Null;
        assert_eq!(call(&f, &u, "POST", &p, b).await.0, StatusCode::BAD_REQUEST);
        for query in ["limit=201", "offset=-1", "limit=0", "offset=100001"] {
            assert_eq!(
                call(&f, &u, "GET", &format!("{p}?{query}"), Value::Null)
                    .await
                    .0,
                StatusCode::BAD_REQUEST
            );
        }
        let ws = f.team.workspace_id;
        for q in [
            format!("{}&limit=201", range()),
            format!("{}&provider=a&provider=b", range()),
            "start_date=2025-01-01&end_date=2025-04-05".into(),
        ] {
            assert_eq!(
                call(
                    &f,
                    &u,
                    "GET",
                    &format!("/api/v1/workspaces/{ws}/costs?{q}"),
                    Value::Null
                )
                .await
                .0,
                StatusCode::BAD_REQUEST
            );
        }
    }
    #[dbtest::test]
    async fn routing_bounds_unknown_health_and_audit(pool: PgPool) {
        let f = fixture(pool).await;
        let u = user(f.owner, true);
        let p = format!("/api/v1/platform/models/{}/routing", f.model);
        let policy = json!({"strategy":"weighted","max_attempts":3,"allow_ambiguous_failover":false,"required_residency":"us"});
        assert_eq!(
            call(&f, &u, "PUT", &p, policy.clone()).await.0,
            StatusCode::OK
        );
        let mut bad = policy;
        bad["max_attempts"] = json!(4);
        assert_eq!(
            call(&f, &u, "PUT", &p, bad).await.0,
            StatusCode::BAD_REQUEST
        );
        let p = format!("/api/v1/platform/deployments/{}/routing", f.deployment);
        let (_, v) = call(&f, &u, "GET", &p, Value::Null).await;
        assert!(v["health"]["last_observed_at"].is_null());
        assert_eq!(call(&f,&u,"PUT",&p,json!({"priority":-2,"weight":20,"residency":"us","failure_threshold":2,"cooldown_seconds":60})).await.0,StatusCode::OK);
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT count(*) FROM audit_events WHERE action LIKE 'routing.%'"
            )
            .fetch_one(&f.store.pool)
            .await
            .unwrap(),
            2
        );
    }
    /// A deployment's health as the operator reads it (#49): the circuit and
    /// its probe as they are at the read, the openings since the last
    /// complete success, and whether there is a recent observation. The
    /// probe's holder (an execution id) is never part of it.
    #[dbtest::test]
    async fn deployment_health_reports_the_circuit_as_it_is_now(pool: PgPool) {
        let f = fixture(pool).await;
        let p = format!("/api/v1/platform/deployments/{}/routing", f.deployment);
        let health = || async {
            let (status, v) = call(&f, &user(f.owner, true), "GET", &p, Value::Null).await;
            assert_eq!(status, StatusCode::OK);
            v["health"].clone()
        };
        let (db, deployment) = (f.store.pool.clone(), f.deployment);
        let row = |sql: &'static str| {
            let db = db.clone();
            async move {
                sqlx::query(sql)
                    .bind(deployment)
                    .execute(&db)
                    .await
                    .unwrap();
            }
        };
        let states = |h: &Value| {
            (
                h["circuit"].as_str().unwrap().to_owned(),
                h["probe_in_progress"].as_bool().unwrap(),
                h["observation"].as_str().unwrap().to_owned(),
                h["reopen_count"].as_i64().unwrap(),
                h["cooling_until"].is_null(),
                h["probe_until"].is_null(),
            )
        };
        let owned = |c: &str, probe: bool, o: &str, r: i64, cooling: bool, until: bool| {
            (c.to_owned(), probe, o.to_owned(), r, cooling, until)
        };
        // Never observed: closed, and nothing is known about it.
        let h = health().await;
        assert_eq!(states(&h), owned("closed", false, "none", 0, true, true));
        assert!(h["as_of"].is_string());
        // Open: cooling until `open_until`.
        row("INSERT INTO deployment_health(deployment_id,consecutive_failures,open_until,last_observed_at,reopen_count) VALUES($1,3,clock_timestamp()+interval '60 seconds',clock_timestamp(),2)").await;
        let h = health().await;
        assert_eq!(states(&h), owned("open", false, "current", 2, false, true));
        assert_eq!(h["cooling_until"], h["open_until"]);
        // Half-open, no probe.
        row("UPDATE deployment_health SET open_until=clock_timestamp()-interval '1 second' WHERE deployment_id=$1").await;
        assert_eq!(
            states(&health().await),
            owned("half_open", false, "current", 2, true, true)
        );
        // A probe in progress: its slot's end is shown, its holder is not.
        row("UPDATE deployment_health SET probe_holder=gen_random_uuid(), probe_until=clock_timestamp()+interval '60 seconds', probe_epoch=probe_epoch+1 WHERE deployment_id=$1").await;
        let h = health().await;
        assert_eq!(
            states(&h),
            owned("half_open", true, "current", 2, true, false)
        );
        let holder: Uuid =
            sqlx::query_scalar("SELECT probe_holder FROM deployment_health WHERE deployment_id=$1")
                .bind(f.deployment)
                .fetch_one(&f.store.pool)
                .await
                .unwrap();
        assert!(!h.to_string().contains(&holder.to_string()));
        let stored: Value = sqlx::query_scalar(
            "SELECT to_jsonb(probe_until) FROM deployment_health WHERE deployment_id=$1",
        )
        .bind(f.deployment)
        .fetch_one(&f.store.pool)
        .await
        .unwrap();
        assert_eq!(h["probe_until"], stored, "the slot's own end");
        assert!(h.get("probe_holder").is_none() && h.get("probe_epoch").is_none());
        // Its slot expired with nobody claiming it again: no probe in progress.
        row("UPDATE deployment_health SET probe_until=clock_timestamp()-interval '1 second' WHERE deployment_id=$1").await;
        assert_eq!(
            states(&health().await),
            owned("half_open", false, "current", 2, true, true)
        );
        // Closed again, but not observed for longer than the stale window.
        row("UPDATE deployment_health SET consecutive_failures=0, open_until=NULL, probe_holder=NULL, probe_until=NULL, reopen_count=0, last_observed_at=clock_timestamp()-interval '11 minutes' WHERE deployment_id=$1").await;
        assert_eq!(
            states(&health().await),
            owned("closed", false, "stale", 0, true, true)
        );
        // An Auditor reads the same view.
        sqlx::query("UPDATE platform_role_grants SET role='auditor' WHERE user_id=$1")
            .bind(f.other)
            .execute(&f.store.pool)
            .await
            .unwrap();
        let mut auditor = user(f.other, false);
        auditor.platform_auditor = true;
        let (status, v) = call(&f, &auditor, "GET", &p, Value::Null).await;
        assert_eq!(
            (status, v["health"]["observation"].as_str()),
            (StatusCode::OK, Some("stale"))
        );
    }
    /// Operator drains (#49 D3): a Platform Admin sets, changes and clears
    /// them, each audited with its reason; an Auditor reads them and changes
    /// nothing; a user without a platform role reaches none of it. The reason
    /// is bounded text, refused with a control character, and returned
    /// verbatim as a JSON string.
    #[dbtest::test]
    async fn drains_are_set_changed_and_cleared_by_a_platform_admin_and_audited(pool: PgPool) {
        let f = fixture(pool).await;
        let admin = user(f.owner, true);
        let path = format!("/api/v1/platform/deployments/{}/drain", f.deployment);
        let audits = || async {
            sqlx::query_as::<_, (String, Value)>("SELECT action,metadata FROM audit_events WHERE action LIKE 'routing.drain_%' ORDER BY created_at,id")
                .fetch_all(&f.store.pool)
                .await
                .unwrap()
        };
        let (status, v) = call(&f, &admin, "GET", &path, Value::Null).await;
        assert_eq!(
            (status, &v["drain"], &v["drained"]),
            (StatusCode::OK, &Value::Null, &json!(false))
        );
        // Refused, each with its own status and machine reason: the body's
        // shape (422), the schema's length (400, no reason), and what the
        // schema cannot state (400 with a reason).
        for (body, status, reason) in [
            (json!({"until":null}), 422, None),
            (
                json!({"reason":"ok","until":null,"state":"active"}),
                422,
                None,
            ),
            (json!({"reason":"","until":null}), 400, None),
            (json!({"reason":"x".repeat(501),"until":null}), 400, None),
            (
                json!({"reason":"   ","until":null}),
                400,
                Some("drain_reason_invalid"),
            ),
            (
                json!({"reason":"line one\nline two","until":null}),
                400,
                Some("drain_reason_invalid"),
            ),
            (
                json!({"reason":"tab\there","until":null}),
                400,
                Some("drain_reason_invalid"),
            ),
            (
                json!({"reason":"\u{200B}","until":null}),
                400,
                Some("drain_reason_invalid"),
            ),
            (
                json!({"reason":"ok \u{202E}kcatta","until":null}),
                400,
                Some("drain_reason_invalid"),
            ),
            (
                json!({"reason":"\u{3164}","until":null}),
                400,
                Some("drain_reason_invalid"),
            ),
            (
                json!({"reason":"ok\u{E0041}x","until":null}),
                400,
                Some("drain_reason_invalid"),
            ),
            (
                json!({"reason":"ok\u{FE01}","until":null}),
                400,
                Some("drain_reason_invalid"),
            ),
            (
                json!({"reason":"ok\u{180B}","until":null}),
                400,
                Some("drain_reason_invalid"),
            ),
            (
                json!({"reason":"ok","until":"2000-01-01T00:00:00Z"}),
                400,
                Some("drain_until_invalid"),
            ),
            (
                json!({"reason":"ok","until":"2999-01-01T00:00:00Z"}),
                400,
                Some("drain_until_invalid"),
            ),
        ] {
            let (got, v) = call(&f, &admin, "PUT", &path, body.clone()).await;
            assert_eq!(got.as_u16(), status, "{body}");
            assert_eq!(v["error"]["reason"].as_str(), reason, "{body}");
        }
        assert!(audits().await.is_empty());
        // An emoji's presentation selector (U+FE0F in "⚠️") is allowed.
        let reason = "⚠️ Replacing the node: \"=HYPERLINK(1)\" <b>soon</b>";
        assert_eq!(
            call(
                &f,
                &admin,
                "PUT",
                &path,
                json!({"reason":reason,"until":null})
            )
            .await
            .0,
            StatusCode::OK
        );
        let (_, v) = call(&f, &admin, "GET", &path, Value::Null).await;
        assert_eq!(
            v["drain"]["reason"], reason,
            "returned verbatim, as a JSON string"
        );
        assert_eq!(
            (v["drain"]["state"].as_str(), v["drained"].as_bool()),
            (Some("active"), Some(true))
        );
        assert_eq!(v["drain"]["drained_by"]["id"], json!(f.owner));
        assert!(v["drain"]["drained_by"]["label"].is_string());
        // Changed: a new reason and an `until`.
        let later: String = sqlx::query_scalar("SELECT to_char((now()+interval '2 days') AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"')").fetch_one(&f.store.pool).await.unwrap();
        assert_eq!(
            call(
                &f,
                &admin,
                "PUT",
                &path,
                json!({"reason":"Back on Thursday","until":later})
            )
            .await
            .0,
            StatusCode::OK
        );
        // Ended: `until` passed, still shown, no longer applied.
        sqlx::query("UPDATE deployments SET drain_until=now()-interval '1 second' WHERE id=$1")
            .bind(f.deployment)
            .execute(&f.store.pool)
            .await
            .unwrap();
        let (_, v) = call(&f, &admin, "GET", &path, Value::Null).await;
        assert_eq!(
            (v["drain"]["state"].as_str(), v["drained"].as_bool()),
            (Some("ended"), Some(false))
        );
        // Cleared; clearing again changes nothing.
        assert_eq!(
            call(&f, &admin, "DELETE", &path, Value::Null).await.0,
            StatusCode::OK
        );
        assert_eq!(
            call(&f, &admin, "DELETE", &path, Value::Null).await.0,
            StatusCode::OK
        );
        let (_, v) = call(&f, &admin, "GET", &path, Value::Null).await;
        assert!(v["drain"].is_null());
        let actions: Vec<(String, Value)> = audits().await;
        assert_eq!(
            actions.iter().map(|(a, _)| a.as_str()).collect::<Vec<_>>(),
            [
                "routing.drain_set",
                "routing.drain_changed",
                "routing.drain_cleared"
            ]
        );
        assert_eq!(actions[0].1["drain_reason"], reason);
        assert_eq!(actions[1].1["drain_reason"], "Back on Thursday");
        let audited_until: bool =
            sqlx::query_scalar("SELECT ($1::text)::timestamptz = ($2::text)::timestamptz")
                .bind(actions[1].1["drain_until"].as_str())
                .bind(&later)
                .fetch_one(&f.store.pool)
                .await
                .unwrap();
        assert!(
            audited_until,
            "the audited until is the one set: {:?}",
            actions[1].1
        );
        assert_eq!(actions[2].1["drain_reason"], "Back on Thursday");
        // A connection drain takes out each enabled route on it.
        let connection: Uuid =
            sqlx::query_scalar("SELECT provider_connection_id FROM deployments WHERE id=$1")
                .bind(f.deployment)
                .fetch_one(&f.store.pool)
                .await
                .unwrap();
        let cpath = format!("/api/v1/platform/providers/{connection}/drain");
        assert_eq!(
            call(
                &f,
                &admin,
                "PUT",
                &cpath,
                json!({"reason":"Provider incident","until":null})
            )
            .await
            .0,
            StatusCode::OK
        );
        let (_, v) = call(&f, &admin, "GET", &cpath, Value::Null).await;
        assert_eq!(v["drain"]["reason"], "Provider incident");
        assert!(v["routes"].as_i64().is_some_and(|n| n >= 1), "{v}");
        let (_, v) = call(&f, &admin, "GET", &path, Value::Null).await;
        assert_eq!(
            (v["drain"].is_null(), v["drained"].as_bool()),
            (true, Some(true))
        );
        assert_eq!(v["connection"]["drain"]["reason"], "Provider incident");
        // An Auditor reads and changes nothing; a user without a platform
        // role reaches none of it.
        sqlx::query("UPDATE platform_role_grants SET role='auditor' WHERE user_id=$1")
            .bind(f.other)
            .execute(&f.store.pool)
            .await
            .unwrap();
        let mut auditor = user(f.other, false);
        auditor.platform_auditor = true;
        assert_eq!(
            call(&f, &auditor, "GET", &cpath, Value::Null).await.0,
            StatusCode::OK
        );
        let before = audits().await.len();
        for (method, target) in [
            ("PUT", &path),
            ("DELETE", &path),
            ("PUT", &cpath),
            ("DELETE", &cpath),
        ] {
            let body = if method == "PUT" {
                json!({"reason":"no","until":null})
            } else {
                Value::Null
            };
            assert_eq!(
                call(&f, &auditor, method, target, body).await.0,
                StatusCode::FORBIDDEN,
                "{method} {target}"
            );
        }
        let nobody = user(Uuid::new_v4(), false);
        for (method, target) in [("GET", &path), ("PUT", &path), ("DELETE", &cpath)] {
            let body = if method == "PUT" {
                json!({"reason":"no","until":null})
            } else {
                Value::Null
            };
            assert_ne!(
                call(&f, &nobody, method, target, body).await.0,
                StatusCode::OK,
                "{method} {target}"
            );
        }
        assert_eq!(audits().await.len(), before);
        let (_, v) = call(&f, &admin, "GET", &cpath, Value::Null).await;
        assert_eq!(v["drain"]["reason"], "Provider incident");
    }
    #[dbtest::test]
    async fn monthly_member_scope_unknown_is_not_zero_and_csv_formula_safe(pool: PgPool) {
        let f = fixture(pool).await;
        let member = user(f.other, false);
        let admin = user(f.owner, true);
        let key = member_key(&f).await;
        execution(
            &f,
            key,
            f.team.workspace_id,
            "=formula",
            "unknown",
            None,
            Some(7),
        )
        .await;
        execution(
            &f,
            f.team.key_id,
            f.team.workspace_id,
            "secret",
            "settled",
            Some(9007199254740993),
            Some(10),
        )
        .await;
        let path = format!(
            "/api/v1/workspaces/{}/cost-report?{}",
            f.team.workspace_id,
            range()
        );
        let (status, v) = call(&f, &member, "GET", &path, Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["totals"]["attempts"], "1");
        assert_eq!(v["totals"]["known_cost_microusd"], "0");
        assert_eq!(v["totals"]["held_microusd"], "7");
        assert_eq!(v["breakdowns"]["models"][0]["name"], "=formula");
        let (_, v) = call(&f, &admin, "GET", &path, Value::Null).await;
        assert_eq!(v["totals"]["known_cost_microusd"], "9007199254740993");
        let response = response(
            &f,
            &member,
            "GET",
            &format!(
                "/api/v1/workspaces/{}/usage-export?{}",
                f.team.workspace_id,
                range()
            ),
            Value::Null,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        let csv = String::from_utf8(
            to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        assert!(csv.contains("\"'=formula\""));
        assert!(!csv.contains("secret"));
    }
    #[dbtest::test]
    async fn reconciliation_operator_private_scoped_atomic(pool: PgPool) {
        let f = fixture(pool).await;
        f.price(1_000_000).await;
        let start = f.start();
        crate::governance::admit(&f.store, &start, &chat(), 30)
            .await
            .unwrap();
        crate::governance::finish(&f.store, &done(start.id, None, None))
            .await
            .unwrap();
        let p = format!(
            "/api/v1/workspaces/{}/costs/{}/reconcile",
            f.principal.workspace_id, start.id
        );
        let b = json!({"input_tokens":"3","output_tokens":"2","billing_usage":null,"evidence":"receipt:1"});
        assert_eq!(
            call(&f, &user(f.other, false), "POST", &p, b.clone())
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(&f, &user(f.owner, true), "POST", &p, b.clone())
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            call(&f, &user(f.owner, true), "POST", &p, b).await.0,
            StatusCode::OK
        );
        assert_eq!(
            sqlx::query_scalar::<_, i64>(
                "SELECT actual_microusd FROM governance_reservations WHERE execution_id=$1"
            )
            .bind(start.id)
            .fetch_one(&f.store.pool)
            .await
            .unwrap(),
            5
        );
    }
    #[dbtest::test]
    async fn replacement_type_defaults_compose_local_and_installation_not_exposed(pool: PgPool) {
        let f = fixture(pool).await;
        let admin = user(f.owner, true);
        let member = user(f.other, false);
        let ws = f.team.workspace_id;
        let type_path = "/api/v1/platform/workspace-types/team/policy";
        let mut p = policy();
        p["monthly_budget_microusd"] = json!("1000");
        assert_eq!(
            call(&f, &admin, "PUT", type_path, p).await.0,
            StatusCode::OK
        );
        let path = format!("/api/v1/workspaces/{ws}/policy");
        let (_, v) = call(&f, &member, "GET", &path, Value::Null).await;
        assert_eq!(v["effective"]["monthly_budget_microusd"], "1000");
        assert!(!v.to_string().contains("5000"));
        let platform = format!("/api/v1/platform/workspaces/{ws}/policy");
        let nulls = json!({"requests_per_minute":null,"tokens_per_minute":null,"concurrent_requests":null,"monthly_budget_microusd":null});
        assert_eq!(
            call(&f, &admin, "PUT", &platform, nulls).await.0,
            StatusCode::OK
        );
        let (_, v) = call(&f, &member, "GET", &path, Value::Null).await;
        assert_eq!(v["mode"], "replace");
        assert!(v["effective"]["monthly_budget_microusd"].is_null());
        assert_eq!(
            call(&f, &admin, "DELETE", &platform, Value::Null).await.0,
            StatusCode::OK
        );
        let (_, v) = call(&f, &member, "GET", &path, Value::Null).await;
        assert_eq!(v["mode"], "inherit");
        assert_eq!(v["effective"]["monthly_budget_microusd"], "1000");
    }
    #[dbtest::test]
    async fn delegated_admin_tighten_requires_live_membership_and_masked_caps_persist(
        pool: PgPool,
    ) {
        let f = fixture(pool).await;
        sqlx::query("UPDATE workspace_membership_grants SET role='admin' WHERE user_id=$1")
            .bind(f.other)
            .execute(&f.store.pool)
            .await
            .unwrap();
        let member = user(f.other, false);
        let admin = user(f.owner, true);
        let ws = f.team.workspace_id;
        let p = format!("/api/v1/workspaces/{ws}/policy");
        assert_eq!(
            call(&f, &member, "PUT", &p, policy()).await.0,
            StatusCode::OK
        );
        let mut cap = policy();
        cap["requests_per_minute"] = json!(5);
        call(
            &f,
            &admin,
            "PUT",
            "/api/v1/platform/workspace-types/team/policy",
            cap,
        )
        .await;
        let nulls = json!({"requests_per_minute":null,"tokens_per_minute":null,"concurrent_requests":null,"monthly_budget_microusd":null});
        assert_eq!(
            call(&f, &member, "PUT", &p, nulls).await.0,
            StatusCode::FORBIDDEN
        );
        let mut relax = policy();
        relax["requests_per_minute"] = json!(11);
        assert_eq!(
            call(&f, &member, "PUT", &p, relax).await.0,
            StatusCode::BAD_REQUEST
        );
        sqlx::query("UPDATE workspace_membership_grants SET revoked_at=now() WHERE user_id=$1")
            .bind(f.other)
            .execute(&f.store.pool)
            .await
            .unwrap();
        assert_eq!(
            call(&f, &member, "PUT", &p, policy()).await.0,
            StatusCode::FORBIDDEN
        );
    }
    #[dbtest::test]
    async fn configuration_authority_rechecked_after_installation_lock_wait(pool: PgPool) {
        let f = fixture(pool).await;
        let u = user(f.owner, true);
        let mut tx = f.store.pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM installation FOR NO KEY UPDATE")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::query("UPDATE platform_role_grants SET role='user' WHERE user_id=$1")
            .bind(f.owner)
            .execute(&mut *tx)
            .await
            .unwrap();
        let op = call(
            &f,
            &u,
            "PUT",
            "/api/v1/platform/workspace-types/team/policy",
            policy(),
        );
        tokio::pin!(op);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut op)
                .await
                .is_err()
        );
        tx.commit().await.unwrap();
        assert_eq!(op.await.0, StatusCode::FORBIDDEN);
    }
    #[dbtest::test]
    async fn platform_personal_totals_never_details_or_key_breakdowns(pool: PgPool) {
        let f = fixture(pool).await;
        execution(
            &f,
            f.principal.key_id,
            f.principal.workspace_id,
            "personal-model",
            "settled",
            Some(13),
            Some(20),
        )
        .await;
        let u = user(f.owner, true);
        let p = format!("/api/v1/platform/cost-report?{}", range());
        let (status, v) = call(&f, &u, "GET", &p, Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["totals"]["known_cost_microusd"], "13");
        assert_eq!(v["breakdowns"]["service_accounts"], json!([]));
        // Personal workspaces are told apart by owner (platform totals only), never all "Personal".
        let owner_email: String = sqlx::query_scalar("SELECT email FROM users WHERE id=$1")
            .bind(f.owner)
            .fetch_one(&f.store.pool)
            .await
            .unwrap();
        assert_eq!(
            v["breakdowns"]["workspaces"][0]["name"],
            format!("Personal · {owner_email}")
        );
        // Its kind lets the dashboard collapse personal rows without loading every workspace (R06, #69).
        assert_eq!(v["breakdowns"]["workspaces"][0]["kind"], "personal");
        sqlx::query("UPDATE users SET display_name='Pat Owner' WHERE id=$1")
            .bind(f.owner)
            .execute(&f.store.pool)
            .await
            .unwrap();
        let (_, named) = call(&f, &u, "GET", &p, Value::Null).await;
        assert_eq!(
            named["breakdowns"]["workspaces"][0]["name"],
            "Personal · Pat Owner"
        );
        assert!(!v.to_string().contains(&f.principal.key_id.to_string()));
        assert_eq!(
            call(&f, &user(f.other, false), "GET", &p, Value::Null)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        sqlx::query("UPDATE platform_role_grants SET role='auditor' WHERE user_id=$1")
            .bind(f.other)
            .execute(&f.store.pool)
            .await
            .unwrap();
        assert_eq!(
            call(&f, &user(f.other, false), "GET", &p, Value::Null)
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            call(
                &f,
                &user(f.other, false),
                "GET",
                &format!(
                    "/api/v1/workspaces/{}/costs?{}",
                    f.principal.workspace_id,
                    range()
                ),
                Value::Null
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
    }
    #[dbtest::test]
    async fn health_indicators_overlap_cache_components_exact_and_unknown_ledger_not_additive(
        pool: PgPool,
    ) {
        let f = fixture(pool).await;
        f.v2(rates()).await;
        let start = f.start();
        crate::governance::admit(&f.store, &start, &chat(), 30)
            .await
            .unwrap();
        let mut record = done(start.id, Some(10), Some(2));
        record.usage.billing = Some(billing());
        crate::governance::finish(&f.store, &record).await.unwrap();
        let unknown = execution(
            &f,
            f.principal.key_id,
            f.principal.workspace_id,
            "unknown",
            "unknown",
            None,
            None,
        )
        .await;
        sqlx::query("INSERT INTO monetary_ledger(id,execution_id,kind,amount_microusd,admitted_at) SELECT $1,$2,'unknown',999999,admitted_at FROM governance_reservations WHERE execution_id=$2").bind(Uuid::new_v4()).bind(unknown).execute(&f.store.pool).await.unwrap();
        let p = format!(
            "/api/v1/workspaces/{}/cost-report?{}",
            f.principal.workspace_id,
            range()
        );
        let (status, v) = call(&f, &user(f.owner, true), "GET", &p, Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["totals"]["known_cost_microusd"], "38");
        assert_eq!(v["cost_components"]["legacy_microusd"], "0");
        assert_eq!(v["coverage"]["complete_billing_attempts"], "1");
        assert_eq!(v["coverage"]["incomplete_billing_attempts"], "1");
        let rowpath = format!(
            "/api/v1/workspaces/{}/costs?{}",
            f.principal.workspace_id,
            range()
        );
        let (_, details) = call(&f, &user(f.owner, true), "GET", &rowpath, Value::Null).await;
        let settled = details["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == start.id.to_string())
            .unwrap();
        assert_eq!(settled["active_held_microusd"], "0");
        assert_ne!(settled["reserved_microusd"], "0");
        execution(
            &f,
            f.principal.key_id,
            f.principal.workspace_id,
            "legacy",
            "settled",
            Some(13),
            Some(20),
        )
        .await;
        let (_, all) = call(&f, &user(f.owner, true), "GET", &p, Value::Null).await;
        assert_eq!(all["totals"]["known_cost_microusd"], "51");
        assert_eq!(all["cost_components"]["legacy_microusd"], "13");
        assert_eq!(all["coverage"]["legacy_pricing_attempts"], "1");
        let sum = all["cost_components"]
            .as_object()
            .unwrap()
            .values()
            .map(|v| v.as_str().unwrap().parse::<i128>().unwrap())
            .sum::<i128>();
        assert_eq!(sum, 51);
        assert_eq!(v["health"]["unknown_attempts"], "1");
        assert_eq!(v["health"]["unpriced_attempts"], "1");
        assert_eq!(v["health"]["unbounded_attempts"], "1");
        assert_eq!(v["cost_components"]["cache_write_1h_microusd"], "16");
        assert_eq!(v["billing_usage"]["cache_write_input_tokens"], "15");
    }
    #[dbtest::test]
    async fn report_filter_comparison_dates_and_output_bounds_consistent(pool: PgPool) {
        let f = fixture(pool).await;
        let mut ids = Vec::new();
        for i in 0..105 {
            ids.push(
                execution(
                    &f,
                    f.team.key_id,
                    f.team.workspace_id,
                    &format!("m{i:03}"),
                    "settled",
                    Some(1),
                    Some(2),
                )
                .await,
            );
        }
        let old = execution(
            &f,
            f.team.key_id,
            f.team.workspace_id,
            "m000",
            "settled",
            Some(7),
            Some(2),
        )
        .await;
        sqlx::query(
            "WITH e AS (UPDATE inference_executions SET started_at=now()-interval '1 day' WHERE id=$1) UPDATE governance_reservations SET admitted_at=now()-interval '1 day' WHERE execution_id=$1",
        )
        .bind(old)
        .execute(&f.store.pool)
        .await
        .unwrap();
        let date = UtcInstant::now().date_naive();
        let query = format!(
            "start_date={date}&end_date={}&compare=previous_period&model=m000",
            date.checked_add_signed(gateway_datetime_compat::SignedDuration::days(1))
                .unwrap()
        );
        let path = format!(
            "/api/v1/workspaces/{}/cost-report?{query}",
            f.team.workspace_id
        );
        let (status, v) = call(&f, &user(f.owner, true), "GET", &path, Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["totals"]["known_cost_microusd"], "1");
        assert_eq!(v["comparison"]["totals"]["known_cost_microusd"], "7");
        assert_eq!(v["breakdowns"]["models"].as_array().unwrap().len(), 1);
        let p = format!(
            "/api/v1/workspaces/{}/cost-report?{}",
            f.team.workspace_id,
            range()
        );
        let (_, v) = call(&f, &user(f.owner, true), "GET", &p, Value::Null).await;
        assert_eq!(v["breakdowns"]["models"].as_array().unwrap().len(), 100);
        assert_eq!(v["breakdowns_truncated"], true);
        let p = format!(
            "/api/v1/workspaces/{}/costs?{}&limit=100",
            f.team.workspace_id,
            range()
        );
        let (_, v) = call(&f, &user(f.owner, true), "GET", &p, Value::Null).await;
        assert_eq!(v["data"].as_array().unwrap().len(), 100);
        assert_eq!(v["has_more"], true);
        let current = format!(
            "/api/v1/workspaces/{}/cost-report?start_date={date}&end_date={}",
            f.team.workspace_id,
            date.checked_add_signed(gateway_datetime_compat::SignedDuration::days(1))
                .unwrap()
        );
        let (_, v) = call(&f, &user(f.owner, true), "GET", &current, Value::Null).await;
        assert_eq!(v["totals"]["attempts"], "105");
        assert_eq!(v["totals"]["known_cost_microusd"], "105");
        assert_eq!(v["daily"].as_array().unwrap().len(), 1);
    }
    #[dbtest::test]
    async fn report_admission_installation_lock_contention_is_measured(pool: PgPool) {
        let f = fixture(pool).await;
        f.price(1_000_000).await;
        let first = f.start();
        let req = chat();
        crate::governance::admit(&f.store, &first, &req, 30)
            .await
            .unwrap();
        let mut blocker = f.store.pool.begin().await.unwrap();
        sqlx::query("SELECT id FROM installation FOR NO KEY UPDATE")
            .execute(&mut *blocker)
            .await
            .unwrap();
        let u = user(f.owner, true);
        let path = format!(
            "/api/v1/workspaces/{}/cost-report?{}",
            f.principal.workspace_id,
            range()
        );
        // Scale plan P1: reports read a lock-free snapshot, so they return
        // while the installation lock is held...
        let started = std::time::Instant::now();
        let (status, value) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            call(&f, &u, "GET", &path, Value::Null),
        )
        .await
        .expect("report waited on the installation lock");
        assert_eq!(status, StatusCode::OK);
        assert_eq!(value["totals"]["attempts"], "1");
        eprintln!(
            "financial report under a held installation lock: {}ms",
            started.elapsed().as_millis()
        );
        // ...and admission never takes it either: it finishes while the lock
        // is still held (the bound is generous because slow CI runners can
        // take well over 100ms for an uncontended admission).
        let second = f.start();
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            crate::governance::admit(&f.store, &second, &req, 30),
        )
        .await
        .expect("admission must not wait on the installation lock")
        .unwrap();
        blocker.commit().await.unwrap();
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM governance_reservations")
                .fetch_one(&f.store.pool)
                .await
                .unwrap(),
            2
        );
    }

    fn v3_body() -> Value {
        let l = |meter: &str, amount: &str, batch: u64, unit: &str| json!({"meter":meter,"microusd_per_batch":amount,"batch":batch,"unit_label":unit,"sku_label":"Line"});
        let na = |meter: &str| json!({"meter":meter,"not_applicable":true});
        let mut tier = l("input_tokens", "2000000", 1_000_000, "/M tokens");
        tier["min_prompt_tokens"] = json!(272000);
        json!({"pricing_version":3,"input_token_limit":100,"output_token_limit":50,"max_units":{"requests":"1"},"price_lines":[
            l("input_tokens","100000",1_000_000,"/M tokens"), tier,
            l("output_tokens","500000",1_000_000,"/M tokens"),
            na("cache_read_tokens"), na("cache_write_tokens"), na("cache_write_5m_tokens"), na("cache_write_1h_tokens"),
            na("output_images"), na("input_characters"), na("input_audio_seconds_ms"), na("output_audio_seconds_ms"), na("search_units"),
            l("requests","1000",1,"/request")
        ]})
    }
    /// Every meter the route's workload can use must be stated (priced,
    /// `not_applicable` or `unknown`); omitted meters are refused with
    /// `price_meters_incomplete` instead of silently making budgeted keys fail.
    #[dbtest::test]
    async fn v3_prices_must_state_every_meter_the_route_can_use(pool: PgPool) {
        let f = fixture(pool).await;
        let admin = user(f.owner, true);
        let p = format!("/api/v1/platform/deployments/{}/prices", f.deployment);
        let rows = |f: &Fixture| {
            let pool = f.store.pool.clone();
            async move {
                sqlx::query_scalar::<_, i64>("SELECT count(*) FROM deployment_prices")
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            }
        };
        let before = rows(&f).await;
        let mut omitted = v3_body();
        omitted["price_lines"]
            .as_array_mut()
            .unwrap()
            .retain(|l| l["meter"] != "search_units" && l["meter"] != "requests");
        omitted.as_object_mut().unwrap().remove("max_units");
        let (status, v) = call(&f, &admin, "POST", &p, omitted.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
        assert_eq!(v["error"]["code"], "400", "{v}");
        // Deprecated duplicate, kept for one release.
        assert_eq!(v["error"]["reason"], "price_meters_incomplete", "{v}");
        assert_eq!(
            v["error"]["missing_meters"],
            json!(["search_units", "requests"])
        );
        let message = v["error"]["message"].as_str().unwrap();
        assert!(message.contains("search_units, requests"), "{message}");
        assert!(message.contains("Text generation"), "{message}");
        assert_eq!(rows(&f).await, before);
        // Stating them explicitly unknown publishes; the stored form of an
        // unknown is no line (exactly what an omitted meter values as).
        let mut explicit = omitted.clone();
        for meter in ["search_units", "requests"] {
            explicit["price_lines"]
                .as_array_mut()
                .unwrap()
                .push(json!({"meter":meter,"unknown":true}));
        }
        let (status, v) = call(&f, &admin, "POST", &p, explicit).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let (_, prices) = call(&f, &admin, "GET", &p, Value::Null).await;
        let stored = prices["data"][0]["price_lines"].as_array().unwrap();
        assert!(stored.iter().all(|l| l.get("unknown").is_none()));
        assert!(!stored.iter().any(|l| l["meter"] == "search_units"));
        assert_eq!(
            prices["data"][0]["display_lines"].as_array().unwrap().len(),
            stored.len()
        );
        // An unknown must be exactly `{meter, unknown:true}` and the meter's only line.
        for bad in [
            json!({"meter":"requests","unknown":true,"sku_label":"Request"}),
            json!({"meter":"input_tokens","unknown":true}),
        ] {
            let mut body = omitted.clone();
            body["price_lines"]
                .as_array_mut()
                .unwrap()
                .push(bad.clone());
            body["price_lines"]
                .as_array_mut()
                .unwrap()
                .push(json!({"meter":"search_units","unknown":true}));
            let status = call(&f, &admin, "POST", &p, body).await.0;
            assert!(
                matches!(
                    status,
                    StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
                ),
                "{bad}: {status}"
            );
        }
        // A batch list states the same meters, unknowns included.
        let mut batch = v3_body();
        batch["batch_price_lines"] = omitted["price_lines"].clone();
        let (status, v) = call(&f, &admin, "POST", &p, batch).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
        // v1/v2 are unchanged.
        assert_eq!(
            call(&f, &admin, "POST", &p, price()).await.0,
            StatusCode::OK
        );
    }
    #[dbtest::test]
    async fn v3_prices_publish_display_and_report_meter_totals(pool: PgPool) {
        let f = fixture(pool).await;
        let admin = user(f.owner, true);
        let p = format!("/api/v1/platform/deployments/{}/prices", f.deployment);
        let mut with_rates = v3_body();
        with_rates["input_microusd_per_million"] = json!("1");
        let mut with_cache = v3_body();
        with_cache["cache_pricing"] = json!(rates());
        let mut no_lines = v3_body();
        no_lines.as_object_mut().unwrap().remove("price_lines");
        let mut v2_lines = price();
        v2_lines["price_lines"] = v3_body()["price_lines"].clone();
        let mut bad_line = v3_body();
        bad_line["price_lines"][0]["batch"] = json!(1000);
        let mut token_ceiling = v3_body();
        token_ceiling["max_units"] = json!({"input_tokens":"5"});
        for bad in [
            with_rates,
            with_cache,
            no_lines,
            v2_lines,
            bad_line,
            token_ceiling,
        ] {
            let status = call(&f, &admin, "POST", &p, bad.clone()).await.0;
            assert!(
                matches!(
                    status,
                    StatusCode::BAD_REQUEST | StatusCode::UNPROCESSABLE_ENTITY
                ),
                "{bad}"
            );
        }
        assert_eq!(
            call(&f, &admin, "POST", &p, v3_body()).await.0,
            StatusCode::OK
        );
        let (_, prices) = call(&f, &admin, "GET", &p, Value::Null).await;
        let v = &prices["data"][0];
        assert_eq!(v["pricing_version"], 3);
        assert_eq!(v["input_microusd_per_million"], Value::Null);
        assert_eq!(v["max_units"], json!({"requests":"1"}));
        assert_eq!(v["display_lines"][0], "$0.10/M input tokens");
        assert_eq!(
            v["display_lines"][1],
            "$2/M input tokens (prompt > 272,000 tokens)"
        );
        assert_eq!(v["display_lines"][3], "Cache read tokens: not applicable");
        assert_eq!(v["display_lines"][12], "$0.001/request");
        assert!(
            v["display_summary"]
                .as_str()
                .unwrap()
                .starts_with("$0.10/M input tokens · $2/M input tokens")
        );
        // v1/v2 rows remain unchanged and carry no line display.
        assert_eq!(
            call(&f, &admin, "POST", &p, price()).await.0,
            StatusCode::OK
        );
        let (_, prices) = call(&f, &admin, "GET", &p, Value::Null).await;
        assert_eq!(prices["data"][0]["pricing_version"], 2);
        assert_eq!(prices["data"][0]["display_lines"], Value::Null);
        assert_eq!(prices["data"][1]["pricing_version"], 3);
        // Pin v3 for a metered attempt and report its meter totals.
        assert_eq!(
            call(&f, &admin, "POST", &p, v3_body()).await.0,
            StatusCode::OK
        );
        let start = f.start();
        crate::governance::admit(&f.store, &start, &chat(), 30)
            .await
            .unwrap();
        let mut record = done(start.id, Some(20), Some(4));
        record.usage.billing = Some(crate::billing::BillingUsage {
            total_input_tokens: Some(20),
            uncached_input_tokens: Some(20),
            cache_read_input_tokens: Some(0),
            cache_write_input_tokens: Some(0),
            cache_write_default_input_tokens: Some(0),
            cache_write_5m_input_tokens: Some(0),
            cache_write_1h_input_tokens: Some(0),
        });
        record.usage.meters = Some(crate::billing::MeterUsage {
            requests: Some(1),
            ..Default::default()
        });
        record.usage.provider_cost_microusd = Some(5);
        crate::governance::finish(&f.store, &record).await.unwrap();
        let ws = f.principal.workspace_id;
        let (status, report) = call(
            &f,
            &admin,
            "GET",
            &format!("/api/v1/workspaces/{ws}/cost-report?{}", range()),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        // ceil(20 × 0.1) + ceil(4 × 0.5) + 1000
        assert_eq!(report["totals"]["known_cost_microusd"], "1004");
        assert_eq!(report["meter_usage"]["requests"], "1");
        assert_eq!(report["meter_usage"]["output_images"], Value::Null);
        assert_eq!(report["provider_reported_cost_microusd"], "5");
        assert_eq!(report["cost_components"]["requests_microusd"], "1000");
        assert_eq!(report["cost_components"]["uncached_input_microusd"], "2");
        // Generation attempts cannot produce unit meters: none is relevant.
        for key in crate::billing::MeterUsage::KEYS {
            assert_eq!(report["meter_relevant_attempts"][key], "0", "{key}");
            assert_eq!(report["meter_unknown_attempts"][key], "0", "{key}");
        }
        // A speech-workload attempt without an observed request count is
        // unknown for `requests`; meters its price marks not applicable are
        // irrelevant rather than zero or unknown.
        let speech = f.start();
        crate::governance::admit(&f.store, &speech, &chat(), 30)
            .await
            .unwrap();
        let mut failed = done(speech.id, None, None);
        failed.outcome = crate::inference::repository::Outcome::Failed;
        failed.error = Some(crate::inference::error::InferenceError::UpstreamUnavailable);
        crate::governance::finish(&f.store, &failed).await.unwrap();
        sqlx::query("UPDATE inference_executions SET workload_kind='audio_speech' WHERE id=$1")
            .bind(speech.id)
            .execute(&f.store.pool)
            .await
            .unwrap();
        let (_, report) = call(
            &f,
            &admin,
            "GET",
            &format!("/api/v1/workspaces/{ws}/cost-report?{}", range()),
            Value::Null,
        )
        .await;
        assert_eq!(report["meter_relevant_attempts"]["requests"], "1");
        assert_eq!(report["meter_unknown_attempts"]["requests"], "1");
        assert_eq!(report["meter_usage"]["requests"], "1", "known lower bound");
        assert_eq!(report["meter_relevant_attempts"]["input_characters"], "0");
        assert_eq!(
            report["meter_relevant_attempts"]["output_audio_seconds_ms"],
            "0"
        );
        assert_eq!(report["meter_unknown_attempts"]["output_images"], "0");
        let (status, platform) = call(
            &f,
            &admin,
            "GET",
            &format!("/api/v1/platform/cost-report?{}", range()),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(platform["meter_usage"]["requests"], "1");
        let response = response(
            &f,
            &admin,
            "GET",
            &format!("/api/v1/workspaces/{ws}/usage-export?{}", range()),
            Value::Null,
        )
        .await;
        let csv = String::from_utf8(
            to_bytes(response.into_body(), 1024 * 1024)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let header = csv.lines().next().unwrap();
        assert!(header.starts_with("id,root_request_id,attempt_number,public_model,provider,state,workload_kind,started_at,input_tokens,output_tokens,billing_usage,cost_components,price_id,pricing_version,cost_microusd,reserved_microusd,active_held_microusd,unresolved_reason,cost_status,unbounded_cost,cost_center_id,cost_center_name,cost_center_code,"));
        assert!(header.ends_with(
            ",meter_usage,output_image_variant,provider_cost_microusd,guardrail_parent_request_id"
        ));
        assert!(csv.lines().skip(1).any(|l| l.contains(",\"\",\"5\",")));
        let (_, rows) = call(
            &f,
            &admin,
            "GET",
            &format!("/api/v1/workspaces/{ws}/costs?{}", range()),
            Value::Null,
        )
        .await;
        let row = rows["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == json!(start.id))
            .unwrap();
        assert_eq!(row["meter_usage"]["requests"], "1");
        assert_eq!(row["provider_cost_microusd"], "5");
    }
    #[dbtest::test]
    async fn openrouter_price_suggestion_uses_mock_catalog_without_key(pool: PgPool) {
        use super::super::suggestion::{OpenRouterCatalog, tests::mock};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let f = fixture(pool).await;
        let admin = user(f.owner, true);
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let catalog = json!({"data":[{"id":"anthropic/claude-haiku-5.5","canonical_slug":"anthropic/claude-haiku-5.5-20261007","context_length":1000000,"top_provider":{"max_completion_tokens":128000},"pricing":{"prompt":"0.0000001","completion":"0.0000005","input_cache_read":"0.00000001","input_cache_write":"0.000000125","input_cache_write_1h":"0.0000002","overrides":[{"min_prompt_tokens":100000,"prompt":"0.0000005"}]}}]});
        let app = axum::Router::new().route(
            "/models",
            axum::routing::get(move |headers: axum::http::HeaderMap| {
                let h = h.clone();
                let body = catalog.clone();
                async move {
                    assert!(headers.get("authorization").is_none(), "no key is sent");
                    h.fetch_add(1, Ordering::SeqCst);
                    axum::Json(body)
                }
            }),
        );
        let (url, task) = mock(app).await;
        let catalog = Arc::new(OpenRouterCatalog::for_test(
            url,
            std::time::Duration::from_secs(2),
        ));
        let connection = Uuid::new_v4();
        let model = Uuid::new_v4();
        let deployment = Uuid::new_v4();
        let missing_deployment = Uuid::new_v4();
        sqlx::query("INSERT INTO provider_connections(id,name,provider,credential_ref,endpoint,enabled) VALUES($1,'OpenRouter','openrouter','env:OPENROUTER_API_KEY','https://openrouter.ai/api/v1',true)").bind(connection).execute(&f.store.pool).await.unwrap();
        sqlx::query("INSERT INTO models(id,public_name,supported_protocols) VALUES($1,'router/haiku',ARRAY['chat_completions','messages'])").bind(model).execute(&f.store.pool).await.unwrap();
        sqlx::query("INSERT INTO deployments(id,model_id,provider_connection_id,upstream_model) VALUES($1,$3,$4,'anthropic/claude-haiku-5.5'),($2,$3,$4,'vendor/not-listed')").bind(deployment).bind(missing_deployment).bind(model).bind(connection).execute(&f.store.pool).await.unwrap();
        let get = |u: BrowserPrincipal, id: Uuid| {
            let store = f.store.clone();
            let catalog = catalog.clone();
            async move {
                let r = platform_routes()
                    .layer(Extension(crate::identity::ManagementPrincipal::Browser(
                        u.clone(),
                    )))
                    .layer(Extension(u))
                    .layer(Extension(catalog))
                    .with_state(store)
                    .oneshot(
                        Request::builder()
                            .uri(format!(
                                "/api/v1/platform/deployments/{id}/price-suggestion"
                            ))
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = r.status();
                (
                    status,
                    serde_json::from_slice::<Value>(
                        &to_bytes(r.into_body(), 1 << 20).await.unwrap(),
                    )
                    .unwrap_or(Value::Null),
                )
            }
        };
        sqlx::query("UPDATE platform_role_grants SET role='auditor' WHERE user_id=$1")
            .bind(f.other)
            .execute(&f.store.pool)
            .await
            .unwrap();
        assert_eq!(
            get(user(f.other, false), deployment).await.0,
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            get(admin.clone(), f.deployment).await.0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            get(admin.clone(), Uuid::new_v4()).await.0,
            StatusCode::NOT_FOUND
        );
        let (status, v) = get(admin.clone(), deployment).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["draft"]["pricing_version"], 3);
        assert_eq!(v["draft"]["input_token_limit"], 8192);
        assert_eq!(v["draft"]["output_token_limit"], 1024);
        // The mock has no endpoint list: the top-provider catalog price is used.
        assert_eq!(v["endpoint"]["selection"], "catalog");
        assert_eq!(v["display_lines"][0], "$0.10/M input tokens");
        assert!(
            v["lines"]
                .as_array()
                .unwrap()
                .iter()
                .any(|l| l["min_prompt_tokens"] == 100000 && l["microusd_per_batch"] == "500000")
        );
        // The draft is publishable only through the normal immutable price POST.
        let mut body = v["draft"].clone();
        body["input_token_limit"] = json!(100);
        body["output_token_limit"] = json!(50);
        let p = format!("/api/v1/platform/deployments/{deployment}/prices");
        assert_eq!(call(&f, &admin, "POST", &p, body).await.0, StatusCode::OK);
        assert_eq!(
            get(admin.clone(), missing_deployment).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "catalog responses are cached"
        );
        task.abort();
        // An unreachable catalog is a sanitized 502, never a fabricated draft.
        let dead = Arc::new(OpenRouterCatalog::for_test(
            "http://127.0.0.1:9".into(),
            std::time::Duration::from_millis(500),
        ));
        let r = platform_routes()
            .layer(Extension(crate::identity::ManagementPrincipal::Browser(
                admin.clone(),
            )))
            .layer(Extension(admin.clone()))
            .layer(Extension(dead))
            .with_state(f.store.clone())
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/platform/deployments/{deployment}/price-suggestion"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    }
    /// #634: a malformed catalog entry is a well-formed draft, never a panic
    /// (a dropped connection, which the client sees as a failed request).
    #[dbtest::test]
    async fn price_suggestion_survives_a_malformed_top_provider(pool: PgPool) {
        use super::super::suggestion::{OpenRouterCatalog, tests::mock};
        use std::sync::Arc;
        let f = fixture(pool).await;
        let admin = user(f.owner, true);
        let catalog = json!({"data":[{"id":"v/m","pricing":{"prompt":"1","completion":"2","request":"0"},"top_provider":"x"}]});
        let endpoints = json!({"data":{"id":"v/m","endpoints":[{"provider_name":"P","status":0,"pricing":{"prompt":"1","completion":"2","request":"0"},"max_completion_tokens":100}]}});
        let app = axum::Router::new()
            .route(
                "/models",
                axum::routing::get(move || {
                    let body = catalog.clone();
                    async move { axum::Json(body) }
                }),
            )
            .route(
                "/models/v/m/endpoints",
                axum::routing::get(move || {
                    let body = endpoints.clone();
                    async move { axum::Json(body) }
                }),
            );
        let (url, task) = mock(app).await;
        let catalog = Arc::new(OpenRouterCatalog::for_test(
            url,
            std::time::Duration::from_secs(2),
        ));
        let (connection, model, deployment) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        sqlx::query("INSERT INTO provider_connections(id,name,provider,credential_ref,endpoint,enabled) VALUES($1,'OpenRouter','openrouter','env:OPENROUTER_API_KEY','https://openrouter.ai/api/v1',true)").bind(connection).execute(&f.store.pool).await.unwrap();
        sqlx::query("INSERT INTO models(id,public_name,supported_protocols) VALUES($1,'router/m',ARRAY['chat_completions'])").bind(model).execute(&f.store.pool).await.unwrap();
        sqlx::query("INSERT INTO deployments(id,model_id,provider_connection_id,upstream_model) VALUES($1,$2,$3,'v/m')").bind(deployment).bind(model).bind(connection).execute(&f.store.pool).await.unwrap();
        let r = platform_routes()
            .layer(Extension(crate::identity::ManagementPrincipal::Browser(
                admin.clone(),
            )))
            .layer(Extension(admin))
            .layer(Extension(catalog))
            .with_state(f.store.clone())
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/platform/deployments/{deployment}/price-suggestion"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let v: Value =
            serde_json::from_slice(&to_bytes(r.into_body(), 1 << 20).await.unwrap()).unwrap();
        assert_eq!(v["draft"]["pricing_version"], 3);
        assert_eq!(v["draft"]["output_token_limit"], 100);
        assert_eq!(v["endpoint"]["provider"], "P");
        assert_eq!(v["endpoint"]["selection"], "cheapest");
        task.abort();
    }
    #[dbtest::test]
    async fn budget_headroom_hidden_scopes_never_read_totals_and_failures_are_not_zero(
        pool: PgPool,
    ) {
        let f = fixture(pool).await;
        let mut tx = f.store.pool.begin().await.unwrap();
        sqlx::query("ALTER TABLE budget_totals RENAME TO unavailable_budget_totals")
            .execute(&mut *tx)
            .await
            .unwrap();
        let budgets = policies::Budgets::from([(crate::governance::BudgetPeriod::Month, 100)]);
        let ws = f.team.workspace_id;
        let hidden = policies::budget_windows(
            &mut tx,
            ws,
            &[("platform", &budgets, None, false, UtcInstant::now())],
        )
        .await
        .unwrap();
        assert_eq!(hidden[0]["headroom_status"], "restricted");
        assert!(hidden[0]["remaining_microusd"].is_null());
        assert!(
            policies::budget_windows(
                &mut tx,
                ws,
                &[("platform", &budgets, None, true, UtcInstant::now())]
            )
            .await
            .is_err(),
            "a database failure is not an unused budget"
        );
        tx.rollback().await.unwrap();
    }

    #[dbtest::test]
    async fn budget_headroom_invalid_window_preserves_neighbors_and_sql_errors_remain_503(
        pool: PgPool,
    ) {
        let f = fixture(pool).await;
        let admin = user(f.owner, true);
        let ws = f.team.workspace_id;
        let key = member_key(&f).await;
        let platform = format!("/api/v1/platform/workspaces/{ws}/policy");
        let paths = [
            platform.clone(),
            format!("/api/v1/workspaces/{ws}/keys/{key}/policy"),
            format!("/api/v1/workspaces/{ws}/keys/{key}/stats"),
        ];
        let budgets = json!([{"period":"day","amount_microusd":"100"},{"period":"month","amount_microusd":"1000"}]);
        assert_eq!(call(&f, &admin, "PUT", &platform, json!({"requests_per_minute":null,"tokens_per_minute":null,"concurrent_requests":null,"budgets":budgets})).await.0, StatusCode::OK);
        execution(&f, key, ws, "company/smart", "settled", Some(70), None).await;
        for corrupt in [
            "settled_microusd=-1,held_microusd=0",
            "settled_microusd=99999999999999999999999999999999999999,held_microusd=99999999999999999999999999999999999999",
        ] {
            sqlx::query(&format!("UPDATE budget_totals SET {corrupt} WHERE scope_kind='workspace' AND scope_id=$1 AND period='day'"))
                .bind(ws).execute(&f.store.pool).await.unwrap();
            for path in &paths {
                let (status, v) = call(&f, &admin, "GET", path, Value::Null).await;
                assert_eq!(
                    status,
                    StatusCode::OK,
                    "invalid accounting must not hide policy or valid windows"
                );
                if path.ends_with("policy") {
                    assert_eq!(v["provenance"]["platform"]["budgets"], budgets);
                }
                let windows = v["budgets"].as_array().unwrap();
                assert_eq!(windows.len(), 2);
                let invalid = &windows[0];
                assert_eq!(invalid["period"], "day");
                assert_eq!(invalid["amount_microusd"], "100");
                assert_eq!(invalid["usage_visible"], true);
                assert_eq!(invalid["headroom_status"], "unknown");
                assert!(invalid["window_start"].is_string());
                assert!(invalid["window_end"].is_string());
                for field in [
                    "used_microusd",
                    "settled_microusd",
                    "pending_held_microusd",
                    "unknown_held_microusd",
                    "unknown_cost_requests",
                    "remaining_microusd",
                    "exhausted",
                    "unresolved_usage",
                ] {
                    assert!(
                        invalid[field].is_null(),
                        "untrusted {field} must not be fabricated"
                    );
                }
                let valid = &windows[1];
                assert_eq!(valid["period"], "month");
                assert_eq!(valid["headroom_status"], "known");
                assert_eq!(valid["settled_microusd"], "70");
                assert_eq!(valid["pending_held_microusd"], "0");
                assert_eq!(valid["unknown_held_microusd"], "0");
                assert_eq!(valid["unknown_cost_requests"], "0");
                assert_eq!(valid["used_microusd"], "70");
                assert_eq!(valid["remaining_microusd"], "930");
                assert_eq!(valid["exhausted"], false);
                assert_eq!(valid["unresolved_usage"], false);
            }
        }
        sqlx::query("ALTER TABLE budget_totals RENAME TO unavailable_budget_totals")
            .execute(&f.store.pool)
            .await
            .unwrap();
        for path in &paths {
            assert_eq!(
                call(&f, &admin, "GET", path, Value::Null).await.0,
                StatusCode::SERVICE_UNAVAILABLE,
                "SQL failures must not masquerade as individual unknown facts"
            );
        }
        sqlx::query("ALTER TABLE unavailable_budget_totals RENAME TO budget_totals")
            .execute(&f.store.pool)
            .await
            .unwrap();
    }

    #[dbtest::test]
    async fn budget_headroom_stacked_scopes_keep_consumption_and_periods_distinct(pool: PgPool) {
        let f = fixture(pool).await;
        let admin = user(f.owner, true);
        let ws = f.team.workspace_id;
        let key = member_key(&f).await;
        let other_key = member_key(&f).await;
        let body = |budgets: Value| json!({"requests_per_minute":null,"tokens_per_minute":null,"concurrent_requests":null,"budgets":budgets});
        for (path, budgets) in [
            (
                "/api/v1/platform/workspace-types/team/policy".to_owned(),
                json!([{"period":"day","amount_microusd":"9000"}]),
            ),
            (
                format!("/api/v1/platform/workspaces/{ws}/policy"),
                json!([{"period":"month","amount_microusd":"1000"},{"period":"week","amount_microusd":"2000"}]),
            ),
            (
                format!("/api/v1/workspaces/{ws}/policy"),
                json!([{"period":"month","amount_microusd":"500"},{"period":"day","amount_microusd":"300"}]),
            ),
            (
                format!("/api/v1/workspaces/{ws}/keys/{key}/policy"),
                json!([{"period":"month","amount_microusd":"400"},{"period":"lifetime","amount_microusd":"2000"}]),
            ),
        ] {
            assert_eq!(
                call(&f, &admin, "PUT", &path, body(budgets)).await.0,
                StatusCode::OK
            );
        }
        execution(
            &f,
            other_key,
            ws,
            "company/smart",
            "settled",
            Some(450),
            None,
        )
        .await;
        execution(&f, key, ws, "company/smart", "settled", Some(30), None).await;
        execution(&f, key, ws, "company/smart", "pending", None, Some(10)).await;
        let path = format!("/api/v1/workspaces/{ws}/keys/{key}/policy");
        let (status, v) = call(&f, &admin, "GET", &path, Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(v["mode"], "replace");
        let windows = v["budgets"].as_array().unwrap();
        assert_eq!(windows.len(), 6);
        let w = |layer: &str, period: &str| {
            windows
                .iter()
                .find(|w| w["layer"] == layer && w["period"] == period)
                .unwrap()
        };
        for layer in ["platform", "local"] {
            assert_eq!(w(layer, "month")["used_microusd"], "490");
        }
        assert_eq!(w("key", "month")["used_microusd"], "40");
        assert_eq!(w("platform", "month")["remaining_microusd"], "510");
        assert_eq!(w("local", "month")["remaining_microusd"], "10");
        assert_eq!(w("key", "month")["remaining_microusd"], "360");
        assert_eq!(w("platform", "week")["remaining_microusd"], "1510");
        assert_eq!(w("local", "day")["remaining_microusd"], "0");
        assert_eq!(w("key", "lifetime")["remaining_microusd"], "1960");
        assert!(
            !windows
                .iter()
                .any(|w| w["layer"] == "platform" && w["period"] == "day"),
            "override replaces the type default"
        );
        // No parent facts leak into a holder's own-lineage report.
        let (_, v) = call(&f, &user(f.other, false), "GET", &path, Value::Null).await;
        for w in v["budgets"].as_array().unwrap() {
            if w["layer"] == "key" {
                assert_eq!(w["used_microusd"], "40");
                assert_eq!(w["headroom_status"], "known");
            } else {
                assert_eq!(w["headroom_status"], "restricted");
                assert!(w["remaining_microusd"].is_null());
            }
        }
    }

    #[dbtest::test]
    async fn budget_headroom_unknown_floors_limit_raise_and_personal_privacy(pool: PgPool) {
        let f = fixture(pool).await;
        let admin = user(f.owner, true);
        let member = user(f.other, false);
        let ws = f.team.workspace_id;
        let key = member_key(&f).await;
        let path = format!("/api/v1/workspaces/{ws}/keys/{key}/policy");
        let platform = format!("/api/v1/platform/workspaces/{ws}/policy");
        let with = |amount: &str| json!({"requests_per_minute":null,"tokens_per_minute":null,"concurrent_requests":null,"budgets":[{"period":"lifetime","amount_microusd":amount}]});
        assert_eq!(
            call(&f, &admin, "PUT", &platform, with("9007199254740993"))
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            call(&f, &member, "PUT", &path, with("1000")).await.0,
            StatusCode::OK
        );
        execution(&f, key, ws, "company/smart", "settled", Some(70), None).await;
        execution(&f, key, ws, "company/smart", "pending", None, Some(10)).await;
        let (_, v) = call(&f, &admin, "GET", &path, Value::Null).await;
        assert_eq!(v["budgets"][0]["remaining_microusd"], "9007199254740913");
        assert_eq!(v["budgets"][1]["remaining_microusd"], "920");
        assert_eq!(v["budgets"][1]["settled_microusd"], "70");
        assert_eq!(v["budgets"][1]["pending_held_microusd"], "10");
        // A platform raise changes allowance, never consumption.
        assert_eq!(
            call(&f, &admin, "PUT", &platform, with("9007199254740995"))
                .await
                .0,
            StatusCode::OK
        );
        let (_, v) = call(&f, &admin, "GET", &path, Value::Null).await;
        assert_eq!(v["budgets"][0]["used_microusd"], "80");
        assert_eq!(v["budgets"][0]["remaining_microusd"], "9007199254740915");
        execution(&f, key, ws, "company/smart", "unknown", None, Some(20)).await;
        let (_, v) = call(&f, &member, "GET", &path, Value::Null).await;
        assert_eq!(v["budgets"][0]["headroom_status"], "restricted");
        assert!(v["budgets"][0]["unknown_cost_requests"].is_null());
        let w = &v["budgets"][1];
        assert_eq!(w["headroom_status"], "unknown");
        assert_eq!(w["unknown_held_microusd"], "20");
        assert_eq!(w["unknown_cost_requests"], "1");
        assert_eq!(w["used_microusd"], "100");
        assert_eq!(w["unresolved_usage"], false);
        assert!(w["remaining_microusd"].is_null());
        // A missing hold cannot become a fabricated zero-cost request.
        execution(&f, key, ws, "company/smart", "pending", None, None).await;
        let (_, v) = call(&f, &member, "GET", &path, Value::Null).await;
        assert_eq!(v["budgets"][1]["unknown_cost_requests"], "2");
        assert_eq!(v["budgets"][1]["unresolved_usage"], true);
        assert!(v["budgets"][1]["remaining_microusd"].is_null());
        // Aggregate platform visibility does not confer personal key detail.
        sqlx::query("UPDATE platform_role_grants SET role='auditor' WHERE user_id=$1")
            .bind(f.other)
            .execute(&f.store.pool)
            .await
            .unwrap();
        let mut auditor = member;
        auditor.platform_auditor = true;
        let personal = f.principal.workspace_id;
        let aggregate = format!("/api/v1/platform/workspaces/{personal}/policy");
        assert_eq!(
            call(&f, &admin, "PUT", &aggregate, with("1000")).await.0,
            StatusCode::OK
        );
        execution(
            &f,
            f.principal.key_id,
            personal,
            "company/smart",
            "settled",
            Some(321),
            None,
        )
        .await;
        // Positive controls exercise the real detail/stats/request handlers,
        // not a missing route's refusal.
        for suffix in [
            "requests".to_owned(),
            format!("keys/{}", f.principal.key_id),
            format!("keys/{}/stats", f.principal.key_id),
        ] {
            assert_eq!(
                call(
                    &f,
                    &admin,
                    "GET",
                    &format!("/api/v1/workspaces/{personal}/{suffix}"),
                    Value::Null
                )
                .await
                .0,
                StatusCode::OK
            );
        }
        for role in ["auditor", "admin"] {
            sqlx::query("UPDATE platform_role_grants SET role=$2 WHERE user_id=$1")
                .bind(f.other)
                .bind(role)
                .execute(&f.store.pool)
                .await
                .unwrap();
            auditor.platform_admin = role == "admin";
            let (status, v) = call(&f, &auditor, "GET", &aggregate, Value::Null).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(v["budgets"][0]["headroom_status"], "known");
            assert_eq!(v["budgets"][0]["settled_microusd"], "321");
            assert_eq!(v["budgets"][0]["remaining_microusd"], "679");
            for suffix in [
                "policy".to_owned(),
                "requests".to_owned(),
                format!("keys/{}", f.principal.key_id),
                format!("keys/{}/stats", f.principal.key_id),
                format!("keys/{}/policy", f.principal.key_id),
            ] {
                assert_eq!(
                    call(
                        &f,
                        &auditor,
                        "GET",
                        &format!("/api/v1/workspaces/{personal}/{suffix}"),
                        Value::Null
                    )
                    .await
                    .0,
                    StatusCode::NOT_FOUND
                );
            }
        }
    }

    #[dbtest::test]
    async fn budget_periods_round_trip_tighten_audit_and_scoped_usage(pool: PgPool) {
        let f = fixture(pool).await;
        let admin = user(f.owner, true);
        let member = user(f.other, false);
        let ws = f.team.workspace_id;
        // The former installation policy endpoint is gone (0026) and says so.
        for method in ["GET", "PUT"] {
            let (status, v) = call(
                &f,
                &admin,
                method,
                "/api/v1/platform/installation/policy",
                policy(),
            )
            .await;
            assert_eq!(status, StatusCode::GONE);
            assert_eq!(v["error"]["reason"], "installation_limits_removed");
        }
        let install = "/api/v1/platform/workspace-types/personal/policy";
        let with = |budget: &str, period: Option<&str>| {
            let mut p = policy();
            p["requests_per_minute"] = Value::Null;
            p["monthly_budget_microusd"] = json!(budget);
            if let Some(period) = period {
                p["budget_period"] = json!(period);
            }
            p
        };
        // Round trip; absent keeps the stored period; strict values.
        assert_eq!(
            call(&f, &admin, "PUT", install, with("5000", Some("week")))
                .await
                .0,
            StatusCode::OK
        );
        assert_eq!(
            call(&f, &admin, "GET", install, Value::Null).await.1["policy"]["budget_period"],
            "week"
        );
        assert_eq!(
            call(&f, &admin, "PUT", install, with("6000", None)).await.0,
            StatusCode::OK
        );
        let (_, v) = call(&f, &admin, "GET", install, Value::Null).await;
        assert_eq!(
            (
                &v["policy"]["budget_period"],
                &v["policy"]["monthly_budget_microusd"]
            ),
            (&json!("week"), &json!("6000"))
        );
        for bad in [json!("year"), json!("Week"), json!("")] {
            let mut b = with("1", None);
            b["budget_period"] = bad;
            assert_eq!(
                call(&f, &admin, "PUT", install, b).await.0,
                StatusCode::BAD_REQUEST
            );
        }
        // Wrongly typed or explicit null periods are rejected by deserialization.
        for bad in [Value::Null, json!(1)] {
            let mut b = with("1", None);
            b["budget_period"] = bad;
            assert!(
                call(&f, &admin, "PUT", install, b)
                    .await
                    .0
                    .is_client_error()
            );
        }
        let audit: Vec<Value> = sqlx::query_scalar("SELECT metadata FROM audit_events WHERE action='policy.type_updated' ORDER BY created_at,id")
            .fetch_all(&f.store.pool).await.unwrap();
        assert_eq!(
            audit[0],
            json!({"budget_period":"week","previous_budget_period":"month","count":1,"kind":"personal"})
        );
        // Team default 1000/month; local tighten-only considers amount and period.
        call(
            &f,
            &admin,
            "PUT",
            "/api/v1/platform/workspace-types/team/policy",
            with("1000", Some("month")),
        )
        .await;
        let local = format!("/api/v1/workspaces/{ws}/policy");
        let stacked = |list: Value| {
            let mut p = policy();
            p["requests_per_minute"] = Value::Null;
            p.as_object_mut().unwrap().remove("monthly_budget_microusd");
            p["budgets"] = list;
            p
        };
        // Tighten-only per period: only the same period is compared with the parent.
        for (body, status) in [
            (with("2000", Some("month")), StatusCode::BAD_REQUEST),
            (with("5000", Some("week")), StatusCode::OK),
            (with("400", Some("day")), StatusCode::FORBIDDEN),
            (with("400", Some("week")), StatusCode::OK),
            (with("400", Some("month")), StatusCode::FORBIDDEN),
            (
                stacked(
                    json!([{"period":"week","amount_microusd":"400"},{"period":"day","amount_microusd":"100"}]),
                ),
                StatusCode::OK,
            ),
            (
                stacked(json!([{"period":"day","amount_microusd":"100"}])),
                StatusCode::FORBIDDEN,
            ),
            (
                stacked(
                    json!([{"period":"week","amount_microusd":"400"},{"period":"day","amount_microusd":"100"},{"period":"month","amount_microusd":"1001"}]),
                ),
                StatusCode::BAD_REQUEST,
            ),
            (with("50", Some("day")), StatusCode::CONFLICT),
        ] {
            assert_eq!(call(&f, &admin, "PUT", &local, body).await.0, status);
        }
        execution(
            &f,
            f.team.key_id,
            ws,
            "company/smart",
            "settled",
            Some(70),
            None,
        )
        .await;
        let (_, v) = call(&f, &admin, "GET", &local, Value::Null).await;
        // Deprecated mirror = smallest budget; `budgets` lists every period.
        assert_eq!(v["policy"]["budget_period"], "day");
        assert_eq!(v["policy"]["monthly_budget_microusd"], "100");
        assert_eq!(
            v["policy"]["budgets"],
            json!([{"period":"day","amount_microusd":"100"},{"period":"week","amount_microusd":"400"}])
        );
        assert_eq!(
            v["effective"]["budgets"],
            json!([{"period":"day","amount_microusd":"100"},{"period":"week","amount_microusd":"400"},{"period":"month","amount_microusd":"1000"}])
        );
        let budgets = v["budgets"].as_array().unwrap();
        assert_eq!(budgets.len(), 3);
        assert_eq!(budgets[0]["layer"], "platform");
        assert_eq!(budgets[0]["budget_period"], "month");
        assert_eq!(budgets[1]["layer"], "local");
        assert_eq!(budgets[1]["period"], "day");
        assert_eq!(budgets[1]["used_microusd"], "70");
        assert_eq!(budgets[1]["exhausted"], false);
        assert_eq!(budgets[1]["unresolved_usage"], false);
        assert_eq!(budgets[1]["settled_microusd"], "70");
        assert_eq!(budgets[1]["pending_held_microusd"], "0");
        assert_eq!(budgets[1]["unknown_held_microusd"], "0");
        assert_eq!(budgets[1]["unknown_cost_requests"], "0");
        assert_eq!(budgets[1]["remaining_microusd"], "30");
        assert_eq!(budgets[1]["headroom_status"], "known");
        assert_eq!(budgets[2]["period"], "week");
        assert_eq!(budgets[2]["remaining_microusd"], "330");
        assert_eq!(budgets[0]["remaining_microusd"], "930");
        // Ordinary members see the windows but not workspace-wide consumption.
        let (_, v) = call(&f, &member, "GET", &local, Value::Null).await;
        assert_eq!(v["budgets"][1]["usage_visible"], false);
        assert!(v["budgets"][1]["used_microusd"].is_null());
        assert!(v["budgets"][1]["exhausted"].is_null());
        for w in v["budgets"].as_array().unwrap() {
            assert_eq!(w["headroom_status"], "restricted");
            for field in [
                "settled_microusd",
                "pending_held_microusd",
                "unknown_held_microusd",
                "unknown_cost_requests",
                "remaining_microusd",
            ] {
                assert!(w[field].is_null(), "hidden {field}");
            }
        }
        assert!(!v.to_string().contains("6000"));
        // Platform readers see the type default behind an override.
        let platform = format!("/api/v1/platform/workspaces/{ws}/policy");
        assert_eq!(
            call(&f, &admin, "PUT", &platform, with("300", Some("day")))
                .await
                .0,
            StatusCode::OK
        );
        let (_, v) = call(&f, &admin, "GET", &platform, Value::Null).await;
        assert_eq!(v["mode"], "replace");
        assert_eq!(
            v["provenance"]["type_default"]["monthly_budget_microusd"],
            "1000"
        );
        assert_eq!(v["budgets"][0]["budget_period"], "day");
        assert_eq!(v["budgets"][0]["used_microusd"], "70");
        assert_eq!(v["budgets"][0]["remaining_microusd"], "230");
        assert!(
            !v["budgets"]
                .as_array()
                .unwrap()
                .iter()
                .any(|w| w["period"] == "month")
        );
        // A period change rewrites no consumption.
        let held: i64 = sqlx::query_scalar("SELECT count(*) FROM governance_reservations")
            .fetch_one(&f.store.pool)
            .await
            .unwrap();
        assert_eq!(
            call(&f, &admin, "PUT", &platform, with("300", Some("week")))
                .await
                .0,
            StatusCode::OK
        );
        let (_, v) = call(&f, &admin, "GET", &platform, Value::Null).await;
        assert_eq!(v["budgets"][0]["used_microusd"], "70");
        assert_eq!(
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM governance_reservations")
                .fetch_one(&f.store.pool)
                .await
                .unwrap(),
            held
        );
    }
}
