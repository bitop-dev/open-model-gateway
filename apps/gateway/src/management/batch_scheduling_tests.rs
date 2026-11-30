//! Admin › route › Batch scheduling: defaults, validation, authorization,
//! audit, and the route's batch queue status.
use super::*;

async fn route(pool: &PgPool, provider: &str, endpoint: Option<&str>) -> Uuid {
    let (model, connection, deployment) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    sqlx::query("INSERT INTO models(id,public_name,supported_protocols) VALUES($1,$2,ARRAY['chat_completions'])").bind(model).bind(format!("m-{model}")).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO provider_connections(id,name,provider,credential_ref,endpoint) VALUES($1,$2,$3,$4,$5)").bind(connection).bind(format!("{provider} {connection}")).bind(provider).bind(if endpoint.is_some() { "none" } else { "env:TEST" }).bind(endpoint).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO deployments(id,model_id,provider_connection_id,upstream_model) VALUES($1,$2,$3,'gemma')").bind(deployment).bind(model).bind(connection).execute(pool).await.unwrap();
    deployment
}

#[dbtest::test]
async fn route_batch_scheduling_settings(pool: PgPool) {
    let f = fixture(&pool).await;
    let vllm = route(&pool, "vllm", Some("http://10.0.0.5:8000/v1")).await;
    let cloud = route(&pool, "openai", None).await;
    let path = |d: Uuid| format!("/api/v1/platform/deployments/{d}/batch-scheduling");
    // Defaults: 2 lines at once, nothing else; an empty queue.
    let (status, body) = call(&f.s, &f.auditor, "GET", &path(vllm), Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["settings"]["max_concurrency"], 2);
    assert_eq!(body["settings"]["window"], Value::Null);
    assert_eq!(body["priority_supported"], true);
    assert_eq!(body["status"]["queued_lines"], 0);
    assert_eq!(body["status"]["running_lines"], 0);
    assert_eq!(body["status"]["metrics"], Value::Null);
    let (_, body) = call(&f.s, &f.auditor, "GET", &path(cloud), Value::Null).await;
    assert_eq!(body["priority_supported"], false);
    let settings = json!({
        "max_concurrency": 3,
        "yield_live_threshold": 2,
        "priority": 10,
        "window": {"timezone": "America/New_York", "days": ["mon","tue","wed","thu","fri"], "start": "19:00", "end": "07:00"}
    });
    // Auditors read; only Admins write.
    let (status, _) = call(&f.s, &f.auditor, "PUT", &path(vllm), settings.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, body) = call(&f.s, &f.admin, "PUT", &path(vllm), settings.clone()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, body) = call(&f.s, &f.admin, "GET", &path(vllm), Value::Null).await;
    assert_eq!(body["settings"]["max_concurrency"], 3);
    assert_eq!(body["settings"]["yield_live_threshold"], 2);
    assert_eq!(body["settings"]["priority"], 10);
    assert_eq!(body["settings"]["window"], settings["window"]);
    let audits: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE action='batch_scheduling.updated' AND resource_id=$1",
    )
    .bind(vllm)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audits, 1);
    // Refused: priority hints off vLLM-compatible routes, a negative
    // priority, unknown zones, out-of-range numbers, unknown fields, and a
    // metrics URL outside the approved local endpoints (none are approved
    // here, so every metrics URL fails closed).
    for (d, bad) in [
        (cloud, json!({"max_concurrency": 2, "priority": 5})),
        (vllm, json!({"max_concurrency": 2, "priority": -5})),
        (vllm, json!({"max_concurrency": 0})),
        (
            vllm,
            json!({"max_concurrency": 2, "yield_live_threshold": 0}),
        ),
        (
            vllm,
            json!({"max_concurrency": 2, "window": {"timezone": "Mars/Base", "days": ["mon"], "start": "19:00", "end": "07:00"}}),
        ),
        (
            vllm,
            json!({"max_concurrency": 2, "window": {"timezone": "UTC", "days": [], "start": "19:00", "end": "07:00"}}),
        ),
        (
            vllm,
            json!({"max_concurrency": 2, "metrics": {"url": "http://10.0.0.5:8000/metrics", "max_waiting": 0}}),
        ),
        (
            vllm,
            json!({"max_concurrency": 2, "metrics": {"url": "http://169.254.169.254/metrics", "max_waiting": 0}}),
        ),
    ] {
        let (status, body) = call(&f.s, &f.admin, "PUT", &path(d), bad.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad} → {body}");
    }
    let (status, _) = call(
        &f.s,
        &f.admin,
        "PUT",
        &path(vllm),
        json!({"max_concurrency": 2, "surprise": true}),
    )
    .await;
    assert!(status.is_client_error());
    // Settings unchanged by refused writes.
    let (_, body) = call(&f.s, &f.admin, "GET", &path(vllm), Value::Null).await;
    assert_eq!(body["settings"]["max_concurrency"], 3);
    // Unknown routes are not found.
    let (status, _) = call(&f.s, &f.admin, "GET", &path(Uuid::new_v4()), Value::Null).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // A plain user cannot read platform routes.
    let (status, _) = call(&f.s, &f.member, "GET", &path(vllm), Value::Null).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // Reset to defaults.
    let (status, _) = call(
        &f.s,
        &f.admin,
        "PUT",
        &path(vllm),
        json!({"max_concurrency": 2}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, body) = call(&f.s, &f.admin, "GET", &path(vllm), Value::Null).await;
    assert_eq!(body["settings"], body["defaults"]);
}

/// The metrics credential (#58) is an allowlisted `env:` reference (the
/// provider allowlist, as for provider connections), checked before the
/// approved-origin rule so its refusal is distinguishable; nothing about a
/// refused write is stored.
#[dbtest::test]
async fn metrics_credential_references_are_allowlisted(pool: PgPool) {
    let mut f = fixture(&pool).await;
    f.s = f.s.with_secret_allowlists(
        crate::providers::secrets::EnvSecrets::from_lookup(["METRICS_TOKEN".to_owned()], |_| None),
        Default::default(),
    );
    let vllm = route(&pool, "vllm", Some("http://10.0.0.5:8000/v1")).await;
    let path = format!("/api/v1/platform/deployments/{vllm}/batch-scheduling");
    let gate = |auth: Value| json!({"max_concurrency": 2, "metrics": {"url": "http://10.0.0.5:8000/metrics", "max_waiting": 0, "auth": auth}});
    for auth in [
        json!({"kind": "bearer", "token_ref": "env:NOT_ALLOWED"}),
        json!({"kind": "bearer", "token_ref": "METRICS_TOKEN"}),
        json!({"kind": "bearer", "token_ref": "env:metrics_token"}),
        json!({"kind": "bearer"}),
        json!({"kind": "bearer", "token_ref": "env:METRICS_TOKEN", "username": "scraper"}),
        json!({"kind": "basic", "password_ref": "env:METRICS_TOKEN"}),
        json!({"kind": "basic", "username": "a:b", "password_ref": "env:METRICS_TOKEN"}),
        json!({"kind": "basic", "username": "", "password_ref": "env:METRICS_TOKEN"}),
        json!({"kind": "basic", "username": "scraper\n", "password_ref": "env:METRICS_TOKEN"}),
        json!({"kind": "basic", "username": "scraper", "password_ref": "env:NOT_ALLOWED"}),
        json!({"kind": "none", "token_ref": "env:METRICS_TOKEN"}),
    ] {
        let (status, body) = call(&f.s, &f.admin, "PUT", &path, gate(auth.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{auth} → {body}");
        assert!(
            body.to_string().contains("metrics credential"),
            "{auth} → {body}"
        );
    }
    // An allowlisted reference passes the credential rule and meets the
    // approved-origin rule (nothing is approved here).
    let (status, body) = call(
        &f.s,
        &f.admin,
        "PUT",
        &path,
        gate(json!({"kind": "bearer", "token_ref": "env:METRICS_TOKEN"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(
        body.to_string().contains("approved local endpoint"),
        "{body}"
    );
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM deployment_batch_scheduling WHERE deployment_id=$1",
    )
    .bind(vllm)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, 0);
}

/// With an approved origin: a credential is stored as its reference, never
/// returned or audited; an absent one keeps it on the same URL, a URL change
/// without one is refused, `none` removes it and `null` is refused.
#[dbtest::test]
async fn metrics_credential_is_stored_as_a_reference_and_never_shown(pool: PgPool) {
    let mut f = fixture(&pool).await;
    f.s = f.s.with_secret_allowlists(
        crate::providers::secrets::EnvSecrets::from_lookup(
            ["METRICS_TOKEN".to_owned(), "METRICS_PASSWORD".to_owned()],
            |_| None,
        ),
        Default::default(),
    );
    let approvals = crate::providers::local::endpoints::ApprovedEndpoints::for_test_all(&[
        "http://gpu.invalid:8000/v1".to_owned(),
        "http://gpu.invalid:9000/v1".to_owned(),
    ]);
    let vllm = route(&pool, "vllm", Some("http://gpu.invalid:8000/v1")).await;
    let admin = ManagementPrincipal::Browser(f.admin.clone());
    let path = format!("/api/v1/platform/deployments/{vllm}/batch-scheduling");
    let put = |metrics: Value| {
        let settings: crate::jobs::schedule::RouteSettings =
            serde_json::from_value(json!({"max_concurrency": 2, "metrics": metrics})).unwrap();
        super::batch_scheduling::replace(&f.s, &admin, vllm, settings, &approvals)
    };
    let stored = || async {
        sqlx::query_as::<_, (Option<String>, Option<String>, Option<String>)>(
            "SELECT metrics_auth,metrics_username,metrics_secret_ref FROM deployment_batch_scheduling WHERE deployment_id=$1",
        )
        .bind(vllm)
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let url = "http://gpu.invalid:8000/metrics";
    let _ = put(json!({"url": url, "max_waiting": 0, "auth": {"kind": "bearer", "token_ref": "env:METRICS_TOKEN"}}))
        .await
        .unwrap();
    assert_eq!(
        stored().await,
        (
            Some("bearer".into()),
            None,
            Some("env:METRICS_TOKEN".into())
        )
    );
    let (status, body) = call(&f.s, &f.auditor, "GET", &path, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["settings"]["metrics"]["auth"],
        json!({"kind": "bearer"})
    );
    assert!(!body.to_string().contains("METRICS_TOKEN"), "{body}");
    // Kept while the URL is the same (a threshold changes).
    let _ = put(json!({"url": url, "max_waiting": 3})).await.unwrap();
    assert_eq!(stored().await.2.as_deref(), Some("env:METRICS_TOKEN"));
    // Not carried to another URL unnamed; nothing changes.
    let other = "http://gpu.invalid:9000/metrics";
    assert!(put(json!({"url": other, "max_waiting": 3})).await.is_err());
    assert_eq!(stored().await.2.as_deref(), Some("env:METRICS_TOKEN"));
    // Replaced by a basic credential on the other URL.
    let _ = put(json!({"url": other, "max_waiting": 3, "auth": {"kind": "basic", "username": "scraper", "password_ref": "env:METRICS_PASSWORD"}}))
        .await
        .unwrap();
    assert_eq!(
        stored().await,
        (
            Some("basic".into()),
            Some("scraper".into()),
            Some("env:METRICS_PASSWORD".into())
        )
    );
    let (_, body) = call(&f.s, &f.admin, "GET", &path, Value::Null).await;
    assert_eq!(
        body["settings"]["metrics"]["auth"],
        json!({"kind": "basic", "username": "scraper"})
    );
    assert!(!body.to_string().contains("METRICS_"), "{body}");
    // The settings as read can be written back: the credential is kept.
    let settings: crate::jobs::schedule::RouteSettings =
        serde_json::from_value(body["settings"].clone()).unwrap();
    let _ = super::batch_scheduling::replace(&f.s, &admin, vllm, settings, &approvals)
        .await
        .unwrap();
    assert_eq!(
        stored().await,
        (
            Some("basic".into()),
            Some("scraper".into()),
            Some("env:METRICS_PASSWORD".into())
        )
    );
    // Removed with `none`, or with `null`; a gate without one shows no `auth`.
    let _ = put(json!({"url": other, "max_waiting": 3, "auth": {"kind": "none"}}))
        .await
        .unwrap();
    assert_eq!(stored().await, (None, None, None));
    let _ = put(json!({"url": other, "max_waiting": 3, "auth": {"kind": "bearer", "token_ref": "env:METRICS_TOKEN"}}))
        .await
        .unwrap();
    let _ = put(json!({"url": other, "max_waiting": 3, "auth": null}))
        .await
        .unwrap();
    assert_eq!(stored().await, (None, None, None));
    let (_, body) = call(&f.s, &f.admin, "GET", &path, Value::Null).await;
    assert!(body["settings"]["metrics"].get("auth").is_none(), "{body}");
    // Removing the whole gate removes its credential.
    let _ = put(json!({"url": url, "max_waiting": 0, "auth": {"kind": "bearer", "token_ref": "env:METRICS_TOKEN"}}))
        .await
        .unwrap();
    let settings: crate::jobs::schedule::RouteSettings =
        serde_json::from_value(json!({"max_concurrency": 2})).unwrap();
    let _ = super::batch_scheduling::replace(&f.s, &admin, vllm, settings, &approvals)
        .await
        .unwrap();
    assert_eq!(stored().await, (None, None, None));
    // The audit records the kind, never a reference.
    let details: Vec<Value> = sqlx::query_scalar(
        "SELECT metadata FROM audit_events WHERE action='batch_scheduling.updated' AND resource_id=$1 ORDER BY created_at",
    )
    .bind(vllm)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(details.len(), 9);
    assert_eq!(details[0]["server_metrics_auth"], "bearer");
    assert_eq!(details[2]["server_metrics_auth"], "basic");
    assert!(details.iter().all(|d| !d.to_string().contains("METRICS_")));
}

/// Naming a metrics credential is a catalog write: an admin token with only
/// `governance:write` may keep or remove one, and change everything else,
/// but not name one or move a stored one to another URL. The audit records
/// what each write did to the credential.
#[dbtest::test]
async fn naming_a_metrics_credential_needs_catalog_write(pool: PgPool) {
    let mut f = fixture(&pool).await;
    f.s = f.s.with_secret_allowlists(
        crate::providers::secrets::EnvSecrets::from_lookup(["METRICS_TOKEN".to_owned()], |_| None),
        Default::default(),
    );
    let approvals = crate::providers::local::endpoints::ApprovedEndpoints::for_test_all(&[
        "http://gpu.invalid:8000/v1".to_owned(),
        "http://gpu.invalid:9000/v1".to_owned(),
    ]);
    let vllm = route(&pool, "vllm", Some("http://gpu.invalid:8000/v1")).await;
    // Real token rows: a token actor is revalidated in the transaction.
    let token = |scopes: &'static [&'static str]| {
        let (pool, owner) = (pool.clone(), f.admin.user_id);
        async move {
            let mut tx = crate::db::begin(&pool).await.unwrap();
            crate::governance::locks::exclusive(
                &mut tx,
                [crate::governance::locks::Scope::User(owner)],
            )
            .await
            .unwrap();
            let scopes: Vec<String> = scopes.iter().map(|s| (*s).to_owned()).collect();
            let created =
                crate::admin_tokens::create_admin_token(&mut tx, owner, "t", &scopes, 30, None)
                    .await
                    .unwrap();
            tx.commit().await.unwrap();
            ManagementPrincipal::AdminToken(crate::identity::AdminTokenContext {
                token_id: created.id,
                owner_user_id: owner,
                scopes,
                ip_allowlist: None,
                client_address: None,
            })
        }
    };
    let governance = token(&["governance:write"]).await;
    let catalog = token(&["governance:write", "catalog:write"]).await;
    let settings = |metrics: Value| -> crate::jobs::schedule::RouteSettings {
        serde_json::from_value(json!({"max_concurrency": 2, "metrics": metrics})).unwrap()
    };
    let (s, approvals) = (&f.s, &approvals);
    macro_rules! put {
        ($u:expr, $metrics:expr $(,)?) => {
            super::batch_scheduling::replace(s, $u, vllm, settings($metrics), approvals)
        };
    }
    let (url, other) = (
        "http://gpu.invalid:8000/metrics",
        "http://gpu.invalid:9000/metrics",
    );
    let bearer = json!({"kind": "bearer", "token_ref": "env:METRICS_TOKEN"});
    let refused = put!(
        &governance,
        json!({"url": url, "max_waiting": 0, "auth": bearer}),
    )
    .await
    .unwrap_err();
    assert_eq!(refused.0, StatusCode::FORBIDDEN);
    let _ = put!(
        &catalog,
        json!({"url": url, "max_waiting": 0, "auth": bearer}),
    )
    .await
    .unwrap();
    // Kept (absent or as read) while other settings change.
    let _ = put!(&governance, json!({"url": url, "max_waiting": 4}))
        .await
        .unwrap();
    let _ = put!(
        &governance,
        json!({"url": url, "max_waiting": 5, "auth": {"kind": "bearer"}}),
    )
    .await
    .unwrap();
    // Not moved to another URL by naming the same reference again.
    let refused = put!(
        &governance,
        json!({"url": other, "max_waiting": 5, "auth": bearer}),
    )
    .await
    .unwrap_err();
    assert_eq!(refused.0, StatusCode::FORBIDDEN);
    // Removed by either.
    let _ = put!(
        &governance,
        json!({"url": url, "max_waiting": 5, "auth": null}),
    )
    .await
    .unwrap();
    let outcomes: Vec<Value> = sqlx::query_scalar(
        "SELECT metadata->'server_metrics_credential' FROM audit_events WHERE action='batch_scheduling.updated' AND resource_id=$1 ORDER BY created_at",
    )
    .bind(vllm)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        outcomes,
        [json!("set"), json!("kept"), json!("kept"), json!("removed")]
    );
}
