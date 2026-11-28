//! #51: a route's PDF document opt-in, set at creation and through PATCH by
//! a Platform Admin, audited, independent of the image-input opt-in and
//! outside the enablement revision and history.
use super::*;

async fn connection(pool: &PgPool) -> Uuid {
    let p = Uuid::new_v4();
    sqlx::query("INSERT INTO provider_connections(id,name,provider,credential_ref) VALUES($1,'Documents','openai','env:UNUSED')").bind(p).execute(pool).await.unwrap();
    p
}

/// `(enabled, image_input, document_input, revision, history rows)`.
async fn state(pool: &PgPool, d: Uuid) -> (bool, bool, bool, i64, i64) {
    sqlx::query_as("SELECT enabled,image_input,document_input,revision,(SELECT count(*) FROM configuration_changes WHERE deployment_id=$1) FROM deployments WHERE id=$1")
        .bind(d)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn audits(pool: &PgPool, d: Uuid) -> Vec<Value> {
    sqlx::query_scalar("SELECT metadata FROM audit_events WHERE resource_id=$1 AND action='deployment.document_input_changed' ORDER BY created_at,id")
        .bind(d)
        .fetch_all(pool)
        .await
        .unwrap()
}

#[dbtest::test]
async fn a_route_s_document_input_is_set_at_creation_and_by_patch(pool: PgPool) {
    let f = fixture(&pool).await;
    let m = model(&pool, "documents").await;
    let p = connection(&pool).await;
    let create = |document_input: Option<bool>| {
        let mut body = json!({"model_id":m,"provider_connection_id":p,"upstream_model":"documents","enabled":true});
        if let Some(v) = document_input {
            body["document_input"] = v.into();
        }
        body
    };
    let post = async |body: Value| {
        let (status, body) =
            call(&f.s, &f.admin, "POST", "/api/v1/platform/deployments", body).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        Uuid::parse_str(body["id"].as_str().unwrap()).unwrap()
    };
    let off = post(create(None)).await;
    assert_eq!(
        state(&pool, off).await,
        (true, false, false, 1, 1),
        "off by default"
    );
    assert!(audits(&pool, off).await.is_empty());
    let on = post(create(Some(true))).await;
    assert_eq!(state(&pool, on).await, (true, false, true, 1, 1));
    assert_eq!(
        audits(&pool, on).await,
        [json!({"document_input":true})],
        "an opt-in at creation is audited"
    );

    let path = format!("/api/v1/platform/deployments/{off}");
    // The opt-in alone: no enablement revision or history, image input untouched.
    let (status, body) = call(
        &f.s,
        &f.admin,
        "PATCH",
        &path,
        json!({"document_input":true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(state(&pool, off).await, (true, false, true, 1, 1));
    // The other opt-in leaves this one as it is.
    let (status, body) = call(&f.s, &f.admin, "PATCH", &path, json!({"image_input":true})).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(state(&pool, off).await, (true, true, true, 1, 1));
    // With enablement: one enablement change, each opt-in as sent.
    let (status, body) = call(
        &f.s,
        &f.admin,
        "PATCH",
        &path,
        json!({"enabled":false,"image_input":false,"document_input":false}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(state(&pool, off).await, (false, false, false, 2, 2));
    // A repeated value changes and audits nothing.
    call(
        &f.s,
        &f.admin,
        "PATCH",
        &path,
        json!({"document_input":false}),
    )
    .await;
    assert_eq!(
        audits(&pool, off).await,
        [
            json!({"document_input":true}),
            json!({"document_input":false})
        ]
    );
    // Only the object form sets it: the positional form keeps two items. A
    // null, a non-boolean and an unknown field are refused, nothing changed.
    for body in [
        json!([null, null, true]),
        json!({"document_input":null}),
        json!({"document_input":"yes"}),
        json!({"document_input":true,"other":1}),
    ] {
        let (status, _) = call(&f.s, &f.admin, "PATCH", &path, body.clone()).await;
        assert!(status.is_client_error(), "{body}");
    }
    assert_eq!(state(&pool, off).await, (false, false, false, 2, 2));
    // Platform Admins only.
    for u in [&f.auditor, &f.owner] {
        let (status, _) = call(&f.s, u, "PATCH", &path, json!({"document_input":true})).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    assert!(!state(&pool, off).await.2);
    // An unknown route is not found.
    let (status, _) = call(
        &f.s,
        &f.admin,
        "PATCH",
        &format!("/api/v1/platform/deployments/{}", Uuid::new_v4()),
        json!({"document_input":true}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    // Listed and shown.
    let (_, list) = call(
        &f.s,
        &f.admin,
        "GET",
        "/api/v1/platform/deployments",
        Value::Null,
    )
    .await;
    let rows = list["data"].as_array().unwrap();
    let row = |id: Uuid| {
        rows.iter().find(|r| r["id"] == id.to_string()).unwrap()["document_input"].clone()
    };
    assert_eq!((row(off), row(on)), (json!(false), json!(true)));
    let (status, detail) = call(
        &f.s,
        &f.admin,
        "GET",
        &format!("/api/v1/platform/deployments/{on}"),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["document_input"], true);
}
