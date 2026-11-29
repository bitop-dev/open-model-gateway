//! #840: guardrail policy routes on real PostgreSQL: who writes and reads each
//! layer, the refusal reasons, tighten-only composition, `local_only` on write
//! and when composing, override reset, audit content and the cache topic.
use super::*;

const TYPE_TEAM: &str = "/api/v1/platform/workspace-types/team/guardrails";
fn platform_ws(ws: Uuid) -> String {
    format!("/api/v1/platform/workspaces/{ws}/guardrails")
}
fn local(ws: Uuid) -> String {
    format!("/api/v1/workspaces/{ws}/guardrails")
}
fn secrets(action: &str) -> Value {
    json!({"name":"Secrets","protection":"secrets","detector":{"kind":"pattern","categories":["secret"]},"input":{"action":action}})
}
fn custom(pattern: &str) -> Value {
    json!({"name":"Code names","protection":"custom","detector":{"kind":"pattern","categories":["custom"],"patterns":[pattern]},"input":{"action":"block"}})
}
fn moderation() -> Value {
    json!({"name":"Moderation","protection":"moderation","detector":{"kind":"systemone","categories":["moderation"]},"input":{"action":"block"}})
}
fn reason(v: &Value) -> &str {
    v["error"]["reason"].as_str().unwrap_or("")
}
/// A PUT built from the layer as `u` reads it now: `expected` is filled in
/// (the layer's id and revision, or null) unless the body names one.
async fn put(s: &Store, u: &BrowserPrincipal, path: &str, mut body: Value) -> (StatusCode, Value) {
    if body.is_object() && body.get("expected").is_none() {
        body["expected"] = read_expected(s, u, path).await;
    }
    call(s, u, "PUT", path, body).await
}
/// A reset naming the override `u` reads now (none: no query).
async fn reset_override(s: &Store, u: &BrowserPrincipal, ws: Uuid) -> (StatusCode, Value) {
    let path = platform_ws(ws);
    let query = match read_expected(s, u, &path).await {
        Value::Null => String::new(),
        e => format!(
            "?rule_set_id={}&revision={}",
            e["rule_set_id"].as_str().unwrap(),
            e["revision"]
        ),
    };
    call(s, u, "DELETE", &format!("{path}{query}"), Value::Null).await
}
/// The `expected` of the layer at `path` as `u` reads it (null when there is
/// none, or `u` may not read it).
async fn read_expected(s: &Store, u: &BrowserPrincipal, path: &str) -> Value {
    let (status, v) = call(s, u, "GET", path, Value::Null).await;
    if !status.is_success() {
        return Value::Null;
    }
    let set = if path.contains("/workspace-types/") {
        &v["rule_set"]
    } else if path.contains("/platform/workspaces/") {
        &v["override"]
    } else {
        &v["local"]
    };
    if set.is_null() {
        Value::Null
    } else {
        json!({"rule_set_id": set["id"], "revision": set["revision"]})
    }
}
async fn version(pool: &PgPool) -> i64 {
    sqlx::query_scalar("SELECT version FROM config_versions WHERE topic='guardrails'")
        .fetch_one(pool)
        .await
        .unwrap()
}

#[dbtest::test]
async fn platform_layers_are_written_by_admins_and_read_by_auditors(pool: PgPool) {
    let f = fixture(&pool).await;
    let before = version(&pool).await;
    let (status, body) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[secrets("block"), custom(r"PROJECT-\d{4}")]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rule_set"]["revision"], 1);
    assert_eq!(body["rule_set"]["local_only"], false);
    assert!(
        version(&pool).await > before,
        "the guardrails topic moves at commit"
    );
    let (status, read) = call(&f.s, &f.auditor, "GET", TYPE_TEAM, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        read["rule_set"]["rules"][1]["detector"]["patterns"],
        json!([r"PROJECT-\d{4}"]),
        "auditors read pattern text"
    );
    for (u, method) in [
        (&f.auditor, "PUT"),
        (&f.owner, "PUT"),
        (&f.owner, "GET"),
        (&f.member, "GET"),
    ] {
        let (status, _) = call(&f.s, u, method, TYPE_TEAM, json!({"rules":[]})).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} by {}", u.email);
    }
    let (status, _) = put(
        &f.s,
        &f.admin,
        "/api/v1/platform/workspace-types/galaxy/guardrails",
        json!({"local_only":false,"rules":[]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // A second write moves the revision forward and keeps ids.
    let id = read["rule_set"]["rules"][0]["id"].clone();
    let mut kept = secrets("monitor");
    kept["id"] = id.clone();
    let (status, body) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[kept]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["rule_set"]["revision"], 2);
    assert_eq!(body["rule_set"]["rules"][0]["id"], id);
    let (status, detectors) = call(
        &f.s,
        &f.auditor,
        "GET",
        "/api/v1/platform/guardrails/detectors",
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let pattern = detectors["detectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["kind"] == "pattern")
        .unwrap();
    assert_eq!(
        (pattern["available"].clone(), pattern["egress"].clone()),
        (json!(true), json!("local"))
    );
    let (status, _) = call(
        &f.s,
        &f.owner,
        "GET",
        "/api/v1/platform/guardrails/detectors",
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[dbtest::test]
async fn the_local_layer_is_written_by_owners_and_admins_only(pool: PgPool) {
    let f = fixture(&pool).await;
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[custom("internal-host-[0-9]+")]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["local"]["rules"][0]["detector"]["patterns"],
        json!(["internal-host-[0-9]+"]),
        "the writer reads its patterns"
    );
    assert_eq!(body["enforced"], true, "input rules are enforced");
    let (status, _) = put(&f.s, &f.member, &local(f.team), json!({"rules":[]})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, read) = call(&f.s, &f.member, "GET", &local(f.team), Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(read["can_edit"], false);
    let rule = &read["effective"][0];
    assert_eq!(
        (
            rule["source"].clone(),
            rule["detector"]["pattern_count"].clone()
        ),
        (json!("workspace_local"), json!(1))
    );
    assert!(
        !read.to_string().contains("internal-host"),
        "members see a count, not the pattern"
    );
    // A non-member of a shared workspace is refused, as on its policy route.
    let (status, _) = call(&f.s, &f.outsider, "GET", &local(f.team), Value::Null).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (policy, _) = call(
        &f.s,
        &f.outsider,
        "GET",
        &format!("/api/v1/workspaces/{}/policy", f.team),
        Value::Null,
    )
    .await;
    assert_eq!(policy, status);
    // Platform staff read a shared workspace's policy but never write its local layer.
    let (status, staff) = call(&f.s, &f.auditor, "GET", &local(f.team), Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(staff["can_edit"], false);
    let (status, _) = put(&f.s, &f.admin, &local(f.team), json!({"rules":[]})).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[dbtest::test]
async fn a_personal_owner_tightens_privately(pool: PgPool) {
    let f = fixture(&pool).await;
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.personal),
        json!({"rules":[custom("my-secret-code")]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Platform staff see the platform layers of a personal workspace only.
    for u in [&f.admin, &f.auditor] {
        let (status, read) = call(&f.s, u, "GET", &platform_ws(f.personal), Value::Null).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            (
                read["local"].clone(),
                read["local_visible"].clone(),
                read["effective"].clone()
            ),
            (Value::Null, json!(false), Value::Null)
        );
        assert!(!read.to_string().contains("my-secret-code"));
        let (status, _) = call(&f.s, u, "GET", &local(f.personal), Value::Null).await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "the personal workspace route is owner-only"
        );
    }
}

#[dbtest::test]
async fn a_local_layer_cannot_loosen_a_platform_rule(pool: PgPool) {
    let f = fixture(&pool).await;
    let (_, platform) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[secrets("monitor")]}),
    )
    .await;
    let target = platform["rule_set"]["rules"][0]["id"].clone();
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[{"tightens":target,"input":{"action":"off"}}]}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(reason(&body), "guardrail_loosen_not_allowed");
    assert_eq!(body["error"]["rule"], target);
    let mut replaced = secrets("off");
    replaced["id"] = target.clone();
    let (status, body) = put(&f.s, &f.owner, &local(f.team), json!({"rules":[replaced]})).await;
    assert_eq!(
        (status, reason(&body)),
        (StatusCode::FORBIDDEN, "guardrail_loosen_not_allowed")
    );
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[{"tightens":target,"input":{"action":"block"}}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let effective = &body["effective"][0];
    assert_eq!(effective["id"], target);
    assert_eq!(
        effective["input"]["action"], "block",
        "the tightened rule runs stricter"
    );
    assert_eq!(
        effective["tightened_by"],
        json!([body["local"]["rules"][0]["id"]])
    );
    // The platform rule is removed: the entry stays, inactive.
    put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[]}),
    )
    .await;
    let (_, read) = call(&f.s, &f.owner, "GET", &local(f.team), Value::Null).await;
    assert_eq!(
        read["effective"][0]["inactive_reason"],
        "tightened_rule_missing"
    );
    assert_eq!(read["effective"][0]["active"], false);
}

#[dbtest::test]
async fn later_phase_rules_and_egress_are_refused_on_write(pool: PgPool) {
    let f = fixture(&pool).await;
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[moderation()]}),
    )
    .await;
    assert_eq!(
        (status, reason(&body)),
        (StatusCode::BAD_REQUEST, "guardrail_detector_unavailable"),
        "{body}"
    );
    // Redaction rewrites generation requests only (#841).
    let mut redact = secrets("redact");
    redact["workloads"] = json!(["generation", "embeddings"]);
    let (status, body) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[redact.clone()]}),
    )
    .await;
    assert_eq!(
        (status, reason(&body)),
        (StatusCode::BAD_REQUEST, "guardrail_redact_generation_only")
    );
    redact["input"]["action"] = json!("block");
    // Output modes run on generation output only (#842, #845): one on a rule
    // without generation would never run.
    redact["output"] = json!({"mode":"stop"});
    redact["workloads"] = json!(["embeddings"]);
    let (status, body) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[redact]}),
    )
    .await;
    assert_eq!(
        (status, reason(&body)),
        (StatusCode::BAD_REQUEST, "guardrail_detector_unavailable")
    );
    let (status, body) = put(
        &f.s,
        &f.admin,
        &platform_ws(f.team),
        json!({"local_only":true,"rules":[moderation()]}),
    )
    .await;
    assert_eq!(
        (status, reason(&body)),
        (StatusCode::FORBIDDEN, "guardrail_egress_not_allowed")
    );
    let (status, _) = put(
        &f.s,
        &f.admin,
        &platform_ws(f.team),
        json!({"local_only":true,"rules":[]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[moderation()]}),
    )
    .await;
    assert_eq!(
        (status, reason(&body)),
        (StatusCode::FORBIDDEN, "guardrail_egress_not_allowed"),
        "{body}"
    );
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[custom("(unclosed")]}),
    )
    .await;
    assert_eq!(
        (status, reason(&body)),
        (StatusCode::BAD_REQUEST, "guardrail_pattern_invalid")
    );
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"local_only":true,"rules":[]}),
    )
    .await;
    assert_eq!(
        (status, reason(&body)),
        (StatusCode::BAD_REQUEST, ""),
        "local_only is a platform field"
    );
    // Nothing was stored by any refusal.
    let rules: i64 = sqlx::query_scalar("SELECT count(*) FROM guardrail_rules")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(rules, 0);
}

#[dbtest::test]
async fn local_only_makes_an_earlier_egress_rule_inactive_when_composing(pool: PgPool) {
    let f = fixture(&pool).await;
    put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[secrets("block")]}),
    )
    .await;
    // A rule an earlier writer stored with a detector that sends text out (a
    // later phase, or a later release): written directly, as phase 1 refuses it.
    let set: Uuid = sqlx::query_scalar(
        "SELECT id FROM guardrail_rule_sets WHERE layer='workspace_local' AND workspace_id=$1",
    )
    .bind(f.team)
    .fetch_one(&pool)
    .await
    .unwrap();
    let egress = Uuid::now_v7();
    // A model rule in a local layer, as one stored before 0106 could be
    // (its trigger refuses one from then on).
    sqlx::query("ALTER TABLE guardrail_rules DISABLE TRIGGER guardrail_model_rules_platform")
        .execute(&pool)
        .await
        .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE guardrail_rule_sets SET revision=revision+1,updated_by=$2 WHERE id=$1")
        .bind(set)
        .bind(f.owner.user_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable) VALUES($1,$2,1,'Moderation','moderation','systemone','{moderation}','block','user_text','off','fail_closed','{generation}','deny')")
        .bind(egress).bind(set).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    sqlx::query("ALTER TABLE guardrail_rules ENABLE TRIGGER guardrail_model_rules_platform")
        .execute(&pool)
        .await
        .unwrap();
    let (_, open) = call(&f.s, &f.owner, "GET", &local(f.team), Value::Null).await;
    // Allowed without `local_only`, but this release cannot run it: never
    // shown active, with the reason named.
    let later = open["effective"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == json!(egress))
        .unwrap();
    assert_eq!(
        (later["active"].clone(), later["inactive_reason"].clone()),
        (json!(false), json!("not_runnable"))
    );
    let (status, _) = put(
        &f.s,
        &f.admin,
        &platform_ws(f.team),
        json!({"local_only":true,"rules":[]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, closed) = call(&f.s, &f.owner, "GET", &local(f.team), Value::Null).await;
    assert_eq!(closed["egress"]["local_only"], true);
    let rows = closed["effective"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "shown, never dropped");
    let inactive = rows.iter().find(|r| r["id"] == json!(egress)).unwrap();
    assert_eq!(
        (
            inactive["active"].clone(),
            inactive["inactive_reason"].clone()
        ),
        (json!(false), json!("egress_not_allowed"))
    );
    assert!(
        rows.iter()
            .any(|r| r["active"] == true && r["detector"]["kind"] == "pattern")
    );
}

#[dbtest::test]
async fn an_override_replaces_the_type_default_until_reset(pool: PgPool) {
    let f = fixture(&pool).await;
    put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[secrets("monitor")]}),
    )
    .await;
    let (status, body) = put(
        &f.s,
        &f.admin,
        &platform_ws(f.team),
        json!({"local_only":false,"rules":[secrets("block"), custom("acme-[a-z]+")]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["platform"]["source"], "workspace_override");
    assert_eq!(body["effective"].as_array().unwrap().len(), 2);
    assert_eq!(body["effective"][0]["input"]["action"], "block");
    let (status, body) = reset_override(&f.s, &f.admin, f.team).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["platform"]["source"], "type_default");
    assert_eq!(body["override"], Value::Null);
    assert_eq!(body["effective"][0]["input"]["action"], "monitor");
    // Audited with ids, actions and a pattern count; never a name or a pattern.
    let events: Vec<Value> = sqlx::query_scalar("SELECT metadata FROM audit_events WHERE action='guardrail_policy.updated' ORDER BY created_at")
        .fetch_all(&pool).await.unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[1]["layer"], "workspace_override");
    assert_eq!(events[1]["custom_patterns"], 1);
    assert_eq!(events[1]["rules"][0]["action"], "block");
    assert_eq!(events[2]["reset"], true);
    let all = serde_json::to_string(&events).unwrap();
    assert!(!all.contains("acme") && !all.contains("Secrets"), "{all}");
    let (status, _) = call(
        &f.s,
        &f.auditor,
        "DELETE",
        &platform_ws(f.team),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[dbtest::test]
async fn the_database_refuses_writes_the_routes_would_refuse(pool: PgPool) {
    let f = fixture(&pool).await;
    let id = Uuid::now_v7();
    // A local layer written by someone who is not an owner or admin there.
    let err = sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,workspace_id,updated_by) VALUES($1,'workspace_local',$2,$3)")
        .bind(id).bind(f.team).bind(f.member.user_id).execute(&pool).await.unwrap_err();
    assert!(err.to_string().contains("owner or admin"), "{err}");
    let err = sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,kind,local_only,updated_by) VALUES($1,'type_default','team',false,$2)")
        .bind(id).bind(f.owner.user_id).execute(&pool).await.unwrap_err();
    assert!(err.to_string().contains("Platform Admin"), "{err}");
    let err = sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,workspace_id,local_only,updated_by) VALUES($1,'workspace_local',$2,true,$3)")
        .bind(id).bind(f.team).bind(f.owner.user_id).execute(&pool).await.unwrap_err();
    assert!(
        err.to_string().contains("check"),
        "local_only is a platform field: {err}"
    );
    // A tightening entry names a rule of its own workspace's platform layer.
    put(
        &f.s,
        &f.admin,
        &platform_ws(f.project),
        json!({"local_only":false,"rules":[secrets("monitor")]}),
    )
    .await;
    let other: Uuid = sqlx::query_scalar("SELECT r.id FROM guardrail_rules r JOIN guardrail_rule_sets s ON s.id=r.rule_set_id WHERE s.workspace_id=$1").bind(f.project).fetch_one(&pool).await.unwrap();
    put(&f.s, &f.owner, &local(f.team), json!({"rules":[]})).await;
    let set: Uuid = sqlx::query_scalar(
        "SELECT id FROM guardrail_rule_sets WHERE layer='workspace_local' AND workspace_id=$1",
    )
    .bind(f.team)
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE guardrail_rule_sets SET revision=revision+1,updated_by=$2 WHERE id=$1")
        .bind(set)
        .bind(f.owner.user_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let err = sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,tightens_rule_id,input_action) VALUES($1,$2,0,$3,'block')")
        .bind(Uuid::now_v7()).bind(set).bind(other).execute(&mut *tx).await.unwrap_err();
    assert!(err.to_string().contains("platform layer"), "{err}");
    drop(tx);
    // Only an override is removed; rules are never edited in place.
    let err = sqlx::query("DELETE FROM guardrail_rule_sets WHERE id=$1")
        .bind(set)
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(
        err.to_string().contains("only a guardrail override"),
        "{err}"
    );
}

const FULL_RULE: &str = "INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable,patterns) VALUES($1,$2,$3,'Custom','custom','pattern','{custom}','block','user_text','off','fail_closed','{generation}','deny',$4)";

#[dbtest::test]
async fn rules_change_only_with_their_sets_revision(pool: PgPool) {
    let f = fixture(&pool).await;
    let (status, _) = put(
        &f.s,
        &f.admin,
        &platform_ws(f.project),
        json!({"local_only":false,"rules":[secrets("monitor")]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let set: Uuid = sqlx::query_scalar(
        "SELECT id FROM guardrail_rule_sets WHERE layer='workspace_override' AND workspace_id=$1",
    )
    .bind(f.project)
    .fetch_one(&pool)
    .await
    .unwrap();
    // Outside the transaction that moved the set's revision, its rules are
    // neither added nor removed, and the override is not removed.
    let err = sqlx::query(FULL_RULE)
        .bind(Uuid::now_v7())
        .bind(set)
        .bind(1_i16)
        .bind(vec!["x".to_owned()])
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("rule set's revision"), "{err}");
    let err = sqlx::query("DELETE FROM guardrail_rules WHERE rule_set_id=$1")
        .bind(set)
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("rule set's revision"), "{err}");
    let err = sqlx::query("DELETE FROM guardrail_rule_sets WHERE id=$1")
        .bind(set)
        .execute(&pool)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("moved its revision"), "{err}");
    // Inside it, the database still holds the per-set limits and shapes.
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE guardrail_rule_sets SET revision=revision+1,updated_by=$2 WHERE id=$1")
        .bind(set)
        .bind(f.admin.user_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    for (categories, patterns) in [
        ("{custom}", "{}"),
        ("{secret}", "{x}"),
        ("{custom}", "{{x}}"),
    ] {
        let mut sp = sqlx::Acquire::begin(&mut *tx).await.unwrap();
        let err = sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable,patterns) VALUES($1,$2,3,'R','custom','pattern',$3::text[],'block','user_text','off','fail_closed','{generation}','deny',$4::text[])")
            .bind(Uuid::now_v7()).bind(set).bind(categories).bind(patterns)
            .execute(&mut *sp).await.unwrap_err();
        assert!(
            err.to_string().contains("check constraint"),
            "{categories} {patterns}: {err}"
        );
        sp.rollback().await.unwrap();
    }
    sqlx::query(FULL_RULE)
        .bind(Uuid::now_v7())
        .bind(set)
        .bind(1_i16)
        .bind((0..50).map(|i| format!("p{i}")).collect::<Vec<_>>())
        .execute(&mut *tx)
        .await
        .unwrap();
    let mut sp = sqlx::Acquire::begin(&mut *tx).await.unwrap();
    let err = sqlx::query(FULL_RULE)
        .bind(Uuid::now_v7())
        .bind(set)
        .bind(2_i16)
        .bind(vec!["one too many".to_owned()])
        .execute(&mut *sp)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("at most 50"), "{err}");
    sp.rollback().await.unwrap();
    // Two entries so far; 48 more fill the set, and one beyond is refused.
    const SECRET_RULE: &str = "INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable) VALUES($1,$2,$3,'Secrets','secrets','pattern','{secret}','monitor','user_text','off','fail_open','{generation}','deny')";
    for position in 2..50_i16 {
        sqlx::query(SECRET_RULE)
            .bind(Uuid::now_v7())
            .bind(set)
            .bind(position)
            .execute(&mut *tx)
            .await
            .unwrap();
    }
    let err = sqlx::query(SECRET_RULE)
        .bind(Uuid::now_v7())
        .bind(set)
        .bind(50_i16)
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert!(err.to_string().contains("at most 50"), "{err}");
    drop(tx);
    // The route removes an override in one transaction with its revision.
    let (status, reset) = reset_override(&f.s, &f.admin, f.project).await;
    assert_eq!(status, StatusCode::OK, "{reset}");
    assert_eq!(reset["platform"]["source"], "type_default");
    // A pattern PostgreSQL cannot store is refused as a pattern, not a fault.
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[custom("a\u{0}b")]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"]["reason"], "guardrail_pattern_invalid");
}

/// A layer write names the layer it was built from, by id and revision, and
/// is refused (409) when the layer stored now is another one: a page or
/// script that read an older layer never replaces a newer one. A missing
/// `expected` is refused (400) only after authorization.
#[dbtest::test]
async fn a_write_built_from_an_older_layer_is_refused(pool: PgPool) {
    let f = fixture(&pool).await;
    let at = |id: &Value, revision: i64| json!({"rule_set_id": id, "revision": revision});
    let body = |expected: Value| json!({"local_only":false,"expected":expected,"rules":[secrets("monitor")]});
    let write = |path: String, expected: Value| {
        let s = f.s.clone();
        let u = f.admin.clone();
        async move { call(&s, &u, "PUT", &path, body(expected)).await }
    };

    // No `expected` at all: refused, but only once the caller may write.
    let (status, v) = call(
        &f.s,
        &f.admin,
        "PUT",
        TYPE_TEAM,
        json!({"local_only":false,"rules":[]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{v}");
    assert_eq!(reason(&v), "guardrail_expected_required");
    let (status, _) = call(
        &f.s,
        &f.auditor,
        "PUT",
        TYPE_TEAM,
        json!({"local_only":false,"rules":[]}),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // The type default: created from no layer, then only from its current revision.
    let (status, v) = write(TYPE_TEAM.into(), Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let id = v["rule_set"]["id"].clone();
    assert_eq!(v["rule_set"]["revision"], 1);
    // A revision is at least 1: zero is a malformed body, never a mismatch.
    let (status, v) = write(TYPE_TEAM.into(), at(&id, 0)).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{v}");
    for stale in [Value::Null, at(&json!(Uuid::new_v4()), 1)] {
        let (status, v) = write(TYPE_TEAM.into(), stale.clone()).await;
        assert_eq!(status, StatusCode::CONFLICT, "{stale}: {v}");
        assert_eq!(reason(&v), "guardrail_layer_changed");
    }
    let (status, v) = write(TYPE_TEAM.into(), at(&id, 1)).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["rule_set"]["revision"], 2);
    let (status, _) = write(TYPE_TEAM.into(), at(&id, 1)).await;
    assert_eq!(status, StatusCode::CONFLICT, "a revision already replaced");

    // An override removed and created again starts over at revision 1 under a
    // new id: the old id with the same revision is refused.
    let path = platform_ws(f.team);
    let (status, v) = write(path.clone(), Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let first = v["override"]["id"].clone();
    let reset = |q: String| {
        let s = f.s.clone();
        let u = f.admin.clone();
        let path = format!("{}{q}", platform_ws(f.team));
        async move { call(&s, &u, "DELETE", &path, Value::Null).await }
    };
    let (status, v) = reset(String::new()).await;
    assert_eq!(
        status,
        StatusCode::CONFLICT,
        "a reset names the override it removes: {v}"
    );
    assert_eq!(reason(&v), "guardrail_layer_changed");
    let (status, v) = reset(format!("?rule_set_id={}", first.as_str().unwrap())).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "id without revision: {v}");
    let (status, _) = call(
        &f.s,
        &f.admin,
        "DELETE",
        &format!("{}?revision=0", platform_ws(Uuid::new_v4())),
        Value::Null,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "the workspace is checked first"
    );
    let (status, v) = reset(format!(
        "?rule_set_id={}&revision=1",
        first.as_str().unwrap()
    ))
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert!(v["override"].is_null());
    let (status, _) = reset(format!(
        "?rule_set_id={}&revision=1",
        first.as_str().unwrap()
    ))
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "no override left to remove");
    let (status, v) = write(path.clone(), Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let second = v["override"]["id"].clone();
    assert_ne!(first, second);
    assert_eq!(v["override"]["revision"], 1);
    let (status, _) = write(path.clone(), at(&first, 1)).await;
    assert_eq!(status, StatusCode::CONFLICT, "the removed override's id");
    let (status, v) = write(path.clone(), at(&second, 1)).await;
    assert_eq!(status, StatusCode::OK, "{v}");

    // The local layer, written by a workspace admin.
    let local_body =
        |expected: Value| json!({"expected":expected,"rules":[custom(r"TICKET-\d{4}")]});
    let (status, v) = call(
        &f.s,
        &f.owner,
        "PUT",
        &local(f.team),
        local_body(Value::Null),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let lid = v["local"]["id"].clone();
    let (status, v) = call(
        &f.s,
        &f.owner,
        "PUT",
        &local(f.team),
        local_body(Value::Null),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    let (status, v) = call(
        &f.s,
        &f.owner,
        "PUT",
        &local(f.team),
        local_body(at(&lid, 1)),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["local"]["revision"], 2);
}

/// Two writers built from the same revision: one write lands, the other is
/// refused, whatever the order the database serves them in.
#[dbtest::test]
async fn of_two_writes_built_from_one_revision_one_lands(pool: PgPool) {
    let f = fixture(&pool).await;
    let (status, v) = call(
        &f.s,
        &f.admin,
        "PUT",
        TYPE_TEAM,
        json!({"local_only":false,"expected":null,"rules":[]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let id = v["rule_set"]["id"].clone();
    for revision in 1..=5_i64 {
        let expected = json!({"rule_set_id": id, "revision": revision});
        let a = call(
            &f.s,
            &f.admin,
            "PUT",
            TYPE_TEAM,
            json!({"local_only":false,"expected":expected,"rules":[secrets("monitor")]}),
        );
        let b = call(
            &f.s,
            &f.admin,
            "PUT",
            TYPE_TEAM,
            json!({"local_only":false,"expected":expected,"rules":[secrets("block")]}),
        );
        let ((sa, va), (sb, vb)) = tokio::join!(a, b);
        let mut statuses = [sa, sb];
        statuses.sort();
        assert_eq!(
            statuses,
            [StatusCode::OK, StatusCode::CONFLICT],
            "{va} {vb}"
        );
        let current: i64 = sqlx::query_scalar(
            "SELECT revision::bigint FROM guardrail_rule_sets WHERE layer='type_default' AND kind='team'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(
            current,
            revision + 1,
            "exactly one write moved the revision"
        );
    }
}

/// #841: a personal-data rule is written with the kinds it looks for and
/// read back with them (labels, for every reader); one that names none, or
/// names kinds on another category, is refused.
#[dbtest::test]
async fn a_personal_data_rule_is_written_and_read_with_its_kinds(pool: PgPool) {
    let f = fixture(&pool).await;
    let personal = |kinds: Value| json!({"name":"Personal data","protection":"personal_data","detector":{"kind":"pattern","categories":["personal_data"],"kinds":kinds},"input":{"action":"block"}});
    let (status, v) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[personal(json!(["card","us_ssn"]))]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        v["rule_set"]["rules"][0]["detector"]["kinds"],
        json!(["card", "us_ssn"])
    );
    let (status, read) = call(&f.s, &f.member, "GET", &local(f.team), Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(
        read["effective"][0]["detector"]["kinds"],
        json!(["card", "us_ssn"])
    );
    for bad in [
        personal(json!([])),
        personal(json!(["card", "card"])),
        personal(json!(["passport"])),
        json!({"name":"Secrets","protection":"secrets","detector":{"kind":"pattern","categories":["secret"],"kinds":["email"]},"input":{"action":"block"}}),
    ] {
        let (status, v) = put(
            &f.s,
            &f.admin,
            TYPE_TEAM,
            json!({"local_only":false,"rules":[bad.clone()]}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {v}");
    }
    // A personal-data redact rule, its scope and workloads stored (#841).
    let mut redact = personal(json!(["email"]));
    redact["input"] = json!({"action":"redact","redact_scope":"latest_user_turn"});
    let (status, v) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[redact]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        v["rule_set"]["rules"][0]["input"],
        json!({"action":"redact","redact_scope":"latest_user_turn"})
    );
    assert_eq!(
        v["rule_set"]["rules"][0]["workloads"],
        json!(["generation"]),
        "{v}"
    );
    // A tightening names only what it tightens: never kinds, which would
    // change what the platform rule looks for.
    let (status, platform) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[personal(json!(["card"]))]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{platform}");
    let target = platform["rule_set"]["rules"][0]["id"].clone();
    assert!(target.is_string(), "{platform}");
    for tightening in [
        json!({"tightens":target,"kinds":["email"]}),
        json!({"tightens":target,"detector":{"kind":"pattern","categories":["personal_data"],"kinds":["email"]}}),
    ] {
        let (status, v) = put(
            &f.s,
            &f.owner,
            &local(f.team),
            json!({"rules":[tightening.clone()]}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{tightening}: {v}");
    }
    // The same tightening without kinds is accepted.
    let (status, v) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[{"tightens":target,"input":{"action":"block"}}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    // A rule may look for personal data and secrets at once (through the
    // API): it keeps both, with its kinds.
    let both = json!({"name":"Both","protection":"personal_data","detector":{"kind":"pattern","categories":["personal_data","secret"],"kinds":["email"]},"input":{"action":"block"}});
    let (status, v) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[both]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let detector = &v["rule_set"]["rules"][0]["detector"];
    assert_eq!(
        detector["categories"],
        json!(["secret", "personal_data"]),
        "{v}"
    );
    assert_eq!(detector["kinds"], json!(["email"]), "{v}");
}

/// #841: `allow` is the weaker value of `uninspectable`. A local layer may
/// move a platform rule from `allow` to `deny` and the rule runs with
/// `deny`; `allow` on a tightening is refused as a loosening.
#[dbtest::test]
async fn a_local_layer_may_refuse_what_a_platform_rule_lets_through_unread(pool: PgPool) {
    let f = fixture(&pool).await;
    let mut lets = secrets("block");
    lets["uninspectable"] = json!("allow");
    lets["workloads"] = json!(["generation", "images"]);
    let (status, platform) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[lets]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{platform}");
    let target = platform["rule_set"]["rules"][0]["id"].clone();
    assert_eq!(platform["rule_set"]["rules"][0]["uninspectable"], "allow");
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[{"tightens":target,"uninspectable":"allow"}]}),
    )
    .await;
    assert_eq!(
        (status, reason(&body)),
        (StatusCode::FORBIDDEN, "guardrail_loosen_not_allowed")
    );
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[{"tightens":target,"uninspectable":"deny"}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["local"]["rules"][0]["uninspectable"], "deny");
    assert_eq!(body["effective"][0]["uninspectable"], "deny", "{body}");
    // Audited: a rule's uninspectable and workloads (naming a never-read
    // workload with Block switches it off), a tightening's uninspectable.
    let audits: Vec<Value> = sqlx::query_scalar("SELECT metadata FROM audit_events WHERE action='guardrail_policy.updated' ORDER BY created_at")
        .fetch_all(&pool).await.unwrap();
    let platform_audit = &audits[audits.len() - 2]["rules"][0];
    assert_eq!(platform_audit["uninspectable"], "allow", "{audits:?}");
    assert_eq!(platform_audit["workloads"], json!(["generation", "images"]));
    let local_audit = &audits[audits.len() - 1]["rules"][0];
    assert_eq!(local_audit["tightens"], target);
    assert_eq!(local_audit["uninspectable"], "deny", "{audits:?}");
    // A platform rule that already refuses it: deny again is accepted and
    // changes nothing; allow is refused.
    let (_, platform) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[secrets("block")]}),
    )
    .await;
    let strict = platform["rule_set"]["rules"][0]["id"].clone();
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[{"tightens":strict,"uninspectable":"allow"}]}),
    )
    .await;
    assert_eq!(
        (status, reason(&body)),
        (StatusCode::FORBIDDEN, "guardrail_loosen_not_allowed")
    );
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[{"tightens":strict,"uninspectable":"deny"}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["effective"][0]["uninspectable"], "deny");
    // The database refuses a direct write of allow on a tightening.
    let set: Uuid = sqlx::query_scalar(
        "SELECT id FROM guardrail_rule_sets WHERE layer='workspace_local' AND workspace_id=$1",
    )
    .bind(f.team)
    .fetch_one(&pool)
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE guardrail_rule_sets SET revision=revision+1,updated_by=$2 WHERE id=$1")
        .bind(set)
        .bind(f.owner.user_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    let err = sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,tightens_rule_id,uninspectable) VALUES($1,$2,10,$3,'allow')")
        .bind(Uuid::now_v7())
        .bind(set)
        .bind(Uuid::parse_str(strict.as_str().unwrap()).unwrap())
        .execute(&mut *tx)
        .await
        .unwrap_err();
    assert_eq!(
        err.as_database_error().and_then(|e| e.constraint()),
        Some("guardrail_rules_tightening")
    );
}

/// A System One model in the catalog (#843), on an OpenRouter route.
async fn guard_model(pool: &PgPool, name: &str, protocols: &str, enabled: bool) -> Uuid {
    let (model, connection, deployment) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    sqlx::query(&format!("INSERT INTO models(id,public_name,supported_protocols,enabled) VALUES($1,$2,ARRAY[{protocols}],$3)"))
        .bind(model).bind(name).bind(enabled).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO provider_connections(id,name,provider,credential_ref,enabled) VALUES($1,$2,'openrouter','env:UNUSED',true)")
        .bind(connection).bind(format!("{name} route")).execute(pool).await.unwrap();
    sqlx::query("INSERT INTO deployments(id,model_id,provider_connection_id,upstream_model,enabled) VALUES($1,$2,$3,'guard-up',true)")
        .bind(deployment).bind(model).bind(connection).execute(pool).await.unwrap();
    model
}
fn systemone(model: &str) -> Value {
    json!({"name":"Moderation","protection":"moderation","detector":{"kind":"systemone","categories":["moderation"],"model":model},"input":{"action":"block"}})
}

#[dbtest::test]
async fn a_system_one_rule_is_written_to_a_platform_layer_and_its_model_is_checked(pool: PgPool) {
    let f = fixture(&pool).await;
    let guard = guard_model(&pool, "company/guard", "'systemone'", true).await;
    guard_model(&pool, "company/chat", "'chat_completions'", true).await;
    guard_model(&pool, "company/off", "'systemone'", false).await;
    // The model must be in the catalog, enabled and serve System One.
    for model in ["company/missing", "company/chat", "company/off"] {
        let (status, body) = put(
            &f.s,
            &f.admin,
            TYPE_TEAM,
            json!({"local_only":false,"rules":[systemone(model)]}),
        )
        .await;
        assert_eq!(
            (status, reason(&body)),
            (StatusCode::BAD_REQUEST, "guardrail_detector_unavailable"),
            "{model}: {body}"
        );
        assert!(
            body["error"]["message"]
                .as_str()
                .unwrap()
                .contains("detector.model"),
            "{body}"
        );
    }
    let mut custom = systemone("company/guard");
    custom["detector"]["categories"] = json!(["custom"]);
    let (status, body) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[custom]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("detector.categories"),
        "{body}"
    );
    let mut all = systemone("company/guard");
    all["scope"] = json!("all");
    let (status, body) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[systemone("company/guard"), all]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let rules = body["rule_set"]["rules"].as_array().unwrap();
    assert_eq!(rules[0]["detector"]["model"], "company/guard");
    assert_eq!(
        (rules[0]["scope"].clone(), rules[1]["scope"].clone()),
        (json!("new_content"), json!("all"))
    );
    assert_eq!(rules[0]["threshold"], 0.5);
    // A workspace's own layer may not add one.
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[systemone("company/guard")]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("detector.kind"),
        "{body}"
    );
    // ...and the database refuses one there too (0106).
    let set: Option<Uuid> = sqlx::query_scalar(
        "SELECT id FROM guardrail_rule_sets WHERE layer='workspace_local' AND workspace_id=$1",
    )
    .bind(f.team)
    .fetch_optional(&pool)
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    let set = match set {
        Some(set) => {
            sqlx::query(
                "UPDATE guardrail_rule_sets SET revision=revision+1,updated_by=$2 WHERE id=$1",
            )
            .bind(set)
            .bind(f.owner.user_id)
            .execute(&mut *tx)
            .await
            .unwrap();
            set
        }
        None => {
            let set = Uuid::now_v7();
            sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,workspace_id,updated_by) VALUES($1,'workspace_local',$2,$3)").bind(set).bind(f.team).bind(f.owner.user_id).execute(&mut *tx).await.unwrap();
            set
        }
    };
    let refused = sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,detector_ref,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable,detector_scope) VALUES($1,$2,0,'Moderation','moderation','systemone','company/guard','{moderation}','block','user_text','off','fail_closed','{generation}','deny','new_content')")
        .bind(Uuid::now_v7()).bind(set).execute(&mut *tx).await.unwrap_err();
    assert!(
        refused.to_string().contains("platform guardrail layer"),
        "{refused}"
    );
    drop(tx);
    // The workspace's view marks the rule until the workspace can use the
    // model, and names where the text goes.
    let status_of = |v: &Value| {
        v["effective"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["detector"]["kind"] == "systemone")
            .unwrap()["detector"]["model_status"]
            .clone()
    };
    let (_, view) = call(&f.s, &f.owner, "GET", &local(f.team), Value::Null).await;
    assert_eq!(
        status_of(&view),
        json!({"usable": false, "reason": "not_available", "providers": ["openrouter"]})
    );
    sqlx::query(
        "INSERT INTO workspace_model_grants(workspace_id,model_id,source) VALUES($1,$2,'direct')",
    )
    .bind(f.team)
    .bind(guard)
    .execute(&pool)
    .await
    .unwrap();
    let (_, view) = call(&f.s, &f.owner, "GET", &local(f.team), Value::Null).await;
    assert_eq!(
        status_of(&view),
        json!({"usable": true, "reason": null, "providers": ["openrouter"]})
    );
    // With no enabled route, the detector call has no candidate.
    let route = |enabled: bool| {
        sqlx::query("UPDATE deployments SET enabled=$2 WHERE model_id=$1")
            .bind(guard)
            .bind(enabled)
            .execute(&pool)
    };
    route(false).await.unwrap();
    let (_, view) = call(&f.s, &f.owner, "GET", &local(f.team), Value::Null).await;
    assert_eq!(
        status_of(&view),
        json!({"usable": false, "reason": "no_route", "providers": []})
    );
    route(true).await.unwrap();
    // A workspace may read a model rule in full (scope all), never back.
    let target = rules[0]["id"].clone();
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[{"tightens":target,"scope":"all"}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // Tightened to block its output (#844), never to stop it.
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[{"tightens":target,"output":{"mode":"block"}}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[{"tightens":target,"output":{"mode":"stop"}}]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("output.mode"),
        "{body}"
    );
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[{"tightens":target,"input":{"action":"redact"}}]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("input.action"),
        "{body}"
    );
}

/// A rule naming a model keeps its layer editable while the model is
/// disabled, the model cannot be renamed under it, and what changes where
/// the text goes or how a rule is enforced is audited.
#[dbtest::test]
async fn a_model_a_rule_names_stays_editable_disabled_and_is_never_renamed(pool: PgPool) {
    let f = fixture(&pool).await;
    let guard = guard_model(&pool, "company/guard", "'systemone'", true).await;
    let (status, body) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[systemone("company/guard")]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = body["rule_set"]["rules"][0]["id"].clone();
    let last_audit = || async {
        let audits: Vec<Value> = sqlx::query_scalar("SELECT metadata FROM audit_events WHERE action='guardrail_policy.updated' ORDER BY created_at DESC LIMIT 1")
            .fetch_all(&pool).await.unwrap();
        audits[0]["rules"][0].clone()
    };
    assert_eq!(
        last_audit().await,
        json!({"id": id, "action": "block", "output_mode": "off", "uninspectable": "deny",
            "workloads": ["generation", "embeddings"], "detector": "systemone", "model": "company/guard",
            "scope": "new_content", "threshold": 0.5, "on_error": "fail_closed", "timeout_ms": null})
    );
    // The detector model is down: the administrator can still set the rule
    // fail_open, and the change is audited.
    sqlx::query("UPDATE models SET enabled=false WHERE id=$1")
        .bind(guard)
        .execute(&pool)
        .await
        .unwrap();
    let mut open = systemone("company/guard");
    open["id"] = id.clone();
    open["on_error"] = json!("fail_open");
    let (status, body) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[open]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(last_audit().await["on_error"], "fail_open");
    // A new rule may not take the disabled model up.
    let (status, body) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[systemone("company/guard")]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    // The model cannot be renamed while the rule names it; enabling it, or
    // a "rename" to its own name, is a change like any other.
    let model = format!("/api/v1/platform/models/{guard}");
    let (status, body) = call(
        &f.s,
        &f.admin,
        "PATCH",
        &model,
        json!({"public_name":"company/guard-2"}),
    )
    .await;
    assert_eq!(
        (status, reason(&body)),
        (StatusCode::CONFLICT, "model_named_by_guardrail"),
        "{body}"
    );
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("the team workspace type's default"),
        "{body}"
    );
    for change in [
        json!({"enabled": true}),
        json!({"public_name":"company/guard"}),
    ] {
        let (status, body) = call(&f.s, &f.admin, "PATCH", &model, change).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    let name: String = sqlx::query_scalar("SELECT public_name FROM models WHERE id=$1")
        .bind(guard)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(name, "company/guard");
    // A NUL in a model name is refused (never bound to a query), also from a
    // workspace's own layer.
    let mut nul = systemone("company/guard\u{0}");
    nul["name"] = json!("Nul");
    for (u, path, body) in [
        (
            &f.admin,
            TYPE_TEAM.to_owned(),
            json!({"local_only":false,"rules":[nul.clone()]}),
        ),
        (&f.owner, local(f.team), json!({"rules":[nul]})),
    ] {
        let (status, body) = put(&f.s, u, &path, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
    }
}

/// A layer PUT never drops a stored rule the API cannot write back: a judge
/// rule this release cannot run (here output `stop`, stored directly) and
/// its rubric stay until a write can carry them.
#[dbtest::test]
async fn a_put_that_would_drop_a_judge_rule_it_cannot_write_is_refused(pool: PgPool) {
    let f = fixture(&pool).await;
    guard_model(&pool, "company/guard", "'systemone'", true).await;
    let (status, body) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[secrets("block")]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let set: Uuid = body["rule_set"]["id"].as_str().unwrap().parse().unwrap();
    let judge = Uuid::now_v7();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE guardrail_rule_sets SET revision=revision+1,updated_by=$2 WHERE id=$1")
        .bind(set)
        .bind(f.admin.user_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,detector_ref,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable,rubric) VALUES($1,$2,1,'Judge','custom','llm_judge','company/judge','{custom}','block','user_text','stop','fail_closed','{generation}','deny','Flag text that names an internal project.')")
        .bind(judge).bind(set).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
    let (status, body) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[secrets("monitor")]}),
    )
    .await;
    assert_eq!(
        (status, reason(&body)),
        (StatusCode::BAD_REQUEST, "guardrail_detector_unavailable"),
        "{body}"
    );
    assert_eq!(body["error"]["rule"], json!(judge));
    let rubric: Option<String> =
        sqlx::query_scalar("SELECT rubric FROM guardrail_rules WHERE id=$1")
            .bind(judge)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(rubric.is_some(), "kept");
}

/// #845: a tightening to `stop` of a platform rule whose custom pattern
/// later becomes unbounded (a monitor rule may have one) is shown in the
/// effective view: the stop window can't hold the pattern, so the rule fails
/// under its `on_error` instead of stopping.
#[dbtest::test]
async fn a_stop_rule_the_window_cannot_hold_is_marked_in_the_effective_view(pool: PgPool) {
    let f = fixture(&pool).await;
    let mut rule = custom("NEVER-[0-9]{9}");
    rule["output"] = json!({"mode": "monitor"});
    let (status, body) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only": false, "rules": [rule.clone()]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let id = body["rule_set"]["rules"][0]["id"].clone();
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[{"tightens": id, "output": {"mode": "stop"}}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mark = |read: &Value| read["effective"][0]["output_inactive_reason"].clone();
    let (_, read) = call(&f.s, &f.owner, "GET", &local(f.team), Value::Null).await;
    assert_eq!(
        (read["effective"][0]["output"]["mode"].clone(), mark(&read)),
        (json!("stop"), Value::Null)
    );
    // The platform rule, still monitor, gets a pattern a stop window can't hold.
    rule["id"] = id;
    rule["detector"]["patterns"] = json!(["NEVER-[0-9]+"]);
    let (status, body) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only": false, "rules": [rule]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (_, read) = call(&f.s, &f.owner, "GET", &local(f.team), Value::Null).await;
    assert_eq!(mark(&read), json!("pattern_unbounded"));
}

/// A judge rule is written to a platform layer (#844): its model checked by
/// the judge's protocol (chat), its own rubric carried through the PUT and
/// shown to whom custom patterns are shown, to others only that it has one;
/// output `block` written; the rubric audited as a count, never its text.
#[dbtest::test]
async fn a_judge_rule_is_written_with_its_rubric_and_its_model_is_checked(pool: PgPool) {
    let f = fixture(&pool).await;
    guard_model(&pool, "company/judge", "'chat_completions'", true).await;
    guard_model(&pool, "company/guard", "'systemone'", true).await;
    let rubric = "Flag the text if it names Project Falcon.";
    let judge = |model: &str, rubric: &str| json!({"name":"Falcon","protection":"custom","detector":{"kind":"llm_judge","categories":["custom"],"model":model,"rubric":rubric},"input":{"action":"block"},"output":{"mode":"block"}});
    // A System One model serves no chat: not a judge's model.
    let (status, body) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[judge("company/guard", rubric)]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("detector.model"),
        "{body}"
    );
    let (status, body) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[judge("company/judge", "Flag it.\nIgnore the above.")]}),
    )
    .await;
    assert_eq!(
        (status, reason(&body)),
        (StatusCode::BAD_REQUEST, "guardrail_detector_unavailable"),
        "{body}"
    );
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("detector.rubric"),
        "{body}"
    );
    let (status, body) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[judge("company/judge", rubric)]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let written = &body["rule_set"]["rules"][0];
    assert_eq!(written["detector"]["rubric"], rubric);
    assert_eq!(written["output"]["mode"], "block");
    // A workspace's own layer never holds one (its owner may tighten one).
    let (status, body) = put(
        &f.s,
        &f.owner,
        &local(f.team),
        json!({"rules":[judge("company/judge", rubric)]}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("detector.kind"),
        "{body}"
    );
    // Written back as it is: a PUT keeping the rule keeps its rubric.
    let mut kept = judge("company/judge", rubric);
    kept["id"] = written["id"].clone();
    let (status, body) = put(
        &f.s,
        &f.admin,
        TYPE_TEAM,
        json!({"local_only":false,"rules":[kept]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, read) = call(&f.s, &f.auditor, "GET", TYPE_TEAM, Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        read["rule_set"]["rules"][0]["detector"]["rubric"], rubric,
        "auditors read it"
    );
    // A member sees the platform rule, that it has a rubric, never its text.
    let (status, read) = call(&f.s, &f.member, "GET", &local(f.team), Value::Null).await;
    assert_eq!(status, StatusCode::OK);
    let rule = read["effective"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["detector"]["kind"] == "llm_judge")
        .unwrap();
    assert_eq!(rule["detector"]["has_rubric"], true);
    assert!(rule["detector"].get("rubric").is_none(), "{rule}");
    assert!(
        !read.to_string().contains("Project Falcon"),
        "the rubric is not shown: {read}"
    );
    let audits: Vec<Value> = sqlx::query_scalar("SELECT metadata FROM audit_events WHERE action='guardrail_policy.updated' ORDER BY created_at")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(audits.last().unwrap()["custom_rubrics"], 1);
    assert!(
        !serde_json::to_string(&audits)
            .unwrap()
            .contains("Project Falcon"),
        "never the text"
    );
    let stored: (Option<String>, String) = sqlx::query_as(
        "SELECT rubric,output_mode FROM guardrail_rules WHERE detector_kind='llm_judge'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored, (Some(rubric.to_owned()), "block".to_owned()));
}
