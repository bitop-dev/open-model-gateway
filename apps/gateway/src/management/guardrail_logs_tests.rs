//! Guardrail decisions in Logs (#840): a refused request (no attempt) is
//! listed as `blocked` under the same visibility as every request, with its
//! decisions in the detail; the guardrail filter; and attempt lists refuse it.
use super::*;

async fn key(pool: &PgPool, ws: Uuid, user: Uuid) -> Uuid {
    let id = Uuid::now_v7();
    sqlx::query("INSERT INTO api_keys(id,workspace_id,issued_to_user_id,name,secret_hash,governance_key_id) VALUES($1,$2,$3,'guardrail logs',$4,$1)")
        .bind(id)
        .bind(ws)
        .bind(user)
        .bind(vec![7u8; 32])
        .execute(pool)
        .await
        .unwrap();
    id
}
async fn refused(pool: &PgPool, ws: Uuid, key: Uuid) -> Uuid {
    let root = Uuid::now_v7();
    sqlx::query("INSERT INTO guardrail_events(id,root_request_id,workspace_id,api_key_id,operation,model,streamed,stage,rule_set_id,rule_id,revision,layer,detector_kind,category,action,count,refused,refuses) VALUES(gen_random_uuid(),$1,$2,$3,'messages','company/smart',true,'input',gen_random_uuid(),gen_random_uuid(),4,'workspace_local','pattern','custom','blocked',2,true,true)")
        .bind(root)
        .bind(ws)
        .bind(key)
        .execute(pool)
        .await
        .unwrap();
    root
}
fn roots(v: &Value) -> Vec<String> {
    v["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["root_request_id"].as_str().unwrap().to_owned())
        .collect()
}

#[dbtest::test]
async fn refused_requests_are_listed_as_blocked_with_logs_visibility(pool: PgPool) {
    let f = fixture(&pool).await;
    let own = refused(&pool, f.team, key(&pool, f.team, f.member.user_id).await).await;
    let other = refused(&pool, f.team, key(&pool, f.team, f.owner.user_id).await).await;
    let private = refused(
        &pool,
        f.personal,
        key(&pool, f.personal, f.owner.user_id).await,
    )
    .await;
    let list = format!("/api/v1/workspaces/{}/requests", f.team);
    // A member sees their own refused request; the owner sees both.
    let (status, mine) = call(&f.s, &f.member, "GET", &list, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{mine}");
    assert_eq!(roots(&mine), [own.to_string()]);
    let row = &mine["data"][0];
    assert_eq!(
        (
            row["status"].clone(),
            row["attempts"].clone(),
            row["streamed"].clone(),
            row["cost_microusd"].clone()
        ),
        (json!("blocked"), json!(0), json!(true), json!("0"))
    );
    assert_eq!(
        row["guardrail"],
        json!({"refused":true,"actions":["blocked"],"categories":["custom"]})
    );
    let (_, all) = call(
        &f.s,
        &f.owner,
        "GET",
        &format!("{list}?status=blocked&guardrail=refused"),
        Value::Null,
    )
    .await;
    assert_eq!(roots(&all).len(), 2);
    let (_, none) = call(
        &f.s,
        &f.owner,
        "GET",
        &format!("{list}?guardrail=monitored"),
        Value::Null,
    )
    .await;
    assert!(roots(&none).is_empty());
    // The detail lists the decisions (ids, codes and counts) and no attempt.
    let (status, detail) = call(
        &f.s,
        &f.owner,
        "GET",
        &format!("{list}/{other}"),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["attempts"], json!([]));
    let decision = &detail["guardrail_decisions"][0];
    assert_eq!(
        (
            decision["action"].clone(),
            decision["count"].clone(),
            decision["refused"].clone(),
            decision["revision"].clone()
        ),
        (json!("blocked"), json!(2), json!(true), json!(4))
    );
    let (status, _) = call(
        &f.s,
        &f.member,
        "GET",
        &format!("{list}/{other}"),
        Value::Null,
    )
    .await;
    assert_eq!(
        status,
        StatusCode::NOT_FOUND,
        "another member's request stays hidden"
    );
    // Platform staff see Team/Project requests, never a personal workspace's.
    let (_, staff) = call(
        &f.s,
        &f.auditor,
        "GET",
        "/api/v1/platform/logs/requests?guardrail=refused",
        Value::Null,
    )
    .await;
    let staff = roots(&staff);
    assert!(staff.contains(&own.to_string()) && !staff.contains(&private.to_string()));
    // For a personal workspace they see this month's totals only, and never
    // of its local layer (the refused request above was decided there).
    sqlx::query("INSERT INTO guardrail_events(id,root_request_id,workspace_id,api_key_id,operation,model,stage,rule_set_id,rule_id,revision,layer,detector_kind,category,action,count,refuses) SELECT gen_random_uuid(),gen_random_uuid(),workspace_id,api_key_id,'embeddings','company/smart','input',gen_random_uuid(),gen_random_uuid(),1,'type_default','pattern','secret','monitored',3,false FROM guardrail_events WHERE root_request_id=$1")
        .bind(private)
        .execute(&pool)
        .await
        .unwrap();
    // One request's decision of a platform personal-data rule that found
    // two kinds, and another request's: platform staff see two decisions
    // per action and category, never which kinds were sent or how many.
    let personal_kind = "INSERT INTO guardrail_events(id,root_request_id,workspace_id,api_key_id,operation,model,stage,rule_set_id,rule_id,revision,layer,detector_kind,category,kind,action,count,refuses) SELECT gen_random_uuid(),$4,workspace_id,api_key_id,'embeddings','company/smart','input',$5,$5,1,'type_default','pattern','personal_data',$2,'monitored',$3,false FROM guardrail_events WHERE root_request_id=$1";
    let (one, other, pd_rule) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    for (root, kind, count) in [(one, "us_ssn", 2), (one, "email", 5), (other, "email", 1)] {
        sqlx::query(personal_kind)
            .bind(private)
            .bind(kind)
            .bind(count)
            .bind(root)
            .bind(pd_rule)
            .execute(&pool)
            .await
            .unwrap();
    }
    // A platform rule a local tightening made stricter decided this one: its
    // outcome may be the owner's choice, so it is left out too.
    let tightened = "INSERT INTO guardrail_events(id,root_request_id,workspace_id,api_key_id,operation,model,stage,rule_set_id,rule_id,revision,layer,detector_kind,category,action,count,refused,tightened,refuses) SELECT gen_random_uuid(),gen_random_uuid(),workspace_id,api_key_id,'chat_completions','company/smart','input',gen_random_uuid(),gen_random_uuid(),1,'workspace_override','pattern','secret','blocked',1,true,true,true FROM guardrail_events WHERE root_request_id=$1";
    sqlx::query(tightened)
        .bind(private)
        .execute(&pool)
        .await
        .unwrap();
    let (status, totals) = call(
        &f.s,
        &f.auditor,
        "GET",
        &format!("/api/v1/platform/workspaces/{}/guardrails", f.personal),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{totals}");
    assert_eq!(
        totals["decisions_this_month"],
        json!([
            {"stage":"input","action":"monitored","category":"personal_data","kind":null,"refuses":null,"decisions":2,"findings":8},
            {"stage":"input","action":"monitored","category":"secret","kind":null,"refuses":null,"decisions":1,"findings":3}
        ])
    );
    assert!(!totals.to_string().contains("us_ssn"), "{totals}");
    // A shared workspace's totals count every layer and tightening, and
    // name the kind.
    sqlx::query(tightened)
        .bind(own)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(personal_kind)
        .bind(own)
        .bind("us_ssn")
        .bind(2)
        .bind(Uuid::now_v7())
        .bind(Uuid::now_v7())
        .execute(&pool)
        .await
        .unwrap();
    let (status, totals) = call(
        &f.s,
        &f.auditor,
        "GET",
        &format!("/api/v1/platform/workspaces/{}/guardrails", f.team),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{totals}");
    let mut seen: Vec<(String, String, i64)> = totals["decisions_this_month"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["action"].as_str().unwrap().to_owned(),
                t["category"].as_str().unwrap().to_owned(),
                t["decisions"].as_i64().unwrap(),
            )
        })
        .collect();
    seen.sort();
    assert!(
        seen.contains(&("blocked".into(), "secret".into(), 1)),
        "{seen:?}"
    );
    assert!(
        totals["decisions_this_month"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["category"] == "personal_data" && t["kind"] == "us_ssn"),
        "{totals}"
    );
    // Attempt lists have nothing a refused request could match.
    for path in ["generations", "sessions"] {
        let (status, _) = call(
            &f.s,
            &f.owner,
            "GET",
            &format!("/api/v1/workspaces/{}/{path}?guardrail=any", f.team),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
    }
}

/// #841: the monthly totals split only not readable (`skipped`) decisions,
/// by their rule's own verdict (`refuses`), whatever other decisions did to
/// the request; a rule's decision on one request counts once otherwise,
/// also when only one of its events is the refusing one.
#[dbtest::test]
async fn not_readable_totals_tell_refusing_rules_from_ones_that_let_through(pool: PgPool) {
    let f = fixture(&pool).await;
    let event = "INSERT INTO guardrail_events(id,root_request_id,workspace_id,api_key_id,operation,model,stage,rule_set_id,rule_id,revision,layer,detector_kind,category,kind,action,count,refused,refuses) VALUES(gen_random_uuid(),$1,$2,$3,'chat_completions','company/smart','input',$4,$4,1,$5,'pattern',$6,$7,$8,1,$9,$10)";
    // (workspace, key, request, rule, layer, category, kind, action, refused, refuses)
    type Row<'a> = (
        Uuid,
        Uuid,
        Uuid,
        Uuid,
        &'a str,
        &'a str,
        Option<&'a str>,
        &'a str,
        bool,
        bool,
    );
    let insert = async |row: Row<'_>| {
        let (ws, key, root, rule, layer, category, kind, action, refused, refuses) = row;
        sqlx::query(event)
            .bind(root)
            .bind(ws)
            .bind(key)
            .bind(rule)
            .bind(layer)
            .bind(category)
            .bind(kind)
            .bind(action)
            .bind(refused)
            .bind(refuses)
            .execute(&pool)
            .await
            .unwrap();
    };
    let totals = async |ws: Uuid| {
        let (status, v) = call(
            &f.s,
            &f.auditor,
            "GET",
            &format!("/api/v1/platform/workspaces/{ws}/guardrails"),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{v}");
        v["decisions_this_month"].clone()
    };
    let k = key(&pool, f.team, f.owner.user_id).await;
    let (deny, allow, other) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let (a, b, c, d) = (
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
        Uuid::now_v7(),
    );
    // A deny rule refusing what it can't read; one outranked by a finding
    // of another rule (still a refusing verdict); an allow rule letting it
    // through, alone and on a request another rule refused.
    insert((
        f.team,
        k,
        a,
        deny,
        "type_default",
        "secret",
        None,
        "skipped",
        true,
        true,
    ))
    .await;
    insert((
        f.team,
        k,
        b,
        deny,
        "type_default",
        "secret",
        None,
        "skipped",
        false,
        true,
    ))
    .await;
    insert((
        f.team,
        k,
        b,
        other,
        "type_default",
        "custom",
        None,
        "blocked",
        true,
        true,
    ))
    .await;
    insert((
        f.team,
        k,
        c,
        allow,
        "type_default",
        "secret",
        None,
        "skipped",
        false,
        false,
    ))
    .await;
    insert((
        f.team,
        k,
        d,
        allow,
        "type_default",
        "secret",
        None,
        "skipped",
        false,
        false,
    ))
    .await;
    insert((
        f.team,
        k,
        d,
        other,
        "type_default",
        "custom",
        None,
        "blocked",
        true,
        true,
    ))
    .await;
    assert_eq!(
        totals(f.team).await,
        json!([
            {"stage":"input","action":"blocked","category":"custom","kind":null,"refuses":null,"decisions":2,"findings":2},
            {"stage":"input","action":"skipped","category":"secret","kind":null,"refuses":false,"decisions":2,"findings":0},
            {"stage":"input","action":"skipped","category":"secret","kind":null,"refuses":true,"decisions":2,"findings":0}
        ])
    );
    // A personal workspace: a platform personal-data rule blocked one
    // request for two kinds (one event is the refusing one): platform staff
    // see one blocked decision, not one per kind. A platform deny rule whose
    // refusal the owner's own rule outranked still reads as refusing, so
    // nothing of the owner's rules shows.
    let pk = key(&pool, f.personal, f.owner.user_id).await;
    let (pd, e, g) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    insert((
        f.personal,
        pk,
        e,
        pd,
        "type_default",
        "personal_data",
        Some("email"),
        "blocked",
        true,
        true,
    ))
    .await;
    insert((
        f.personal,
        pk,
        e,
        pd,
        "type_default",
        "personal_data",
        Some("phone"),
        "blocked",
        false,
        true,
    ))
    .await;
    insert((
        f.personal,
        pk,
        g,
        deny,
        "type_default",
        "secret",
        None,
        "skipped",
        false,
        true,
    ))
    .await;
    insert((
        f.personal,
        pk,
        g,
        other,
        "workspace_local",
        "custom",
        None,
        "blocked",
        true,
        true,
    ))
    .await;
    assert_eq!(
        totals(f.personal).await,
        json!([
            {"stage":"input","action":"blocked","category":"personal_data","kind":null,"refuses":null,"decisions":1,"findings":2},
            {"stage":"input","action":"skipped","category":"secret","kind":null,"refuses":true,"decisions":1,"findings":0}
        ])
    );
}

/// #845: a blocked output has its execution (the attempt ran and was
/// charged); its refused decision lands when the output check ended, up to
/// the request's deadline later. Logs lists the request once, as the
/// ordinary request it is, with its decision.
#[dbtest::test]
async fn a_request_whose_output_was_blocked_is_listed_once(pool: PgPool) {
    let f = fixture(&pool).await;
    let k = key(&pool, f.team, f.owner.user_id).await;
    let (model, connection, deployment, root, execution) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::now_v7(),
        Uuid::new_v4(),
    );
    sqlx::query("INSERT INTO models(id,public_name,supported_protocols) VALUES($1,'company/held',ARRAY['chat_completions'])").bind(model).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO provider_connections(id,name,provider,credential_ref) VALUES($1,'held connection','openai','env:TEST')").bind(connection).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO deployments(id,model_id,provider_connection_id,upstream_model) VALUES($1,$2,$3,'held-upstream')").bind(deployment).bind(model).bind(connection).execute(&pool).await.unwrap();
    // Started half an hour before its output was refused.
    sqlx::query("INSERT INTO inference_executions(id,workspace_id,api_key_id,deployment_id,public_model,provider,streamed,state,started_at,completed_at,elapsed_ms,root_request_id,attempt_number,input_tokens,output_tokens) VALUES($1,$2,$3,$4,'company/held','openai',true,'succeeded',now()-interval '30 minutes',now()-interval '29 minutes',60000,$5,1,10,5)")
        .bind(execution).bind(f.team).bind(k).bind(deployment).bind(root).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO governance_reservations(execution_id,workspace_id,api_key_id,deployment_id,admitted_at,minute_start,month_start,lease_expires_at,state,actual_microusd,unbounded_cost,input_tokens,output_tokens) SELECT $1,$2,$3,$4,e.started_at,date_trunc('minute',e.started_at,'UTC'),date_trunc('month',e.started_at,'UTC'),e.started_at,'settled',7,false,10,5 FROM inference_executions e WHERE e.id=$1")
        .bind(execution).bind(f.team).bind(k).bind(deployment).execute(&pool).await.unwrap();
    sqlx::query("INSERT INTO guardrail_events(id,root_request_id,workspace_id,api_key_id,operation,model,streamed,stage,rule_set_id,rule_id,revision,layer,detector_kind,category,action,count,refused,refuses) VALUES(gen_random_uuid(),$1,$2,$3,'chat_completions','company/held',true,'output',gen_random_uuid(),gen_random_uuid(),1,'type_default','pattern','secret','blocked',1,true,true)")
        .bind(root).bind(f.team).bind(k).execute(&pool).await.unwrap();
    let list = format!("/api/v1/workspaces/{}/requests", f.team);
    let (status, page) = call(&f.s, &f.owner, "GET", &list, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    assert_eq!(roots(&page), [root.to_string()], "listed once");
    let row = &page["data"][0];
    assert_ne!(
        row["status"], "blocked",
        "an ordinary request, with its attempt"
    );
    assert_eq!(row["guardrail"]["refused"], true);
}

#[dbtest::test]
async fn streamed_filter_keeps_matching_refused_requests(pool: PgPool) {
    let f = fixture(&pool).await;
    let k = key(&pool, f.team, f.owner.user_id).await;
    let streamed_root = Uuid::now_v7();
    let plain_root = Uuid::now_v7();
    for (root, streamed) in [(streamed_root, true), (plain_root, false)] {
        sqlx::query("INSERT INTO guardrail_events(id,root_request_id,workspace_id,api_key_id,operation,model,streamed,stage,rule_set_id,rule_id,revision,layer,detector_kind,category,action,count,refused,refuses) VALUES(gen_random_uuid(),$1,$2,$3,'chat_completions','company/smart',$4,'input',gen_random_uuid(),gen_random_uuid(),1,'type_default','pattern','secret','blocked',1,true,true)")
            .bind(root)
            .bind(f.team)
            .bind(k)
            .bind(streamed)
            .execute(&pool)
            .await
            .unwrap();
    }
    for (actor, base) in [
        (&f.owner, format!("/api/v1/workspaces/{}/requests", f.team)),
        (&f.auditor, "/api/v1/platform/logs/requests".to_owned()),
    ] {
        let (status, streamed_page) = call(
            &f.s,
            actor,
            "GET",
            &format!("{base}?streamed=true"),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{streamed_page}");
        let ids = roots(&streamed_page);
        assert!(
            ids.contains(&streamed_root.to_string()),
            "{base}?streamed=true dropped streamed refused request: {streamed_page}"
        );
        assert!(
            !ids.contains(&plain_root.to_string()),
            "{base}?streamed=true included non-streamed refused request: {streamed_page}"
        );
        let (status, plain_page) = call(
            &f.s,
            actor,
            "GET",
            &format!("{base}?streamed=false"),
            Value::Null,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{plain_page}");
        let ids = roots(&plain_page);
        assert!(
            ids.contains(&plain_root.to_string()),
            "{base}?streamed=false dropped non-streamed refused request: {plain_page}"
        );
        assert!(
            !ids.contains(&streamed_root.to_string()),
            "{base}?streamed=false included streamed refused request: {plain_page}"
        );
    }
}

#[dbtest::test]
async fn refused_requests_preserve_session_and_app_with_visibility_in_sessions_views(pool: PgPool) {
    let f = fixture(&pool).await;
    let member_key = key(&pool, f.team, f.member.user_id).await;
    let owner_key = key(&pool, f.team, f.owner.user_id).await;
    let private_key = key(&pool, f.personal, f.owner.user_id).await;
    let insert = "INSERT INTO guardrail_events(id,root_request_id,workspace_id,api_key_id,operation,model,streamed,stage,rule_set_id,rule_id,revision,layer,detector_kind,category,action,count,refused,refuses,client_session_id,client_app) VALUES(gen_random_uuid(),$1,$2,$3,'chat_completions','company/smart',true,'input',gen_random_uuid(),gen_random_uuid(),1,'type_default','pattern','secret','blocked',1,true,true,$4,$5)";
    let (member_root, owner_root, private_root) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    for (root, ws, k, sid, app) in [
        (member_root, f.team, member_key, "member-sess", "Member CLI"),
        (owner_root, f.team, owner_key, "owner-sess", "Owner CLI"),
        (
            private_root,
            f.personal,
            private_key,
            "private-sess",
            "Private CLI",
        ),
    ] {
        sqlx::query(insert)
            .bind(root)
            .bind(ws)
            .bind(k)
            .bind(sid)
            .bind(app)
            .execute(&pool)
            .await
            .unwrap();
    }
    // Member sees only their own refused session, not the owner's.
    let (status, m_sessions) = call(
        &f.s,
        &f.member,
        "GET",
        &format!("/api/v1/workspaces/{}/sessions", f.team),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{m_sessions}");
    let m_ids: Vec<&str> = m_sessions["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["session_id"].as_str().unwrap())
        .collect();
    assert_eq!(m_ids, ["member-sess"]);
    assert_eq!(m_sessions["data"][0]["app"], "Member CLI");
    let (status, _) = call(
        &f.s,
        &f.member,
        "GET",
        &format!("/api/v1/workspaces/{}/sessions/owner-sess", f.team),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Platform auditor sees team refused sessions/requests, never personal workspace's.
    let (status, p_sessions) = call(
        &f.s,
        &f.auditor,
        "GET",
        "/api/v1/platform/logs/sessions",
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{p_sessions}");
    let p_ids: Vec<&str> = p_sessions["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["session_id"].as_str().unwrap())
        .collect();
    assert!(p_ids.contains(&"member-sess") && p_ids.contains(&"owner-sess"));
    assert!(!p_ids.contains(&"private-sess"));

    let (status, p_detail) = call(
        &f.s,
        &f.auditor,
        "GET",
        &format!("/api/v1/platform/logs/sessions/{}/owner-sess", f.team),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{p_detail}");
    assert_eq!(p_detail["app"], "Owner CLI");
    assert_eq!(p_detail["requests"], "1");
    assert_eq!(p_detail["attempts"], "0");
    let (status, _) = call(
        &f.s,
        &f.auditor,
        "GET",
        &format!("/api/v1/platform/logs/sessions/{}/private-sess", f.personal),
        Value::Null,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
