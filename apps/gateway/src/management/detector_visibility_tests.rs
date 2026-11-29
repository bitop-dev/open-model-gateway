//! Guardrail detector calls (#843) in Logs and Usage: a detector call is its
//! own root request linked to the client request it inspected. It is never
//! listed or counted as a client request; its parent's detail lists it with
//! its cost, each row under the caller's own visibility.
use super::*;

/// A detector call of `parent`: its own root, linked.
async fn detector(pool: &PgPool, r: &Route, a: Attempt<'_>, parent: Uuid) {
    attempt(pool, r, a).await;
    sqlx::query(
        "UPDATE inference_executions SET guardrail_parent_request_id=$1 WHERE root_request_id=$2",
    )
    .bind(parent)
    .bind(a.root)
    .execute(pool)
    .await
    .unwrap();
}

#[dbtest::test]
async fn detector_calls_are_reached_from_their_parent_and_never_counted_as_requests(pool: PgPool) {
    let f = fixture(&pool).await;
    let chat = route(&pool, "chat-model", "openai").await;
    let guard = route(&pool, "guard-model", "openrouter").await;
    let (_, owner_key) = key(&f, &f.owner, f.team, Value::Null).await;
    let (_, member_key) = key(&f, &f.member, f.team, Value::Null).await;
    let (_, project_key) = key(&f, &f.owner, f.project, Value::Null).await;
    let today = UtcInstant::now().date_naive();
    let range = format!(
        "start_date={}&end_date={}",
        today - gateway_datetime_compat::SignedDuration::days(6),
        today + gateway_datetime_compat::SignedDuration::days(1)
    );
    // The member's request, judged by two detector calls: one on the
    // member's key (as a detector call is), one on the owner's key (a row
    // the member may not see, linked to the member's request).
    let parent = simple(f.team, id(&member_key), "chat-model", "now()", 12);
    attempt(&pool, &chat, parent).await;
    let own = simple(f.team, id(&member_key), "guard-model", "now()", 3);
    detector(&pool, &guard, own, parent.root).await;
    let other = simple(f.team, id(&owner_key), "guard-model", "now()", 4);
    detector(&pool, &guard, other, parent.root).await;
    // A link across workspaces (never written by the engine, which uses the
    // client's own principal) attaches nothing, even for a platform reader.
    let stray = simple(f.project, id(&project_key), "guard-model", "now()", 5);
    detector(&pool, &guard, stray, parent.root).await;
    let ws = format!("/api/v1/workspaces/{}", f.team);
    for u in [&f.owner, &f.member] {
        let (status, page) = get(&f, u, &format!("{ws}/requests")).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let roots: Vec<_> = page["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["root_request_id"].clone())
            .collect();
        assert_eq!(
            roots,
            [json!(parent.root)],
            "detector calls are not client requests"
        );
        let (_, gens) = get(&f, u, &format!("{ws}/generations")).await;
        assert_eq!(gens["data"].as_array().unwrap().len(), 1, "{gens}");
        let (_, m) = get(&f, u, &format!("{ws}/logs/metrics")).await;
        assert_eq!(m["requests"], "1", "{m}");
    }
    // The parent's detail lists its detector calls with their cost, each
    // under the caller's visibility: the link proves nothing.
    let detail_path = format!("{ws}/requests/{}", parent.root);
    let detail = |u| get(&f, u, &detail_path);
    let (status, d) = detail(&f.member).await;
    assert_eq!(status, StatusCode::OK, "{d}");
    let linked = d["guardrail_requests"].as_array().unwrap();
    assert_eq!(linked.len(), 1, "{d}");
    assert_eq!(linked[0]["root_request_id"], json!(own.root));
    assert_eq!(linked[0]["model"], "guard-model");
    assert_eq!(linked[0]["cost_microusd"], "3");
    assert!(d["guardrail_parent_request_id"].is_null());
    let (_, d) = detail(&f.owner).await;
    assert_eq!(d["guardrail_requests"].as_array().unwrap().len(), 2, "{d}");
    let platform = format!("/api/v1/platform/logs/requests/{}", parent.root);
    let (_, d) = get(&f, &f.auditor, &platform).await;
    assert_eq!(
        d["guardrail_requests"].as_array().unwrap().len(),
        2,
        "not the other workspace's: {d}"
    );
    // A detector call is never a member's own request (its model may be one
    // the member's key is barred from): only a workspace-wide view opens it,
    // and it names its parent within its own workspace only.
    for r in [own.root, other.root] {
        let (status, _) = get(&f, &f.member, &format!("{ws}/requests/{r}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{r}");
    }
    let (status, d) = get(&f, &f.owner, &format!("{ws}/requests/{}", own.root)).await;
    assert_eq!(status, StatusCode::OK, "{d}");
    assert_eq!(d["guardrail_parent_request_id"], json!(parent.root));
    let project = format!("/api/v1/workspaces/{}/requests/{}", f.project, stray.root);
    let (status, d) = get(&f, &f.owner, &project).await;
    assert_eq!(status, StatusCode::OK, "{d}");
    assert!(
        d["guardrail_parent_request_id"].is_null(),
        "another workspace's parent: {d}"
    );
    // Usage: spend and tokens include detector calls; requests count client
    // roots only; the purpose breakdown splits the spend.
    let (status, v) = get(&f, &f.owner, &format!("{ws}/usage/overview?{range}")).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["tiles"]["spend"]["value"], "19");
    assert_eq!(v["tiles"]["spend"]["guardrail_spend"], "7");
    assert_eq!(v["tiles"]["requests"]["value"], "1");
    assert_eq!(v["tiles"]["requests"]["guardrail_requests"], "2");
    assert_eq!(v["tiles"]["requests"]["attempts"], "1", "client attempts");
    let (status, e) = get(
        &f,
        &f.owner,
        &format!("{ws}/usage/explore?{range}&metric=spend&group_by=purpose"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{e}");
    let rows: Vec<_> = e["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["group"]["id"].clone(), r["value"].clone()))
        .collect();
    assert_eq!(
        rows,
        [
            (json!("client"), json!("12")),
            (json!("guardrail"), json!("7"))
        ]
    );
    let (_, e) = get(
        &f,
        &f.owner,
        &format!("{ws}/usage/explore?{range}&metric=requests&group_by=model"),
    )
    .await;
    let rows: Vec<_> = e["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["group"]["name"].clone(), r["value"].clone()))
        .collect();
    assert!(rows.contains(&(json!("chat-model"), json!("1"))), "{e}");
    assert!(
        rows.contains(&(json!("guard-model"), json!("0"))),
        "a detector call is no request: {e}"
    );
    assert_eq!(e["total"]["value"], "1", "{e}");
    // Home, key stats and the cost report count client requests too.
    let (_, home) = get(&f, &f.member, "/api/v1/me/summary").await;
    assert_eq!(home["totals"]["current"]["requests"], "1", "{home}");
    assert_eq!(
        home["totals"]["current"]["attempts"], "1",
        "client attempts: {home}"
    );
    assert_eq!(home["totals"]["current"]["known_cost_microusd"], "15");
    let (_, stats) = get(
        &f,
        &f.member,
        &format!("{ws}/keys/{}/stats", id(&member_key)),
    )
    .await;
    assert_eq!(stats["totals"]["today"]["requests"], "1", "{stats}");
    assert_eq!(
        stats["totals"]["today"]["attempts"], "1",
        "client attempts: {stats}"
    );
    let (_, report) = get(&f, &f.owner, &format!("{ws}/cost-report?{range}")).await;
    assert_eq!(report["totals"]["root_requests"], "1", "{report}");
    assert_eq!(report["totals"]["attempts"], "1", "client attempts");
    // The older endpoints count client attempts, as they always counted
    // attempts.
    let (_, summary) = get(&f, &f.owner, &format!("{ws}/cost-summary")).await;
    assert_eq!(summary["requests"], "1", "{summary}");
    assert_eq!(summary["unknown_cost_requests"], "0", "{summary}");
    let (_, legacy) = get(&f, &f.owner, &format!("{ws}/usage")).await;
    assert_eq!(legacy["requests"], "1", "{legacy}");
    assert_eq!(legacy["unknown_usage_requests"], "0", "{legacy}");
    // Cost records keep one row per attempt; a detector call's names its parent.
    let (_, costs) = get(&f, &f.owner, &format!("{ws}/costs?{range}")).await;
    let linked = costs["data"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["guardrail_parent_request_id"] == json!(parent.root))
        .count();
    assert_eq!(linked, 2, "{costs}");
}

/// An LLM judge's detector call (#844) is a chat-shaped row: a generation
/// on a chat route, as a client's request is. It is told apart by its link
/// alone (`guardrail_parent_request_id`), never by its workload: not listed
/// as a client request, not counted in Logs' or Usage's requests, its
/// spend still counted, split as the guardrail purpose.
#[dbtest::test]
async fn a_judge_s_chat_shaped_detector_call_is_no_client_request(pool: PgPool) {
    let f = fixture(&pool).await;
    let chat = route(&pool, "chat-model", "openai").await;
    let judge = route(&pool, "judge-model", "openai").await;
    let (_, owner_key) = key(&f, &f.owner, f.team, Value::Null).await;
    let today = UtcInstant::now().date_naive();
    let range = format!(
        "start_date={}&end_date={}",
        today - gateway_datetime_compat::SignedDuration::days(6),
        today + gateway_datetime_compat::SignedDuration::days(1)
    );
    let parent = simple(f.team, id(&owner_key), "chat-model", "now()", 12);
    attempt(&pool, &chat, parent).await;
    let call = simple(f.team, id(&owner_key), "judge-model", "now()", 5);
    detector(&pool, &judge, call, parent.root).await;
    // The same shape as the client's request but for the link.
    let shapes: Vec<(String, String, bool)> = sqlx::query_as(
        "SELECT workload_kind,provider,guardrail_parent_request_id IS NOT NULL FROM inference_executions ORDER BY public_model",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        shapes,
        [
            ("generation".into(), "openai".into(), false),
            ("generation".into(), "openai".into(), true)
        ]
    );
    let ws = format!("/api/v1/workspaces/{}", f.team);
    let (_, page) = get(&f, &f.owner, &format!("{ws}/requests")).await;
    let roots: Vec<_> = page["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["root_request_id"].clone())
        .collect();
    assert_eq!(roots, [json!(parent.root)], "{page}");
    let (_, gens) = get(&f, &f.owner, &format!("{ws}/generations")).await;
    assert_eq!(gens["data"].as_array().unwrap().len(), 1, "{gens}");
    let (_, m) = get(&f, &f.owner, &format!("{ws}/logs/metrics")).await;
    assert_eq!(m["requests"], "1", "{m}");
    let (status, v) = get(&f, &f.owner, &format!("{ws}/usage/overview?{range}")).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["tiles"]["requests"]["value"], "1");
    assert_eq!(v["tiles"]["requests"]["guardrail_requests"], "1");
    assert_eq!(v["tiles"]["spend"]["value"], "17");
    assert_eq!(v["tiles"]["spend"]["guardrail_spend"], "5");
}
