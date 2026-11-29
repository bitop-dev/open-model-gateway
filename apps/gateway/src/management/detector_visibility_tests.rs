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
    let today = UtcInstant::now().date_naive();
    let range = format!(
        "start_date={}&end_date={}",
        today - gateway_datetime_compat::SignedDuration::days(6),
        today + gateway_datetime_compat::SignedDuration::days(1)
    );
    // The member's request, judged by two detector calls: one on the
    // member's key (as a detector call is), one on the owner's key (a row
    // the member may not see, linked to the member's request).
    let parent = simple(
        f.team,
        id(&member_key),
        "chat-model",
        "now()-interval '1 minute'",
        12,
    );
    attempt(&pool, &chat, parent).await;
    let own = simple(
        f.team,
        id(&member_key),
        "guard-model",
        "now()-interval '1 minute'",
        3,
    );
    detector(&pool, &guard, own, parent.root).await;
    let other = simple(
        f.team,
        id(&owner_key),
        "guard-model",
        "now()-interval '1 minute'",
        4,
    );
    detector(&pool, &guard, other, parent.root).await;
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
    // A detector call's own detail names its parent.
    let (status, d) = get(&f, &f.member, &format!("{ws}/requests/{}", own.root)).await;
    assert_eq!(status, StatusCode::OK, "{d}");
    assert_eq!(d["guardrail_parent_request_id"], json!(parent.root));
    let (status, _) = get(&f, &f.member, &format!("{ws}/requests/{}", other.root)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "another key's detector call");
    // Usage: spend and tokens include detector calls; requests count client
    // roots only; the purpose breakdown splits the spend.
    let (status, v) = get(&f, &f.owner, &format!("{ws}/usage/overview?{range}")).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["tiles"]["spend"]["value"], "19");
    assert_eq!(v["tiles"]["spend"]["guardrail_spend"], "7");
    assert_eq!(v["tiles"]["requests"]["value"], "1");
    assert_eq!(v["tiles"]["requests"]["guardrail_requests"], "2");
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
    // Home, key stats and the cost report count client requests too.
    let (_, home) = get(&f, &f.member, "/api/v1/me/summary").await;
    assert_eq!(home["totals"]["current"]["requests"], "1", "{home}");
    assert_eq!(home["totals"]["current"]["known_cost_microusd"], "15");
    let (_, stats) = get(
        &f,
        &f.member,
        &format!("{ws}/keys/{}/stats", id(&member_key)),
    )
    .await;
    assert_eq!(stats["totals"]["today"]["requests"], "1", "{stats}");
    let (_, report) = get(&f, &f.owner, &format!("{ws}/cost-report?{range}")).await;
    assert_eq!(report["totals"]["root_requests"], "1", "{report}");
    assert_eq!(report["totals"]["attempts"], "3");
}
