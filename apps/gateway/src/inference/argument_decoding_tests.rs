//! Pattern rules read tool-call arguments decoded string by string beside
//! the raw text (`guardrails::json_strings`), so a lone surrogate no longer
//! leaves the whole document raw; and the input stage asks a detector call
//! again only when its admission refused it before any attempt was admitted.
//! On the world of `judge_output_tests`.
use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;
use uuid::Uuid;

use super::judge_output_tests::{World, chat, judge_output_rule, world};

/// A rule of the type default layer `judge_output_rule` made, with these
/// column values (`name,protection,detector_kind,detector_ref,categories,
/// input_action,output_mode,on_error,kinds`).
async fn rule(w: &World, values: &str) {
    let pool = &w.f.store.pool;
    let set: Uuid =
        sqlx::query_scalar("SELECT id FROM guardrail_rule_sets WHERE layer='type_default'")
            .fetch_one(pool)
            .await
            .unwrap();
    let position: i32 = sqlx::query_scalar(
        "SELECT coalesce(max(position)+1,0) FROM guardrail_rules WHERE rule_set_id=$1",
    )
    .bind(set)
    .fetch_one(pool)
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE guardrail_rule_sets SET revision=revision+1,updated_by=$2 WHERE id=$1")
        .bind(set)
        .bind(w.f.owner)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query(&format!("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,detector_ref,categories,input_action,output_mode,on_error,kinds,redact_scope,workloads,uninspectable,patterns,threshold) VALUES($1,$2,$3,{values},'user_text','{{generation}}','deny','{{}}',CASE WHEN $4 THEN 0.5 END)"))
        .bind(Uuid::now_v7())
        .bind(set)
        .bind(position)
        .bind(values.contains("'llm_judge'") || values.contains("'systemone'"))
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}
/// An email pattern rule: `input` action and `output` mode.
async fn email(w: &World, input: &str, output: &str) {
    rule(
        w,
        &format!("'Email','personal_data','pattern',NULL,'{{personal_data}}','{input}','{output}','fail_closed','{{email}}'"),
    )
    .await;
}

/// The arguments: an address written all in escapes (the raw text holds
/// none of it), beside a lone surrogate (which a tree refuses, so the
/// document was read raw only).
fn arguments() -> String {
    let escaped: String = "ana.lima@acme-corp.io"
        .chars()
        .map(|c| format!("\\u{:04x}", u32::from(c)))
        .collect();
    format!("{{\"to\":\"{escaped}\",\"z\":\"\\ud800\"}}")
}

/// Output: a block rule reads the decoded address and withholds it.
#[dbtest::test]
async fn an_escaped_value_beside_a_lone_surrogate_is_read_on_output(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "off", "fail_open").await;
    email(&w, "off", "block").await;
    *w.up.answer.lock().unwrap() = "done".into();
    *w.up.tool_arguments.lock().unwrap() = Some(arguments());
    let (status, body, _) = chat(&w, false).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(body.contains("guardrail_output_blocked"), "{body}");
}

/// Input: a block rule reads the decoded address in an assistant turn's
/// tool call and refuses the request.
#[dbtest::test]
async fn an_escaped_value_beside_a_lone_surrogate_is_read_on_input(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "off", "fail_open").await;
    email(&w, "block", "off").await;
    let messages = json!([
        {"role":"user","content":"send it"},
        {"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"send","arguments":arguments()}}]},
        {"role":"tool","tool_call_id":"c1","content":"sent"},
        {"role":"user","content":"thanks"}
    ]);
    let response = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("{}/v1/chat/completions", w.base))
        .bearer_auth(&w.token)
        .json(&json!({"model":"company/smart","messages":messages}))
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body: Value = response.json().await.unwrap();
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "guardrail_input_blocked");
    assert_eq!(w.up.chats.load(std::sync::atomic::Ordering::SeqCst), 0);
}

/// Input: of a request's two detector calls, one a provider answers 429 is
/// not asked again (nothing but admission's own refusal is); the request is
/// answered with that 429 unchanged, as on input it always is.
#[dbtest::test]
async fn the_input_stage_never_asks_again_after_a_provider_s_429(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "off", "fail_open").await;
    rule(
        &w,
        "'Judge','moderation','llm_judge','company/judge','{moderation}','block','off','fail_closed','{}'",
    )
    .await;
    rule(
        &w,
        "'Guard','moderation','systemone','company/guard','{moderation}','monitor','off','fail_open','{}'",
    )
    .await;
    *w.up.judge_status.lock().unwrap() = Some(StatusCode::TOO_MANY_REQUESTS);
    let (status, body, _) = chat(&w, false).await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "the 429, unchanged: {body}"
    );
    assert_eq!(w.up.judged.lock().unwrap().len(), 1, "asked once");
}
