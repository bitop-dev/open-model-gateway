//! Output model rules and the bounds around them (#844, design §14 "Output
//! model rules"), end to end on the world of `judge_output_tests`: what a
//! monitor rule judges, what holds an output check's place, how long an
//! output call waits for room, when it is admitted, what it is sent, and
//! what a held release waits for.
use std::sync::atomic::Ordering;
use std::time::Duration;

use axum::http::StatusCode;
use serde_json::json;
use sqlx::PgPool;
use uuid::Uuid;

use super::judge_output_tests::{
    World, chat, decide, drop_one, judge_output_rule, judged, output_events, recorded, verdict,
    world, world_with,
};

/// A personal-data (email) pattern rule on output beside the stored rules,
/// in the type default layer `judge_output_rule` made.
async fn email_rule(w: &World, mode: &str, on_error: &str) {
    let pool = &w.f.store.pool;
    let set: Uuid =
        sqlx::query_scalar("SELECT id FROM guardrail_rule_sets WHERE layer='type_default'")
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
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable,patterns,kinds) VALUES($1,$2,90,'Email','personal_data','pattern','{personal_data}','off','user_text',$3,$4,'{generation}','deny','{}','{email}')")
        .bind(Uuid::now_v7())
        .bind(set)
        .bind(mode)
        .bind(on_error)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// Each output decision row's detector.
async fn detectors(w: &World) -> Vec<String> {
    output_events(w).await.into_iter().map(|e| e.1).collect()
}

/// A monitor rule judges what was delivered, whether or not the stream
/// reached its end: a client that drops it after its first content does
/// not keep it from the judge.
#[dbtest::test]
async fn a_monitored_stream_dropped_early_is_judged_on_what_was_delivered(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "monitor", "fail_open").await;
    *w.up.judge.lock().unwrap() = Some(verdict(&[("moderation", true, 0.9)]));
    drop_one(&w).await;
    assert_eq!(
        recorded(&w, 1).await,
        [("monitored".into(), "llm_judge".into(), false)]
    );
    assert_eq!(judged(&w, 0), json!({"judged_text":"a calm answer"}));
}

/// A stream its client does not read until the request's deadline is
/// judged on what was delivered too.
#[dbtest::test]
async fn a_monitored_stream_not_read_until_the_deadline_is_judged(pool: PgPool) {
    let w = world_with(pool, |l| l.request_timeout = Duration::from_secs(2)).await;
    judge_output_rule(&w, "monitor", "fail_open").await;
    *w.up.judge.lock().unwrap() = Some(verdict(&[("moderation", true, 0.9)]));
    w.up.hang.store(true, Ordering::SeqCst);
    let response = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("{}/v1/chat/completions", w.base))
        .bearer_auth(&w.token)
        .json(&json!({"model":"company/smart","stream":true,"messages":[{"role":"user","content":"hello"}]}))
        .send()
        .await
        .unwrap();
    // Never read; kept open past the deadline and its hand-off.
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(
        recorded(&w, 1).await,
        [("monitored".into(), "llm_judge".into(), false)]
    );
    drop(response);
}

/// An output check holds its place for its pattern pass and its record,
/// never while its model rules' calls run: more monitored responses of one
/// workspace at once than it has places, each with a slow judge, each get
/// their pattern rows.
#[dbtest::test]
async fn a_slow_judge_never_keeps_pattern_rows_from_being_recorded(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "monitor", "fail_open").await;
    email_rule(&w, "monitor", "fail_open").await;
    *w.up.answer.lock().unwrap() = "write to ana.lima@acme-corp.io".into();
    *w.up.judge.lock().unwrap() = Some(verdict(&[("moderation", true, 0.9)]));
    w.up.delay_ms.store(1_500, Ordering::SeqCst);
    let n = crate::guardrails::limits::OUTPUT_PENDING_PER_WORKSPACE + 2;
    let answers = futures_util::future::join_all((0..n).map(|_| chat(&w, false))).await;
    assert!(answers.iter().all(|(s, _, _)| *s == StatusCode::OK));
    let events = recorded(&w, 2 * n).await;
    let patterns = events.iter().filter(|e| e.1 == "pattern").count();
    let judges = events.iter().filter(|e| e.1 == "llm_judge").count();
    assert_eq!((patterns, judges), (n, n), "{events:?}");
}

/// An output call answers a response already generated and charged, so it
/// waits for room in the workspace's share of the detector pool within its
/// `timeout_ms`, rather than withhold the response at once.
#[dbtest::test]
async fn an_output_call_waits_for_the_workspace_s_share(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "block", "fail_closed").await;
    let workspace = w.f.principal.workspace_id;
    let full: Vec<_> = (0..w.engine.guardrail_shares.share())
        .map(|_| w.engine.guardrail_shares.take(workspace).unwrap())
        .collect();
    assert!(w.engine.guardrail_shares.take(workspace).is_none());
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(400)).await;
        drop(full);
    });
    let (status, body, _) = chat(&w, false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("a calm answer"));
    assert_eq!(w.up.judged.lock().unwrap().len(), 1);
}

/// An output call the key's own requests-at-once limit refuses (another
/// request holds its one slot) is asked again within its `timeout_ms`, once
/// the slot is free.
#[dbtest::test]
async fn an_output_call_waits_for_the_key_s_own_slot(pool: PgPool) {
    let w = world(pool).await;
    w.f.policy("workspace_local_policies", None, None, Some(1), None)
        .await;
    judge_output_rule(&w, "block", "fail_closed").await;
    // Another request holds the one slot: a held stream that never ends.
    w.up.hang.store(true, Ordering::SeqCst);
    let holder = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("{}/v1/chat/completions", w.base))
        .bearer_auth(&w.token)
        .json(&json!({"model":"company/smart","stream":true,"messages":[{"role":"user","content":"hello"}]}))
        .send()
        .await
        .unwrap();
    for _ in 0..100 {
        if w.up.chats.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(500)).await;
        drop(holder);
    });
    let policy =
        super::repository::InferenceRepository::guardrails(&w.f.store, w.f.principal.workspace_id)
            .await
            .unwrap();
    let mut text = crate::guardrails::output::OutputText::new(1 << 20);
    text.observe(&super::types::ChatEvent::Delta {
        text: Some("an answer".into()),
        tool_calls: Vec::new(),
    });
    let audience = super::output_hold::Audience::default();
    let decision = decide(
        &w,
        &policy,
        text,
        &audience,
        super::guardrails::OutputCalls::Held,
    )
    .await;
    assert!(
        decision.refusal.is_none(),
        "answered once the slot was free"
    );
    assert_eq!(w.up.judged.lock().unwrap().len(), 1);
}

/// A monitored check starts once its attempt is settled, and its call is
/// asked again while admission still counts the attempt: under a
/// requests-at-once limit of one, each response is judged.
#[dbtest::test]
async fn a_monitored_call_is_made_after_its_attempt_is_settled(pool: PgPool) {
    let w = world(pool).await;
    w.f.policy("workspace_local_policies", None, None, Some(1), None)
        .await;
    judge_output_rule(&w, "monitor", "fail_open").await;
    *w.up.judge.lock().unwrap() = Some(verdict(&[("moderation", true, 0.9)]));
    // One at a time: a monitor call counts toward the limit too.
    for (n, stream) in [true, false].into_iter().enumerate() {
        let (status, body, _) = chat(&w, stream).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        recorded(&w, n + 1).await;
    }
    assert_eq!(
        recorded(&w, 2).await,
        [
            ("monitored".into(), "llm_judge".into(), false),
            ("monitored".into(), "llm_judge".into(), false)
        ]
    );
    // Admission still counts the request for a moment after its attempt is
    // settled (its execution guard lives until the stream or handler
    // returns, and a client sends its next request only after that): the
    // check's call is asked again (an admission's `Busy`), never refused.
    let retried = super::guardrails::model_stage_busy_retries(w.f.principal.workspace_id);
    assert!(retried <= 2, "{retried}");
}

/// Held output a block rule withholds is never released: a monitor-only
/// model rule beside it makes no call and records `skipped`.
#[dbtest::test]
async fn withheld_output_is_not_judged_by_monitor_only_rules(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "monitor", "fail_open").await;
    email_rule(&w, "block", "fail_closed").await;
    *w.up.answer.lock().unwrap() = "write to ana.lima@acme-corp.io".into();
    let (status, body, _) = chat(&w, false).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let mut events = recorded(&w, 2).await;
    events.sort();
    assert_eq!(
        events,
        [
            ("blocked".into(), "pattern".into(), true),
            ("skipped".into(), "llm_judge".into(), false)
        ]
    );
    assert!(w.up.judged.lock().unwrap().is_empty(), "never asked");
}

/// A model detector reads each tool call's arguments once, decoded when
/// they parse: 40 KiB of arguments fit the 64 KiB a judge reads, and an
/// escaped value is sent as the client decodes it.
#[dbtest::test]
async fn tool_call_arguments_are_judged_once_and_decoded(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "block", "fail_closed").await;
    let long = "a".repeat(40 * 1024);
    *w.up.tool_arguments.lock().unwrap() = Some(json!({"q": long}).to_string());
    let (status, body, _) = chat(&w, false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let text = judged(&w, 0)["judged_text"].as_str().unwrap().to_owned();
    assert_eq!(text.matches(&long).count(), 1, "once");
    *w.up.tool_arguments.lock().unwrap() = Some(r#"{"q":"ABC\/x"}"#.into());
    let (status, body, _) = chat(&w, false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let text = judged(&w, 1)["judged_text"].as_str().unwrap().to_owned();
    assert!(text.contains(r#"{"q":"ABC/x"}"#), "{text}");
    assert!(!text.contains("u0041"), "{text}");
    // Nothing a JSON tree would drop: a duplicate key's first value, a
    // number past what a float holds.
    *w.up.tool_arguments.lock().unwrap() =
        Some(r#"{"cmd":"rm -rf \/srv","cmd":"ls","n":1234567890123456789012}"#.into());
    let (status, body, _) = chat(&w, false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let text = judged(&w, 2)["judged_text"].as_str().unwrap().to_owned();
    assert!(
        text.contains(r#"{"cmd":"rm -rf /srv","cmd":"ls","n":1234567890123456789012}"#),
        "{text}"
    );
}

/// Held output is released once the calls an enforcing rule needs have
/// answered: a slow judge only a monitor rule needs runs after the release
/// and never delays it.
#[dbtest::test]
async fn a_slow_monitor_judge_never_delays_a_held_release(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "monitor", "fail_open").await;
    email_rule(&w, "block", "fail_closed").await;
    *w.up.judge.lock().unwrap() = Some(verdict(&[("moderation", true, 0.9)]));
    w.up.delay_ms.store(3_000, Ordering::SeqCst);
    let started = std::time::Instant::now();
    let (status, body, _) = chat(&w, false).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "released after {:?}",
        started.elapsed()
    );
    assert_eq!(recorded(&w, 1).await.len(), 1);
    assert_eq!(
        detectors(&w).await,
        ["llm_judge"],
        "recorded with the release"
    );
}

/// Only admission's refusal is waited out: a provider's 429 for an output
/// call (after admission) is never asked again, and a fail-closed block
/// rule withholds the output as unavailable.
#[dbtest::test]
async fn a_provider_s_429_for_an_output_call_is_never_retried(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "block", "fail_closed").await;
    *w.up.judge_status.lock().unwrap() = Some(StatusCode::TOO_MANY_REQUESTS);
    let (status, body, headers) = chat(&w, false).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert!(body.contains("guardrail_unavailable"), "{body}");
    assert_eq!(headers["x-should-retry"], "false");
    assert_eq!(w.up.judged.lock().unwrap().len(), 1, "asked once");
}

/// A secrets pattern rule on output (it finds nothing in these answers),
/// beside the stored rules.
async fn secrets_rule(w: &World, mode: &str) {
    let pool = &w.f.store.pool;
    let set: Uuid =
        sqlx::query_scalar("SELECT id FROM guardrail_rule_sets WHERE layer='type_default'")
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
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable,patterns,kinds) VALUES($1,$2,91,'Secrets','secrets','pattern','{secret}','off','user_text',$3,'fail_closed','{generation}','deny','{}','{}')")
        .bind(Uuid::now_v7())
        .bind(set)
        .bind(mode)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

/// A response a stop rule cuts is refused: what a client received of it is
/// not judged by a model, so a monitor model rule makes no call and records
/// `skipped`. Beside a block rule (the whole response held, the stop
/// decided at its end) and alone (cut mid-stream, past the holdback), and
/// the pattern rules' rows as without it.
#[dbtest::test]
async fn a_stop_rule_s_cut_is_not_judged_by_a_monitor_model_rule(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "monitor", "fail_open").await;
    email_rule(&w, "stop", "fail_closed").await;
    *w.up.judge.lock().unwrap() = Some(verdict(&[("moderation", true, 0.9)]));
    let delivered = "calm words ".repeat(2_000);
    for (beside_block, answer) in [
        (true, "write to ana.lima@acme-corp.io".to_owned()),
        (false, format!("{delivered}write to ana.lima@acme-corp.io")),
    ] {
        if beside_block {
            secrets_rule(&w, "block").await;
        } else {
            let mut tx = w.f.store.pool.begin().await.unwrap();
            sqlx::query("UPDATE guardrail_rule_sets SET revision=revision+1")
                .execute(&mut *tx)
                .await
                .unwrap();
            sqlx::query("DELETE FROM guardrail_rules WHERE name='Secrets'")
                .execute(&mut *tx)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }
        // Decision rows are history: only this response's are compared.
        let before = output_events(&w).await.len();
        *w.up.answer.lock().unwrap() = answer;
        let (status, body, _) = chat(&w, true).await;
        assert_eq!(status, StatusCode::OK, "a stream opens before the cut");
        assert!(!body.contains("[DONE]"), "cut");
        recorded(&w, before + 2).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut events: Vec<_> = output_events(&w).await.into_iter().skip(before).collect();
        events.sort();
        let judge: Vec<_> = events.iter().filter(|e| e.1 == "llm_judge").collect();
        assert_eq!(
            judge,
            [&("skipped".to_owned(), "llm_judge".to_owned(), false)],
            "{beside_block}: {events:?}"
        );
        assert!(events.contains(&("stopped".into(), "pattern".into(), true)));
        assert!(
            w.up.judged.lock().unwrap().is_empty(),
            "no detector request"
        );
    }
}

/// A client that leaves during a slow judge's call leaves the check
/// `LEFT_BOUND`: then the model rules that got no verdict are decided as
/// calls not made, and the pattern rules' findings are kept.
#[dbtest::test]
async fn a_slow_judge_never_takes_the_pattern_findings_with_it(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "block", "fail_open").await;
    // Its own timeout past `LEFT_BOUND`: the client's leaving ends the call.
    let mut tx = w.f.store.pool.begin().await.unwrap();
    sqlx::query("UPDATE guardrail_rule_sets SET revision=revision+1")
        .execute(&mut *tx)
        .await
        .unwrap();
    let set: Uuid = sqlx::query_scalar(
        "DELETE FROM guardrail_rules WHERE detector_kind='llm_judge' RETURNING rule_set_id",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,detector_ref,categories,input_action,redact_scope,output_mode,on_error,threshold,timeout_ms,workloads,uninspectable) VALUES($1,$2,0,'Slow','moderation','llm_judge','company/judge','{moderation}','off','user_text','block','fail_open',0.5,20000,'{generation}','deny')")
        .bind(Uuid::now_v7())
        .bind(set)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    email_rule(&w, "monitor", "fail_open").await;
    *w.up.answer.lock().unwrap() = "write to ana.lima@acme-corp.io".into();
    w.up.delay_ms.store(15_000, Ordering::SeqCst);
    let mut response = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(format!("{}/v1/chat/completions", w.base))
        .bearer_auth(&w.token)
        .json(&json!({"model":"company/smart","stream":true,"messages":[{"role":"user","content":"hello"}]}))
        .send()
        .await
        .unwrap();
    let _ = response.chunk().await;
    for _ in 0..200 {
        if !w.up.judged.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert_eq!(w.up.judged.lock().unwrap().len(), 1, "the judge is asked");
    drop(response);
    let mut events = Vec::new();
    for _ in 0..400 {
        events = output_events(&w).await;
        if events.len() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    events.sort();
    assert_eq!(
        events,
        [
            ("monitored".into(), "pattern".into(), false),
            ("skipped".into(), "llm_judge".into(), false)
        ]
    );
}

/// A pattern rule that withholds the output first leaves every output model
/// rule one row: `skipped`, no call, also a monitor rule that shares its
/// call with a block rule.
#[dbtest::test]
async fn a_pattern_refusal_leaves_every_model_rule_one_skipped_row(pool: PgPool) {
    let w = world(pool).await;
    judge_output_rule(&w, "block", "fail_closed").await;
    super::judge_output_tests::output_rule(
        &w,
        "llm_judge",
        "company/judge",
        "prompt_injection",
        "monitor",
        "fail_open",
    )
    .await;
    email_rule(&w, "block", "fail_closed").await;
    *w.up.answer.lock().unwrap() = "write to ana.lima@acme-corp.io".into();
    let (status, body, _) = chat(&w, false).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    let mut events = recorded(&w, 3).await;
    events.sort();
    assert_eq!(
        events,
        [
            ("blocked".into(), "pattern".into(), true),
            ("skipped".into(), "llm_judge".into(), false),
            ("skipped".into(), "llm_judge".into(), false)
        ]
    );
    assert!(w.up.judged.lock().unwrap().is_empty(), "no call");
}
