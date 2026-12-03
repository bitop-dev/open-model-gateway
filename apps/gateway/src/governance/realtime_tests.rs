//! Realtime session accounting on a disposable database: composed validators,
//! window holds, extensions under budgets and tokens-per-minute, per-response
//! settlement, unpriced sessions and refused aggregate reconciliation.
use super::tests::db::{Fixture, amounts, fixture};
use super::*;
use crate::inference::{
    realtime::{RealtimeFinish, RealtimeUsage, ResponseBound, ResponseStatus},
    repository::AttemptTelemetry,
};
use serde_json::{Value, json};
use sqlx::PgPool;

fn line(meter: &str, amount: &str) -> Value {
    json!({"meter":meter,"microusd_per_batch":amount,"batch":1000000,"unit_label":"/M tokens","sku_label":"Line"})
}
fn na(meter: &str) -> Value {
    json!({"meter":meter,"not_applicable":true})
}
/// $4/$0.40/$16 text, $32/$0.40/$64 audio per M tokens; other meters NA.
fn lines() -> Value {
    json!([
        line("input_tokens", "4000000"),
        line("cache_read_tokens", "400000"),
        line("output_tokens", "16000000"),
        line("input_audio_tokens", "32000000"),
        line("cache_read_audio_tokens", "400000"),
        line("output_audio_tokens", "64000000"),
        na("cache_write_tokens"), na("cache_write_5m_tokens"), na("cache_write_1h_tokens"),
        na("output_images"), na("input_characters"), na("input_audio_seconds_ms"),
        na("output_audio_seconds_ms"), na("search_units"),
        {"meter":"requests","microusd_per_batch":"0","batch":1,"unit_label":"/request","sku_label":"Request"}
    ])
}
async fn realtime_model(f: &Fixture, price: Option<Value>) -> Deployment {
    sqlx::query("UPDATE models SET supported_protocols=ARRAY['realtime'] WHERE id=$1")
        .bind(f.model)
        .execute(&f.store.pool)
        .await
        .unwrap();
    if let Some(lines) = price {
        sqlx::query("INSERT INTO deployment_prices(id,deployment_id,input_token_limit,output_token_limit,pricing_version,price_lines,max_units) VALUES($1,$2,1000,100,3,$3,'{}')")
            .bind(Uuid::new_v4()).bind(f.deployment).bind(lines).execute(&f.store.pool).await.unwrap();
    }
    use crate::inference::repository::InferenceRepository;
    f.store
        .deployments(&f.principal, "company/smart")
        .await
        .unwrap()
        .remove(0)
}
fn admission(window: u32) -> WorkloadAdmission {
    WorkloadAdmission {
        kind: WorkloadKind::Realtime,
        output: OutputReservation::Requested(Some(window)),
        unit_ceilings: MeterUsage {
            requests: Some(1),
            ..MeterUsage::default()
        },
        image_input: false,
    }
}
fn finished(id: Uuid, unopened: bool) -> RealtimeFinish {
    RealtimeFinish {
        id,
        outcome: Outcome::Succeeded,
        error: None,
        elapsed_ms: 5,
        telemetry: AttemptTelemetry::default(),
        unopened_request: unopened,
        window: FULL,
        recorded_sequence: 0,
    }
}
/// Unknown context: input 1000 (the ceiling) per modality, output 100 →
/// 1000×($4 + $0.40 + $32 + $0.40)/M + 100×($16 + $64)/M = 44,800 µUSD.
const FULL: ResponseBound = ResponseBound {
    text_input: None,
    audio_input: None,
    output: 100,
};
const WINDOW: i64 = 44_800;
/// Admission: 256 text tokens of framing, no audio, output 100 →
/// 1024 + ceil(102.4) + 1600 + 6400 = 9,127 µUSD (356 tokens).
const ADMISSION: i64 = 9_127;
fn admitted() -> ResponseBound {
    ResponseBound::admission(100)
}
/// A context-sized window (text, audio input; output 100).
fn sized(text: u64, audio: u64) -> ResponseBound {
    ResponseBound {
        text_input: Some(text),
        audio_input: Some(audio),
        output: 100,
    }
}
const U: RealtimeUsage = RealtimeUsage {
    input_text_tokens: 10,
    cached_text_tokens: 4,
    input_audio_tokens: 20,
    cached_audio_tokens: 5,
    output_text_tokens: 10,
    output_audio_tokens: 40,
};
const RESPONSE: i64 = 3_228;

#[dbtest::test]
async fn composed_validators_accept_realtime_shapes_only(pool: PgPool) {
    let valid = |sql: &'static str, v: Value| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, bool>(sql)
                .bind(v)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    let lines_ok = |v: Value| valid("SELECT valid_price_lines($1)", v);
    assert!(lines_ok(lines()).await);
    // Base (0016 and earlier) behaviour is unchanged.
    assert!(lines_ok(json!([na("input_tokens")])).await);
    assert!(!lines_ok(json!([na("bogus")])).await);
    for bad in [
        json!([na("output_audio_tokens")]),
        json!([na("input_tokens"), {"meter":"output_audio_tokens","microusd_per_batch":"1","batch":1000,"unit_label":"/M tokens","sku_label":"A"}]),
        json!([na("input_tokens"), {"meter":"output_audio_tokens","microusd_per_batch":"1","batch":1000000,"unit_label":"/M tokens","sku_label":"A","min_prompt_tokens":10}]),
        json!([
            na("input_tokens"),
            line("output_audio_tokens", "1"),
            line("output_audio_tokens", "2")
        ]),
        json!([
            na("input_tokens"),
            line("output_audio_tokens", "1"),
            na("output_audio_tokens")
        ]),
        json!([na("input_tokens"), {"meter":"output_audio_tokens","not_applicable":true,"sku_label":"x"}]),
        json!([na("bogus"), line("output_audio_tokens", "1")]),
    ] {
        assert!(!lines_ok(bad.clone()).await, "{bad}");
        // Rust validation mirrors the database.
        assert!(
            serde_json::from_value::<PriceLines>(bad.clone()).is_err()
                || bad[0]["meter"] == "bogus",
            "{bad}"
        );
    }
    assert!(serde_json::from_value::<PriceLines>(lines()).is_ok());
    for (protocols, ok) in [
        (vec!["realtime"], true),
        (vec!["realtime", "chat_completions"], false),
        (vec!["realtime", "realtime"], false),
        (vec!["chat_completions", "responses"], true),
        (vec!["embeddings"], true),
    ] {
        let v: bool = sqlx::query_scalar("SELECT valid_model_protocols($1::text[])")
            .bind(&protocols)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(v, ok, "{protocols:?}");
        assert_eq!(ApiProtocol::valid_set(&protocols), ok, "{protocols:?}");
    }
    let mut components = serde_json::to_value(
        CostBreakdown::Realtime(Default::default(), Default::default(), Default::default())
            .to_value(),
    )
    .unwrap();
    assert!(valid("SELECT valid_cost_components($1)", components.clone()).await);
    components["output_audio_tokens_microusd"] = json!("x");
    assert!(!valid("SELECT valid_cost_components($1)", components.clone()).await);
    components
        .as_object_mut()
        .unwrap()
        .remove("output_audio_tokens_microusd");
    assert!(!valid("SELECT valid_cost_components($1)", components).await);
    assert!(
        valid(
            "SELECT valid_cost_components($1)",
            CostBreakdown::Metered(Default::default(), Default::default()).to_value()
        )
        .await
    );
}

#[dbtest::test]
async fn windows_extend_settle_and_finish_on_one_reservation(pool: PgPool) {
    let f = fixture(pool).await;
    let d = realtime_model(&f, Some(lines())).await;
    assert_eq!(
        realtime::window_output(&f.store, f.deployment, 4096)
            .await
            .unwrap(),
        100
    );
    assert_eq!(
        realtime::window_output(&f.store, f.deployment, 64)
            .await
            .unwrap(),
        64
    );
    let start = ExecutionStart {
        streamed: true,
        ..f.start()
    };
    admit_workload_for_deployment(&f.store, &start, &admission(100), 960, &d)
        .await
        .unwrap();
    assert_eq!(
        amounts(&f, start.id).await,
        ("pending".into(), Some(ADMISSION), None, false)
    );
    // Response 1 resizes the admission window to its context:
    // 300×4.4 + 100×32.4 + 8000 = 12,560 µUSD.
    realtime::reserve_window(
        &f.store,
        &f.principal,
        start.id,
        "company/smart",
        sized(300, 100),
        Some(admitted()),
    )
    .await
    .unwrap();
    assert_eq!(amounts(&f, start.id).await.1, Some(12_560));
    realtime::open_response(&f.store, start.id, 1, sized(300, 100))
        .await
        .unwrap();
    realtime::settle_response(
        &f.store,
        start.id,
        1,
        Some(ResponseStatus::Completed),
        Some(U),
        sized(300, 100),
    )
    .await
    .unwrap();
    assert_eq!(
        amounts(&f, start.id).await,
        ("pending".into(), Some(RESPONSE), None, false)
    );
    // Response 2 adds a window at the context cap; its usage is unknown and keeps it.
    realtime::reserve_window(
        &f.store,
        &f.principal,
        start.id,
        "company/smart",
        FULL,
        None,
    )
    .await
    .unwrap();
    assert_eq!(amounts(&f, start.id).await.1, Some(RESPONSE + WINDOW));
    realtime::open_response(&f.store, start.id, 2, FULL)
        .await
        .unwrap();
    realtime::settle_response(
        &f.store,
        start.id,
        2,
        Some(ResponseStatus::Completed),
        None,
        FULL,
    )
    .await
    .unwrap();
    // A response cannot settle twice.
    assert!(
        realtime::settle_response(&f.store, start.id, 2, None, Some(U), FULL)
            .await
            .is_err()
    );
    // An extension the client never used is released at the end.
    realtime::reserve_window(
        &f.store,
        &f.principal,
        start.id,
        "company/smart",
        FULL,
        None,
    )
    .await
    .unwrap();
    realtime::finish(&f.store, &finished(start.id, false))
        .await
        .unwrap();
    assert_eq!(
        amounts(&f, start.id).await,
        ("unknown".into(), Some(RESPONSE + WINDOW), None, false)
    );
    let (input, output): (Option<i64>, Option<i64>) =
        sqlx::query_as("SELECT input_tokens,output_tokens FROM inference_executions WHERE id=$1")
            .bind(start.id)
            .fetch_one(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(
        (input, output),
        (None, None),
        "a response with unknown usage keeps totals unknown"
    );
    // Aggregate manual reconciliation cannot reproduce per-response valuation.
    let usage = Usage {
        input_tokens: Some(1),
        output_tokens: Some(1),
        ..Usage::default()
    };
    assert_eq!(
        resolve_usage(
            &f.store,
            f.principal.workspace_id,
            start.id,
            usage,
            "invoice",
            f.owner
        )
        .await,
        Err(InferenceError::InvalidRequest)
    );
    // The totals triggers saw the same holds.
    let totals: (String,) = sqlx::query_as("SELECT (settled_microusd+held_microusd)::text FROM budget_totals WHERE scope_kind='workspace' AND scope_id=$1 AND period='lifetime'").bind(f.principal.workspace_id).fetch_one(&f.store.pool).await.unwrap();
    assert_eq!(totals.0, (RESPONSE + WINDOW).to_string());
}

#[dbtest::test]
async fn extensions_respect_budgets_tokens_per_minute_and_live_authorization(pool: PgPool) {
    let f = fixture(pool).await;
    let d = realtime_model(&f, Some(lines())).await;
    let start = ExecutionStart {
        streamed: true,
        ..f.start()
    };
    set_test_budget(
        &f.store.pool,
        "local",
        None,
        Some(f.principal.workspace_id),
        None,
        "month",
        Some(2 * WINDOW),
    )
    .await;
    admit_workload_for_deployment(&f.store, &start, &admission(100), 960, &d)
        .await
        .unwrap();
    realtime::reserve_window(
        &f.store,
        &f.principal,
        start.id,
        "company/smart",
        FULL,
        Some(admitted()),
    )
    .await
    .unwrap();
    realtime::reserve_window(
        &f.store,
        &f.principal,
        start.id,
        "company/smart",
        FULL,
        None,
    )
    .await
    .unwrap();
    assert_eq!(amounts(&f, start.id).await.1, Some(2 * WINDOW));
    assert_eq!(
        realtime::reserve_window(
            &f.store,
            &f.principal,
            start.id,
            "company/smart",
            FULL,
            None
        )
        .await,
        Err(InferenceError::BudgetExceeded(LimitScope::Workspace))
    );
    // Shrinking a reserved window only releases, even with no budget left.
    realtime::reserve_window(
        &f.store,
        &f.principal,
        start.id,
        "company/smart",
        admitted(),
        Some(FULL),
    )
    .await
    .unwrap();
    assert_eq!(amounts(&f, start.id).await.1, Some(WINDOW + ADMISSION));
    realtime::reserve_window(
        &f.store,
        &f.principal,
        start.id,
        "company/smart",
        FULL,
        Some(admitted()),
    )
    .await
    .unwrap();
    set_test_budget(
        &f.store.pool,
        "local",
        None,
        Some(f.principal.workspace_id),
        None,
        "month",
        None,
    )
    .await;
    // Tokens per minute: every window counts in the session's admission minute.
    f.policy("workspace_local_policies", None, Some(3 * 1100), None, None)
        .await;
    realtime::reserve_window(
        &f.store,
        &f.principal,
        start.id,
        "company/smart",
        FULL,
        None,
    )
    .await
    .unwrap();
    assert_eq!(
        realtime::reserve_window(
            &f.store,
            &f.principal,
            start.id,
            "company/smart",
            FULL,
            None
        )
        .await,
        Err(InferenceError::Busy)
    );
    f.policy("workspace_local_policies", None, None, None, None)
        .await;
    // So does a residency the session's route lacks, required after the
    // session was admitted (#893); lifting it lets the session go on.
    sqlx::query("INSERT INTO routing_policies(model_id,required_residency) VALUES($1,'eu')")
        .bind(f.model)
        .execute(&f.store.pool)
        .await
        .unwrap();
    let window = async || {
        realtime::reserve_window(
            &f.store,
            &f.principal,
            start.id,
            "company/smart",
            FULL,
            None,
        )
        .await
    };
    assert_eq!(window().await, Err(InferenceError::ModelUnavailable));
    sqlx::query("DELETE FROM routing_policies WHERE model_id=$1")
        .bind(f.model)
        .execute(&f.store.pool)
        .await
        .unwrap();
    // Losing the model ends extensions (already-admitted work may finish).
    sqlx::query("DELETE FROM workspace_model_grants WHERE model_id=$1")
        .bind(f.model)
        .execute(&f.store.pool)
        .await
        .unwrap();
    assert_eq!(
        realtime::reserve_window(
            &f.store,
            &f.principal,
            start.id,
            "company/smart",
            FULL,
            None
        )
        .await,
        Err(InferenceError::ModelUnavailable)
    );
    // An unopened forwarded request keeps its window as unknown.
    realtime::finish(&f.store, &finished(start.id, true))
        .await
        .unwrap();
    let state = amounts(&f, start.id).await;
    assert_eq!((state.0.as_str(), state.1), ("unknown", Some(WINDOW)));
}

#[dbtest::test]
async fn pricing_must_be_v3_and_unpriced_sessions_stay_unknown(pool: PgPool) {
    let f = fixture(pool).await;
    // Unpriced: admitted without budgets, every response unknown and unbounded.
    let d = realtime_model(&f, None).await;
    let start = ExecutionStart {
        streamed: true,
        ..f.start()
    };
    admit_workload_for_deployment(&f.store, &start, &admission(100), 960, &d)
        .await
        .unwrap();
    realtime::open_response(&f.store, start.id, 1, admitted())
        .await
        .unwrap();
    realtime::settle_response(
        &f.store,
        start.id,
        1,
        Some(ResponseStatus::Completed),
        Some(U),
        admitted(),
    )
    .await
    .unwrap();
    realtime::finish(&f.store, &finished(start.id, false))
        .await
        .unwrap();
    assert_eq!(
        amounts(&f, start.id).await,
        ("unknown".into(), None, None, true)
    );
    // Without a price nothing is known about its cost, not even a floor:
    // neither the response nor the session's unknown entry records one.
    let floor: Option<i64> = sqlx::query_scalar(
        "SELECT floor_microusd FROM realtime_responses WHERE execution_id=$1 AND sequence=1",
    )
    .bind(start.id)
    .fetch_one(&f.store.pool)
    .await
    .unwrap();
    assert_eq!(floor, None);
    assert_eq!(unknown_entry(&f, start.id).await, None);
    // Zero responses settle at a known zero.
    let empty = ExecutionStart {
        streamed: true,
        ..f.start()
    };
    admit_workload_for_deployment(&f.store, &empty, &admission(100), 960, &d)
        .await
        .unwrap();
    realtime::finish(&f.store, &finished(empty.id, false))
        .await
        .unwrap();
    assert_eq!(amounts(&f, empty.id).await.2, Some(0));
    // v1 prices cannot value audio tokens.
    f.price(1).await;
    let v1 = ExecutionStart {
        streamed: true,
        ..f.start()
    };
    assert_eq!(
        admit_workload_for_deployment(&f.store, &v1, &admission(50), 960, &d).await,
        Err(InferenceError::Configuration)
    );
}

/// The amount of the session's one `unknown` ledger entry.
async fn unknown_entry(f: &Fixture, id: Uuid) -> Option<i64> {
    sqlx::query_scalar(
        "SELECT amount_microusd FROM monetary_ledger WHERE execution_id=$1 AND kind='unknown'",
    )
    .bind(id)
    .fetch_one(&f.store.pool)
    .await
    .unwrap()
}

/// `(sequence, state, window)` of the session's response rows.
async fn response_rows(f: &Fixture, id: Uuid) -> Vec<(i32, String, Option<i64>)> {
    sqlx::query_as("SELECT sequence,state,window_hold_microusd FROM realtime_responses WHERE execution_id=$1 ORDER BY sequence")
        .bind(id)
        .fetch_all(&f.store.pool)
        .await
        .unwrap()
}
/// A session admitted on `d`.
async fn session_on(f: &Fixture, d: &Deployment) -> Uuid {
    let start = ExecutionStart {
        streamed: true,
        ..f.start()
    };
    admit_workload_for_deployment(&f.store, &start, &admission(100), 960, d)
        .await
        .unwrap();
    start.id
}
/// A session admitted on the priced realtime model.
async fn priced_session(f: &Fixture) -> Uuid {
    let d = realtime_model(f, Some(lines())).await;
    session_on(f, &d).await
}
fn unopened(id: Uuid, window: ResponseBound, recorded_sequence: i32) -> RealtimeFinish {
    RealtimeFinish {
        window,
        recorded_sequence,
        ..finished(id, true)
    }
}

/// Response 1 settled, then a forwarded request that never opened: the
/// request keeps its own window beside response 1's actual. A row that
/// exists, but is not a pending row the session never saw, does not stand in
/// for the request's window.
#[dbtest::test]
async fn a_settled_response_then_an_unopened_request(pool: PgPool) {
    let f = fixture(pool).await;
    let id = priced_session(&f).await;
    let w = sized(300, 100);
    realtime::reserve_window(
        &f.store,
        &f.principal,
        id,
        "company/smart",
        w,
        Some(admitted()),
    )
    .await
    .unwrap();
    realtime::open_response(&f.store, id, 1, w).await.unwrap();
    realtime::settle_response(&f.store, id, 1, Some(ResponseStatus::Completed), Some(U), w)
        .await
        .unwrap();
    realtime::reserve_window(&f.store, &f.principal, id, "company/smart", FULL, None)
        .await
        .unwrap();
    realtime::finish(&f.store, &unopened(id, FULL, 1))
        .await
        .unwrap();
    assert_eq!(
        response_rows(&f, id).await,
        vec![
            (1, "settled".into(), Some(12_560)),
            (2, "unknown".into(), Some(WINDOW))
        ]
    );
    assert_eq!(
        amounts(&f, id).await,
        ("unknown".into(), Some(WINDOW + RESPONSE), None, false)
    );
    // The proven floor: response 1's actual.
    assert_eq!(unknown_entry(&f, id).await, Some(RESPONSE));
}

/// A pending response the session recorded as open, and a forwarded request
/// besides it: two windows, one each. The session refuses such a request
/// (`RealtimeSession::reserve_window`); finishing does not rely on that.
#[dbtest::test]
async fn a_recorded_open_response_does_not_hold_an_unopened_request(pool: PgPool) {
    let f = fixture(pool).await;
    let id = priced_session(&f).await;
    realtime::open_response(&f.store, id, 1, admitted())
        .await
        .unwrap();
    realtime::finish(&f.store, &unopened(id, admitted(), 1))
        .await
        .unwrap();
    assert_eq!(
        response_rows(&f, id).await,
        vec![
            (1, "unknown".into(), Some(ADMISSION)),
            (2, "unknown".into(), Some(ADMISSION))
        ]
    );
    assert_eq!(
        amounts(&f, id).await,
        ("unknown".into(), Some(2 * ADMISSION), None, false)
    );
    assert_eq!(unknown_entry(&f, id).await, Some(0));
}

/// The unseen open's row and the request's window differ: the row's window
/// (the bound its open wrote) is retained, not the request's, whichever is
/// larger.
#[dbtest::test]
async fn an_unseen_open_keeps_its_own_window(pool: PgPool) {
    let f = fixture(pool).await;
    let d = realtime_model(&f, Some(lines())).await;
    for (row, request, held) in [(admitted(), FULL, ADMISSION), (FULL, admitted(), WINDOW)] {
        let id = session_on(&f, &d).await;
        realtime::open_response(&f.store, id, 1, row).await.unwrap();
        realtime::finish(&f.store, &unopened(id, request, 0))
            .await
            .unwrap();
        assert_eq!(
            response_rows(&f, id).await,
            vec![(1, "unknown".into(), Some(held))]
        );
        assert_eq!(
            amounts(&f, id).await,
            ("unknown".into(), Some(held), None, false)
        );
    }
}

/// `response.created` was recorded in the database, but the session never
/// learnt it (its open was cancelled or timed out as it committed), so it
/// finishes with the request still unopened. The response row is that
/// request's window: it is retained once, never again as an unopened one.
#[dbtest::test]
async fn an_open_the_session_did_not_record_is_held_once(pool: PgPool) {
    let f = fixture(pool).await;
    let d = realtime_model(&f, Some(lines())).await;
    let start = ExecutionStart {
        streamed: true,
        ..f.start()
    };
    admit_workload_for_deployment(&f.store, &start, &admission(100), 960, &d)
        .await
        .unwrap();
    realtime::open_response(&f.store, start.id, 1, admitted())
        .await
        .unwrap();
    realtime::finish(
        &f.store,
        &RealtimeFinish {
            window: admitted(),
            ..finished(start.id, true)
        },
    )
    .await
    .unwrap();
    assert_eq!(
        response_rows(&f, start.id).await,
        vec![(1, "unknown".into(), Some(ADMISSION))]
    );
    assert_eq!(
        amounts(&f, start.id).await,
        ("unknown".into(), Some(ADMISSION), None, false)
    );
    assert_eq!(unknown_entry(&f, start.id).await, Some(0));

    // Without that row the unopened request keeps its own window.
    let other = ExecutionStart {
        streamed: true,
        ..f.start()
    };
    admit_workload_for_deployment(&f.store, &other, &admission(100), 960, &d)
        .await
        .unwrap();
    realtime::finish(
        &f.store,
        &RealtimeFinish {
            window: admitted(),
            ..finished(other.id, true)
        },
    )
    .await
    .unwrap();
    assert_eq!(
        amounts(&f, other.id).await,
        ("unknown".into(), Some(ADMISSION), None, false)
    );
}

#[dbtest::test]
async fn lease_expiry_closes_open_responses_and_keeps_their_windows(pool: PgPool) {
    let f = fixture(pool).await;
    let d = realtime_model(&f, Some(lines())).await;
    let start = ExecutionStart {
        streamed: true,
        ..f.start()
    };
    admit_workload_for_deployment(&f.store, &start, &admission(100), 960, &d)
        .await
        .unwrap();
    realtime::open_response(&f.store, start.id, 1, admitted())
        .await
        .unwrap();
    sqlx::query("UPDATE governance_reservations SET lease_expires_at=now()-interval '1 second' WHERE execution_id=$1")
        .bind(start.id).execute(&f.store.pool).await.unwrap();
    assert_eq!(reconcile_expired(&f.store, 10).await.unwrap(), 1);
    assert_eq!(
        amounts(&f, start.id).await,
        ("unknown".into(), Some(ADMISSION), None, false)
    );
    let state: String =
        sqlx::query_scalar("SELECT state FROM realtime_responses WHERE execution_id=$1")
            .bind(start.id)
            .fetch_one(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(state, "unknown");
    // A late finish never overwrites the reconciled session.
    assert!(
        realtime::finish(&f.store, &finished(start.id, false))
            .await
            .is_err()
    );
}

#[dbtest::test]
async fn context_sized_windows_settle_known_and_flag_usage_above_them(pool: PgPool) {
    let f = fixture(pool).await;
    let d = realtime_model(&f, Some(lines())).await;
    let start = ExecutionStart {
        streamed: true,
        ..f.start()
    };
    admit_workload_for_deployment(&f.store, &start, &admission(100), 960, &d)
        .await
        .unwrap();
    let reserved = |id| {
        let pool = f.store.pool.clone();
        async move {
            sqlx::query_scalar::<_, Option<i64>>(
                "SELECT reserved_tokens FROM governance_reservations WHERE execution_id=$1",
            )
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    assert_eq!(reserved(start.id).await, Some(256 + 100));
    // Within its context-sized window: known, bounded.
    let w = sized(20, 25);
    realtime::reserve_window(
        &f.store,
        &f.principal,
        start.id,
        "company/smart",
        w,
        Some(admitted()),
    )
    .await
    .unwrap();
    assert_eq!(reserved(start.id).await, Some(45 + 100));
    realtime::open_response(&f.store, start.id, 1, w)
        .await
        .unwrap();
    realtime::settle_response(
        &f.store,
        start.id,
        1,
        Some(ResponseStatus::Completed),
        Some(U),
        w,
    )
    .await
    .unwrap();
    assert_eq!(
        amounts(&f, start.id).await,
        ("pending".into(), Some(RESPONSE), None, false)
    );
    // Audio input above the window's audio bound: valued, but unbounded.
    let small = sized(20, 19);
    realtime::reserve_window(
        &f.store,
        &f.principal,
        start.id,
        "company/smart",
        small,
        None,
    )
    .await
    .unwrap();
    realtime::open_response(&f.store, start.id, 2, small)
        .await
        .unwrap();
    realtime::settle_response(
        &f.store,
        start.id,
        2,
        Some(ResponseStatus::Completed),
        Some(U),
        small,
    )
    .await
    .unwrap();
    realtime::finish(&f.store, &finished(start.id, false))
        .await
        .unwrap();
    assert_eq!(
        amounts(&f, start.id).await,
        (
            "settled".into(),
            Some(2 * RESPONSE),
            Some(2 * RESPONSE),
            true
        )
    );
}

/// #497: an adapter that connects a realtime session with an idle upstream.
struct IdleRealtime;
#[async_trait::async_trait]
impl crate::providers::ProviderAdapter for IdleRealtime {
    fn id(&self) -> &'static str {
        "openai"
    }
    fn capabilities(&self) -> crate::inference::types::Capabilities {
        crate::inference::types::Capabilities {
            image_input: false,
            document_input: false,
            text_chat: false,
            streaming: false,
            tools: false,
        }
    }
    fn supports_protocol(&self, protocol: ApiProtocol) -> bool {
        protocol == ApiProtocol::Realtime
    }
    async fn execute(
        &self,
        _: &Deployment,
        _: ChatRequest,
    ) -> Result<crate::inference::types::ProviderOutput, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    async fn connect_realtime(
        &self,
        _: &Deployment,
        _: &crate::inference::realtime::RealtimeSetup,
    ) -> Result<crate::inference::realtime::RealtimeUpstream, InferenceError> {
        use futures_util::SinkExt;
        Ok(crate::inference::realtime::RealtimeUpstream {
            sink: Box::pin(
                futures_util::sink::drain::<String>()
                    .sink_map_err(|never: std::convert::Infallible| match never {}),
            ),
            events: Box::pin(futures_util::stream::pending()),
            config: Default::default(),
        })
    }
}

/// The exported count of one (stage, cause) series of the process-wide metrics.
async fn exported(stage: &str, cause: &str) -> u64 {
    let exposition = crate::metrics::METRICS.render(None).await;
    crate::db::accounting_failure::tests::exported_series(&exposition)
        .into_iter()
        .find(|(s, c, _)| (s.as_str(), c.as_str()) == (stage, cause))
        .map_or(0, |(_, _, n)| n)
}

/// A store of two connections whose acquire timeout outlasts every realtime
/// deadline, and an engine on it with the idle realtime adapter.
async fn realtime_engine(pool: &PgPool) -> (Store, crate::inference::Engine) {
    use crate::inference::{Engine, EngineLimits, realtime::RealtimeLimits};
    use std::time::Duration;
    let store = Store::new(
        sqlx::postgres::PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(Duration::from_secs(20))
            .connect_with((*pool.connect_options()).clone())
            .await
            .unwrap(),
    );
    let mut registry = crate::providers::ProviderRegistry::default();
    registry
        .register(std::sync::Arc::new(IdleRealtime))
        .unwrap();
    let engine = Engine::new(
        std::sync::Arc::new(store.clone()),
        registry,
        EngineLimits::default(),
    )
    .unwrap()
    .with_realtime_limits(RealtimeLimits {
        max_output_tokens: 100,
        ..RealtimeLimits::default()
    })
    .unwrap();
    (store, engine)
}

/// #497: each realtime accounting step whose own deadline elapses (window
/// reservation 5 s; response open, response settlement and session finish
/// 3 s; the detached finish of a dropped session 3 s) is counted once, at
/// `realtime_admission` (the window reservation) or `realtime_settlement`
/// (the others), naming what it waited on: the in-process gate,
/// a pooled connection, or the database. Before, none was counted.
#[dbtest::test]
async fn elapsed_realtime_accounting_deadlines_name_what_they_waited_on(pool: PgPool) {
    use crate::db::{
        accounting_failure::tests::{labels, signal_lines},
        diagnostics::{self, Handle},
    };
    use sqlx::Connection;
    use std::time::Duration;
    let f = fixture(pool.clone()).await;
    realtime_model(&f, Some(lines())).await;
    let (store, engine) = realtime_engine(&pool).await;
    let open = || engine.open_realtime(f.principal, "company/smart", Uuid::new_v4());
    let lock = || async {
        let mut blocker = sqlx::PgConnection::connect_with(&pool.connect_options())
            .await
            .unwrap();
        sqlx::raw_sql("BEGIN; LOCK TABLE governance_reservations IN ACCESS EXCLUSIVE MODE")
            .execute(&mut blocker)
            .await
            .unwrap();
        blocker
    };
    let unlock = |mut blocker: sqlx::PgConnection| async move {
        sqlx::query("ROLLBACK").execute(&mut blocker).await.unwrap();
        blocker.close().await.unwrap();
    };
    let gate = &store.lock_gates.settlement;
    let mut session = open().await.unwrap();

    // Opening a response waits for its session's reservation row.
    let blocker = lock().await;
    let handle = Handle::new();
    let opened = diagnostics::scope(handle.clone(), session.open_response("r1".into())).await;
    unlock(blocker).await;
    assert_eq!(opened, Err(InferenceError::Storage));
    assert_eq!(
        labels(&handle.signals()),
        [("realtime_settlement", "deadline_in_database")],
        "the response open"
    );
    session.open_response("r1".into()).await.unwrap();

    // Settling it waits at the settlement gate (every permit taken).
    let permits = gate.acquire_many(gate.available_permits() as u32).await;
    let handle = Handle::new();
    let settled = diagnostics::scope(
        handle.clone(),
        session.settle_response("r1", Some(ResponseStatus::Completed), None),
    )
    .await;
    drop(permits);
    assert_eq!(settled, Err(InferenceError::Storage));
    assert_eq!(
        labels(&handle.signals()),
        [("realtime_settlement", "deadline_in_queue")],
        "the response settlement"
    );
    session
        .settle_response("r1", Some(ResponseStatus::Completed), None)
        .await
        .unwrap();

    // The next window waits for a pooled connection (both are busy).
    let held = [
        store.pool.acquire().await.unwrap(),
        store.pool.acquire().await.unwrap(),
    ];
    let handle = Handle::new();
    let reserved = diagnostics::scope(handle.clone(), session.reserve_window(50)).await;
    drop(held);
    assert_eq!(reserved, Err(InferenceError::Storage));
    assert_eq!(
        labels(&handle.signals()),
        [("realtime_admission", "deadline_acquiring_connection")],
        "the window reservation"
    );

    // The session finish waits for its reservation row.
    let blocker = lock().await;
    let handle = Handle::new();
    let finished = diagnostics::scope(
        handle.clone(),
        session.finish(Outcome::Cancelled, None, None),
    )
    .await;
    unlock(blocker).await;
    assert_eq!(finished, Err(InferenceError::Storage));
    assert_eq!(
        labels(&handle.signals()),
        [("realtime_settlement", "deadline_in_database")],
        "the session finish"
    );

    // A dropped session finishes in a detached task: no request capture
    // reaches it, so the process-wide counter and the log show it. No other
    // test produces this pair.
    let dropped = open().await.unwrap();
    let capture = crate::log_capture_test::Capture::start();
    let pair = ("realtime_settlement", "deadline_in_queue");
    let before = exported(pair.0, pair.1).await;
    let permits = gate.acquire_many(gate.available_permits() as u32).await;
    drop(dropped);
    // The recorder counts before it logs: wait (bounded) for both.
    let logged = || {
        signal_lines(&capture.text())
            .into_iter()
            .filter(|(s, c)| (s.as_str(), c.as_str()) == pair)
            .count()
    };
    let mut after = before;
    for _ in 0..200 {
        after = exported(pair.0, pair.1).await;
        if after > before && logged() > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    drop(permits);
    assert_eq!(after, before + 1, "the detached finish is counted once");
    assert_eq!(logged(), 1, "and logged once");
}

/// #497: what an elapsed realtime deadline leaves held once the session ends
/// as the relay ends it (failed, `accounting_unavailable`), read from the
/// reservation row after the finish. This decides the stage: a deadline that
/// leaves money held until reconciliation is `realtime_settlement`.
#[dbtest::test]
async fn what_an_elapsed_realtime_deadline_leaves_held(pool: PgPool) {
    use sqlx::Connection;
    let f = fixture(pool.clone()).await;
    realtime_model(&f, Some(lines())).await;
    let (store, engine) = realtime_engine(&pool).await;
    let open = || engine.open_realtime(f.principal, "company/smart", Uuid::new_v4());
    let failed = Some(InferenceError::Storage);

    // The window reservation before `response.create` (both connections busy).
    let mut session = open().await.unwrap();
    let id = session.id();
    let held = [
        store.pool.acquire().await.unwrap(),
        store.pool.acquire().await.unwrap(),
    ];
    assert_eq!(
        session.reserve_window(50).await,
        Err(InferenceError::Storage)
    );
    drop(held);
    session.finish(Outcome::Failed, failed, None).await.unwrap();
    let reserve = amounts(&f, id).await;

    // The response open after the reserved `response.create` went upstream.
    let mut session = open().await.unwrap();
    let id = session.id();
    session.reserve_window(50).await.unwrap();
    let mut blocker = sqlx::PgConnection::connect_with(&pool.connect_options())
        .await
        .unwrap();
    sqlx::raw_sql("BEGIN; LOCK TABLE governance_reservations IN ACCESS EXCLUSIVE MODE")
        .execute(&mut blocker)
        .await
        .unwrap();
    assert_eq!(
        session.open_response("r1".into()).await,
        Err(InferenceError::Storage)
    );
    sqlx::query("ROLLBACK").execute(&mut blocker).await.unwrap();
    blocker.close().await.unwrap();
    session.finish(Outcome::Failed, failed, None).await.unwrap();
    let opened = amounts(&f, id).await;
    eprintln!("#497 after the deadline and the finish: reserve={reserve:?} open={opened:?}");
    // The window reservation rolled back and was never forwarded: the finish
    // settles the session and nothing stays held (`realtime_admission`).
    assert_eq!(reserve.0, "settled", "a reservation deadline holds nothing");
    // The forwarded request is unopened: its window stays held as unknown
    // cost until reconciliation (`realtime_settlement`).
    assert_eq!(
        opened.0, "unknown",
        "an open deadline leaves the window held"
    );
    assert!(opened.1.is_some_and(|held| held > 0), "with a held amount");
}

#[dbtest::test]
async fn reserve_window_excludes_gateway_batch_lines_and_counts_observed_excess(pool: PgPool) {
    let f = fixture(pool.clone()).await;
    let d = realtime_model(&f, Some(lines())).await;
    // A second model/deployment for chat completions and gateway-run batch lines.
    let chat_model = Uuid::new_v4();
    let chat_dep_id = Uuid::new_v4();
    let chat_price = Uuid::new_v4();
    sqlx::query("INSERT INTO models(id,public_name,supported_protocols) VALUES($1,'company/chat',ARRAY['chat_completions'])")
        .bind(chat_model)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO deployments(id,model_id,provider_connection_id,upstream_model,enabled) SELECT $1,$2,provider_connection_id,'mock-chat',true FROM deployments WHERE id=$3")
        .bind(chat_dep_id)
        .bind(chat_model)
        .bind(f.deployment)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO workspace_model_grants(workspace_id,model_id,source) VALUES($1,$2,'direct')",
    )
    .bind(f.principal.workspace_id)
    .bind(chat_model)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO deployment_prices(id,deployment_id,input_microusd_per_million,output_microusd_per_million,input_token_limit,output_token_limit,pricing_version) VALUES($1,$2,1000000,1000000,100,100,1)")
        .bind(chat_price)
        .bind(chat_dep_id)
        .execute(&pool)
        .await
        .unwrap();
    let chat_dep: Deployment = sqlx::query_as("SELECT d.id,p.provider,d.upstream_model,p.credential_ref,p.endpoint,p.region,m.supported_protocols FROM deployments d JOIN provider_connections p ON p.id=d.provider_connection_id JOIN models m ON m.id=d.model_id WHERE d.id=$1")
        .bind(chat_dep_id)
        .fetch_one(&pool)
        .await
        .unwrap();

    // Pin clock so all admissions land in the same UTC minute.
    let now = gateway_datetime_compat::UtcInstant::now();
    f.store.pin_admission_clock(now).unwrap();

    // TPM limit = 1500.
    f.policy("workspace_local_policies", None, Some(1500), None, None)
        .await;

    // Admit a realtime session: initial admission window holds 356 tokens (256 text + 100 output).
    let rt_start = ExecutionStart {
        streamed: true,
        ..f.start()
    };
    admit_workload_for_deployment(&f.store, &rt_start, &admission(100), 960, &d)
        .await
        .unwrap();

    // Admit a gateway-run batch envelope and a batch line (batch_job_id IS NOT NULL)
    // reserving 100+100=200 tokens (times 10 lines on envelope, plus a 200-token line
    // and manually inflated reserved_tokens=2000 on a second batch line) in the same minute.
    let input_file = Uuid::new_v4();
    let work_file = Uuid::new_v4();
    for fid in [input_file, work_file] {
        sqlx::query("INSERT INTO stored_files(id,object_key,purpose,workspace_id,created_by_api_key_id,backend,encryption_key_id) VALUES($1,'batch_input/'||$2::text||'/'||$1::text,'batch_input',$2,$3,'memory','memory')")
            .bind(fid)
            .bind(f.principal.workspace_id)
            .bind(f.principal.key_id)
            .execute(&pool)
            .await
            .unwrap();
    }
    let env_start = ExecutionStart {
        deployment_id: chat_dep_id,
        model: "company/chat".into(),
        ..f.start()
    };
    let mut outputs = std::collections::BTreeMap::new();
    outputs.insert(100u32, 10u32);
    let group = super::batch::LineGroup {
        deployment: chat_dep.clone(),
        model: "company/chat".into(),
        protocol: ApiProtocol::ChatCompletions,
        outputs,
        price_id: None,
    };
    let job = crate::jobs::NewBatch {
        id: Uuid::new_v4(),
        workspace_id: f.principal.workspace_id,
        api_key_id: f.principal.key_id,
        user_id: f.principal.user_id,
        deployment_id: chat_dep_id,
        execution_id: env_start.id,
        public_model: "company/chat",
        provider: &env_start.provider,
        poll_window: crate::jobs::BATCH_POLL_WINDOW,
        endpoint: crate::jobs::types::BatchEndpoint::ChatCompletions,
        mode: crate::jobs::BatchMode::Gateway,
        input_file_id: input_file,
        work_file_id: work_file,
        retry_limit: 0,
        requests: 10,
        window_hours: 24,
    };
    let (_, job_row) = super::batch::admit_batch(&f.store, &env_start, &[group], &job)
        .await
        .unwrap()
        .expect("committed");
    let runner = Uuid::new_v4();
    sqlx::query("UPDATE async_jobs SET runner_id=$2,runner_epoch=1,runner_lease_until=clock_timestamp()+interval '1 hour' WHERE id=$1")
        .bind(job_row.id)
        .bind(runner)
        .execute(&pool)
        .await
        .unwrap();
    let fence = crate::jobs::fence::BatchFence {
        job: job_row.id,
        runner,
        epoch: 1,
    };
    // Admit 8 batch lines (8 * 200 = 1600 tokens > 1500 TPM limit!).
    // Gateway-run batch lines must NOT count toward realtime TPM.
    for _ in 0..8 {
        let line_start = ExecutionStart {
            deployment_id: chat_dep_id,
            model: "company/chat".into(),
            ..f.start()
        };
        let mut req = super::tests::db::request();
        req.model = "company/chat".into();
        req.max_output_tokens = Some(100);
        super::batch::admit_line(
            &f.store,
            super::batch::LineContext {
                envelope: env_start.id,
                fence,
            },
            &line_start,
            &WorkloadAdmission {
                kind: WorkloadKind::Generation,
                output: OutputReservation::Requested(Some(100)),
                unit_ceilings: MeterUsage::default(),
                image_input: false,
            },
            30,
            &chat_dep,
            None,
            u32::MAX,
            false,
            Some(&req),
        )
        .await
        .unwrap();
    }

    // Resizing the realtime window from 356 to 400 tokens (sized(300, 0) + 100 output)
    // must SUCCEED: only 400 interactive tokens <= 1500 TPM (batch lines excluded).
    realtime::reserve_window(
        &f.store,
        &f.principal,
        rt_start.id,
        "company/smart",
        sized(300, 0),
        Some(admitted()),
    )
    .await
    .expect("gateway-run batch lines must not count against realtime TPM");

    // Now admit an interactive chat request reserving 200 tokens (100 input + 100 output),
    // and settle it with observed usage of 1000 input + 200 output = 1200 tokens
    // (exceeding reserved_tokens=200; rate_reserved_tokens = 1200).
    let chat_start = ExecutionStart {
        deployment_id: chat_dep_id,
        model: "company/chat".into(),
        ..f.start()
    };
    let mut chat_req = super::tests::db::request();
    chat_req.model = "company/chat".into();
    chat_req.max_output_tokens = Some(100);
    admit_for_deployment(&f.store, &chat_start, &chat_req, 30, &chat_dep)
        .await
        .unwrap();
    finish(
        &f.store,
        &ExecutionFinish {
            id: chat_start.id,
            outcome: Outcome::Succeeded,
            error: None,
            usage: Usage {
                input_tokens: Some(1000),
                output_tokens: Some(200),
                ..Usage::default()
            },
            elapsed_ms: 5,
        },
    )
    .await
    .unwrap();

    // Interactive minute consumption is now 400 (realtime) + 1200 (chat observed) = 1600 > 1500.
    // Resizing realtime from 400 to 500 (+100 -> 1700 > 1500) must be refused with Busy.
    // (Summing raw reserved_tokens would see 500 + 200 = 700 <= 1500 and wrongly allow it.)
    assert_eq!(
        realtime::reserve_window(
            &f.store,
            &f.principal,
            rt_start.id,
            "company/smart",
            sized(400, 0),
            Some(sized(300, 0)),
        )
        .await,
        Err(InferenceError::Busy),
        "observed excess tokens (rate_reserved_tokens) must count against realtime TPM"
    );
}

#[dbtest::test]
async fn realtime_queries_use_rate_counters_and_prune_partitions(pool: PgPool) {
    use super::partition_pruning_tests::executed_partitions;
    use gateway_datetime_compat::{SignedDuration, UtcInstant};

    sqlx::query("SELECT count(*) FROM omg_ensure_partitions(8, clock_timestamp())")
        .execute(&pool)
        .await
        .unwrap();
    let total_parts: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_inherits h JOIN pg_class p ON p.oid=h.inhparent WHERE p.relnamespace='public'::regnamespace AND p.relname='governance_reservations'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(total_parts >= 7);

    let f = fixture(pool.clone()).await;
    let d = realtime_model(&f, Some(lines())).await;

    // 1. Retained-window rate check reads rate_minute_counters and touches 0 history partitions.
    let now_min: UtcInstant =
        sqlx::query_scalar("SELECT date_trunc('minute', clock_timestamp(), 'UTC')")
            .fetch_one(&pool)
            .await
            .unwrap();
    let retained_plan: Value = sqlx::query_scalar(&format!(
        "EXPLAIN (ANALYZE, FORMAT JSON) {}",
        rates::MINUTE_TOKENS_RETAINED_SQL
    ))
    .bind(f.principal.workspace_id)
    .bind(f.principal.key_id)
    .bind(now_min)
    .bind(rates::RETAINED_MINUTES)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        executed_partitions(&retained_plan, "governance_reservations_p").is_empty()
            && executed_partitions(&retained_plan, "inference_executions_p").is_empty(),
        "retained minute check must not touch history partitions: {retained_plan}"
    );

    // 2. Aged session (> RETAINED_MINUTES old whose rate_minute_counters row was pruned):
    // fallback scan prunes to 1 partition of each history table and still enforces TPM.
    let old_ts: UtcInstant =
        sqlx::query_scalar("SELECT date_trunc('minute', clock_timestamp(), 'UTC') - interval '20 minutes' + interval '5 seconds'")
            .fetch_one(&pool)
            .await
            .unwrap();
    let old_min: UtcInstant = sqlx::query_scalar("SELECT date_trunc('minute', $1, 'UTC')")
        .bind(old_ts)
        .fetch_one(&pool)
        .await
        .unwrap();
    let old_store = Store::new(pool.clone());
    old_store.pin_admission_clock(old_ts).unwrap();
    f.policy("workspace_local_policies", None, Some(1_100), None, None)
        .await;
    let old_rt = ExecutionStart {
        streamed: true,
        ..f.start()
    };
    admit_workload_for_deployment(&old_store, &old_rt, &admission(100), 3_600, &d)
        .await
        .unwrap();
    assert!(
        rates::prune(&f.store, 1_000).await.unwrap() >= 1,
        "old minute counter row must be pruned"
    );
    // Expanding to 1100 tokens fits; a second 1100-token window must still be refused with Busy.
    realtime::reserve_window(
        &f.store,
        &f.principal,
        old_rt.id,
        "company/smart",
        FULL,
        Some(admitted()),
    )
    .await
    .unwrap();
    assert_eq!(
        realtime::reserve_window(
            &f.store,
            &f.principal,
            old_rt.id,
            "company/smart",
            FULL,
            None,
        )
        .await,
        Err(InferenceError::Busy),
        "aged session after counter prune must still enforce TPM via partition-pruned fallback"
    );
    let fallback_plan: Value = sqlx::query_scalar(&format!(
        "EXPLAIN (ANALYZE, FORMAT JSON) {}",
        rates::MINUTE_TOKENS_FALLBACK_SQL
    ))
    .bind(f.principal.workspace_id)
    .bind(f.principal.key_id)
    .bind(old_min)
    .bind(old_min + SignedDuration::minutes(1))
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        executed_partitions(&fallback_plan, "governance_reservations_p").len(),
        1,
        "fallback scan must prune governance_reservations to 1 of {total_parts} partitions"
    );
    assert_eq!(
        executed_partitions(&fallback_plan, "inference_executions_p").len(),
        1,
        "fallback scan must prune inference_executions to 1 of {total_parts} partitions"
    );

    // 3. Realtime UPDATEs across a month boundary each prune to 1 partition.
    let boundary: UtcInstant = sqlx::query_scalar(
        "SELECT omg_next_month(legacy_upper) FROM history_partitions WHERE parent='governance_reservations'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    let month_a = boundary - SignedDuration::seconds(1);
    let store_a = Store::new(pool.clone());
    store_a.pin_admission_clock(month_a).unwrap();
    f.policy("workspace_local_policies", None, None, None, None)
        .await;
    let rt_a = ExecutionStart {
        streamed: true,
        ..f.start()
    };
    admit_workload_for_deployment(&store_a, &rt_a, &admission(100), 960, &d)
        .await
        .unwrap();
    {
        let mut tx = pool.begin().await.unwrap();
        let p_res: Value = sqlx::query_scalar(&format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {}",
            realtime::RESERVE_WINDOW_UPDATE_SQL
        ))
        .bind(rt_a.id)
        .bind(100_i64)
        .bind(10_i64)
        .bind(false)
        .bind(month_a)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(
            executed_partitions(&p_res, "governance_reservations_p").len(),
            1
        );
        let p_settle: Value = sqlx::query_scalar(&format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {}",
            realtime::SETTLE_RESPONSE_UPDATE_SQL
        ))
        .bind(rt_a.id)
        .bind(0_i64)
        .bind(false)
        .bind(month_a)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(
            executed_partitions(&p_settle, "governance_reservations_p").len(),
            1
        );
        let meter_json = serde_json::to_value(MeterUsage {
            output_images: Some(0),
            input_characters: Some(0),
            input_audio_seconds_ms: Some(0),
            output_audio_seconds_ms: Some(0),
            search_units: Some(0),
            requests: Some(0),
            ..MeterUsage::default()
        })
        .unwrap();
        let p_fin_exec: Value = sqlx::query_scalar(&format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {}",
            realtime::FINISH_EXECUTION_UPDATE_SQL
        ))
        .bind(rt_a.id)
        .bind("succeeded")
        .bind(None::<&str>)
        .bind(Some(0_i64))
        .bind(Some(0_i64))
        .bind(5_i64)
        .bind(&meter_json)
        .bind(None::<&str>)
        .bind(None::<i64>)
        .bind(None::<i64>)
        .bind(month_a)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(
            executed_partitions(&p_fin_exec, "inference_executions_p").len(),
            1
        );
        let p_fin_res: Value = sqlx::query_scalar(&format!(
            "EXPLAIN (ANALYZE, FORMAT JSON) {}",
            realtime::FINISH_RESERVATION_UPDATE_SQL
        ))
        .bind(rt_a.id)
        .bind("settled")
        .bind(Some(0_i64))
        .bind(Some(0_i64))
        .bind(Some(0_i64))
        .bind(None::<Value>)
        .bind(false)
        .bind(None::<i64>)
        .bind(false)
        .bind(&meter_json)
        .bind(month_a)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(
            executed_partitions(&p_fin_res, "governance_reservations_p").len(),
            1
        );
        tx.rollback().await.unwrap();
    }
    realtime::reserve_window(
        &f.store,
        &f.principal,
        rt_a.id,
        "company/smart",
        FULL,
        Some(admitted()),
    )
    .await
    .unwrap();
    realtime::open_response(&f.store, rt_a.id, 1, FULL)
        .await
        .unwrap();
    realtime::settle_response(
        &f.store,
        rt_a.id,
        1,
        Some(ResponseStatus::Completed),
        Some(U),
        FULL,
    )
    .await
    .unwrap();
    realtime::finish(&f.store, &finished(rt_a.id, false))
        .await
        .unwrap();
    assert_eq!(amounts(&f, rt_a.id).await.0, "settled");
}
