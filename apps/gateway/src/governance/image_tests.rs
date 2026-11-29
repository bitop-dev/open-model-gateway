//! Image generation admission and settlement on a disposable database: v3
//! per-image variant tiers (OpenRouter FLUX style) and token pricing
//! (OpenAI gpt-image style), request-derived `n` ceilings, budgets, and
//! unpriced variants/meters.
use super::tests::db::{Fixture, amounts, fixture};
use super::*;
use crate::{
    billing::v3::Meter,
    inference::{
        error::LimitScope,
        images::{ImageRequest, ImageSize, ImageTier},
        repository::InferenceRepository,
        workload::Workload,
    },
    providers::images::meters,
};
use serde_json::{Value, json};
use sqlx::PgPool;

fn line(meter: Meter, amount: &str, batch: u64) -> Value {
    json!({"meter":meter.as_str(),"microusd_per_batch":amount,"batch":batch,"unit_label":meter.unit_label(batch).unwrap(),"sku_label":"Line"})
}
fn image(amount: &str, variant: &str) -> Value {
    let mut l = line(Meter::OutputImages, amount, 1);
    l["variant"] = json!(variant);
    l
}
fn na(meter: Meter) -> Value {
    json!({"meter":meter.as_str(),"not_applicable":true})
}
/// Character/audio/search meters are deliberately left unpriced: image
/// admission ceilings for them are zero, so they never make a hold unbounded.
fn flux_lines(images: Vec<Value>) -> Vec<Value> {
    let mut lines = vec![
        line(Meter::InputTokens, "0", 1_000_000),
        line(Meter::OutputTokens, "0", 1_000_000),
        na(Meter::CacheReadTokens),
        na(Meter::CacheWriteTokens),
        na(Meter::CacheWrite5mTokens),
        na(Meter::CacheWrite1hTokens),
        line(Meter::Requests, "0", 1),
    ];
    lines.extend(images);
    lines
}
async fn price(f: &Fixture, lines: Vec<Value>, input: i64, output: i64) {
    sqlx::query("INSERT INTO deployment_prices(id,deployment_id,input_token_limit,output_token_limit,pricing_version,price_lines,max_units) VALUES($1,$2,$3,$4,3,$5,'{}')").bind(Uuid::new_v4()).bind(f.deployment).bind(input).bind(output).bind(json!(lines)).execute(&f.store.pool).await.unwrap();
}
async fn images_model(f: &Fixture) -> Deployment {
    sqlx::query("UPDATE models SET supported_protocols=ARRAY['images'] WHERE id=$1")
        .bind(f.model)
        .execute(&f.store.pool)
        .await
        .unwrap();
    f.store
        .deployments(&f.principal, "company/smart")
        .await
        .unwrap()
        .remove(0)
}
async fn budget(f: &Fixture, amount: Option<i64>) {
    crate::governance::set_test_budget(
        &f.store.pool,
        "local",
        None,
        Some(f.principal.workspace_id),
        None,
        "month",
        amount,
    )
    .await;
}
fn request(n: u32) -> ImageRequest {
    ImageRequest {
        model: "company/smart".into(),
        prompt: "p".into(),
        n,
        size: Some(ImageSize::Tier(ImageTier::P768)),
        quality: None,
        seed: None,
        max_response_bytes: 1 << 20,
    }
}
fn usage(input: u64, output: u64, images: u64, variant: &str) -> Usage {
    Usage {
        input_tokens: Some(input),
        output_tokens: Some(output),
        billing: Some(BillingUsage {
            total_input_tokens: Some(input),
            uncached_input_tokens: Some(input),
            cache_read_input_tokens: Some(0),
            cache_write_input_tokens: Some(0),
            cache_write_default_input_tokens: Some(0),
            cache_write_5m_input_tokens: Some(0),
            cache_write_1h_input_tokens: Some(0),
        }),
        meters: Some(meters(Some(images))),
        output_image_variant: MeterVariant::new(variant),
        provider_cost_microusd: Some(20_500),
        provider_cost_is_charge: false,
        reasoning_tokens: None,
        reported_model: None,
        input_image_tokens: None,
    }
}
fn finished(id: Uuid, usage: Usage) -> ExecutionFinish {
    ExecutionFinish {
        id,
        outcome: Outcome::Succeeded,
        error: None,
        usage,
        elapsed_ms: 5,
    }
}

#[dbtest::test]
async fn per_image_tiers_hold_n_times_highest_variant_and_settle_the_billed_tier(pool: PgPool) {
    let f = fixture(pool).await;
    let deployment = images_model(&f).await;
    price(
        &f,
        flux_lines(vec![
            image("20500", "768"),
            image("24000", "1k"),
            image("303500", "4k"),
        ]),
        100,
        10_000,
    )
    .await;
    // n=2 × the highest tier (4K): exactly the budget.
    budget(&f, Some(607_000)).await;
    let start = f.start();
    admit_workload_for_deployment(&f.store, &start, &request(2).admission(), 30, &deployment)
        .await
        .unwrap();
    assert_eq!(
        amounts(&f, start.id).await,
        ("pending".into(), Some(607_000), None, false)
    );
    // Two 768 images; synthetic image tokens are free; cost is evidence only.
    finish(&f.store, &finished(start.id, usage(0, 8350, 2, "768")))
        .await
        .unwrap();
    assert_eq!(
        amounts(&f, start.id).await,
        ("settled".into(), Some(607_000), Some(41_000), false)
    );
    let row: (Value, Value, Option<String>, Option<i64>, String) = sqlx::query_as("SELECT r.cost_components,r.meter_usage,r.output_image_variant,r.provider_cost_microusd,e.workload_kind FROM governance_reservations r JOIN inference_executions e ON e.id=r.execution_id WHERE r.execution_id=$1").bind(start.id).fetch_one(&f.store.pool).await.unwrap();
    assert_eq!(row.0["output_images_microusd"], "41000");
    assert_eq!(row.1["output_images"], "2");
    assert_eq!(row.1["requests"], "1");
    assert_eq!(row.1["input_characters"], "0");
    assert_eq!(row.2.as_deref(), Some("768"));
    assert_eq!(row.3, Some(20_500));
    assert_eq!(row.4, "images");
    // 566,000 remain: one more image (303,500) fits, two do not.
    assert_eq!(
        admit_workload_for_deployment(
            &f.store,
            &f.start(),
            &request(2).admission(),
            30,
            &deployment
        )
        .await,
        Err(InferenceError::BudgetExceeded(LimitScope::Workspace))
    );
    admit_workload_for_deployment(
        &f.store,
        &f.start(),
        &request(1).admission(),
        30,
        &deployment,
    )
    .await
    .unwrap();
}

#[dbtest::test]
async fn token_priced_gpt_image_holds_token_ceilings_and_settles_tokens(pool: PgPool) {
    let f = fixture(pool).await;
    let deployment = images_model(&f).await;
    // gpt-image-1-mini style: $2/M text input, $0.20/M cached, $8/M image
    // output; the image count itself is free.
    price(
        &f,
        vec![
            line(Meter::InputTokens, "2000000", 1_000_000),
            line(Meter::OutputTokens, "8000000", 1_000_000),
            line(Meter::CacheReadTokens, "200000", 1_000_000),
            na(Meter::CacheWriteTokens),
            na(Meter::CacheWrite5mTokens),
            na(Meter::CacheWrite1hTokens),
            line(Meter::OutputImages, "0", 1),
            line(Meter::Requests, "0", 1),
        ],
        1000,
        4000,
    )
    .await;
    budget(&f, Some(1_000_000)).await;
    let start = f.start();
    let mut r = request(1);
    r.size = None;
    admit_workload_for_deployment(&f.store, &start, &r.admission(), 30, &deployment)
        .await
        .unwrap();
    // 1000 input × $2/M + 1000 cached × $0.20/M + 4000 output × $8/M.
    assert_eq!(amounts(&f, start.id).await.1, Some(2000 + 200 + 32_000));
    let mut observed = usage(9, 272, 1, "1024x1024");
    observed.provider_cost_microusd = None;
    finish(&f.store, &finished(start.id, observed))
        .await
        .unwrap();
    // ceil(9 × 2) + ceil(272 × 8) = 18 + 2176.
    assert_eq!(
        amounts(&f, start.id).await,
        ("settled".into(), Some(34_200), Some(2194), false)
    );
}

#[dbtest::test]
async fn unpriced_images_are_unbounded_and_unpriced_variants_stay_unknown(pool: PgPool) {
    let f = fixture(pool).await;
    let deployment = images_model(&f).await;
    // No output_images line at all: the image meter is unknown, not free.
    price(&f, flux_lines(vec![]), 100, 10_000).await;
    budget(&f, Some(10_000_000)).await;
    assert_eq!(
        admit_workload_for_deployment(
            &f.store,
            &f.start(),
            &request(1).admission(),
            30,
            &deployment
        )
        .await,
        Err(InferenceError::PriceUnbounded)
    );
    // Variant tiers without a matching line for the billed tier: the hold
    // is finite (closed set) but the settlement is unresolved.
    price(
        &f,
        flux_lines(vec![image("20500", "768"), image("303500", "4k")]),
        100,
        10_000,
    )
    .await;
    budget(&f, None).await;
    let start = f.start();
    admit_workload_for_deployment(&f.store, &start, &request(1).admission(), 30, &deployment)
        .await
        .unwrap();
    assert_eq!(amounts(&f, start.id).await.1, Some(303_500));
    finish(&f.store, &finished(start.id, usage(0, 4175, 1, "2k")))
        .await
        .unwrap();
    let (state, _, actual, unbounded) = amounts(&f, start.id).await;
    assert_eq!((state.as_str(), actual, unbounded), ("unknown", None, true));
}

/// An image edit's admission (`image_input`) as `ImageEditRequest` asks it.
fn edit_admission() -> WorkloadAdmission {
    WorkloadAdmission {
        image_input: true,
        ..request(1).admission()
    }
}
/// Text $1/M, image input $2/M (with `image_line`), output $1/M, free
/// images and requests.
fn edit_lines(image_line: bool) -> Vec<Value> {
    let mut lines = vec![
        line(Meter::InputTokens, "1000000", 1_000_000),
        line(Meter::OutputTokens, "1000000", 1_000_000),
        na(Meter::CacheReadTokens),
        na(Meter::CacheWriteTokens),
        na(Meter::CacheWrite5mTokens),
        na(Meter::CacheWrite1hTokens),
        line(Meter::OutputImages, "0", 1),
        line(Meter::Requests, "0", 1),
    ];
    if image_line {
        lines.push(line(Meter::InputImageTokens, "2000000", 1_000_000));
    }
    lines
}

/// The price an edit is admitted on is checked under the admission lock:
/// one without an image input rate, whatever the pre-admission read saw,
/// refuses it before anything is written.
#[dbtest::test]
async fn an_edit_is_admitted_only_on_a_pinned_price_that_rates_image_tokens(pool: PgPool) {
    let f = fixture(pool).await;
    let deployment = images_model(&f).await;
    let written = |f: &Fixture| {
        let pool = f.store.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM governance_reservations")
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    // The fixture's v1 price, then a v3 price without the line, then one
    // whose input limit is zero.
    assert_eq!(
        admit_workload_for_deployment(&f.store, &f.start(), &edit_admission(), 30, &deployment)
            .await,
        Err(InferenceError::ImageEditNotPriced)
    );
    price(&f, edit_lines(false), 1000, 1000).await;
    assert_eq!(
        admit_workload_for_deployment(&f.store, &f.start(), &edit_admission(), 30, &deployment)
            .await,
        Err(InferenceError::ImageEditNotPriced)
    );
    assert_eq!(written(&f).await, 0, "nothing written");
    // Generation on the same price is admitted as before.
    admit_workload_for_deployment(
        &f.store,
        &f.start(),
        &request(1).admission(),
        30,
        &deployment,
    )
    .await
    .unwrap();
    // With the line, the edit is held at both input rates on the limit.
    price(&f, edit_lines(true), 1000, 1000).await;
    let start = f.start();
    admit_workload_for_deployment(&f.store, &start, &edit_admission(), 30, &deployment)
        .await
        .unwrap();
    assert_eq!(amounts(&f, start.id).await.1, Some(1000 + 2000 + 1000));
    // Its provider reports no image count: unknown, hold kept, never text.
    let mut u = usage(300, 600, 1, "1024x1024");
    u.provider_cost_microusd = None;
    finish(&f.store, &finished(start.id, u)).await.unwrap();
    assert_eq!(
        amounts(&f, start.id).await,
        ("unknown".into(), Some(4000), None, false)
    );
    // An operator supplies the count: 9 text, 291 image tokens, 600 output.
    let wrong = Usage {
        input_image_tokens: Some(301),
        ..u
    };
    assert!(
        resolve_usage(
            &f.store,
            f.principal.workspace_id,
            start.id,
            wrong,
            "receipt:1",
            f.owner
        )
        .await
        .is_err(),
        "more image tokens than uncached input"
    );
    let resolved = Usage {
        input_image_tokens: Some(291),
        ..u
    };
    resolve_usage(
        &f.store,
        f.principal.workspace_id,
        start.id,
        resolved,
        "receipt:1",
        f.owner,
    )
    .await
    .unwrap();
    let (state, actual, image, components): (String, Option<i64>, Option<i64>, Value) =
        sqlx::query_as("SELECT state,actual_microusd,input_image_tokens,cost_components FROM governance_reservations WHERE execution_id=$1")
            .bind(start.id)
            .fetch_one(&f.store.pool)
            .await
            .unwrap();
    assert_eq!(
        (state.as_str(), actual, image),
        ("settled", Some(9 + 582 + 600), Some(291))
    );
    assert_eq!(components["input_image_tokens_microusd"], "582");
    // The audit event records the count supplied, and a replay naming
    // another count is the conflict any differing replay is.
    let metadata: Value = sqlx::query_scalar(
        "SELECT metadata FROM audit_events WHERE action='usage.reconciled' AND resource_id=$1",
    )
    .bind(start.id)
    .fetch_one(&f.store.pool)
    .await
    .unwrap();
    assert_eq!(metadata, json!({"input_image_tokens":"291"}));
    resolve_usage(
        &f.store,
        f.principal.workspace_id,
        start.id,
        resolved,
        "receipt:1",
        f.owner,
    )
    .await
    .unwrap();
    let other = Usage {
        input_image_tokens: Some(290),
        ..u
    };
    assert!(
        resolve_usage(
            &f.store,
            f.principal.workspace_id,
            start.id,
            other,
            "receipt:1",
            f.owner
        )
        .await
        .is_err(),
        "a replay with another count"
    );
    // A settled edit's count never changes (the 0088 guard, as 0104 has it).
    let changed = sqlx::query(
        "UPDATE governance_reservations SET input_image_tokens=1 WHERE execution_id=$1",
    )
    .bind(start.id)
    .execute(&f.store.pool)
    .await;
    assert!(
        changed
            .unwrap_err()
            .to_string()
            .contains("a settled reservation cannot change")
    );
}

/// Every edit has an image: a reported count of zero contradicts it, so the
/// cost stays unknown (never all text), and an operator cannot supply zero.
#[dbtest::test]
async fn a_zero_image_count_on_an_edit_is_unknown(pool: PgPool) {
    let f = fixture(pool).await;
    let deployment = images_model(&f).await;
    price(&f, edit_lines(true), 1000, 1000).await;
    let start = f.start();
    admit_workload_for_deployment(&f.store, &start, &edit_admission(), 30, &deployment)
        .await
        .unwrap();
    let mut u = usage(300, 600, 1, "1024x1024");
    u.provider_cost_microusd = None;
    u.input_image_tokens = Some(0);
    finish(&f.store, &finished(start.id, u)).await.unwrap();
    assert_eq!(amounts(&f, start.id).await.0, "unknown");
    assert!(
        resolve_usage(
            &f.store,
            f.principal.workspace_id,
            start.id,
            u,
            "receipt:1",
            f.owner
        )
        .await
        .is_err(),
        "zero refused on reconciliation"
    );
    let resolved = Usage {
        input_image_tokens: Some(291),
        ..u
    };
    resolve_usage(
        &f.store,
        f.principal.workspace_id,
        start.id,
        resolved,
        "receipt:1",
        f.owner,
    )
    .await
    .unwrap();
}
