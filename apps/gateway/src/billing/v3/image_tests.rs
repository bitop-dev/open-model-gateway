//! Image input tokens (`input_image_tokens`): valued only for an image edit,
//! whose uncached text input is its uncached input less them; held on the
//! full input ceiling.
use super::*;
use crate::billing::CostBreakdown;
use serde_json::json;

/// An images price: $5/M text input, $8/M image input, $30/M output,
/// cache categories not applicable, $0.01 per image.
fn price(image_line: bool) -> PriceLines {
    let mut v = vec![
        json!({"meter":"input_tokens","microusd_per_batch":"5000000","batch":1000000,"unit_label":"/M tokens","sku_label":"Text input"}),
        json!({"meter":"output_tokens","microusd_per_batch":"30000000","batch":1000000,"unit_label":"/M tokens","sku_label":"Image output"}),
        json!({"meter":"cache_read_tokens","not_applicable":true}),
        json!({"meter":"cache_write_tokens","not_applicable":true}),
        json!({"meter":"cache_write_5m_tokens","not_applicable":true}),
        json!({"meter":"cache_write_1h_tokens","not_applicable":true}),
        json!({"meter":"output_images","microusd_per_batch":"10000","batch":1,"unit_label":"/image","sku_label":"Image"}),
        json!({"meter":"requests","microusd_per_batch":"0","batch":1,"unit_label":"/request","sku_label":"Request"}),
    ];
    if image_line {
        v.push(json!({"meter":"input_image_tokens","microusd_per_batch":"8000000","batch":1000000,"unit_label":"/M tokens","sku_label":"Image input"}));
    }
    serde_json::from_value(json!(v)).unwrap()
}
/// An images request's ceilings: four images, one request, and zero for the
/// unit meters an image request cannot produce.
fn max() -> MaxUnits {
    serde_json::from_value(json!({"output_images":"4","requests":"1","input_characters":"0","input_audio_seconds_ms":"0","output_audio_seconds_ms":"0","search_units":"0"})).unwrap()
}
fn billing(total: u64) -> BillingUsage {
    BillingUsage {
        total_input_tokens: Some(total),
        uncached_input_tokens: Some(total),
        cache_read_input_tokens: Some(0),
        cache_write_input_tokens: Some(0),
        cache_write_default_input_tokens: Some(0),
        cache_write_5m_input_tokens: Some(0),
        cache_write_1h_input_tokens: Some(0),
    }
}
fn meters() -> MeterUsage {
    MeterUsage {
        output_images: Some(1),
        input_characters: Some(0),
        input_audio_seconds_ms: Some(0),
        output_audio_seconds_ms: Some(0),
        search_units: Some(0),
        requests: Some(1),
        output_video_seconds_ms: None,
    }
}
fn observe(lines: &PriceLines, image_input: Option<Option<u64>>) -> Valuation {
    let b = billing(1_300);
    let m = meters();
    value(
        lines,
        &max(),
        &Observed {
            billing: Some(&b),
            output_tokens: Some(6_240),
            meters: Some(&m),
            image_input,
            ..Default::default()
        },
    )
    .unwrap()
}

#[test]
fn an_edit_values_its_image_tokens_at_their_rate_and_the_rest_as_text() {
    let v = observe(&price(true), Some(Some(1_291)));
    let (c, m) = v.components.expect("complete");
    // 9 text tokens at $5/M, 1291 image tokens at $8/M, 6240 output at $30/M.
    assert_eq!(c.uncached_input_microusd, 45);
    assert_eq!(m.input_image_tokens_microusd, 10_328);
    assert_eq!(c.output_microusd, 187_200);
    assert_eq!(m.output_images_microusd, 10_000);
    assert_eq!(v.floor, 45 + 10_328 + 187_200 + 10_000);
    assert!(!v.violated);
    assert_eq!(
        CostBreakdown::Metered(c, m).to_value()["input_image_tokens_microusd"],
        "10328"
    );
}

#[test]
fn generation_ignores_the_image_line_and_an_old_price_is_unchanged() {
    // Generation (no edit) on a price with or without the line: every input
    // token at the input rate, no image component, as before the meter.
    for lines in [price(true), price(false)] {
        let v = observe(&lines, None);
        let (c, m) = v.components.expect("complete");
        assert_eq!(c.uncached_input_microusd, 6_500);
        assert_eq!(m.input_image_tokens_microusd, 0);
        assert!(
            CostBreakdown::Metered(c, m)
                .to_value()
                .get("input_image_tokens_microusd")
                .is_none()
        );
        assert!(!v.violated);
    }
}

#[test]
fn an_edit_without_a_rate_or_a_count_stays_unknown() {
    // No image line: an edit's image tokens are unpriced (the hold proves
    // nothing for them), so the cost is unknown and the hold kept.
    let v = observe(&price(false), Some(Some(1_291)));
    assert!(v.components.is_none());
    assert!(v.violated);
    // Unknown image count: neither part of the input can be valued.
    let v = observe(&price(true), Some(None));
    assert!(v.components.is_none());
    assert!(!v.violated);
    // More image tokens than uncached input: no split, unknown.
    let v = observe(&price(true), Some(Some(1_301)));
    assert!(v.components.is_none());
    // No image tokens at all: complete, all text.
    let v = observe(&price(true), Some(Some(0)));
    assert_eq!(v.components.unwrap().0.uncached_input_microusd, 6_500);
}

#[test]
fn the_hold_covers_an_edit_of_only_image_tokens() {
    let input_limit = 50_000;
    let output_limit = 10_000;
    let edit = bound_image_edit(&price(true), &max(), input_limit, output_limit)
        .unwrap()
        .unwrap();
    // Every input token at the image rate, beside the text rate on the same
    // ceiling, output and four images: at least the dearest possible charge.
    let all_image = 400_000 + 300_000 + 40_000;
    assert!(edit >= all_image, "{edit} < {all_image}");
    assert_eq!(edit, 250_000 + 400_000 + 300_000 + 40_000);
    // Without the line an edit's bound is unbounded; generation's is not.
    assert_eq!(
        bound_image_edit(&price(false), &max(), input_limit, output_limit).unwrap(),
        None
    );
    assert_eq!(
        bound(&price(false), &max(), input_limit, output_limit).unwrap(),
        Some(250_000 + 300_000 + 40_000)
    );
    assert_eq!(
        bound(&price(true), &max(), input_limit, output_limit).unwrap(),
        bound(&price(false), &max(), input_limit, output_limit).unwrap(),
        "generation's hold does not change with the line"
    );
}

#[test]
fn the_line_has_the_side_token_shape() {
    let ok = price(true);
    assert!(ok.meters().contains(&Meter::InputImageTokens));
    assert_eq!(
        serde_json::to_value(&ok)
            .unwrap()
            .as_array()
            .unwrap()
            .last()
            .unwrap()["meter"],
        "input_image_tokens"
    );
    for bad in [
        // Never alone, never tiered, never a variant, never twice.
        json!([{"meter":"input_image_tokens","microusd_per_batch":"1","batch":1000000,"unit_label":"/M tokens","sku_label":"I"}]),
        json!([{"meter":"requests","not_applicable":true},{"meter":"input_image_tokens","microusd_per_batch":"1","batch":1000000,"unit_label":"/M tokens","sku_label":"I","min_prompt_tokens":5}]),
        json!([{"meter":"requests","not_applicable":true},{"meter":"input_image_tokens","microusd_per_batch":"1","batch":1000000,"unit_label":"/M tokens","sku_label":"I","variant":"1K"}]),
        json!([{"meter":"requests","not_applicable":true},{"meter":"input_image_tokens","microusd_per_batch":"1","batch":1000,"unit_label":"/M tokens","sku_label":"I"}]),
        json!([{"meter":"requests","not_applicable":true},{"meter":"input_image_tokens","microusd_per_batch":"1","batch":1000000,"unit_label":"/M tokens","sku_label":"I"},{"meter":"input_image_tokens","microusd_per_batch":"2","batch":1000000,"unit_label":"/M tokens","sku_label":"J"}]),
    ] {
        assert!(
            serde_json::from_value::<PriceLines>(bad.clone()).is_err(),
            "{bad}"
        );
    }
    assert!(serde_json::from_value::<MaxUnits>(json!({"input_image_tokens":"5"})).is_err());
}
