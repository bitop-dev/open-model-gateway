//! Top-level Messages controls: `thinking`, and the top-level
//! `cache_control` (automatic prompt caching).
use super::*;

/// `adaptive` or `disabled` (with an optional `display`), `enabled` with a
/// budget of at least 1024 below the output maximum, or `between_tools`
/// (#562), which takes no other field.
pub(super) fn thinking(value: &Value, maximum: u32) -> Result<()> {
    if value["type"] == "between_tools" {
        return object(value, &["type"], "thinking").map_err(|_| invalid("thinking"));
    }
    object(value, &["type", "budget_tokens", "display"], "thinking")?;
    match value["type"].as_str() {
        Some("adaptive" | "disabled") if value.get("budget_tokens").is_none() => {}
        Some("enabled")
            if value["budget_tokens"]
                .as_u64()
                .is_some_and(|n| n >= 1024 && n < maximum as u64) => {}
        _ => return Err(invalid("thinking")),
    }
    if value
        .get("display")
        .is_some_and(|v| !v.is_null() && !matches!(v.as_str(), Some("summarized" | "omitted")))
    {
        return Err(invalid("thinking.display"));
    }
    Ok(())
}
/// The top-level `cache_control` (#562) is a cache hint under the same rule
/// as a block's: validated like one and one of `cache_controls`, so the cache
/// price gate and the hold see it where a route forwards hints, and every
/// route's rule for hints applies (forwarded natively, dropped on OpenAI-style
/// and local routes, refused on Bedrock). Kept for the native envelope.
/// `null` is its omission.
pub(super) fn automatic_cache(value: Option<Value>, options: &mut MessagesOptions) -> Result<()> {
    let Some(value) = value.filter(|v| !v.is_null()) else {
        return Ok(());
    };
    cache(&json!({ "cache_control": &value }), options)?;
    options.cache_control = Some(value);
    Ok(())
}
