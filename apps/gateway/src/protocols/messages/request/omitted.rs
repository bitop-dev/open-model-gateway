//! Documented Messages options and block fields outside the grammar (#562),
//! each taken only as its own omission and otherwise refused by name.
use super::*;

/// Documented options outside this grammar (#562), taken only as their own
/// omission: `null` (or the key's absence) asks for nothing the request would
/// not do without it, and `service_tier: "auto"` and `speed: "standard"` are
/// Anthropic's defaults, what an omission gets on every route. None of them
/// is forwarded; any other value is refused by name, never dropped.
pub(super) fn check_omitted(request: &Request) -> Result<()> {
    for (field, value, default) in [
        ("cache_control", &request.cache_control, None),
        ("container", &request.container, None),
        ("diagnostics", &request.diagnostics, None),
        ("inference_geo", &request.inference_geo, None),
        ("service_tier", &request.service_tier, Some("auto")),
        ("speed", &request.speed, Some("standard")),
    ] {
        if let Some(v) = value
            && default.is_none_or(|d| v != d)
        {
            return Err(invalid(field));
        }
    }
    Ok(())
}
/// Documented nullable fields of a block outside this grammar: present only
/// as `null`, their omission (a native route receives the block as sent).
pub(super) fn null_only(block: &Value, fields: &[&'static str]) -> Result<()> {
    match fields
        .iter()
        .find(|f| block.get(**f).is_some_and(|v| !v.is_null()))
    {
        Some(field) => Err(invalid(field)),
        None => Ok(()),
    }
}
