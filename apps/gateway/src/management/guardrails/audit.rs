//! `guardrail_policy.updated` audit metadata: what a layer write changed,
//! and the closed vocabulary its keys may hold.
use super::*;

/// `guardrail_policy.updated`: the layer, its revision, and each entry's id,
/// what it refuses and what changes where its text goes and how it is
/// enforced (detector kind and model, scope, threshold, `on_error`,
/// `timeout_ms`); custom patterns and rubrics only as counts.
pub(super) async fn audit(
    tx: &mut Transaction<'_, Postgres>,
    u: &impl Actor,
    ws: Option<Uuid>,
    scope: Scope<'_>,
    revision: Option<i64>,
    local_only: Option<bool>,
    rules: &[StoredRule],
) -> std::result::Result<(), ApiError> {
    let summary: Vec<Value> = rules
        .iter()
        .map(|r| match &r.entry {
            // What a rule refuses: its actions, what it does with content it
            // cannot read, and the workloads it covers (naming a never-read
            // one with Block switches that workload off).
            // Where its text goes and how it is enforced: the detector and its
            // model (a catalog name, configuration), what the model reads,
            // its threshold, `on_error` and timeout.
            Entry::Rule(rule) => json!({"id": r.id, "action": rule.input_action.as_str(), "output_mode": rule.output_mode.as_str(),
                "uninspectable": rule.uninspectable.as_str(), "workloads": rule.workloads.iter().map(|w| w.as_str()).collect::<Vec<_>>(),
                "detector": rule.detector.kind.as_str(), "model": rule.detector.reference, "scope": rule.detector.scope.map(|s| s.as_str()),
                "threshold": rule.threshold.map(|t| f64::from(t) / 1000.0), "on_error": rule.on_error.as_str(), "timeout_ms": rule.timeout_ms}),
            Entry::Tightens(target, t) => json!({"id": r.id, "tightens": target, "action": t.input_action.map(|a| a.as_str()), "output_mode": t.output_mode.map(|m| m.as_str()),
                "uninspectable": t.uninspectable.map(|u| u.as_str()), "scope": t.scope.map(|s| s.as_str()),
                "threshold": t.threshold.map(|v| f64::from(v) / 1000.0), "on_error": t.on_error.map(|o| o.as_str())}),
        })
        .collect();
    let patterns: usize = rules
        .iter()
        .map(|r| match &r.entry {
            Entry::Rule(rule) => rule.detector.patterns.len(),
            Entry::Tightens(..) => 0,
        })
        .sum();
    // A judge rule's own rubric is configuration text, audited as custom
    // pattern text is: a count, never the text.
    let rubrics = rules
        .iter()
        .filter(|r| matches!(&r.entry, Entry::Rule(rule) if rule.detector.rubric.is_some()))
        .count();
    let mut metadata = json!({
        "layer": scope.layer().as_str(),
        "revision": revision,
        "rules": summary,
        "custom_patterns": patterns,
        "custom_rubrics": rubrics,
        "count": rules.len(),
        "reset": revision.is_none(),
    });
    if let Some(l) = local_only {
        metadata["local_only"] = json!(l);
    }
    if let Scope::Type(k) = scope {
        metadata["kind"] = json!(k);
    }
    let (kind, id) = match scope {
        Scope::Type(_) => ("workspace_type", None),
        Scope::Override(w) | Scope::Local(w) => ("workspace", Some(w)),
    };
    resources::audit(tx, u, ws, "guardrail_policy.updated", kind, id, metadata).await
}

/// `guardrail_policy.updated` audit metadata, key by key: each entry's id, the
/// platform rule a tightening entry names, its closed codes (action, output
/// mode, uninspectable, workloads, detector, scope, `on_error`), its detector
/// model's catalog name, threshold and timeout; the layer, revision and
/// flags; pattern and rubric counts. Never a rule's name, a custom pattern
/// or a rubric.
pub(in crate::management) fn audit_field(action: &str, k: &str, v: &Value) -> bool {
    if action != "guardrail_policy.updated" {
        return false;
    }
    match k {
        "layer" => v.as_str().is_some_and(|s| {
            matches!(s, "type_default" | "workspace_override" | "workspace_local")
        }),
        "revision" => v.is_null() || v.is_u64(),
        "custom_patterns" | "custom_rubrics" => v.is_u64(),
        "local_only" | "reset" => v.is_boolean(),
        "rules" => v.as_array().is_some_and(|rules| {
            rules.len() <= crate::guardrails::policy::MAX_RULES
                && rules.iter().all(|r| r.as_object().is_some_and(audit_rule))
        }),
        _ => false,
    }
}

/// One entry of `guardrail_policy.updated`'s `rules` ([`audit_field`]).
fn audit_rule(o: &serde_json::Map<String, Value>) -> bool {
    use crate::guardrails::policy::{DetectorKind, DetectorScope, OnError, Workload};
    let closed = |k: &str, parse: fn(&str) -> bool| {
        o.get(k)
            .is_none_or(|v| v.is_null() || v.as_str().is_some_and(parse))
    };
    let id = |k: &str| {
        o.get(k)
            .and_then(Value::as_str)
            .is_some_and(|id| Uuid::parse_str(id).is_ok())
    };
    o.keys().all(|k| {
        matches!(
            k.as_str(),
            "id" | "tightens"
                | "action"
                | "output_mode"
                | "uninspectable"
                | "workloads"
                | "detector"
                | "model"
                | "scope"
                | "threshold"
                | "on_error"
                | "timeout_ms"
        )
    }) && id("id")
        && (o.get("tightens").is_none() || id("tightens"))
        && closed("action", |s| {
            matches!(s, "off" | "monitor" | "redact" | "block")
        })
        && closed("output_mode", |s| {
            matches!(s, "off" | "monitor" | "stop" | "block")
        })
        && closed("uninspectable", |s| matches!(s, "allow" | "deny"))
        && closed("detector", |s| DetectorKind::parse(s).is_some())
        && closed("scope", |s| DetectorScope::parse(s).is_some())
        && closed("on_error", |s| OnError::parse(s).is_some())
        && closed("model", crate::guardrails::write::valid_model_name)
        && o.get("threshold")
            .is_none_or(|v| v.is_null() || v.as_f64().is_some_and(|t| (0.0..=1.0).contains(&t)))
        && o.get("timeout_ms")
            .is_none_or(|v| v.is_null() || v.is_u64())
        && o.get("workloads").is_none_or(|w| {
            w.as_array().is_some_and(|w| {
                w.len() <= 8
                    && w.iter()
                        .all(|w| w.as_str().is_some_and(|w| Workload::parse(w).is_some()))
            })
        })
}
