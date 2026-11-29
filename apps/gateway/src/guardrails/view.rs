//! Guardrail rules and effective policies as management JSON. Custom
//! patterns are shown only to readers of the layer's configuration.
use super::policy::*;
use serde_json::{Value, json};
use uuid::Uuid;

// --- Responses -----------------------------------------------------------------

/// A rule as JSON. `patterns` (and a judge rule's own rubric) are shown to
/// callers who may read the layer's configuration, else only their count
/// (and that it has one).
pub fn rule_json(id: Uuid, entry: &Entry, show_patterns: bool) -> Value {
    match entry {
        Entry::Rule(r) => {
            let mut detector = json!({
                "kind": r.detector.kind.as_str(),
                "egress": r.detector.kind.egress().as_str(),
                "categories": r.detector.categories.iter().map(|c| c.as_str()).collect::<Vec<_>>(),
                "pattern_count": r.detector.patterns.len(),
            });
            if show_patterns {
                detector["patterns"] = json!(r.detector.patterns);
            }
            // A judge rule's own rubric (#844): configuration text, shown to
            // whom custom patterns are shown; to others only that it has one.
            if let Some(rubric) = &r.detector.rubric {
                detector["has_rubric"] = json!(true);
                if show_patterns {
                    detector["rubric"] = json!(rubric);
                }
            }
            // A model rule's detector model (#843).
            if let Some(model) = r
                .detector
                .reference
                .as_ref()
                .filter(|_| r.detector.kind.model())
            {
                detector["model"] = json!(model);
            }
            // The kinds a personal-data rule looks for: configuration every
            // reader of the rule may see (labels, never patterns or text).
            if !r.detector.kinds.is_empty() {
                detector["kinds"] = json!(
                    r.detector
                        .kinds
                        .iter()
                        .map(|k| k.as_str())
                        .collect::<Vec<_>>()
                );
            }
            let mut v = json!({
                "id": id,
                "name": r.name,
                "protection": r.protection.as_str(),
                "detector": detector,
                "input": {"action": r.input_action.as_str(), "redact_scope": r.redact_scope.as_str()},
                "output": {"mode": r.output_mode.as_str()},
                "threshold": r.threshold.map(|t| f64::from(t) / 1000.0),
                "on_error": r.on_error.as_str(),
                "timeout_ms": r.timeout_ms,
                "workloads": r.workloads.iter().map(|w| w.as_str()).collect::<Vec<_>>(),
                "uninspectable": r.uninspectable.as_str(),
            });
            // What a model rule reads (#843), where it is written and where a
            // tightening names it: at the rule's top level.
            if r.detector.kind.model() {
                v["scope"] = json!(
                    r.detector
                        .scope
                        .unwrap_or(DetectorScope::NewContent)
                        .as_str()
                );
            }
            v
        }
        Entry::Tightens(target, t) => {
            let mut v = json!({"id": id, "tightens": target});
            if let Some(a) = t.input_action {
                v["input"] = json!({"action": a.as_str()});
            }
            if let Some(m) = t.output_mode {
                v["output"] = json!({"mode": m.as_str()});
            }
            if let Some(o) = t.on_error {
                v["on_error"] = json!(o.as_str());
            }
            if let Some(th) = t.threshold {
                v["threshold"] = json!(f64::from(th) / 1000.0);
            }
            if let Some(u) = t.uninspectable {
                v["uninspectable"] = json!(u.as_str());
            }
            if let Some(scope) = t.scope {
                v["scope"] = json!(scope.as_str());
            }
            v
        }
    }
}

/// The effective policy as JSON, with each entry's layer and revision.
pub fn effective_json(effective: &[EffectiveRule], show_patterns: impl Fn(Layer) -> bool) -> Value {
    Value::Array(
        effective
            .iter()
            .map(|e| {
                let mut v = match (&e.rule, e.tightens) {
                    (Some(rule), _) => rule_json(
                        e.id,
                        &Entry::Rule(Box::new(rule.clone())),
                        show_patterns(e.layer),
                    ),
                    (None, Some(target)) => json!({"id": e.id, "tightens": target}),
                    (None, None) => json!({"id": e.id}),
                };
                v["source"] = json!(e.layer.as_str());
                v["rule_set_id"] = json!(e.rule_set_id);
                v["revision"] = json!(e.revision);
                v["tightened_by"] = json!(e.tightened_by);
                v["active"] = json!(e.active());
                v["inactive_reason"] = json!(e.inactive_reason.map(InactiveReason::as_str));
                // A stop rule (or one a tightening made stop) whose custom
                // patterns this replica's window cannot hold: it fails under
                // its `on_error` instead of stopping (`guardrails::stop`).
                // The write path's own check (`write::stops_within`).
                let unbounded = e.rule.as_ref().is_some_and(|r| {
                    r.output_mode == OutputMode::Stop && !super::write::stops_within(r)
                });
                v["output_inactive_reason"] = json!(unbounded.then_some("pattern_unbounded"));
                v
            })
            .collect(),
    )
}

/// The categories a judge rule is written with: its built-in rubrics', and
/// `custom` alone by a rubric of its own.
const JUDGE_CATEGORIES: &[Category] = &[
    Category::Moderation,
    Category::PromptInjection,
    Category::PersonalData,
    Category::Custom,
];

/// What the gateway can run, for `GET /platform/guardrails/detectors`.
pub fn detectors_json() -> Value {
    let names = |v: &[&'static str]| json!(v);
    Value::Array(
        DetectorKind::ALL
            .iter()
            .map(|k| {
                let pattern = available::DETECTORS.contains(k);
                // A model detector a platform layer may name (#843, #844): its
                // categories (a judge's also `custom`, by a rubric of its
                // own), actions and output modes, as a write takes them.
                let model = available::MODEL_WRITES.contains(k);
                let (categories, actions, modes): (&[Category], &[InputAction], &[OutputMode]) =
                    if pattern {
                        (available::CATEGORIES, available::INPUT_ACTIONS, available::OUTPUT_MODES)
                    } else if *k == DetectorKind::LlmJudge && model {
                        (JUDGE_CATEGORIES, k.input_actions(), k.output_modes())
                    } else if model {
                        (available::systemone::CATEGORIES, k.input_actions(), k.output_modes())
                    } else {
                        (&[], &[], &[])
                    };
                let ready = pattern || model;
                json!({
                    "kind": k.as_str(),
                    "egress": k.egress().as_str(),
                    "available": ready,
                    "categories": names(&categories.iter().map(|c| c.as_str()).collect::<Vec<_>>()),
                    "input_actions": names(&actions.iter().map(|a| a.as_str()).collect::<Vec<_>>()),
                    "output_modes": names(&modes.iter().map(|m| m.as_str()).collect::<Vec<_>>()),
                    "workloads": if ready { names(&available::WORKLOADS.iter().map(|w| w.as_str()).collect::<Vec<_>>()) } else { json!([]) },
                    "scopes": if model { names(&DetectorScope::ALL.iter().map(|s| s.as_str()).collect::<Vec<_>>()) } else { json!([]) },
                })
            })
            .collect(),
    )
}
