//! Write validation and tighten-only composition of guardrail layers.
use super::*;
use serde_json::{Value, json};

fn compile(p: &str) -> bool {
    crate::guardrails::patterns::valid(p)
}
fn body(local_only: Option<bool>, rules: Value) -> LayerIn {
    let mut v = json!({"rules": rules});
    if let Some(l) = local_only {
        v["local_only"] = json!(l);
    }
    serde_json::from_value(v).unwrap()
}
fn secrets(action: &str) -> Value {
    json!({"name":"Secrets","protection":"secrets","detector":{"kind":"pattern","categories":["secret"]},"input":{"action":action}})
}
fn write(
    layer: Layer,
    platform: Option<&RuleSet>,
    current: Option<&RuleSet>,
    b: LayerIn,
) -> Result<(Option<bool>, Vec<StoredRule>), Refusal> {
    let foreign = HashSet::new();
    validate(
        b,
        &WriteContext {
            layer,
            platform,
            current,
            foreign_ids: &foreign,
            compile: &compile,
            // The detector models the catalog serves in these tests:
            // company/guard, and company/off, disabled.
            model: &|name, _| match name {
                "company/guard" => Some(true),
                "company/off" => Some(false),
                _ => None,
            },
        },
    )
}
fn set(layer: Layer, local_only: Option<bool>, rules: Vec<StoredRule>) -> RuleSet {
    RuleSet {
        id: Uuid::now_v7(),
        layer,
        revision: 1,
        local_only,
        rules,
    }
}
fn platform_with(action: &str, local_only: bool) -> RuleSet {
    let (_, rules) = write(
        Layer::TypeDefault,
        None,
        None,
        body(Some(local_only), json!([secrets(action)])),
    )
    .unwrap();
    set(Layer::TypeDefault, Some(local_only), rules)
}
fn only_rule(s: &RuleSet) -> (Uuid, &Rule) {
    match &s.rules[0].entry {
        Entry::Rule(r) => (s.rules[0].id, r),
        Entry::Tightens(..) => panic!("a rule"),
    }
}

#[test]
fn a_secrets_rule_gets_the_designs_defaults() {
    let p = platform_with("block", false);
    let (_, r) = only_rule(&p);
    assert_eq!(r.input_action, InputAction::Block);
    assert_eq!(r.output_mode, OutputMode::Off);
    assert_eq!(r.on_error, OnError::FailClosed, "block rules fail closed");
    assert_eq!(r.redact_scope, RedactScope::UserText);
    assert_eq!(
        r.workloads,
        BTreeSet::from([Workload::Generation, Workload::Embeddings])
    );
    assert_eq!(r.uninspectable, Uninspectable::Deny);
    let m = platform_with("monitor", false);
    assert_eq!(
        only_rule(&m).1.on_error,
        OnError::FailOpen,
        "monitor rules fail open"
    );
    assert_eq!(p.local_only, Some(false));
}

#[test]
fn personal_data_rules_name_their_kinds_each_once() {
    let personal = |kinds: Value| json!({"name":"Personal data","protection":"personal_data","detector":{"kind":"pattern","categories":["personal_data"],"kinds":kinds},"input":{"action":"block"}});
    let ok = write(
        Layer::TypeDefault,
        None,
        None,
        body(Some(false), json!([personal(json!(["email", "ip"]))])),
    )
    .unwrap();
    let Entry::Rule(rule) = &ok.1[0].entry else {
        panic!("a rule")
    };
    assert_eq!(rule.detector.kinds, BTreeSet::from([Kind::Email, Kind::Ip]));
    // No "all kinds": a personal-data rule names at least one; each once,
    // from the known set; no other rule names any.
    let mut no_kinds = personal(json!([]));
    for bad in [
        no_kinds.clone(),
        {
            no_kinds["detector"]
                .as_object_mut()
                .unwrap()
                .remove("kinds");
            no_kinds
        },
        personal(json!(["email", "email"])),
        personal(json!(["passport"])),
        json!({"name":"Secrets","protection":"secrets","detector":{"kind":"pattern","categories":["secret"],"kinds":["email"]},"input":{"action":"block"}}),
    ] {
        assert_eq!(
            write(
                Layer::TypeDefault,
                None,
                None,
                body(Some(false), json!([bad.clone()]))
            )
            .unwrap_err(),
            Refusal::Invalid,
            "{bad}"
        );
    }
}

#[test]
fn rules_that_need_a_later_phase_are_refused_not_stored() {
    let variants = [
        json!({"detector":{"kind":"external","categories":["secret"]}}),
        json!({"workloads":["audio_speech"]}),
        json!({"workloads":["generation","rerank"]}),
    ];
    for v in variants {
        let mut rule = secrets("block");
        for (k, val) in v.as_object().unwrap() {
            if k == "input" {
                rule["input"] = val.clone();
            } else {
                rule[k] = val.clone();
            }
        }
        for layer in [Layer::TypeDefault, Layer::WorkspaceLocal] {
            let lo = (layer != Layer::WorkspaceLocal).then_some(false);
            assert_eq!(
                write(layer, None, None, body(lo, json!([rule.clone()]))).unwrap_err(),
                Refusal::DetectorUnavailable,
                "{v} on {layer:?}"
            );
        }
    }
    // A model rule does not cut a stream: `stop` is a pattern rule's mode.
    assert_eq!(
        write(
            Layer::TypeDefault,
            None,
            None,
            body(
                Some(false),
                json!([systemone(json!({"output":{"mode":"stop"}}))])
            )
        )
        .unwrap_err(),
        Refusal::DetectorUnavailable
    );
}

#[test]
fn local_only_refuses_egress_on_write_before_availability() {
    let rule = json!({"name":"Mod","protection":"moderation","detector":{"kind":"systemone","categories":["moderation"]},"input":{"action":"block"}});
    // On the platform layer that sets it.
    assert_eq!(
        write(
            Layer::WorkspaceOverride,
            None,
            None,
            body(Some(true), json!([rule.clone()]))
        )
        .unwrap_err(),
        Refusal::EgressNotAllowed
    );
    assert_eq!(
        write(
            Layer::WorkspaceOverride,
            None,
            None,
            body(Some(false), json!([rule.clone()]))
        )
        .unwrap_err(),
        Refusal::DetectorField(DetectorField::Model),
        "without local_only: a System One rule needs its detector model"
    );
    // On a local layer under it.
    let closed = platform_with("monitor", true);
    let open = platform_with("monitor", false);
    assert_eq!(
        write(
            Layer::WorkspaceLocal,
            Some(&closed),
            None,
            body(None, json!([rule.clone()]))
        )
        .unwrap_err(),
        Refusal::EgressNotAllowed
    );
    assert_eq!(
        write(
            Layer::WorkspaceLocal,
            Some(&open),
            None,
            body(None, json!([rule]))
        )
        .unwrap_err(),
        Refusal::DetectorField(DetectorField::Kind),
        "a model rule is the platform's"
    );
    // The pattern detector sends nothing out.
    assert!(
        write(
            Layer::WorkspaceLocal,
            Some(&closed),
            None,
            body(None, json!([secrets("block")]))
        )
        .is_ok()
    );
    // `local_only` belongs to platform layers.
    assert_eq!(
        write(
            Layer::WorkspaceLocal,
            Some(&open),
            None,
            body(Some(true), json!([]))
        )
        .unwrap_err(),
        Refusal::Invalid
    );
}

#[test]
fn a_platform_layer_states_local_only_on_every_write() {
    // A PUT replaces the layer: an omitted `local_only` is refused, never
    // stored as `false` (which would lift a type default's restriction).
    for layer in [Layer::TypeDefault, Layer::WorkspaceOverride] {
        assert_eq!(
            write(layer, None, None, body(None, json!([secrets("block")]))).unwrap_err(),
            Refusal::Invalid
        );
        for stated in [false, true] {
            assert_eq!(
                write(layer, None, None, body(Some(stated), json!([])))
                    .unwrap()
                    .0,
                Some(stated)
            );
        }
    }
}

#[test]
fn a_local_layer_tightens_but_never_loosens_a_platform_rule() {
    let p = platform_with("monitor", false);
    let (target, _) = only_rule(&p);
    let tighten = |v: Value| {
        let mut e = json!({"tightens": target});
        for (k, val) in v.as_object().unwrap() {
            e[k] = val.clone();
        }
        write(
            Layer::WorkspaceLocal,
            Some(&p),
            None,
            body(None, json!([e])),
        )
    };
    assert!(tighten(json!({"input":{"action":"block"}})).is_ok());
    assert!(
        tighten(json!({"input":{"action":"monitor"},"on_error":"fail_closed"})).is_ok(),
        "same action, stricter failure"
    );
    assert_eq!(
        tighten(json!({"input":{"action":"off"}})).unwrap_err(),
        Refusal::LoosenNotAllowed(target)
    );
    assert_eq!(
        tighten(json!({"input":{"action":"redact"}})).unwrap_err(),
        Refusal::RedactGenerationOnly,
        "the platform rule covers embeddings too"
    );
    assert_eq!(
        tighten(json!({"threshold":0.5})).unwrap_err(),
        Refusal::Invalid,
        "pattern rules have no threshold"
    );
    assert_eq!(
        tighten(json!({"name":"x","input":{"action":"block"}})).unwrap_err(),
        Refusal::Invalid,
        "only what it tightens"
    );
    assert_eq!(
        tighten(json!({})).unwrap_err(),
        Refusal::Invalid,
        "something to tighten"
    );
    let block = platform_with("block", false);
    let (strict, _) = only_rule(&block);
    let e = json!({"tightens": strict, "input": {"action": "monitor"}});
    assert_eq!(
        write(
            Layer::WorkspaceLocal,
            Some(&block),
            None,
            body(None, json!([e]))
        )
        .unwrap_err(),
        Refusal::LoosenNotAllowed(strict)
    );
    let e = json!({"tightens": strict, "on_error": "fail_open"});
    assert_eq!(
        write(
            Layer::WorkspaceLocal,
            Some(&block),
            None,
            body(None, json!([e]))
        )
        .unwrap_err(),
        Refusal::LoosenNotAllowed(strict)
    );
    // A platform rule is never redefined or tightened from a platform layer.
    let mut copy = secrets("off");
    copy["id"] = json!(target);
    assert_eq!(
        write(
            Layer::WorkspaceLocal,
            Some(&p),
            None,
            body(None, json!([copy]))
        )
        .unwrap_err(),
        Refusal::LoosenNotAllowed(target)
    );
    let e = json!({"tightens": target, "input": {"action": "block"}});
    assert_eq!(
        write(
            Layer::TypeDefault,
            None,
            None,
            body(Some(false), json!([e]))
        )
        .unwrap_err(),
        Refusal::Invalid
    );
    // An unknown platform rule, and two entries for one rule.
    let e = json!({"tightens": Uuid::now_v7(), "input": {"action": "block"}});
    assert_eq!(
        write(
            Layer::WorkspaceLocal,
            Some(&p),
            None,
            body(None, json!([e]))
        )
        .unwrap_err(),
        Refusal::Invalid
    );
    let e = json!({"tightens": target, "input": {"action": "block"}});
    assert_eq!(
        write(
            Layer::WorkspaceLocal,
            Some(&p),
            None,
            body(None, json!([e.clone(), e]))
        )
        .unwrap_err(),
        Refusal::Invalid
    );
}

#[test]
fn composition_takes_the_stricter_value_so_a_stale_entry_never_loosens() {
    let p = platform_with("monitor", false);
    let (target, _) = only_rule(&p);
    let (_, local) = write(
        Layer::WorkspaceLocal,
        Some(&p),
        None,
        body(
            None,
            json!([{"tightens": target, "input": {"action": "block"}}, secrets("monitor")]),
        ),
    )
    .unwrap();
    let local = set(Layer::WorkspaceLocal, None, local);
    let eff = compose(Some(&p), Some(&local));
    assert_eq!(
        eff.len(),
        2,
        "the platform rule (tightened) and the local rule"
    );
    assert_eq!(eff[0].id, target);
    assert_eq!(
        eff[0].rule.as_ref().unwrap().input_action,
        InputAction::Block
    );
    assert_eq!(eff[0].tightened_by, vec![local.rules[0].id]);
    assert_eq!(eff[1].layer, Layer::WorkspaceLocal);
    // The platform rule later became stricter than the entry: the entry, now
    // weaker, changes nothing.
    let mut stricter = p.clone();
    if let Entry::Rule(r) = &mut stricter.rules[0].entry {
        r.input_action = InputAction::Block;
        r.on_error = OnError::FailClosed;
    }
    let stale = set(
        Layer::WorkspaceLocal,
        None,
        vec![StoredRule {
            id: Uuid::now_v7(),
            entry: Entry::Tightens(
                target,
                Tightening {
                    input_action: Some(InputAction::Monitor),
                    on_error: Some(OnError::FailOpen),
                    ..Default::default()
                },
            ),
        }],
    );
    let eff = compose(Some(&stricter), Some(&stale));
    let r = eff[0].rule.as_ref().unwrap();
    assert_eq!(
        (r.input_action, r.on_error),
        (InputAction::Block, OnError::FailClosed)
    );
    // The platform rule was removed: the entry stays, inactive.
    let empty = set(Layer::TypeDefault, Some(false), Vec::new());
    let eff = compose(Some(&empty), Some(&stale));
    assert_eq!(eff.len(), 1);
    assert!(!eff[0].active());
    assert_eq!(
        eff[0].inactive_reason,
        Some(InactiveReason::TightenedRuleMissing)
    );
    assert_eq!(eff[0].tightens, Some(target));
}

#[test]
fn local_only_makes_an_egress_rule_inactive_when_composing() {
    // A local rule written (by an earlier release, or before the platform set
    // `local_only`) with a detector that sends text out.
    let mut rule = only_rule(&platform_with("block", false)).1.clone();
    rule.detector.kind = DetectorKind::Systemone;
    rule.detector.categories = BTreeSet::from([Category::Moderation]);
    let local = set(
        Layer::WorkspaceLocal,
        None,
        vec![
            StoredRule {
                id: Uuid::now_v7(),
                entry: Entry::Rule(Box::new(rule)),
            },
            platform_with("block", false).rules[0].clone(),
        ],
    );
    let open = compose(Some(&platform_with("monitor", false)), Some(&local));
    // Without `local_only` the egress rule is allowed, but this release
    // cannot run it: it is never shown active (and fails under its on_error).
    assert_eq!(open[1].inactive_reason, Some(InactiveReason::NotRunnable));
    assert!(open[0].active() && open[2].active());
    let closed = compose(Some(&platform_with("monitor", true)), Some(&local));
    assert_eq!(closed.len(), 3, "never dropped");
    assert_eq!(
        closed[1].inactive_reason,
        Some(InactiveReason::EgressNotAllowed)
    );
    assert!(
        closed[0].active() && closed[2].active(),
        "local rules keep running"
    );
}

#[test]
fn custom_patterns_are_counted_per_layer_and_compiled() {
    let custom = |patterns: Vec<String>| json!({"name":"DLP","protection":"custom","detector":{"kind":"pattern","categories":["custom"],"patterns":patterns},"input":{"action":"block"}});
    let ok = write(
        Layer::TypeDefault,
        None,
        None,
        body(Some(false), json!([custom(vec![r"PROJECT-\d{4}".into()])])),
    );
    assert!(ok.is_ok());
    let thirty: Vec<String> = (0..30).map(|i| format!("code{i}")).collect();
    assert_eq!(
        write(
            Layer::TypeDefault,
            None,
            None,
            body(Some(false), json!([custom(thirty.clone()), custom(thirty)]))
        )
        .unwrap_err(),
        Refusal::Invalid,
        "50 per layer"
    );
    assert_eq!(
        write(
            Layer::TypeDefault,
            None,
            None,
            body(Some(false), json!([custom(vec!["(unclosed".into()])]))
        )
        .unwrap_err(),
        Refusal::PatternInvalid
    );
    assert_eq!(
        write(
            Layer::TypeDefault,
            None,
            None,
            body(Some(false), json!([custom(vec!["a".repeat(513)])]))
        )
        .unwrap_err(),
        Refusal::Invalid,
        "512 bytes each"
    );
    assert_eq!(
        write(
            Layer::TypeDefault,
            None,
            None,
            body(Some(false), json!([custom(vec![])]))
        )
        .unwrap_err(),
        Refusal::Invalid,
        "a custom rule has patterns"
    );
    let mut built_in = secrets("block");
    built_in["detector"]["patterns"] = json!(["x"]);
    assert_eq!(
        write(
            Layer::TypeDefault,
            None,
            None,
            body(Some(false), json!([built_in]))
        )
        .unwrap_err(),
        Refusal::Invalid,
        "built-in categories carry none"
    );
    // Shown to readers of the layer's configuration, else counted.
    let (_, rules) = ok.unwrap();
    let hidden = rule_json(rules[0].id, &rules[0].entry, false);
    assert_eq!(hidden["detector"]["pattern_count"], 1);
    assert!(hidden["detector"].get("patterns").is_none());
    assert!(!hidden.to_string().contains("PROJECT"));
    assert_eq!(
        rule_json(rules[0].id, &rules[0].entry, true)["detector"]["patterns"],
        json!([r"PROJECT-\d{4}"])
    );
}

#[test]
fn ids_are_kept_assigned_or_refused() {
    let p = platform_with("block", false);
    let (id, _) = only_rule(&p);
    let mut same = secrets("monitor");
    same["id"] = json!(id);
    let (_, rules) = write(
        Layer::TypeDefault,
        None,
        Some(&p),
        body(Some(false), json!([same.clone(), secrets("block")])),
    )
    .unwrap();
    assert_eq!(rules[0].id, id, "an existing rule keeps its id");
    assert_ne!(rules[1].id, id);
    assert_eq!(
        write(
            Layer::TypeDefault,
            None,
            Some(&p),
            body(Some(false), json!([same.clone(), same]))
        )
        .unwrap_err(),
        Refusal::Invalid,
        "one entry per id"
    );
    let mut invented = secrets("block");
    invented["id"] = json!(Uuid::now_v7());
    assert_eq!(
        write(
            Layer::TypeDefault,
            None,
            Some(&p),
            body(Some(false), json!([invented]))
        )
        .unwrap_err(),
        Refusal::Invalid
    );
    let too_many: Vec<Value> = (0..=MAX_RULES).map(|_| secrets("block")).collect();
    assert_eq!(
        write(
            Layer::TypeDefault,
            None,
            None,
            body(Some(false), json!(too_many))
        )
        .unwrap_err(),
        Refusal::Invalid
    );
}

#[test]
fn malformed_rules_are_plain_invalid() {
    for bad in [
        json!({"protection":"secrets","detector":{"kind":"pattern","categories":["secret"]},"input":{"action":"block"}}),
        json!({"name":"","protection":"secrets","detector":{"kind":"pattern","categories":["secret"]},"input":{"action":"block"}}),
        json!({"name":"x","protection":"secrets","detector":{"kind":"pattern","categories":[]},"input":{"action":"block"}}),
        json!({"name":"x","protection":"secrets","detector":{"kind":"pattern","categories":["secret","secret"]},"input":{"action":"block"}}),
        json!({"name":"x","protection":"secrets","detector":{"kind":"pattern","categories":["secret"]}}),
        json!({"name":"x","protection":"secrets","detector":{"kind":"pattern","categories":["secret"]},"input":{"action":"block"},"timeout_ms":100}),
        json!({"name":"x","protection":"secrets","detector":{"kind":"pattern","categories":["secret"]},"input":{"action":"block"},"extra":1}),
        json!({"name":"x","protection":"nope","detector":{"kind":"pattern","categories":["secret"]},"input":{"action":"block"}}),
    ] {
        assert_eq!(
            write(
                Layer::TypeDefault,
                None,
                None,
                body(Some(false), json!([bad.clone()]))
            )
            .unwrap_err(),
            Refusal::Invalid,
            "{bad}"
        );
    }
}

#[test]
fn null_and_positional_forms_are_refused() {
    // A positional array is never read into an object, at any level.
    assert!(serde_json::from_value::<LayerIn>(json!([false, []])).is_err());
    for bad in [
        json!({"name":"x","protection":"secrets","detector":["pattern",["secret"]],"input":{"action":"block"}}),
        json!({"name":"x","protection":"secrets","detector":{"kind":"pattern","categories":["secret"]},"input":["block"]}),
        json!({"name":"x","protection":"secrets","detector":{"kind":"pattern","categories":["secret"]},"input":{"action":"block"},"output":[]}),
        json!(["x", "secrets"]),
        // Null only where the schema allows it (threshold, timeout_ms).
        json!({"name":"x","protection":"secrets","detector":{"kind":"pattern","categories":["secret"]},"input":{"action":"block","redact_scope":null}}),
        json!({"name":"x","protection":"secrets","detector":{"kind":"pattern","categories":["secret"]},"input":{"action":"block"},"output":null}),
        json!({"name":"x","protection":"secrets","detector":{"kind":"pattern","categories":["secret"]},"input":{"action":"block"},"workloads":null}),
    ] {
        assert_eq!(
            write(
                Layer::TypeDefault,
                None,
                None,
                body(Some(false), json!([bad.clone()]))
            )
            .unwrap_err(),
            Refusal::Invalid,
            "{bad}"
        );
    }
    let ok = json!({"name":"x","protection":"secrets","detector":{"kind":"pattern","categories":["secret"]},"input":{"action":"block"},"threshold":null,"timeout_ms":null});
    assert!(
        write(
            Layer::TypeDefault,
            None,
            None,
            body(Some(false), json!([ok]))
        )
        .is_ok()
    );
    assert!(
        serde_json::from_value::<LayerIn>(json!({"local_only":null,"rules":[]}))
            .map(|b| validate(
                b,
                &WriteContext {
                    layer: Layer::TypeDefault,
                    platform: None,
                    current: None,
                    foreign_ids: &HashSet::new(),
                    compile: &compile,
                    model: &|_, _| None,
                }
            ))
            .unwrap()
            .is_err()
    );
}

#[test]
fn uninspectable_allow_is_the_weaker_value() {
    // A platform rule that lets unreadable content through.
    let allow = {
        let mut r = secrets("block");
        r["uninspectable"] = json!("allow");
        r["workloads"] = json!(["generation", "images"]);
        let (_, rules) = write(
            Layer::TypeDefault,
            None,
            None,
            body(Some(false), json!([r])),
        )
        .unwrap();
        set(Layer::TypeDefault, Some(false), rules)
    };
    let (target, rule) = only_rule(&allow);
    assert_eq!(rule.uninspectable, Uninspectable::Allow);
    let tighten = |p: &RuleSet, target: Uuid, v: &str| {
        write(
            Layer::WorkspaceLocal,
            Some(p),
            None,
            body(None, json!([{"tightens": target, "uninspectable": v}])),
        )
    };
    // allow -> deny is a tightening; composition takes deny.
    let (_, local) = tighten(&allow, target, "deny").unwrap();
    let local = set(Layer::WorkspaceLocal, None, local);
    let eff = compose(Some(&allow), Some(&local));
    assert_eq!(
        eff[0].rule.as_ref().unwrap().uninspectable,
        Uninspectable::Deny
    );
    // deny -> allow is a loosening; so is allow on a tightening at all.
    let deny = platform_with("block", false);
    let (strict, _) = only_rule(&deny);
    assert_eq!(
        tighten(&deny, strict, "allow").unwrap_err(),
        Refusal::LoosenNotAllowed(strict)
    );
    assert_eq!(
        tighten(&allow, target, "allow").unwrap_err(),
        Refusal::LoosenNotAllowed(target)
    );
    // A stored entry composed under a platform rule that is already deny
    // changes nothing, and never makes it allow.
    let stale = set(
        Layer::WorkspaceLocal,
        None,
        vec![StoredRule {
            id: Uuid::now_v7(),
            entry: Entry::Tightens(
                strict,
                Tightening {
                    uninspectable: Some(Uninspectable::Allow),
                    ..Default::default()
                },
            ),
        }],
    );
    let eff = compose(Some(&deny), Some(&stale));
    assert_eq!(
        eff[0].rule.as_ref().unwrap().uninspectable,
        Uninspectable::Deny
    );
}

#[test]
fn rules_may_name_the_workloads_this_release_never_reads() {
    for workload in ["images", "audio_transcriptions", "realtime"] {
        let mut r = secrets("block");
        r["workloads"] = json!([workload]);
        assert!(
            write(
                Layer::TypeDefault,
                None,
                None,
                body(Some(false), json!([r]))
            )
            .is_ok(),
            "{workload}"
        );
    }
    for workload in ["rerank", "systemone", "audio_speech"] {
        let mut r = secrets("block");
        r["workloads"] = json!([workload]);
        assert_eq!(
            write(
                Layer::TypeDefault,
                None,
                None,
                body(Some(false), json!([r]))
            )
            .unwrap_err(),
            Refusal::DetectorUnavailable,
            "{workload}"
        );
    }
}

#[test]
fn a_redact_rule_covers_generation_only() {
    let write_rule = |r: Value| {
        write(
            Layer::TypeDefault,
            None,
            None,
            body(Some(false), json!([r])),
        )
    };
    // Without workloads, a redact rule covers generation (not embeddings).
    let (_, rules) = write_rule(secrets("redact")).unwrap();
    let Entry::Rule(rule) = &rules[0].entry else {
        panic!("a rule")
    };
    assert_eq!(rule.input_action, InputAction::Redact);
    assert_eq!(rule.workloads, BTreeSet::from([Workload::Generation]));
    assert_eq!(rule.on_error, OnError::FailClosed);
    for scope in ["user_text", "latest_user_turn", "all"] {
        let mut r = secrets("redact");
        r["input"]["redact_scope"] = json!(scope);
        assert!(write_rule(r).is_ok(), "{scope}");
    }
    for workloads in [json!(["generation", "embeddings"]), json!(["images"])] {
        let mut r = secrets("redact");
        r["workloads"] = workloads.clone();
        assert_eq!(
            write_rule(r).unwrap_err(),
            Refusal::RedactGenerationOnly,
            "{workloads}"
        );
    }
    // A tightening to redact: only of a platform rule that covers
    // generation alone.
    let tighten = |p: &RuleSet, target: Uuid| {
        write(
            Layer::WorkspaceLocal,
            Some(p),
            None,
            body(
                None,
                json!([{"tightens": target, "input": {"action": "redact"}}]),
            ),
        )
    };
    let both = platform_with("monitor", false);
    let (target, _) = only_rule(&both);
    assert_eq!(
        tighten(&both, target).unwrap_err(),
        Refusal::RedactGenerationOnly
    );
    let mut generation = secrets("monitor");
    generation["workloads"] = json!(["generation"]);
    let (_, rules) = write_rule(generation).unwrap();
    let only = set(Layer::TypeDefault, Some(false), rules);
    let (target, _) = only_rule(&only);
    assert!(tighten(&only, target).is_ok());
}

#[test]
fn a_tightening_to_redact_never_makes_its_platform_rule_unrunnable() {
    // Written against a platform rule that covered generation alone, which
    // later came to cover embeddings too: the rule runs as the platform set
    // it, active, never as one this release cannot run.
    let mut generation = secrets("monitor");
    generation["workloads"] = json!(["generation"]);
    let (_, rules) = write(
        Layer::TypeDefault,
        None,
        None,
        body(Some(false), json!([generation])),
    )
    .unwrap();
    let platform = set(Layer::TypeDefault, Some(false), rules);
    let (target, _) = only_rule(&platform);
    let (_, local) = write(
        Layer::WorkspaceLocal,
        Some(&platform),
        None,
        body(
            None,
            json!([{"tightens": target, "input": {"action": "redact"}}]),
        ),
    )
    .unwrap();
    let local = set(Layer::WorkspaceLocal, None, local);
    assert_eq!(
        compose(Some(&platform), Some(&local))[0]
            .rule
            .as_ref()
            .unwrap()
            .input_action,
        InputAction::Redact
    );
    let mut widened = platform.clone();
    if let Entry::Rule(r) = &mut widened.rules[0].entry {
        r.workloads.insert(Workload::Embeddings);
    }
    let eff = compose(Some(&widened), Some(&local));
    assert!(eff[0].active(), "{:?}", eff[0].inactive_reason);
    assert_eq!(
        eff[0].rule.as_ref().unwrap().input_action,
        InputAction::Monitor
    );
}

#[test]
fn output_monitor_is_accepted_and_never_loosened() {
    let mut r = secrets("off");
    r["output"] = json!({"mode": "monitor"});
    let (_, rules) = write(
        Layer::TypeDefault,
        None,
        None,
        body(Some(false), json!([r])),
    )
    .unwrap();
    let Entry::Rule(rule) = &rules[0].entry else {
        panic!("a rule")
    };
    assert_eq!(rule.output_mode, OutputMode::Monitor);
    // A monitor-only rule fails open by default, like an input monitor rule.
    assert_eq!(rule.on_error, OnError::FailOpen);
    let platform = set(Layer::TypeDefault, Some(false), rules);
    let (target, _) = only_rule(&platform);
    let tighten = |p: &RuleSet, mode: &str| {
        write(
            Layer::WorkspaceLocal,
            Some(p),
            None,
            body(
                None,
                json!([{"tightens": target, "output": {"mode": mode}}]),
            ),
        )
    };
    assert_eq!(
        tighten(&platform, "off").unwrap_err(),
        Refusal::LoosenNotAllowed(target)
    );
    // From a platform rule without output checks, a workspace adds them.
    let base = platform_with("monitor", false);
    let (base_target, _) = only_rule(&base);
    let (_, local) = write(
        Layer::WorkspaceLocal,
        Some(&base),
        None,
        body(
            None,
            json!([{"tightens": base_target, "output": {"mode": "monitor"}}]),
        ),
    )
    .unwrap();
    let local = set(Layer::WorkspaceLocal, None, local);
    let eff = compose(Some(&base), Some(&local));
    assert!(eff[0].active());
    assert_eq!(
        eff[0].rule.as_ref().unwrap().output_mode,
        OutputMode::Monitor
    );
    // Only generation has output checks: an output mode on a rule without
    // it is refused, never stored to do nothing.
    let mut embeddings = secrets("monitor");
    embeddings["workloads"] = json!(["embeddings"]);
    embeddings["output"] = json!({"mode": "monitor"});
    assert_eq!(
        write(
            Layer::TypeDefault,
            None,
            None,
            body(Some(false), json!([embeddings]))
        )
        .unwrap_err(),
        Refusal::DetectorUnavailable
    );
    let mut embeddings = secrets("monitor");
    embeddings["workloads"] = json!(["embeddings"]);
    let (_, rules) = write(
        Layer::TypeDefault,
        None,
        None,
        body(Some(false), json!([embeddings])),
    )
    .unwrap();
    let only = set(Layer::TypeDefault, Some(false), rules);
    let (target, _) = only_rule(&only);
    // A tightening's output mode applies while its platform rule covers
    // generation; the platform may change that later, so a local layer that
    // keeps the entry stays writable.
    assert!(
        write(
            Layer::WorkspaceLocal,
            Some(&only),
            None,
            body(
                None,
                json!([{"tightens": target, "output": {"mode": "monitor"}}])
            ),
        )
        .is_ok()
    );
}

/// A stop rule's custom patterns must fit its window: a pattern whose
/// longest match (with its context) passes the holdback is
/// `guardrail_pattern_unbounded`, as rule and as a tightening to `stop` of a
/// platform rule with one; a bounded one is stored.
#[test]
fn a_stop_rule_needs_patterns_its_window_holds() {
    let custom = |pattern: &str, mode: &str| json!({"name":"C","protection":"custom","detector":{"kind":"pattern","categories":["custom"],"patterns":[pattern]},"input":{"action":"off"},"output":{"mode":mode}});
    for layer in [Layer::TypeDefault, Layer::WorkspaceLocal] {
        let lo = (layer != Layer::WorkspaceLocal).then_some(false);
        assert_eq!(
            write(
                layer,
                None,
                None,
                body(lo, json!([custom("NEVER-[0-9]+", "stop")]))
            )
            .unwrap_err(),
            Refusal::PatternUnbounded,
            "{layer:?}"
        );
        assert!(
            write(
                layer,
                None,
                None,
                body(lo, json!([custom("NEVER-[0-9]{9}", "stop")]))
            )
            .is_ok()
        );
        // Block holds the whole response: no window to fit.
        assert!(
            write(
                layer,
                None,
                None,
                body(lo, json!([custom("NEVER-[0-9]+", "block")]))
            )
            .is_ok()
        );
    }
    let (_, rules) = write(
        Layer::TypeDefault,
        None,
        None,
        body(Some(false), json!([custom("NEVER-[0-9]+", "monitor")])),
    )
    .unwrap();
    let platform = set(Layer::TypeDefault, Some(false), rules);
    let (target, _) = only_rule(&platform);
    let tighten = |mode: &str| {
        write(
            Layer::WorkspaceLocal,
            Some(&platform),
            None,
            body(
                None,
                json!([{"tightens": target, "output": {"mode": mode}}]),
            ),
        )
    };
    assert_eq!(tighten("stop").unwrap_err(), Refusal::PatternUnbounded);
    assert!(tighten("block").is_ok());
}

fn systemone(extra: Value) -> Value {
    let mut r = json!({"name":"Moderation","protection":"moderation","detector":{"kind":"systemone","categories":["moderation"],"model":"company/guard"},"input":{"action":"block"}});
    for (k, v) in extra.as_object().unwrap() {
        r[k] = v.clone();
    }
    r
}

#[test]
fn a_system_one_rule_is_written_to_a_platform_layer_with_its_defaults() {
    let (_, rules) = write(
        Layer::TypeDefault,
        None,
        None,
        body(Some(false), json!([systemone(json!({}))])),
    )
    .unwrap();
    let Entry::Rule(r) = &rules[0].entry else {
        panic!("a rule")
    };
    assert_eq!(r.detector.reference.as_deref(), Some("company/guard"));
    assert_eq!(
        r.detector.scope,
        Some(DetectorScope::NewContent),
        "the default scope"
    );
    assert_eq!(
        r.threshold,
        Some(500),
        "stored, so a workspace can tighten it"
    );
    assert_eq!(r.on_error, OnError::FailClosed, "block rules fail closed");
    let (_, rules) = write(
        Layer::WorkspaceOverride,
        None,
        None,
        body(
            Some(false),
            json!([systemone(json!({"scope":"all","threshold":0.8}))]),
        ),
    )
    .unwrap();
    let Entry::Rule(r) = &rules[0].entry else {
        panic!("a rule")
    };
    assert_eq!(
        (r.detector.scope, r.threshold),
        (Some(DetectorScope::All), Some(800))
    );
    // Personal data is asked about as a whole: a model rule names no kinds.
    let mut personal = systemone(json!({"protection":"personal_data"}));
    personal["detector"]["categories"] = json!(["personal_data"]);
    let (_, rules) = write(
        Layer::TypeDefault,
        None,
        None,
        body(Some(false), json!([personal.clone()])),
    )
    .unwrap();
    let Entry::Rule(r) = &rules[0].entry else {
        panic!("a rule")
    };
    assert_eq!(
        r.detector.categories,
        BTreeSet::from([Category::PersonalData])
    );
    assert!(r.detector.kinds.is_empty());
    personal["detector"]["kinds"] = json!(["email"]);
    assert_eq!(
        write(
            Layer::TypeDefault,
            None,
            None,
            body(Some(false), json!([personal]))
        )
        .unwrap_err(),
        Refusal::Invalid
    );
}

#[test]
fn a_system_one_write_names_the_field_it_refuses() {
    let refused = |layer, rule: Value| {
        write(
            layer,
            None,
            None,
            body(
                (layer != Layer::WorkspaceLocal).then_some(false),
                json!([rule]),
            ),
        )
        .unwrap_err()
    };
    let field = |f| Refusal::DetectorField(f);
    let mut no_model = systemone(json!({}));
    no_model["detector"]
        .as_object_mut()
        .unwrap()
        .remove("model");
    assert_eq!(
        refused(Layer::TypeDefault, no_model),
        field(DetectorField::Model)
    );
    let mut unknown = systemone(json!({}));
    unknown["detector"]["model"] = json!("company/other");
    assert_eq!(
        refused(Layer::TypeDefault, unknown),
        field(DetectorField::Model),
        "not in the catalog"
    );
    for category in ["custom", "secret"] {
        let mut r = systemone(json!({}));
        r["detector"]["categories"] = json!([category]);
        assert_eq!(
            refused(Layer::TypeDefault, r),
            field(DetectorField::Categories),
            "{category}"
        );
    }
    assert_eq!(
        refused(Layer::WorkspaceLocal, systemone(json!({}))),
        field(DetectorField::Kind),
        "the platform's"
    );
    assert_eq!(
        refused(
            Layer::TypeDefault,
            secrets("block")
                .as_object()
                .cloned()
                .map(|mut r| {
                    r.insert("scope".into(), json!("all"));
                    Value::Object(r)
                })
                .unwrap()
        ),
        field(DetectorField::Scope),
        "a pattern rule's"
    );
    let mut patterned = secrets("block");
    patterned["detector"]["model"] = json!("company/guard");
    assert_eq!(
        refused(Layer::TypeDefault, patterned),
        field(DetectorField::Model)
    );
    // A judge rule is written as a System One rule is (its model checked
    // against the catalog by the judge's protocol: the management tests).
    let mut judge = systemone(json!({}));
    judge["detector"]["kind"] = json!("llm_judge");
    assert!(
        write(
            Layer::TypeDefault,
            None,
            None,
            body(Some(false), json!([judge]))
        )
        .is_ok()
    );
    for name in [String::new(), "m".repeat(201)] {
        let mut r = systemone(json!({}));
        r["detector"]["model"] = json!(name);
        assert_eq!(
            refused(Layer::TypeDefault, r),
            field(DetectorField::Model),
            "1 to 200 characters"
        );
    }
    // Under local_only, the egress refusal comes first, also before a model
    // rule's own fields.
    let mut custom = systemone(json!({}));
    custom["detector"]["categories"] = json!(["custom"]);
    let mut unnamed = systemone(json!({}));
    unnamed["detector"]["model"] = json!("");
    for rule in [systemone(json!({})), custom, unnamed] {
        assert_eq!(
            write(
                Layer::WorkspaceOverride,
                None,
                None,
                body(Some(true), json!([rule]))
            )
            .unwrap_err(),
            Refusal::EgressNotAllowed
        );
    }
}

#[test]
fn a_workspace_tightens_a_model_rule_only_as_its_detector_allows() {
    let (_, rules) = write(
        Layer::TypeDefault,
        None,
        None,
        body(
            Some(false),
            json!([systemone(json!({"input":{"action":"monitor"}}))]),
        ),
    )
    .unwrap();
    let platform = set(Layer::TypeDefault, Some(false), rules);
    let target = platform.rules[0].id;
    let tighten = |t: Value| {
        let mut e = json!({"tightens": target});
        for (k, v) in t.as_object().unwrap() {
            e[k] = v.clone();
        }
        write(
            Layer::WorkspaceLocal,
            Some(&platform),
            None,
            body(None, json!([e])),
        )
    };
    assert_eq!(
        tighten(json!({"input":{"action":"redact"}})).unwrap_err(),
        Refusal::DetectorField(DetectorField::InputAction)
    );
    assert_eq!(
        tighten(json!({"output":{"mode":"stop"}})).unwrap_err(),
        Refusal::DetectorField(DetectorField::OutputMode),
        "a tightening sets only the output modes its detector takes (`output_modes`)"
    );
    assert!(
        tighten(json!({"output":{"mode":"block"}})).is_ok(),
        "monitor or block, as a write"
    );
    assert_eq!(
        tighten(json!({"scope":"new_content"})).unwrap_err(),
        Refusal::LoosenNotAllowed(target)
    );
    assert_eq!(
        tighten(json!({"threshold":0.6})).unwrap_err(),
        Refusal::LoosenNotAllowed(target),
        "a higher threshold finds less"
    );
    let (_, local) =
        tighten(json!({"scope":"all","threshold":0.3,"input":{"action":"block"}})).unwrap();
    let local = set(Layer::WorkspaceLocal, None, local);
    let effective = compose(Some(&platform), Some(&local));
    let r = effective
        .iter()
        .find(|e| e.id == target)
        .and_then(|e| e.rule.clone())
        .unwrap();
    assert_eq!(
        (r.detector.scope, r.threshold, r.input_action),
        (Some(DetectorScope::All), Some(300), InputAction::Block)
    );
    // A tightening to an action or output mode the detector does not take,
    // stored before this check: the rule runs as the platform set it.
    let stored = set(
        Layer::WorkspaceLocal,
        None,
        vec![StoredRule {
            id: Uuid::now_v7(),
            entry: Entry::Tightens(
                target,
                Tightening {
                    input_action: Some(InputAction::Redact),
                    output_mode: Some(OutputMode::Stop),
                    ..Tightening::default()
                },
            ),
        }],
    );
    let r = compose(Some(&platform), Some(&stored))
        .into_iter()
        .find(|e| e.id == target)
        .and_then(|e| e.rule)
        .unwrap();
    assert_eq!(
        (r.input_action, r.output_mode),
        (InputAction::Monitor, OutputMode::Off)
    );
    assert!(
        crate::guardrails::write::runnable(&r).is_ok(),
        "still runnable"
    );
}

#[test]
fn a_stored_scope_does_not_apply_to_a_pattern_rule() {
    let (_, rules) = write(
        Layer::TypeDefault,
        None,
        None,
        body(Some(false), json!([secrets("block")])),
    )
    .unwrap();
    let platform = set(Layer::TypeDefault, Some(false), rules);
    let target = platform.rules[0].id;
    let stored = set(
        Layer::WorkspaceLocal,
        None,
        vec![StoredRule {
            id: Uuid::now_v7(),
            entry: Entry::Tightens(
                target,
                Tightening {
                    scope: Some(DetectorScope::All),
                    ..Tightening::default()
                },
            ),
        }],
    );
    let r = compose(Some(&platform), Some(&stored))
        .into_iter()
        .find(|e| e.id == target)
        .and_then(|e| e.rule)
        .unwrap();
    assert_eq!(r.detector.scope, None);
    assert!(crate::guardrails::write::runnable(&r).is_ok());
}

/// A layer holding `rule` (a System One rule, then changed by `stored`) as
/// stored.
fn holding(stored: impl FnOnce(&mut Rule)) -> RuleSet {
    let (_, mut rules) = write(
        Layer::TypeDefault,
        None,
        None,
        body(Some(false), json!([systemone(json!({}))])),
    )
    .unwrap();
    let Entry::Rule(r) = &mut rules[0].entry else {
        panic!("a rule")
    };
    stored(r);
    set(Layer::TypeDefault, Some(false), rules)
}

#[test]
fn a_put_never_drops_a_rule_it_cannot_write_back() {
    let judge = holding(|r| {
        r.detector.kind = DetectorKind::LlmJudge;
        r.protection = Protection::Custom;
        r.detector.categories = BTreeSet::from([Category::Custom]);
        r.detector.rubric = Some("Flag text that names an internal project.".into());
    });
    let personal = holding(|r| {
        r.protection = Protection::PersonalData;
        r.detector.categories = BTreeSet::from([Category::PersonalData]);
        r.detector.kinds = BTreeSet::from([Kind::Email]);
    });
    // A judge rule with its own rubric is written back by a PUT (#844).
    assert!(
        write(
            Layer::TypeDefault,
            None,
            Some(&judge),
            body(Some(false), json!([]))
        )
        .is_ok()
    );
    for current in [&personal] {
        let stored = current.rules[0].id;
        for rules in [json!([]), json!([secrets("block")])] {
            assert_eq!(
                write(
                    Layer::TypeDefault,
                    None,
                    Some(current),
                    body(Some(false), rules)
                )
                .unwrap_err(),
                Refusal::Unwritable(stored)
            );
        }
    }
    // A rule the API writes may be dropped.
    let plain = holding(|_| {});
    assert!(
        write(
            Layer::TypeDefault,
            None,
            Some(&plain),
            body(Some(false), json!([]))
        )
        .is_ok()
    );
}

#[test]
fn a_rule_keeps_its_disabled_model_but_no_rule_takes_one_up() {
    let current = holding(|r| r.detector.reference = Some("company/off".into()));
    let id = current.rules[0].id;
    let mut kept = systemone(json!({"id": id, "on_error": "fail_open"}));
    kept["detector"]["model"] = json!("company/off");
    let (_, rules) = write(
        Layer::TypeDefault,
        None,
        Some(&current),
        body(Some(false), json!([kept.clone()])),
    )
    .unwrap();
    let Entry::Rule(r) = &rules[0].entry else {
        panic!("a rule")
    };
    assert_eq!(r.on_error, OnError::FailOpen, "the layer stays editable");
    // A new rule, or a rule repointed at it, may not name the disabled model.
    kept.as_object_mut().unwrap().remove("id");
    let guarded = holding(|_| {});
    let mut repointed = kept.clone();
    repointed["id"] = json!(guarded.rules[0].id);
    for (current, rule) in [(&current, kept), (&guarded, repointed)] {
        assert_eq!(
            write(
                Layer::TypeDefault,
                None,
                Some(current),
                body(Some(false), json!([rule]))
            )
            .unwrap_err(),
            Refusal::DetectorField(DetectorField::Model)
        );
    }
}

#[test]
fn a_model_name_with_a_control_character_is_refused_before_any_lookup() {
    let mut r = systemone(json!({}));
    r["detector"]["model"] = json!("company/guard\u{0}");
    let b = body(Some(false), json!([r]));
    assert!(b.models().is_empty(), "never bound to a query");
    assert_eq!(
        write(Layer::TypeDefault, None, None, b).unwrap_err(),
        Refusal::DetectorField(DetectorField::Model)
    );
}

/// A model rule (System One, the LLM judge) cannot redact, nor `stop` its
/// output: a tightening never makes a platform model rule one this release
/// cannot run, which a fail-open rule would let through on input and drop
/// from output. The write refuses a tightening to redact of one (by its
/// field, before the loosening check), and composition applies neither (the
/// platform may change a rule later).
#[test]
fn a_tightening_never_makes_a_model_rule_unrunnable() {
    for kind in [DetectorKind::LlmJudge, DetectorKind::Systemone] {
        let rule = Rule {
            name: "Model".into(),
            protection: Protection::Moderation,
            detector: Detector {
                reference: Some("company/model".into()),
                ..Detector::written(
                    kind,
                    [Category::Moderation].into(),
                    vec![],
                    Default::default(),
                )
            },
            input_action: InputAction::Monitor,
            redact_scope: RedactScope::UserText,
            output_mode: OutputMode::Block,
            threshold: None,
            on_error: OnError::FailOpen,
            timeout_ms: None,
            workloads: [Workload::Generation].into(),
            uninspectable: Uninspectable::Deny,
        };
        assert!(
            crate::guardrails::write::runnable(&rule).is_ok(),
            "{kind:?}"
        );
        let platform = set(
            Layer::TypeDefault,
            Some(false),
            vec![StoredRule {
                id: Uuid::now_v7(),
                entry: Entry::Rule(Box::new(rule.clone())),
            }],
        );
        let (target, _) = only_rule(&platform);
        let refused = write(
            Layer::WorkspaceLocal,
            Some(&platform),
            None,
            body(
                None,
                json!([{"tightens": target, "input": {"action": "redact"}}]),
            ),
        );
        assert_eq!(
            refused.unwrap_err(),
            Refusal::DetectorField(DetectorField::InputAction),
            "{kind:?}"
        );
        let redact = Tightening {
            input_action: Some(InputAction::Redact),
            ..Tightening::default()
        };
        let stop = Tightening {
            output_mode: Some(OutputMode::Stop),
            ..Tightening::default()
        };
        let redacted = tighten(&rule, &redact);
        assert_eq!(redacted.input_action, InputAction::Monitor, "{kind:?}");
        // A stored model rule runs on output, never `stop`: a tightening to
        // it does not apply.
        let monitoring = Rule {
            output_mode: OutputMode::Monitor,
            ..rule.clone()
        };
        assert!(crate::guardrails::write::runnable(&monitoring).is_ok());
        let stopped = tighten(&monitoring, &stop);
        assert_eq!(stopped.output_mode, OutputMode::Monitor, "{kind:?}");
        // A block rule tightened to redact: refused by its field too.
        let blocking = set(
            Layer::TypeDefault,
            Some(false),
            vec![StoredRule {
                id: Uuid::now_v7(),
                entry: Entry::Rule(Box::new(Rule {
                    input_action: InputAction::Block,
                    ..rule.clone()
                })),
            }],
        );
        let (target, _) = only_rule(&blocking);
        let loosened = write(
            Layer::WorkspaceLocal,
            Some(&blocking),
            None,
            body(
                None,
                json!([{"tightens": target, "input": {"action": "redact"}}]),
            ),
        );
        assert_eq!(
            loosened.unwrap_err(),
            Refusal::DetectorField(DetectorField::InputAction),
            "{kind:?}"
        );
        for r in [redacted, stopped] {
            assert!(crate::guardrails::write::runnable(&r).is_ok(), "{kind:?}");
        }
        // Still tightened where it can be: block on input.
        let block = Tightening {
            input_action: Some(InputAction::Block),
            ..Tightening::default()
        };
        assert_eq!(tighten(&rule, &block).input_action, InputAction::Block);
    }
}

/// A model rule is written with output `off`, `monitor` or `block`, what a
/// stored one runs (pinned by
/// `a_model_rule_runs_on_output_in_monitor_or_block_never_stop`), for both
/// detectors; `stop`, which no model rule runs, is refused as a rule this
/// release cannot run (`rules_that_need_a_later_phase_are_refused_not_stored`).
#[test]
fn a_model_rule_is_written_with_monitor_or_block_never_stop() {
    for kind in ["systemone", "llm_judge"] {
        for mode in ["off", "monitor", "block"] {
            let mut rule = systemone(json!({"output":{"mode":mode}}));
            rule["detector"]["kind"] = json!(kind);
            let (_, rules) = write(
                Layer::TypeDefault,
                None,
                None,
                body(Some(false), json!([rule])),
            )
            .unwrap();
            let Entry::Rule(r) = &rules[0].entry else {
                panic!("a rule")
            };
            assert_eq!(r.output_mode.as_str(), mode, "{kind}");
        }
        let mut stop = systemone(json!({"output":{"mode":"stop"}}));
        stop["detector"]["kind"] = json!(kind);
        assert_eq!(
            write(
                Layer::TypeDefault,
                None,
                None,
                body(Some(false), json!([stop]))
            )
            .unwrap_err(),
            Refusal::DetectorUnavailable,
            "{kind}"
        );
    }
}

/// A tightening and a write take the same output modes of a model rule:
/// `DetectorKind::output_modes` and `available::MODEL_WRITE_OUTPUT_MODES`
/// move together when the API takes the output modes.
#[test]
fn a_model_rule_s_output_modes_are_the_same_to_write_and_to_tighten() {
    for kind in [DetectorKind::Systemone, DetectorKind::LlmJudge] {
        assert_eq!(
            kind.output_modes(),
            available::MODEL_WRITE_OUTPUT_MODES,
            "{kind:?}"
        );
    }
}

/// A stored model rule with an output mode is written back by a PUT that
/// keeps it with that mode (the API writes `monitor` and `block`).
#[test]
fn a_put_writes_back_a_stored_model_rule_s_output_mode() {
    let monitoring = holding(|r| r.output_mode = OutputMode::Monitor);
    let stored = monitoring.rules[0].id;
    let mut kept = systemone(json!({"output":{"mode":"monitor"}}));
    kept["id"] = json!(stored);
    let (_, rules) = write(
        Layer::TypeDefault,
        None,
        Some(&monitoring),
        body(Some(false), json!([kept])),
    )
    .unwrap();
    let Entry::Rule(r) = &rules[0].entry else {
        panic!("a rule")
    };
    assert_eq!(r.output_mode, OutputMode::Monitor);
}

/// A judge rule's own rubric (#844): written on an LLM-judge rule of
/// protection and category `custom` alone, one valid line; refused by its
/// field on any other rule, beside other categories, or when not valid; a
/// judge rule of `custom` without one names a category the judge has no
/// rubric for.
#[test]
fn a_rubric_is_written_on_a_custom_judge_rule_only() {
    let rubric = "Flag the text if it names Project Falcon.";
    let custom = |kind: &str, rubric: Value, categories: Value| json!({"name":"Falcon","protection":"custom","detector":{"kind":kind,"categories":categories,"model":"company/guard","rubric":rubric},"input":{"action":"block"}});
    let written = |rule: Value| {
        write(
            Layer::TypeDefault,
            None,
            None,
            body(Some(false), json!([rule])),
        )
    };
    let (_, rules) = written(custom("llm_judge", json!(rubric), json!(["custom"]))).unwrap();
    let Entry::Rule(r) = &rules[0].entry else {
        panic!("a rule")
    };
    assert_eq!(r.detector.rubric.as_deref(), Some(rubric));
    assert!(crate::guardrails::write::runnable(r).is_ok());
    let field = Refusal::DetectorField(DetectorField::Rubric);
    for (rule, why) in [
        (
            custom("systemone", json!(rubric), json!(["custom"])),
            "System One",
        ),
        (
            custom("llm_judge", json!(rubric), json!(["custom", "moderation"])),
            "beside another category",
        ),
        (
            custom("llm_judge", json!("a\nb"), json!(["custom"])),
            "two lines",
        ),
        (
            custom("llm_judge", json!("   "), json!(["custom"])),
            "blank",
        ),
        (
            custom("llm_judge", json!("a".repeat(2001)), json!(["custom"])),
            "too long",
        ),
    ] {
        assert_eq!(written(rule).unwrap_err(), field, "{why}");
    }
    let mut pattern = custom("pattern", json!(rubric), json!(["custom"]));
    pattern["detector"].as_object_mut().unwrap().remove("model");
    pattern["detector"]["patterns"] = json!(["falcon"]);
    assert_eq!(written(pattern).unwrap_err(), field, "a pattern rule");
    let mut none = custom("llm_judge", json!(null), json!(["custom"]));
    none["detector"].as_object_mut().unwrap().remove("rubric");
    assert_eq!(
        written(none).unwrap_err(),
        Refusal::DetectorField(DetectorField::Categories)
    );
    let mut both = custom("llm_judge", json!(rubric), json!(["custom"]));
    both["detector"]["patterns"] = json!(["falcon"]);
    assert_eq!(
        written(both).unwrap_err(),
        Refusal::Invalid,
        "patterns and a rubric"
    );
}

#[test]
fn tighten_preserves_local_threshold_when_platform_rule_has_no_threshold() {
    for (kind, default_threshold) in [
        (
            DetectorKind::Systemone,
            crate::guardrails::systemone::DEFAULT_THRESHOLD,
        ),
        (
            DetectorKind::LlmJudge,
            crate::guardrails::judge::DEFAULT_THRESHOLD,
        ),
    ] {
        let base = Rule {
            name: "Model".into(),
            protection: Protection::Moderation,
            detector: Detector {
                kind,
                categories: BTreeSet::from([Category::Moderation]),
                patterns: Vec::new(),
                kinds: BTreeSet::new(),
                reference: Some("company/guard".into()),
                scope: Some(DetectorScope::NewContent),
                rubric: None,
            },
            input_action: InputAction::Monitor,
            redact_scope: RedactScope::UserText,
            output_mode: OutputMode::Off,
            threshold: None,
            on_error: OnError::FailOpen,
            timeout_ms: Some(5000),
            workloads: BTreeSet::from([Workload::Generation]),
            uninspectable: Uninspectable::Deny,
        };
        let stricter = Tightening {
            threshold: Some(300),
            ..Default::default()
        };
        assert_eq!(
            tighten(&base, &stricter).threshold,
            Some(300),
            "{kind:?}: local threshold below default must apply"
        );
        let looser = Tightening {
            threshold: Some(700),
            ..Default::default()
        };
        assert_eq!(
            tighten(&base, &looser).threshold,
            Some(default_threshold),
            "{kind:?}: local threshold above default must never loosen"
        );
        // Write validation matches tighten(): accepts stricter, refuses looser.
        let rule_id = Uuid::now_v7();
        let platform = set(
            Layer::TypeDefault,
            Some(false),
            vec![StoredRule {
                id: rule_id,
                entry: Entry::Rule(Box::new(base)),
            }],
        );
        assert!(
            write(
                Layer::WorkspaceLocal,
                Some(&platform),
                None,
                body(None, json!([{"tightens": rule_id, "threshold": 0.3}]))
            )
            .is_ok(),
            "{kind:?}: tightening below default threshold should succeed"
        );
        assert_eq!(
            write(
                Layer::WorkspaceLocal,
                Some(&platform),
                None,
                body(None, json!([{"tightens": rule_id, "threshold": 0.7}]))
            )
            .unwrap_err(),
            Refusal::LoosenNotAllowed(rule_id),
            "{kind:?}: threshold above default must be refused as loosening"
        );
    }
    // Pattern rule (no scoring) with threshold: None still ignores threshold in tighten().
    let p = platform_with("monitor", false);
    let (_, pattern_rule) = only_rule(&p);
    assert_eq!(
        tighten(
            pattern_rule,
            &Tightening {
                threshold: Some(300),
                ..Default::default()
            }
        )
        .threshold,
        None
    );
}

#[test]
fn llm_judge_defaults_to_judge_default_threshold() {
    let judge_rule = json!({
        "name": "Judge",
        "protection": "moderation",
        "detector": {"kind": "llm_judge", "categories": ["moderation"], "model": "company/guard"},
        "input": {"action": "block"}
    });
    let (_, rules) = write(
        Layer::TypeDefault,
        None,
        None,
        body(Some(false), json!([judge_rule])),
    )
    .unwrap();
    let Entry::Rule(r) = &rules[0].entry else {
        panic!("a rule")
    };
    assert_eq!(
        r.threshold,
        Some(crate::guardrails::judge::DEFAULT_THRESHOLD)
    );
    assert_eq!(
        DetectorKind::LlmJudge.default_threshold(),
        Some(crate::guardrails::judge::DEFAULT_THRESHOLD)
    );
    assert_eq!(
        DetectorKind::Systemone.default_threshold(),
        Some(crate::guardrails::systemone::DEFAULT_THRESHOLD)
    );
    assert_eq!(DetectorKind::Pattern.default_threshold(), None);
}
