//! Decisions of compiled policies on assembled inputs (no database).
use super::*;
use crate::guardrails::policy::{
    Detector, Entry, OutputMode, Protection, RedactScope, Rule, RuleSet, StoredRule, Tightening,
    compose,
};
use crate::inference::types::{
    ChatRequest, FunctionTool, Message, MessagesOptions, Role, ToolCall,
};
use serde_json::json;

fn rule(categories: &[Category], patterns: &[&str], action: InputAction) -> Rule {
    Rule {
        name: "R".into(),
        protection: if patterns.is_empty() {
            Protection::Secrets
        } else {
            Protection::Custom
        },
        detector: Detector {
            kind: DetectorKind::Pattern,
            categories: categories.iter().copied().collect(),
            patterns: patterns.iter().map(|p| (*p).to_owned()).collect(),
            kinds: Default::default(),
            reference: None,
            scope: None,
            rubric: None,
        },
        input_action: action,
        redact_scope: RedactScope::UserText,
        output_mode: OutputMode::Off,
        threshold: None,
        on_error: if action == InputAction::Block {
            OnError::FailClosed
        } else {
            OnError::FailOpen
        },
        timeout_ms: None,
        workloads: [Workload::Generation, Workload::Embeddings]
            .into_iter()
            .collect(),
        uninspectable: Uninspectable::Deny,
    }
}
fn policy(rules: Vec<Rule>) -> Policy {
    let set = RuleSet {
        id: Uuid::now_v7(),
        layer: Layer::TypeDefault,
        revision: 3,
        local_only: Some(false),
        rules: rules
            .into_iter()
            .map(|r| StoredRule {
                id: Uuid::now_v7(),
                entry: Entry::Rule(Box::new(r)),
            })
            .collect(),
    };
    Policy::compile(&compose(Some(&set), None))
}
fn key() -> String {
    let hex: String = "0123456789abcdef".chars().cycle().take(96).collect();
    format!("{}_{}.{}", "omg", &hex[..32], &hex[32..])
}
fn text(t: &str) -> Inspection<'_> {
    let mut input = Inspection::default();
    input.push(t, Part::Content);
    input
}

#[test]
fn a_block_rule_refuses_with_ids_and_a_count() {
    let p = policy(vec![rule(&[Category::Secret], &[], InputAction::Block)]);
    let k = key();
    let body = format!("{k} and again {k}");
    let d = p.decide(Workload::Generation, Some(&text(&body)));
    let refusal = d.refusal.expect("refused");
    assert_eq!(refusal.kind, RefusalKind::InputBlocked);
    assert_eq!(refusal.category, Category::Secret);
    assert_eq!(d.events.len(), 1);
    assert_eq!(
        (d.events[0].action, d.events[0].count, d.events[0].revision),
        (Action::Blocked, 1, 3)
    );
    assert!(d.events[0].refused, "the refusing decision is marked");
}

#[test]
fn monitor_records_and_lets_the_request_through() {
    let p = policy(vec![rule(
        &[Category::Custom],
        &["PROJECT-[0-9]{4}"],
        InputAction::Monitor,
    )]);
    let d = p.decide(
        Workload::Embeddings,
        Some(&text("PROJECT-1234, PROJECT-5678")),
    );
    assert!(d.refusal.is_none());
    assert_eq!(
        (d.events[0].action, d.events[0].count),
        (Action::Monitored, 2)
    );
    assert!(!d.events[0].refused);
    assert!(
        p.decide(Workload::Generation, Some(&text("nothing here")))
            .events
            .is_empty()
    );
}

#[test]
fn off_rules_and_other_workloads_do_not_run() {
    let p = policy(vec![rule(&[Category::Secret], &[], InputAction::Off)]);
    assert!(p.is_empty());
    let mut only_generation = rule(&[Category::Secret], &[], InputAction::Block);
    only_generation.workloads = [Workload::Generation].into_iter().collect();
    let p = policy(vec![only_generation]);
    assert!(!p.applies_to(Workload::Embeddings));
    let k = key();
    assert!(
        p.decide(Workload::Embeddings, Some(&text(&k)))
            .refusal
            .is_none()
    );
}

#[test]
fn unreadable_content_is_refused_by_an_enforcing_rule_and_skipped_by_a_monitor() {
    let block = policy(vec![rule(&[Category::Secret], &[], InputAction::Block)]);
    let d = block.decide(Workload::Generation, None);
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::NotSupported));
    let monitor = policy(vec![rule(&[Category::Secret], &[], InputAction::Monitor)]);
    let d = monitor.decide(Workload::Generation, None);
    assert!(d.refusal.is_none());
    assert_eq!(d.events[0].action, Action::Skipped);
}

#[test]
fn a_finding_outranks_an_unreadable_part() {
    let p = policy(vec![rule(&[Category::Secret], &[], InputAction::Block)]);
    let k = key();
    let mut input = text(&k);
    input.uninspectable = true;
    let d = p.decide(Workload::Generation, Some(&input));
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::InputBlocked));
}

#[test]
fn a_rule_this_release_cannot_run_fails_under_its_on_error() {
    let mut later = rule(&[Category::Moderation], &[], InputAction::Block);
    later.protection = Protection::Moderation;
    later.detector.kind = DetectorKind::Systemone;
    let p = policy(vec![later.clone()]);
    let d = p.decide(Workload::Generation, Some(&text("hello")));
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::DetectorFailed));
    assert_eq!(d.events[0].action, Action::DetectorFailed);
    // Also when it enforces only on output (input off): a model rule that
    // stops output is not one this release runs.
    let mut output_only = later.clone();
    output_only.input_action = InputAction::Off;
    output_only.output_mode = OutputMode::Stop;
    output_only.on_error = OnError::FailClosed;
    let d = policy(vec![output_only]).decide(Workload::Generation, Some(&text("hello")));
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::DetectorFailed));
    later.on_error = OnError::FailOpen;
    later.input_action = InputAction::Monitor;
    let d = policy(vec![later]).decide(Workload::Generation, Some(&text("hello")));
    assert!(d.refusal.is_none());
    assert_eq!(d.events[0].action, Action::DetectorFailed);
}

fn texts<'a>(input: &'a Inspection<'_>) -> Vec<&'a str> {
    input.segments.iter().map(|s| s.text.as_ref()).collect()
}
fn found(input: &Inspection<'_>) -> bool {
    let p = policy(vec![rule(&[Category::Secret], &[], InputAction::Block)]);
    let rule_id = p.rules[0].id;
    match p.decide(Workload::Generation, Some(input)).refusal {
        Some(r) => {
            assert_eq!(
                (r.kind, r.rule_id, r.category, r.detector),
                (
                    RefusalKind::InputBlocked,
                    rule_id,
                    Category::Secret,
                    DetectorKind::Pattern
                )
            );
            true
        }
        None => false,
    }
}
fn request(
    messages: Vec<Message>,
    tools: Vec<FunctionTool>,
    options: MessagesOptions,
) -> ChatRequest {
    ChatRequest {
        messages_options: Some(std::sync::Arc::new(options)),
        model: "m".into(),
        messages,
        tools: std::sync::Arc::new(tools),
        tool_choice: None,
        temperature: None,
        max_output_tokens: None,
        stream: false,
    }
}
fn said(role: Role, content: &str) -> Message {
    Message {
        role,
        content: Some(content.into()),
        tool_calls: Vec::new(),
        tool_call_id: None,
        tool_result_is_error: false,
    }
}

#[test]
fn native_envelopes_are_read_and_images_are_not() {
    let k = key();
    let native = json!({"role":"user","content":[
        {"type":"text","text": format!("see {k}")},
        {"type":"document","source":{"type":"text","media_type":"text/plain","data":"plain notes"}},
        {"type":"thinking","thinking":"t","signature":"opaque-signature"}
    ]});
    let mut input = Inspection::default();
    message(&native, &mut input);
    let read = texts(&input);
    assert!(read.iter().any(|t| t.contains(&k)));
    assert!(read.contains(&"plain notes"));
    assert!(
        read.contains(&"opaque-signature"),
        "a client may send a signature: it is read"
    );
    assert!(!input.uninspectable);
    let image = json!({"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo"}}]});
    let mut input = Inspection::default();
    message(&image, &mut input);
    assert!(input.uninspectable);
    assert!(input.segments.is_empty(), "image data is never scanned");
}

#[test]
fn text_in_any_json_key_of_a_tool_or_tool_input_is_read() {
    let k = key();
    // A schema property named like a block key, and a tool input with one.
    let schema = json!({"type":"object","properties":{"type":{"type":"string","description":k},"role":{"enum":[k]}}});
    let named = json!({"type":"object","properties":{k.clone():{"type":"string"}}});
    let tool = FunctionTool {
        name: "t".into(),
        description: None,
        parameters: named,
        strict: None,
    };
    assert!(
        found(&chat_inspection(&request(
            Vec::new(),
            vec![tool],
            MessagesOptions::default()
        ))),
        "a property name"
    );
    let tool = FunctionTool {
        name: "t".into(),
        description: None,
        parameters: schema,
        strict: None,
    };
    assert!(found(&chat_inspection(&request(
        Vec::new(),
        vec![tool],
        MessagesOptions::default()
    ))));
    let native = MessagesOptions {
        native_messages: vec![
            json!({"role":"assistant","content":[{"type":"tool_use","id":"x","name":"t","input":{"signature":k,"source":{"type":"text","note":k}}}]}),
        ],
        ..MessagesOptions::default()
    };
    let sent = request(Vec::new(), Vec::new(), native);
    let input = chat_inspection(&sent);
    assert!(found(&input));
    assert!(!input.uninspectable, "a tool input is not an attachment");
}

#[test]
fn escaped_arguments_ids_stop_sequences_and_split_blocks_are_read() {
    let k = key();
    let escaped = format!("{{\"k\":\"\\u006f{}\"}}", &k[1..]);
    let mut assistant = said(Role::Assistant, "");
    assistant.tool_calls.push(ToolCall {
        id: "call".into(),
        name: "t".into(),
        arguments: escaped,
    });
    assert!(
        found(&chat_inspection(&request(
            vec![assistant],
            Vec::new(),
            MessagesOptions::default()
        ))),
        "decoded arguments"
    );
    let mut result = said(Role::Tool, "ok");
    result.tool_call_id = Some(k.clone());
    assert!(
        found(&chat_inspection(&request(
            vec![result],
            Vec::new(),
            MessagesOptions::default()
        ))),
        "tool call id"
    );
    let stops = MessagesOptions {
        stop_sequences: Some(vec![k.clone()]),
        ..MessagesOptions::default()
    };
    assert!(
        found(&chat_inspection(&request(Vec::new(), Vec::new(), stops))),
        "stop sequence"
    );
    let (head, tail) = k.split_at(20);
    let split = vec![
        said(Role::System, head),
        said(Role::System, tail),
        said(Role::User, "hi"),
    ];
    assert!(
        found(&chat_inspection(&request(
            split,
            Vec::new(),
            MessagesOptions::default()
        ))),
        "split system"
    );
    let blocks = MessagesOptions {
        system: Some(json!([{"type":"text","text":head},{"type":"text","text":tail}])),
        ..MessagesOptions::default()
    };
    assert!(
        found(&chat_inspection(&request(Vec::new(), Vec::new(), blocks))),
        "split blocks"
    );
}

fn set(layer: Layer, local_only: Option<bool>, entries: Vec<(Uuid, Entry)>) -> RuleSet {
    RuleSet {
        id: Uuid::now_v7(),
        layer,
        revision: 7,
        local_only,
        rules: entries
            .into_iter()
            .map(|(id, entry)| StoredRule { id, entry })
            .collect(),
    }
}
fn ruled(r: Rule) -> (Uuid, Entry) {
    (Uuid::now_v7(), Entry::Rule(Box::new(r)))
}

#[test]
fn composed_layers_are_enforced_with_tightenings_and_local_only() {
    let monitor_id = Uuid::now_v7();
    let mut later = rule(&[Category::Moderation], &[], InputAction::Block);
    later.protection = Protection::Moderation;
    later.detector.kind = DetectorKind::Systemone;
    let platform = |local_only| {
        set(
            Layer::WorkspaceOverride,
            Some(local_only),
            vec![
                (
                    monitor_id,
                    Entry::Rule(Box::new(rule(
                        &[Category::Secret],
                        &[],
                        InputAction::Monitor,
                    ))),
                ),
                ruled(later.clone()),
            ],
        )
    };
    let tighten_id = Uuid::now_v7();
    let local = set(
        Layer::WorkspaceLocal,
        None,
        vec![
            (
                tighten_id,
                Entry::Tightens(
                    monitor_id,
                    Tightening {
                        input_action: Some(InputAction::Block),
                        output_mode: None,
                        on_error: None,
                        threshold: None,
                        uninspectable: None,
                        scope: None,
                    },
                ),
            ),
            ruled(rule(
                &[Category::Custom],
                &["ACME-[0-9]{4}"],
                InputAction::Monitor,
            )),
        ],
    );
    let k = key();
    let body = format!("{k} ACME-1234");
    // local_only: the egress rule does not run; the tightened platform rule
    // blocks and says it was tightened; the local custom rule monitors.
    let p = Policy::compile(&compose(Some(&platform(true)), Some(&local)));
    assert!(p.has_local_custom());
    let d = p.decide(Workload::Generation, Some(&text(&body)));
    let refusal = d.refusal.expect("the tightening blocks");
    assert_eq!(
        (refusal.kind, refusal.rule_id, refusal.category),
        (RefusalKind::InputBlocked, monitor_id, Category::Secret)
    );
    let summary: Vec<_> = d
        .events
        .iter()
        .map(|e| (e.layer, e.action, e.category, e.tightened, e.refused))
        .collect();
    assert_eq!(
        summary,
        [
            (
                Layer::WorkspaceOverride,
                Action::Blocked,
                Category::Secret,
                true,
                true
            ),
            (
                Layer::WorkspaceLocal,
                Action::Monitored,
                Category::Custom,
                false,
                false
            ),
        ]
    );
    // Without local_only the later-release rule runs under its on_error and
    // the block outranks its failure.
    let p = Policy::compile(&compose(Some(&platform(false)), Some(&local)));
    let d = p.decide(Workload::Generation, Some(&text(&body)));
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::InputBlocked));
    assert!(
        d.events
            .iter()
            .any(|e| e.action == Action::DetectorFailed && !e.refused)
    );
    let d = p.decide(Workload::Generation, Some(&text("clean")));
    let refusal = d.refusal.expect("fail-closed");
    assert_eq!(refusal.kind, RefusalKind::DetectorFailed);
    assert_eq!(refusal.detector, DetectorKind::Systemone);
}

#[test]
fn the_strongest_refusal_of_several_rules_answers() {
    let mut later = rule(&[Category::Moderation], &[], InputAction::Block);
    later.protection = Protection::Moderation;
    later.detector.kind = DetectorKind::Systemone;
    let custom = rule(&[Category::Custom], &["ACME-[0-9]{4}"], InputAction::Block);
    let secret = rule(&[Category::Secret], &[], InputAction::Block);
    let ids = |p: &Policy| p.rules.iter().map(|r| r.id).collect::<Vec<_>>();
    // Not supported < detector failed < unavailable < blocked, in any order.
    let mut input = text("ACME-0001");
    input.uninspectable = true;
    for order in [
        vec![later.clone(), custom.clone(), secret.clone()],
        vec![secret.clone(), custom.clone(), later.clone()],
    ] {
        let p = policy(order);
        let rules = ids(&p);
        let d = p.decide(Workload::Generation, Some(&input));
        let refusal = d.refusal.unwrap();
        assert_eq!(refusal.kind, RefusalKind::InputBlocked);
        assert_eq!(refusal.category, Category::Custom);
        let custom_id = rules[p.rules.iter().position(|r| r.custom).unwrap()];
        assert_eq!(refusal.rule_id, custom_id);
        assert_eq!(d.events.iter().filter(|e| e.refused).count(), 1);
        // Without a match: the custom rule's spent budget (unavailable)
        // outranks the later rule's failure and the secret rule's unreadable part.
        let d = p.decide_with(Workload::Generation, Some(&input), &Budget::steps(0));
        let refusal = d.refusal.unwrap();
        assert_eq!(
            (refusal.kind, refusal.rule_id),
            (RefusalKind::Unavailable, custom_id)
        );
        let d = p.decide(Workload::Generation, Some(&text("clean")));
        assert_eq!(d.refusal.unwrap().kind, RefusalKind::DetectorFailed);
    }
    let d = policy(vec![secret]).decide(Workload::Generation, Some(&input));
    assert_eq!(d.refusal.unwrap().kind, RefusalKind::NotSupported);
}

#[test]
fn a_spent_budget_is_unavailable_whatever_on_error_and_keeps_its_findings() {
    for on_error in [OnError::FailOpen, OnError::FailClosed] {
        for action in [InputAction::Monitor, InputAction::Block] {
            let mut r = rule(&[Category::Custom], &["ACME-[0-9]{4}|zzzz"], action);
            r.on_error = on_error;
            let p = policy(vec![r]);
            let id = p.rules[0].id;
            let body = format!("ACME-0001 {}", "x".repeat(20_000));
            let d = p.decide_with(Workload::Generation, Some(&text(&body)), &Budget::steps(1));
            let refusal = d.refusal.expect("never forwarded uninspected");
            // A match found before the budget ran out still blocks.
            let kind = if action == InputAction::Block {
                RefusalKind::InputBlocked
            } else {
                RefusalKind::Unavailable
            };
            assert_eq!(
                (refusal.kind, refusal.rule_id),
                (kind, id),
                "{on_error:?} {action:?}"
            );
            let kept = if action == InputAction::Block {
                Action::Blocked
            } else {
                Action::Monitored
            };
            let mut actions: Vec<_> = d.events.iter().map(|e| (e.action, e.count)).collect();
            actions.sort_by_key(|(a, _)| a.as_str());
            let mut expected = vec![(Action::DetectorFailed, 1), (kept, 1)];
            expected.sort_by_key(|(a, _)| a.as_str());
            assert_eq!(actions, expected, "{on_error:?} {action:?}");
        }
    }
}

#[test]
fn no_slot_is_unavailable_for_every_rule_and_a_detector_failure_follows_on_error() {
    let mut open = rule(&[Category::Secret], &[], InputAction::Monitor);
    open.on_error = OnError::FailOpen;
    let p = policy(vec![open.clone()]);
    let d = p.unavailable(Workload::Generation);
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::Unavailable));
    assert_eq!(
        d.refusal.map(|r| r.scanned),
        Some(false),
        "nothing was scanned"
    );
    assert!(d.events[0].refused);
    // A spent budget is the input's own: scanned.
    let custom = policy(vec![rule(
        &[Category::Custom],
        &["zzzz"],
        InputAction::Block,
    )]);
    let d = custom.decide_with(Workload::Generation, Some(&text("abc")), &Budget::steps(0));
    assert_eq!(
        d.refusal.map(|r| (r.kind, r.scanned)),
        Some((RefusalKind::Unavailable, true))
    );
    assert!(
        policy(vec![open.clone()])
            .unavailable(Workload::Rerank)
            .refusal
            .is_none()
    );
    // A rule this release cannot run stays a detector failure under its own
    // on_error: fail-open records it and does not refuse; beside a runnable
    // rule, the request is unavailable (and that rule is the one named).
    let mut later = rule(&[Category::Moderation], &[], InputAction::Monitor);
    later.protection = Protection::Moderation;
    later.detector.kind = DetectorKind::Systemone;
    later.on_error = OnError::FailOpen;
    let d = policy(vec![later.clone()]).unavailable(Workload::Generation);
    assert!(d.refusal.is_none());
    assert_eq!(d.events[0].action, Action::DetectorFailed);
    let p = policy(vec![later.clone(), open]);
    let runnable = p.rules[1].id;
    let d = p.unavailable(Workload::Generation);
    let refusal = d.refusal.unwrap();
    assert_eq!(
        (refusal.kind, refusal.rule_id),
        (RefusalKind::Unavailable, runnable)
    );
    later.on_error = OnError::FailClosed;
    let d = policy(vec![later]).unavailable(Workload::Generation);
    assert_eq!(d.refusal.unwrap().kind, RefusalKind::DetectorFailed);
}

#[test]
fn every_option_string_a_messages_request_forwards_is_read() {
    let k = key();
    let value = json!({"note": k});
    for options in [
        MessagesOptions {
            beta_headers: vec![format!("context-1m-2025-08-07,{k}")],
            ..MessagesOptions::default()
        },
        MessagesOptions {
            thinking: Some(value.clone()),
            ..MessagesOptions::default()
        },
        MessagesOptions {
            task_budget: Some(value.clone()),
            ..MessagesOptions::default()
        },
        MessagesOptions {
            cache_controls: vec![value.clone()],
            ..MessagesOptions::default()
        },
        MessagesOptions {
            defer_loading: vec![value.clone()],
            ..MessagesOptions::default()
        },
        MessagesOptions {
            history_thinking: vec![value.clone()],
            ..MessagesOptions::default()
        },
    ] {
        let r = request(vec![said(Role::User, "hi")], Vec::new(), options);
        assert!(found(&chat_inspection(&r)));
    }
}

#[test]
fn text_parts_are_read_alone_and_joined_and_an_image_part_is_uninspectable() {
    use crate::inference::types::{Content, ImageInput, ImageType, Part as ContentPart};
    let k = key();
    let (head, tail) = k.split_at(20);
    let mut m = said(Role::User, "x");
    m.content = Some(Content::Parts(vec![
        ContentPart::Text(head.to_owned()),
        ContentPart::Image(ImageInput::new(
            "data:image/png;base64,iVBORw0KGgo=".into(),
            ImageType::Png,
            None,
            8,
            None,
        )),
        ContentPart::Text(tail.to_owned()),
    ]));
    let r = request(vec![m], Vec::new(), MessagesOptions::default());
    let input = chat_inspection(&r);
    assert!(input.uninspectable, "an image cannot be read");
    assert!(
        texts(&input).contains(&k.as_str()),
        "the split secret is read joined"
    );
    assert!(
        texts(&input).iter().all(|t| !t.contains("iVBOR")),
        "nothing of the image is read"
    );
    assert!(found(&input));
}

#[test]
fn allow_passes_unreadable_content_recorded_as_skipped_and_deny_refuses_it() {
    let unread = |action, uninspectable, workload| {
        let mut r = rule(&[Category::Secret], &[], action);
        r.workloads = [workload].into_iter().collect();
        r.uninspectable = uninspectable;
        policy(vec![r]).decide(workload, None)
    };
    for workload in [
        Workload::Images,
        Workload::AudioTranscriptions,
        Workload::Realtime,
    ] {
        // Block with deny: every request of the workload is refused, and the
        // skipped decision is the refusing one.
        let d = unread(InputAction::Block, Uninspectable::Deny, workload);
        assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::NotSupported));
        assert_eq!(
            (d.events.len(), d.events[0].action, d.events[0].refused),
            (1, Action::Skipped, true)
        );
        // Block with allow: let through, recorded as skipped, not refused.
        let d = unread(InputAction::Block, Uninspectable::Allow, workload);
        assert!(d.refusal.is_none());
        assert_eq!(
            (d.events.len(), d.events[0].action, d.events[0].refused),
            (1, Action::Skipped, false)
        );
    }
    // Text parts are still read under allow: a finding still blocks, and an
    // image beside it is recorded as skipped.
    let mut r = rule(&[Category::Custom], &["ACME-[0-9]{4}"], InputAction::Block);
    r.uninspectable = Uninspectable::Allow;
    let p = policy(vec![r]);
    let mut input = text("ACME-1234");
    input.uninspectable = true;
    let d = p.decide(Workload::Generation, Some(&input));
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::InputBlocked));
    let mut clean = text("hello");
    clean.uninspectable = true;
    let d = p.decide(Workload::Generation, Some(&clean));
    assert!(d.refusal.is_none());
    assert_eq!(
        d.events
            .iter()
            .map(|e| (e.action, e.refused))
            .collect::<Vec<_>>(),
        [(Action::Skipped, false)]
    );
}

#[test]
fn each_decision_records_its_rules_own_verdict() {
    // One deny Block rule, a finding and an image: the finding answers
    // (it outranks unreadable content), and both decisions refuse.
    let p = policy(vec![rule(
        &[Category::Custom],
        &["ACME-[0-9]{4}"],
        InputAction::Block,
    )]);
    let mut input = text("ACME-1234");
    input.uninspectable = true;
    let d = p.decide(Workload::Generation, Some(&input));
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::InputBlocked));
    assert_eq!(
        d.events
            .iter()
            .map(|e| (e.action, e.refused, e.refuses))
            .collect::<Vec<_>>(),
        [
            (Action::Blocked, true, true),
            (Action::Skipped, false, true)
        ]
    );
    // A monitor rule and an allow rule refuse nothing.
    let mut allow = rule(&[Category::Secret], &[], InputAction::Block);
    allow.uninspectable = Uninspectable::Allow;
    let monitor = rule(&[Category::Secret], &[], InputAction::Monitor);
    let d = policy(vec![allow, monitor]).decide(Workload::Generation, None);
    assert!(d.refusal.is_none());
    assert!(d.events.iter().all(|e| !e.refused && !e.refuses));
}

#[test]
fn a_native_batch_is_refused_by_an_enforcing_rule_even_under_allow() {
    // Its lines are text a gateway-run batch reads: letting it through
    // unread would pass what the rule checks everywhere else.
    let mut r = rule(&[Category::Secret], &[], InputAction::Block);
    r.uninspectable = Uninspectable::Allow;
    let d = policy(vec![r]).decide_unread(Workload::Generation);
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::NotSupported));
    assert!(d.events[0].refused && d.events[0].refuses);
    let monitor = policy(vec![rule(&[Category::Secret], &[], InputAction::Monitor)]);
    assert!(
        monitor
            .decide_unread(Workload::Generation)
            .refusal
            .is_none()
    );
}

#[test]
fn of_two_block_rules_on_one_request_only_the_deny_one_refuses() {
    // An allow rule and a deny rule, both naming image generation: the deny
    // rule refuses, and each decision records its own rule's verdict.
    let mut allow = rule(&[Category::Secret], &[], InputAction::Block);
    allow.uninspectable = Uninspectable::Allow;
    allow.workloads = [Workload::Images].into_iter().collect();
    let mut deny = rule(&[Category::Custom], &["ACME-[0-9]{4}"], InputAction::Block);
    deny.workloads = [Workload::Images].into_iter().collect();
    let d = policy(vec![allow, deny]).decide(Workload::Images, None);
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::NotSupported));
    assert_eq!(
        d.events
            .iter()
            .map(|e| (e.category, e.action, e.refused, e.refuses))
            .collect::<Vec<_>>(),
        [
            (Category::Secret, Action::Skipped, false, false),
            (Category::Custom, Action::Skipped, true, true)
        ]
    );
}

fn model_rule() -> Rule {
    let mut r = rule(&[Category::Moderation], &[], InputAction::Block);
    r.protection = Protection::Moderation;
    r.detector.kind = DetectorKind::Systemone;
    r.detector.reference = Some("company/guard".into());
    r
}

fn rules_of(p: &Policy) -> Vec<&CompiledRule> {
    p.model_rules(Workload::Generation)
        .map(|(r, _)| r)
        .collect()
}

#[test]
fn exactly_one_model_rule_decision_is_the_refused_one() {
    let p = policy(vec![model_rule(), model_rule()]);
    let rules = rules_of(&p);
    assert_eq!(rules.len(), 2, "both run");
    let mut d = Decision::default();
    d.model_verdict(rules[0], Err(RefusalKind::Unavailable));
    d.model_verdict(rules[1], Ok(&[Category::Moderation]));
    d.model_refused();
    assert_eq!(d.refusal.unwrap().kind, RefusalKind::InputBlocked);
    let refused: Vec<_> = d.events.iter().filter(|e| e.refused).collect();
    assert_eq!(refused.len(), 1, "a later, stronger refusal replaces it");
    assert_eq!(refused[0].action, Action::Blocked);
    assert!(d.events.iter().all(|e| e.refuses), "both rules refuse");
}

#[test]
fn an_admission_denial_answers_unless_a_rule_blocked() {
    let p = policy(vec![model_rule(), model_rule()]);
    let rules = rules_of(&p);
    let mut d = Decision::default();
    d.model_verdict(rules[0], Err(RefusalKind::Unavailable));
    d.wait_at_least(30);
    assert_eq!(
        crate::inference::error::InferenceError::Guardrail(d.refusal.unwrap())
            .retry_after_seconds(),
        Some(30),
        "a detector route's cooldown is the Retry-After"
    );
    let denied = d.model_denied(rules[1]).unwrap();
    d.model_refused();
    assert!(
        d.denied(denied),
        "a spent budget says more than a busy detector"
    );
    assert!(d.refusal.is_none());
    assert_eq!(
        d.events
            .iter()
            .map(|e| (e.refuses, e.refused))
            .collect::<Vec<_>>(),
        [(true, false), (true, true)]
    );
    let mut d = Decision::default();
    d.model_verdict(rules[0], Ok(&[Category::Moderation]));
    let denied = d.model_denied(rules[1]).unwrap();
    d.model_refused();
    assert!(!d.denied(denied), "a finding is the request's own answer");
    assert_eq!(d.refusal.unwrap().kind, RefusalKind::InputBlocked);
    let mut open = model_rule();
    open.on_error = OnError::FailOpen;
    let p = policy(vec![open]);
    let mut d = Decision::default();
    assert_eq!(
        d.model_denied(rules_of(&p)[0]),
        None,
        "a fail-open rule lets it through"
    );
    assert!(!d.events[0].refuses);
}

#[test]
fn new_content_follows_the_last_assistant_turn_and_a_prefill_is_not_one() {
    let tool = said(Role::Tool, "tool says");
    let new =
        |messages| match new_content(&request(messages, vec![], MessagesOptions::default()), 64) {
            Some(ModelText::Text(text)) => text,
            other => panic!("{other:?}"),
        };
    assert_eq!(
        new(vec![
            said(Role::System, "system"),
            said(Role::User, "old"),
            said(Role::Assistant, "answer"),
            said(Role::User, "new"),
            tool.clone(),
            said(Role::Tool, " "),
        ]),
        "new\n\ntool says",
        "the system prompt and earlier turns are not sent; an empty result adds nothing"
    );
    assert_eq!(
        new(vec![
            said(Role::User, "asked"),
            said(Role::Assistant, "Sure,")
        ]),
        "asked",
        "a trailing prefill is the answer's start, not history"
    );
    assert_eq!(
        new(vec![
            said(Role::User, "old"),
            said(Role::Assistant, "answer"),
            said(Role::User, "new"),
            said(Role::Assistant, "Sure,"),
        ]),
        "new"
    );
}

#[test]
fn model_text_above_the_cap_is_measured_never_joined() {
    let long = "a".repeat(40);
    let messages = vec![said(Role::User, &long), said(Role::Tool, &long)];
    let req = request(messages, vec![], MessagesOptions::default());
    assert_eq!(
        new_content(&req, 82),
        Some(ModelText::Text(format!("{long}\n\n{long}")))
    );
    assert_eq!(
        new_content(&req, 81),
        Some(ModelText::TooLarge(82)),
        "pieces and separators"
    );
    let empty = request(
        vec![said(Role::User, "  ")],
        vec![],
        MessagesOptions::default(),
    );
    assert_eq!(new_content(&empty, 64), None, "nothing to judge");
}

#[test]
fn personal_data_after_a_failed_candidate_is_blocked() {
    for (kind, body) in [
        (
            Kind::Card,
            "Order 1234 5678 9012 3456. Ref 1234 4111 1111 1111 1111",
        ),
        (
            Kind::Iban,
            "AB12 3456 DE00 0000. ef12 DE89 3704 0044 0532 0130 00",
        ),
        (Kind::Ip, "aa:bb:cc fe80:2606:4700::1111"),
        (Kind::Phone, "+2026-11-27 415-555-2671"),
        (Kind::Phone, "+2026-11-27 (415) 555-2671"),
        (Kind::Phone, "+12  415-555-2671"),
        (Kind::Phone, "+9999999999999999 415-555-2671"),
        (Kind::Phone, "+12  0044 20 7946 0958"),
        (Kind::Card, "4000 0000 0000 6 1 1 1 1 1"),
        (Kind::Card, "5000 0000 0000 09 1 1 1 1 1"),
        (Kind::Email, "x@alice.test@acme.com"),
        (Kind::Email, "x@alice.log@acme.com"),
    ] {
        let mut r = rule(&[Category::PersonalData], &[], InputAction::Block);
        r.protection = Protection::PersonalData;
        r.detector.kinds = [kind].into_iter().collect();
        let d = policy(vec![r]).decide(Workload::Generation, Some(&text(body)));
        let refusal = d.refusal.unwrap_or_else(|| panic!("{kind:?} not blocked"));
        assert_eq!(refusal.kind, RefusalKind::InputBlocked, "{kind:?}");
        assert_eq!(refusal.category, Category::PersonalData, "{kind:?}");
        assert_eq!(
            (d.events[0].action, d.events[0].kind, d.events[0].count),
            (Action::Blocked, Some(kind), 1)
        );
    }
}

#[test]
fn chat_uninspectable_matches_chat_inspection_across_attachments() {
    use crate::inference::types::{
        ChatRequest, Content, DocumentInput, ImageInput, ImageType, Message, MessagesOptions,
        Part as Piece, Role,
    };
    use serde_json::json;

    let base = || ChatRequest {
        messages_options: None,
        model: "m".into(),
        messages: vec![Message {
            role: Role::User,
            content: Some(Content::Text("hello".into())),
            tool_calls: Vec::new(),
            tool_call_id: None,
            tool_result_is_error: false,
        }],
        tools: std::sync::Arc::new(Vec::new()),
        tool_choice: None,
        temperature: None,
        max_output_tokens: None,
        stream: false,
    };

    let cases: Vec<(&str, ChatRequest, bool)> = vec![
        ("plain text", base(), false),
        (
            "canonical image",
            {
                let mut r = base();
                r.messages[0].content = Some(Content::Parts(vec![Piece::Image(ImageInput::new(
                    "data:image/png;base64,AA==".into(),
                    ImageType::Png,
                    None,
                    2,
                    None,
                ))]));
                r
            },
            true,
        ),
        (
            "canonical document",
            {
                let mut r = base();
                r.messages[0].content = Some(Content::Parts(vec![Piece::Document(
                    DocumentInput::new(format!("{}AA==", DocumentInput::PREFIX), 2, 1),
                )]));
                r
            },
            true,
        ),
        (
            "native text document",
            {
                let mut r = base();
                r.messages_options = Some(std::sync::Arc::new(MessagesOptions {
                    native_messages: vec![json!({
                        "role": "user",
                        "content": [{"type": "document", "source": {"type": "text", "data": "ok"}}]
                    })],
                    ..Default::default()
                }));
                r
            },
            false,
        ),
        (
            "native base64 document",
            {
                let mut r = base();
                r.messages_options = Some(std::sync::Arc::new(MessagesOptions {
                    native_messages: vec![json!({
                        "role": "user",
                        "content": [{"type": "document", "source": {"type": "base64", "data": "AA=="}}]
                    })],
                    ..Default::default()
                }));
                r
            },
            true,
        ),
        (
            "native tool_result image",
            {
                let mut r = base();
                r.messages_options = Some(std::sync::Arc::new(MessagesOptions {
                    native_messages: vec![json!({
                        "role": "user",
                        "content": [{"type": "tool_result", "content": [{"type": "image"}]}]
                    })],
                    ..Default::default()
                }));
                r
            },
            true,
        ),
        (
            "native system image",
            {
                let mut r = base();
                r.messages_options = Some(std::sync::Arc::new(MessagesOptions {
                    system: Some(json!([{"type": "image"}])),
                    ..Default::default()
                }));
                r
            },
            true,
        ),
        (
            "native history_thinking audio",
            {
                let mut r = base();
                r.messages_options = Some(std::sync::Arc::new(MessagesOptions {
                    history_thinking: vec![json!({"type": "audio"})],
                    ..Default::default()
                }));
                r
            },
            true,
        ),
    ];

    for (name, req, expected) in cases {
        assert_eq!(chat_uninspectable(&req), expected, "{name}");
        assert_eq!(
            chat_uninspectable(&req),
            chat_inspection(&req).uninspectable,
            "{name} must match chat_inspection"
        );
    }
}
