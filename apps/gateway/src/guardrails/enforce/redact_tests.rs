//! #841: the redact action. Values are synthetic (example domains are not
//! personal data, so the addresses use invented ones).
use super::*;
use crate::guardrails::policy::{
    Detector, Entry, OutputMode, Protection, RedactScope, Rule, RuleSet, StoredRule, compose,
};
use crate::inference::types::{ChatRequest, Content, Message, MessagesOptions, ToolCall};
use serde_json::json;

fn rule(categories: &[Category], kinds: &[Kind], action: InputAction, scope: RedactScope) -> Rule {
    Rule {
        name: "R".into(),
        protection: Protection::PersonalData,
        detector: Detector {
            kind: DetectorKind::Pattern,
            categories: categories.iter().copied().collect(),
            patterns: Vec::new(),
            kinds: kinds.iter().copied().collect(),
            reference: None,
            scope: None,
            rubric: None,
        },
        input_action: action,
        redact_scope: scope,
        output_mode: OutputMode::Off,
        threshold: None,
        on_error: OnError::FailClosed,
        timeout_ms: None,
        workloads: [Workload::Generation].into_iter().collect(),
        uninspectable: Uninspectable::Deny,
    }
}
fn policy(rules: Vec<Rule>) -> Policy {
    let set = RuleSet {
        id: Uuid::now_v7(),
        layer: Layer::TypeDefault,
        revision: 1,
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
fn email(scope: RedactScope) -> Policy {
    policy(vec![rule(
        &[Category::PersonalData],
        &[Kind::Email],
        InputAction::Redact,
        scope,
    )])
}
fn said(role: Role, text: &str) -> Message {
    Message {
        role,
        content: Some(Content::Text(text.into())),
        tool_calls: Vec::new(),
        tool_call_id: None,
        tool_result_is_error: false,
    }
}
fn request(messages: Vec<Message>) -> ChatRequest {
    ChatRequest {
        messages_options: None,
        model: "m".into(),
        messages,
        tools: std::sync::Arc::new(Vec::new()),
        tool_choice: None,
        temperature: None,
        max_output_tokens: None,
        stream: false,
    }
}
fn texts(r: &ChatRequest) -> Vec<String> {
    r.messages
        .iter()
        .map(|m| match &m.content {
            Some(Content::Text(t)) => t.clone(),
            _ => String::new(),
        })
        .collect()
}
/// Decide on `r` as the engine does, then rewrite it when a redact rule
/// found something.
fn run(p: &Policy, r: &mut ChatRequest) -> Decision {
    let mut d = p.decide(Workload::Generation, Some(&chat_inspection(r)));
    if d.refusal.is_none() && d.redact {
        let redaction = p.redact(r);
        d = d.rewritten(p, redaction);
    }
    d
}
fn actions(d: &Decision) -> Vec<(Action, u32)> {
    d.events.iter().map(|e| (e.action, e.count)).collect()
}

#[test]
fn user_text_is_redacted_on_every_turn_and_nothing_else_changes() {
    let p = email(RedactScope::UserText);
    let mut r = request(vec![
        said(Role::System, "system mentions ops@acme-corp.io"),
        said(Role::User, "mail alice@acme-corp.io and bob@acme-corp.io"),
        said(Role::Assistant, "I will mail alice@acme-corp.io"),
        said(Role::Tool, "found carol@acme-corp.io"),
        said(Role::User, "again bob@acme-corp.io, now dave@acme-corp.io"),
    ]);
    r.messages[2].tool_calls.push(ToolCall {
        id: "c1".into(),
        name: "send".into(),
        arguments: r#"{"to":"alice@acme-corp.io"}"#.into(),
    });
    let d = run(&p, &mut r);
    assert!(d.refusal.is_none());
    assert_eq!(
        texts(&r),
        [
            "system mentions ops@acme-corp.io",
            "mail [REDACTED:EMAIL_1] and [REDACTED:EMAIL_2]",
            "I will mail alice@acme-corp.io",
            "found carol@acme-corp.io",
            "again [REDACTED:EMAIL_2], now [REDACTED:EMAIL_3]",
        ]
    );
    assert_eq!(
        r.messages[2].tool_calls[0].arguments,
        r#"{"to":"alice@acme-corp.io"}"#
    );
    // Three distinct values replaced; what its scope leaves (system,
    // assistant, tool result, tool-call arguments) is sent and monitored.
    assert_eq!(actions(&d), [(Action::Redacted, 3), (Action::Monitored, 3)]);
    assert!(d.events.iter().all(|e| !e.refused && !e.refuses));
}

#[test]
fn a_resent_conversation_keeps_its_earlier_turns_byte_identical() {
    let p = email(RedactScope::UserText);
    let turns = [
        "first alice@acme-corp.io",
        "second bob@acme-corp.io and alice@acme-corp.io",
        "third carol@acme-corp.io",
    ];
    let mut earlier: Option<Vec<String>> = None;
    for n in 1..=turns.len() {
        let mut messages = Vec::new();
        for t in &turns[..n] {
            messages.push(said(Role::User, t));
            messages.push(said(Role::Assistant, "ok"));
        }
        let mut r = request(messages);
        run(&p, &mut r);
        let now = texts(&r);
        if let Some(before) = &earlier {
            assert_eq!(&now[..before.len()], &before[..], "turn {n}");
        }
        earlier = Some(now);
    }
    assert_eq!(
        earlier.unwrap()[4],
        "third [REDACTED:EMAIL_3]",
        "numbers follow first appearance"
    );
}

#[test]
fn the_latest_user_turn_and_all_scopes() {
    let messages = || {
        vec![
            said(Role::User, "old alice@acme-corp.io"),
            said(Role::Assistant, "ok"),
            said(Role::Tool, "read bob@acme-corp.io"),
            said(Role::User, "new carol@acme-corp.io"),
        ]
    };
    let mut r = request(messages());
    run(&email(RedactScope::LatestUserTurn), &mut r);
    assert_eq!(
        texts(&r),
        [
            "old alice@acme-corp.io",
            "ok",
            "read bob@acme-corp.io",
            "new [REDACTED:EMAIL_1]"
        ]
    );
    let mut r = request(messages());
    let d = run(&email(RedactScope::All), &mut r);
    assert_eq!(
        texts(&r),
        [
            "old [REDACTED:EMAIL_1]",
            "ok",
            "read [REDACTED:EMAIL_2]",
            "new [REDACTED:EMAIL_3]"
        ]
    );
    assert_eq!(actions(&d), [(Action::Redacted, 3)]);
}

#[test]
fn native_envelopes_are_redacted_alike_and_only_their_text() {
    let p = email(RedactScope::UserText);
    let native = vec![
        json!({"role":"user","content":[
            {"type":"text","text":"mail alice@acme-corp.io","cache_control":{"type":"ephemeral"}},
            {"type":"tool_result","tool_use_id":"t1","content":"saw bob@acme-corp.io"}
        ]}),
        json!({"role":"assistant","content":[
            {"type":"thinking","thinking":"alice@acme-corp.io","signature":"sig"},
            {"type":"text","text":"to alice@acme-corp.io"}
        ]}),
        json!({"role":"user","content":"and alice@acme-corp.io"}),
    ];
    let mut r = request(vec![
        said(Role::User, "mail alice@acme-corp.io"),
        said(Role::Assistant, "to alice@acme-corp.io"),
        said(Role::User, "and alice@acme-corp.io"),
    ]);
    r.messages_options = Some(std::sync::Arc::new(MessagesOptions {
        native_messages: native,
        ..Default::default()
    }));
    run(&p, &mut r);
    let native = &r.messages_options.as_ref().unwrap().native_messages;
    assert_eq!(
        native[0],
        json!({"role":"user","content":[
            {"type":"text","text":"mail [REDACTED:EMAIL_1]","cache_control":{"type":"ephemeral"}},
            {"type":"tool_result","tool_use_id":"t1","content":"saw bob@acme-corp.io"}
        ]}),
        "the cache marker and the tool result are unchanged"
    );
    assert_eq!(
        native[1]["content"][0],
        json!({"type":"thinking","thinking":"alice@acme-corp.io","signature":"sig"}),
        "a signed thinking block is never changed"
    );
    assert_eq!(native[2]["content"], "and [REDACTED:EMAIL_1]");
    assert_eq!(
        texts(&r)[0],
        "mail [REDACTED:EMAIL_1]",
        "the same number in both forms"
    );
}

#[test]
fn a_block_rule_sees_the_value_a_redact_rule_would_replace() {
    // Block outranks redact: the request is refused, and nothing is
    // rewritten.
    let p = policy(vec![
        rule(
            &[Category::PersonalData],
            &[Kind::Email],
            InputAction::Redact,
            RedactScope::UserText,
        ),
        rule(
            &[Category::PersonalData],
            &[Kind::Email],
            InputAction::Block,
            RedactScope::UserText,
        ),
    ]);
    let mut r = request(vec![said(Role::User, "mail alice@acme-corp.io")]);
    let d = run(&p, &mut r);
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::InputBlocked));
    assert_eq!(texts(&r), ["mail alice@acme-corp.io"]);
}

#[test]
fn a_redact_rule_refuses_what_it_cannot_read_under_deny() {
    let p = email(RedactScope::UserText);
    let mut input = chat_inspection(&request(vec![said(Role::User, "hello")])).into_owned();
    input.uninspectable = true;
    let d = p.decide(Workload::Generation, Some(&input));
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::NotSupported));
    assert_eq!(
        p.decide_unread(Workload::Generation)
            .refusal
            .map(|r| r.kind),
        Some(RefusalKind::NotSupported),
        "a native batch"
    );
}

#[test]
fn secrets_and_several_kinds_take_their_own_labels() {
    let p = policy(vec![rule(
        &[Category::PersonalData, Category::Secret],
        &[Kind::Email, Kind::Ip],
        InputAction::Redact,
        RedactScope::UserText,
    )]);
    let key = {
        let hex: String = "0123456789abcdef".chars().cycle().take(96).collect();
        format!("{}_{}.{}", "omg", &hex[..32], &hex[32..])
    };
    let mut r = request(vec![said(
        Role::User,
        &format!("from 8.8.8.8 mail alice@acme-corp.io with {key}"),
    )]);
    let d = run(&p, &mut r);
    assert_eq!(
        texts(&r),
        ["from [REDACTED:IP_1] mail [REDACTED:EMAIL_1] with [REDACTED:SECRET_1]"]
    );
    let mut redacted: Vec<(Category, Option<Kind>)> = d
        .events
        .iter()
        .filter(|e| e.action == Action::Redacted)
        .map(|e| (e.category, e.kind))
        .collect();
    redacted.sort_by_key(|(c, k)| (c.as_str(), k.map(Kind::as_str)));
    assert_eq!(
        redacted,
        [
            (Category::PersonalData, Some(Kind::Email)),
            (Category::PersonalData, Some(Kind::Ip)),
            (Category::Secret, None)
        ]
    );
}

#[test]
fn every_occurrence_is_replaced_and_overlapping_matches_together() {
    let p = email(RedactScope::UserText);
    let mut r = request(vec![said(
        Role::User,
        "to alice@acme-corp.io, cc alice@acme-corp.io",
    )]);
    run(&p, &mut r);
    assert_eq!(texts(&r), ["to [REDACTED:EMAIL_1], cc [REDACTED:EMAIL_1]"]);
    // A custom pattern that overlaps a card: replaced as one value, no digit
    // of the card left.
    let mut custom = rule(
        &[Category::Custom],
        &[],
        InputAction::Redact,
        RedactScope::UserText,
    );
    custom.protection = Protection::Custom;
    custom.detector.patterns = vec!["ACCT-[0-9]+".into()];
    let card = rule(
        &[Category::PersonalData],
        &[Kind::Card],
        InputAction::Redact,
        RedactScope::UserText,
    );
    let p = policy(vec![custom, card]);
    let mut r = request(vec![said(
        Role::User,
        "pay with ACCT-4111 1111 1111 1111 today",
    )]);
    let d = run(&p, &mut r);
    assert!(d.refusal.is_none());
    assert_eq!(texts(&r), ["pay with [REDACTED:CUSTOM_1] today"]);
}

#[test]
fn what_cannot_be_replaced_in_full_refuses_the_request() {
    // More occurrences than a scan keeps: refused, never half redacted.
    let p = email(RedactScope::UserText);
    let many = "a@acme-corp.io ".repeat(crate::guardrails::secrets::MAX_FINDINGS + 1);
    let mut r = request(vec![said(Role::User, &many)]);
    let d = run(&p, &mut r);
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::InputBlocked));
    // A value split across two text parts cannot be replaced in place.
    let mut r = request(vec![Message {
        content: Some(Content::Parts(vec![
            crate::inference::types::Part::Text("mail alice@acme-".into()),
            crate::inference::types::Part::Text("corp.io".into()),
        ])),
        ..said(Role::User, "")
    }]);
    let d = run(&p, &mut r);
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::InputBlocked));
    assert!(d.events.iter().any(|e| e.refused && e.refuses));
    // The refused decision always refuses (the database requires it).
    assert!(d.events.iter().all(|e| !e.refused || e.refuses));
}

#[test]
fn the_latest_user_turn_is_everything_since_the_assistant_last_replied() {
    // One wire message [text, tool_result, text] becomes User, Tool, User.
    let mut r = request(vec![
        said(Role::User, "old alice@acme-corp.io"),
        said(Role::Assistant, "ok"),
        said(Role::User, "a bob@acme-corp.io"),
        said(Role::Tool, "result"),
        said(Role::User, "b carol@acme-corp.io"),
    ]);
    run(&email(RedactScope::LatestUserTurn), &mut r);
    assert_eq!(
        texts(&r),
        [
            "old alice@acme-corp.io",
            "ok",
            "a [REDACTED:EMAIL_1]",
            "result",
            "b [REDACTED:EMAIL_2]"
        ]
    );
}

#[test]
fn a_refused_request_still_records_what_a_redact_rule_found() {
    let p = policy(vec![
        rule(
            &[Category::PersonalData],
            &[Kind::Email],
            InputAction::Redact,
            RedactScope::UserText,
        ),
        rule(
            &[Category::PersonalData],
            &[Kind::Email],
            InputAction::Block,
            RedactScope::UserText,
        ),
    ]);
    let mut r = request(vec![said(Role::User, "mail alice@acme-corp.io")]);
    let d = run(&p, &mut r);
    assert_eq!(
        actions(&d),
        [(Action::Monitored, 1), (Action::Blocked, 1)],
        "nothing was sent: the redact rule's finding is monitored"
    );
}

#[test]
fn native_tool_results_under_all_and_the_latest_turn() {
    let native = || {
        vec![
            json!({"role":"user","content":"old alice@acme-corp.io"}),
            json!({"role":"assistant","content":"ok"}),
            json!({"role":"user","content":[
                {"type":"tool_result","tool_use_id":"t1","content":[{"type":"text","text":"read bob@acme-corp.io"}]},
                {"type":"text","text":"new carol@acme-corp.io"}
            ]}),
        ]
    };
    let with = |native| {
        let mut r = request(vec![
            said(Role::User, "old alice@acme-corp.io"),
            said(Role::Assistant, "ok"),
            said(Role::Tool, "read bob@acme-corp.io"),
            said(Role::User, "new carol@acme-corp.io"),
        ]);
        r.messages_options = Some(std::sync::Arc::new(MessagesOptions {
            native_messages: native,
            ..Default::default()
        }));
        r
    };
    let mut r = with(native());
    run(&email(RedactScope::All), &mut r);
    let n = &r.messages_options.as_ref().unwrap().native_messages;
    assert_eq!(n[0]["content"], "old [REDACTED:EMAIL_1]");
    assert_eq!(
        n[2]["content"][0]["content"][0]["text"],
        "read [REDACTED:EMAIL_2]"
    );
    assert_eq!(n[2]["content"][1]["text"], "new [REDACTED:EMAIL_3]");
    let mut r = with(native());
    run(&email(RedactScope::LatestUserTurn), &mut r);
    let n = &r.messages_options.as_ref().unwrap().native_messages;
    assert_eq!(n[0]["content"], "old alice@acme-corp.io");
    assert_eq!(
        n[2]["content"][0]["content"][0]["text"],
        "read bob@acme-corp.io"
    );
    assert_eq!(n[2]["content"][1]["text"], "new [REDACTED:EMAIL_1]");
    assert_eq!(texts(&r)[3], "new [REDACTED:EMAIL_1]", "both forms alike");
}

#[test]
fn a_secret_split_across_native_blocks_is_blocked_not_half_replaced() {
    // The first block alone is a valid token shape: replacing it would send
    // the rest of the token in clear.
    let p = policy(vec![rule(
        &[Category::Secret],
        &[],
        InputAction::Redact,
        RedactScope::UserText,
    )]);
    let head = format!("xoxb-{}", "1234567890");
    let tail = format!("-{}-{}", "123456789012", "AbCdEfGhIjKlMnOpQrStUvWx");
    let native = vec![json!({"role":"user","content":[
        {"type":"text","text":format!("deploy with {head}")},
        {"type":"text","text":format!("{tail} please")}
    ]})];
    let mut r = request(vec![said(
        Role::User,
        &format!("deploy with {head}{tail} please"),
    )]);
    r.messages_options = Some(std::sync::Arc::new(MessagesOptions {
        native_messages: native,
        ..Default::default()
    }));
    let d = run(&p, &mut r);
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::InputBlocked));
}

#[test]
fn a_split_value_beside_an_image_under_allow_keeps_the_refusal_consistent() {
    let mut r = rule(
        &[Category::PersonalData],
        &[Kind::Email],
        InputAction::Redact,
        RedactScope::UserText,
    );
    r.uninspectable = Uninspectable::Allow;
    let p = policy(vec![r]);
    let img = crate::inference::types::ImageInput::new(
        "data:image/png;base64,iVBORw0KGgo=".into(),
        crate::inference::types::ImageType::Png,
        None,
        8,
        None,
    );
    let mut req = request(vec![Message {
        content: Some(Content::Parts(vec![
            crate::inference::types::Part::Text("mail alice@acme-".into()),
            crate::inference::types::Part::Image(img),
            crate::inference::types::Part::Text("corp.io".into()),
        ])),
        ..said(Role::User, "")
    }]);
    let d = run(&p, &mut req);
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::InputBlocked));
    assert!(d.events.iter().all(|e| !e.refused || e.refuses));
    assert_eq!(d.events.iter().filter(|e| e.refused).count(), 1);
}

#[test]
fn an_assistant_prefill_does_not_end_the_latest_user_turn() {
    let mut r = request(vec![
        said(Role::User, "old alice@acme-corp.io"),
        said(Role::Assistant, "ok"),
        said(Role::User, "new bob@acme-corp.io"),
        said(Role::Assistant, "Sure, "),
    ]);
    run(&email(RedactScope::LatestUserTurn), &mut r);
    assert_eq!(texts(&r)[2], "new [REDACTED:EMAIL_1]");
    assert_eq!(texts(&r)[0], "old alice@acme-corp.io");
}

#[test]
fn a_pattern_that_matches_the_tokens_does_not_refuse() {
    let mut custom = rule(
        &[Category::Custom],
        &[],
        InputAction::Redact,
        RedactScope::UserText,
    );
    custom.protection = Protection::Custom;
    custom.detector.patterns = vec!["[A-Z]+_[0-9]+".into()];
    let p = policy(vec![custom]);
    let mut r = request(vec![said(Role::User, "see PROJ_42 now")]);
    let d = run(&p, &mut r);
    assert!(d.refusal.is_none());
    assert_eq!(texts(&r), ["see [REDACTED:CUSTOM_1] now"]);
    assert_eq!(actions(&d), [(Action::Redacted, 1)]);
}

#[test]
fn a_last_message_of_tool_results_only_does_not_move_the_latest_turn() {
    // An agent loop's second step: the prompt, the assistant's tool call,
    // and a user message holding only the tool result (a `Tool` message in
    // the canonical form). Both forms keep the prompt as the latest turn.
    let native = vec![
        json!({"role":"user","content":"my mail is alice@acme-corp.io, fill the form"}),
        json!({"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"fill","input":{}}]}),
        json!({"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"done"}]}),
    ];
    let mut assistant = said(Role::Assistant, "");
    assistant.content = None;
    assistant.tool_calls.push(ToolCall {
        id: "t1".into(),
        name: "fill".into(),
        arguments: "{}".into(),
    });
    let mut tool = said(Role::Tool, "done");
    tool.tool_call_id = Some("t1".into());
    let mut r = request(vec![
        said(Role::User, "my mail is alice@acme-corp.io, fill the form"),
        assistant,
        tool,
    ]);
    r.messages_options = Some(std::sync::Arc::new(MessagesOptions {
        native_messages: native,
        ..Default::default()
    }));
    run(&email(RedactScope::LatestUserTurn), &mut r);
    let n = &r.messages_options.as_ref().unwrap().native_messages;
    assert_eq!(
        n[0]["content"],
        "my mail is [REDACTED:EMAIL_1], fill the form"
    );
    assert_eq!(texts(&r)[0], "my mail is [REDACTED:EMAIL_1], fill the form");
}

#[test]
fn a_stored_redact_rule_on_another_workload_blocks_what_it_finds_there() {
    // Never written through the API (`guardrail_redact_generation_only`),
    // but no database constraint stops it: such a rule still runs, redacts
    // generation requests, and refuses the other workload's value instead of
    // sending it.
    let mut r = rule(
        &[Category::PersonalData],
        &[Kind::Email],
        InputAction::Redact,
        RedactScope::UserText,
    );
    r.on_error = OnError::FailOpen;
    r.workloads.insert(Workload::Embeddings);
    let p = policy(vec![r]);
    let inputs = ["write to ana.lima@acme-corp.io".to_owned()];
    let d = p.decide(Workload::Embeddings, Some(&texts_inspection(&inputs)));
    assert!(!d.redact);
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::InputBlocked));
    assert_eq!(actions(&d), vec![(Action::Blocked, 1)]);
    assert!(d.events[0].refused && d.events[0].refuses);
    // Nothing in it: the embeddings request goes on.
    let clean = ["nothing to see".to_owned()];
    let d = p.decide(Workload::Embeddings, Some(&texts_inspection(&clean)));
    assert!(d.refusal.is_none() && d.events.is_empty());
    // A generation request is redacted as before.
    let mut req = request(vec![said(Role::User, "write to ana.lima@acme-corp.io")]);
    let d = run(&p, &mut req);
    assert!(d.refusal.is_none());
    assert_eq!(actions(&d), vec![(Action::Redacted, 1)]);
    assert_eq!(texts(&req), vec!["write to [REDACTED:EMAIL_1]"]);
}

#[test]
fn personal_data_after_a_failed_candidate_is_redacted() {
    for (kind, input, expected) in [
        (
            Kind::Card,
            "Order 1234 5678 9012 3456. Ref 1234 4111 1111 1111 1111",
            "Order 1234 5678 9012 3456. Ref 1234 [REDACTED:CARD_1]",
        ),
        (
            Kind::Iban,
            "AB12 3456 DE00 0000. ef12 DE89 3704 0044 0532 0130 00",
            "AB12 3456 DE00 0000. ef12 [REDACTED:IBAN_1]",
        ),
        (
            Kind::Ip,
            "aa:bb:cc fe80:2606:4700::1111",
            "aa:bb:cc fe80:[REDACTED:IP_1]",
        ),
        (
            Kind::Phone,
            "+2026-11-27 415-555-2671",
            "+2026-11-27 [REDACTED:PHONE_1]",
        ),
        (
            Kind::Phone,
            "+2026-11-27 (415) 555-2671",
            "+2026-11-27 [REDACTED:PHONE_1]",
        ),
        (Kind::Phone, "+12  415-555-2671", "+12  [REDACTED:PHONE_1]"),
        (
            Kind::Phone,
            "+9999999999999999 415-555-2671",
            "+9999999999999999 [REDACTED:PHONE_1]",
        ),
        (
            Kind::Phone,
            "+12  0044 20 7946 0958",
            "+12  [REDACTED:PHONE_1]",
        ),
        (
            Kind::Card,
            "4000 0000 0000 6 1 1 1 1 1",
            "[REDACTED:CARD_1] 1 1 1 1 1",
        ),
        (
            Kind::Card,
            "5000 0000 0000 09 1 1 1 1 1",
            "[REDACTED:CARD_1] 1 1 1 1 1",
        ),
        (Kind::Email, "x@alice.test@acme.com", "x@[REDACTED:EMAIL_1]"),
        (Kind::Email, "x@alice.log@acme.com", "x@[REDACTED:EMAIL_1]"),
    ] {
        let p = policy(vec![rule(
            &[Category::PersonalData],
            &[kind],
            InputAction::Redact,
            RedactScope::UserText,
        )]);
        let mut req = request(vec![said(Role::User, input)]);
        let d = run(&p, &mut req);
        assert!(d.refusal.is_none(), "{kind:?}");
        assert_eq!(actions(&d), vec![(Action::Redacted, 1)], "{kind:?}");
        assert_eq!(texts(&req), vec![expected], "{kind:?}");
    }
}

#[test]
fn mixed_redact_scopes_still_monitor_each_rules_out_of_scope_text() {
    let secret_all = rule(
        &[Category::Secret],
        &[],
        InputAction::Redact,
        RedactScope::All,
    );
    let email_latest = rule(
        &[Category::PersonalData],
        &[Kind::Email],
        InputAction::Redact,
        RedactScope::LatestUserTurn,
    );
    let p = policy(vec![secret_all, email_latest]);
    let mut r = request(vec![
        said(Role::User, "old alice@acme-corp.io"),
        said(Role::Assistant, "ok"),
        said(Role::Tool, "tool bob@acme-corp.io"),
        said(Role::User, "new carol@acme-corp.io"),
    ]);
    let d = run(&p, &mut r);
    assert!(d.refusal.is_none());
    assert_eq!(
        texts(&r),
        [
            "old alice@acme-corp.io",
            "ok",
            "tool bob@acme-corp.io",
            "new [REDACTED:EMAIL_1]",
        ]
    );
    assert_eq!(actions(&d), [(Action::Redacted, 1), (Action::Monitored, 2)]);
}

#[test]
fn native_text_block_extra_fields_are_still_monitored_after_redaction() {
    let p = email(RedactScope::UserText);
    let native = vec![json!({
        "role": "user",
        "content": [
            {"type": "text", "text": "mail alice@acme-corp.io", "meta": "ops@acme-corp.io"}
        ]
    })];
    let mut r = request(vec![said(Role::User, "mail alice@acme-corp.io")]);
    r.messages_options = Some(std::sync::Arc::new(MessagesOptions {
        native_messages: native,
        ..Default::default()
    }));
    let d = run(&p, &mut r);
    assert!(d.refusal.is_none());
    assert_eq!(
        r.messages_options.as_ref().unwrap().native_messages[0]["content"][0]["text"],
        "mail [REDACTED:EMAIL_1]"
    );
    assert_eq!(actions(&d), [(Action::Redacted, 1), (Action::Monitored, 1)]);
}

#[test]
fn rewrite_redacts_boundary_unmasked_personal_data() {
    let p = policy(vec![rule(
        &[Category::Secret, Category::PersonalData],
        &[Kind::UsSsn],
        InputAction::Redact,
        RedactScope::UserText,
    )]);
    let pem = format!("-----{} PRIVATE KEY-----", "BEGIN");
    let mut r = request(vec![said(Role::User, &format!("123-45-6789{pem}"))]);
    let d = run(&p, &mut r);
    assert!(d.refusal.is_none());
    assert_eq!(texts(&r), ["[REDACTED:US_SSN_1][REDACTED:SECRET_1]"]);
    assert_eq!(actions(&d), [(Action::Redacted, 1), (Action::Redacted, 1)]);
}

#[test]
fn rewrite_redacts_boundary_unmasked_secret_after_custom() {
    let mut custom = rule(
        &[Category::Custom],
        &[],
        InputAction::Redact,
        RedactScope::UserText,
    );
    custom.protection = Protection::Custom;
    custom.detector.patterns = vec!["FOOBARBAZ".into()];
    let p = policy(vec![
        rule(
            &[Category::Secret],
            &[],
            InputAction::Redact,
            RedactScope::UserText,
        ),
        custom,
    ]);
    let aws = format!("{}IOSFODNN7EXAMPLE", "AKIA");
    let mut r = request(vec![said(Role::User, &format!("FOOBARBAZ{aws}"))]);
    let d = run(&p, &mut r);
    assert!(d.refusal.is_none());
    assert_eq!(texts(&r), ["[REDACTED:CUSTOM_1][REDACTED:SECRET_1]"]);
    assert_eq!(actions(&d), [(Action::Redacted, 1), (Action::Redacted, 1)]);
}

#[test]
fn rewrite_blocks_boundary_unmasked_crossing_value() {
    let p = policy(vec![rule(
        &[Category::Secret, Category::PersonalData],
        &[Kind::UsSsn],
        InputAction::Redact,
        RedactScope::UserText,
    )]);
    let pem = format!("-----{} PRIVATE KEY-----", "BEGIN");
    let mut r = request(vec![Message {
        content: Some(Content::Parts(vec![
            crate::inference::types::Part::Text("123-45-".into()),
            crate::inference::types::Part::Text(format!("6789{pem}")),
        ])),
        ..said(Role::User, "")
    }]);
    let d = run(&p, &mut r);
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::InputBlocked));
}

#[test]
fn native_cross_block_text_with_non_text_block_remains_monitored() {
    let p = email(RedactScope::UserText);
    let native = vec![json!({
        "role": "user",
        "content": [
            {"type": "text", "text": "mail alice@acme-"},
            {"type": "custom_block", "text": "corp.io"}
        ]
    })];
    let mut r = request(vec![said(Role::User, "mail alice@acme-")]);
    r.messages_options = Some(std::sync::Arc::new(MessagesOptions {
        native_messages: native,
        ..Default::default()
    }));
    let d = run(&p, &mut r);
    assert!(d.refusal.is_none());
    assert_eq!(actions(&d), [(Action::Monitored, 1)]);
}

#[test]
fn rewrite_blocks_match_straddling_inserted_token() {
    let p = policy(vec![rule(
        &[Category::Secret],
        &[],
        InputAction::Redact,
        RedactScope::UserText,
    )]);
    let pem = format!("-----{} PRIVATE KEY-----", "BEGIN");
    let mut r = request(vec![said(
        Role::User,
        &format!("postgres://admin:REAL_DB_PASS_123456{pem}@db.prod.internal"),
    )]);
    let d = run(&p, &mut r);
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::InputBlocked));
    assert!(d.events.iter().all(|e| e.action != Action::Redacted));
}

#[test]
fn native_tool_result_text_field_participates_in_cross_block_monitoring() {
    let p = email(RedactScope::All);
    let native = vec![json!({
        "role": "user",
        "content": [
            {"type": "text", "text": "mail alice@acme-"},
            {"type": "tool_result", "content": "ok", "text": "corp.io"}
        ]
    })];
    let mut r = request(vec![said(Role::User, "mail alice@acme-")]);
    r.messages_options = Some(std::sync::Arc::new(MessagesOptions {
        native_messages: native,
        ..Default::default()
    }));
    let d = run(&p, &mut r);
    assert!(d.refusal.is_none());
    assert_eq!(actions(&d), [(Action::Monitored, 1)]);
}

#[test]
fn native_text_blocks_split_by_tool_result_are_blocked_by_crossing() {
    let p = policy(vec![rule(
        &[Category::PersonalData],
        &[Kind::UsSsn],
        InputAction::Redact,
        RedactScope::UserText,
    )]);
    let native = vec![json!({
        "role": "user",
        "content": [
            {"type": "text", "text": "123-45-"},
            {"type": "tool_result", "content": "ok"},
            {"type": "text", "text": "6789"}
        ]
    })];
    let mut r = request(vec![said(Role::User, "123-45-")]);
    r.messages_options = Some(std::sync::Arc::new(MessagesOptions {
        native_messages: native,
        ..Default::default()
    }));
    let d = run(&p, &mut r);
    assert_eq!(d.refusal.map(|r| r.kind), Some(RefusalKind::InputBlocked));
}
