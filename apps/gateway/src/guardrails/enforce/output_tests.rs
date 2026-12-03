//! The output decision on collected output (no database). Values are
//! assembled at test time; helpers report counts, never values.
use super::*;
use crate::guardrails::detector::Budget;
use crate::guardrails::enforce::Action;
use crate::guardrails::policy::{
    Category, Detector, DetectorKind, Entry, InputAction, Kind, Layer, OnError, OutputMode,
    Protection, RedactScope, Rule, RuleSet, StoredRule, Uninspectable, Workload, compose,
};
use crate::inference::types::{ChatEvent, ToolCallDelta};
use uuid::Uuid;

fn rule(categories: &[Category], kinds: &[Kind], patterns: &[&str]) -> Rule {
    Rule {
        name: "R".into(),
        protection: Protection::Secrets,
        detector: Detector {
            kind: DetectorKind::Pattern,
            categories: categories.iter().copied().collect(),
            patterns: patterns.iter().map(|p| (*p).to_owned()).collect(),
            kinds: kinds.iter().copied().collect(),
            reference: None,
            scope: None,
            rubric: None,
        },
        input_action: InputAction::Off,
        redact_scope: RedactScope::UserText,
        output_mode: OutputMode::Monitor,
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
fn secret() -> String {
    format!("{}_{}", "ghp", "aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zaB3dE5")
}
fn streamed(pieces: &[&str]) -> OutputText {
    let mut out = OutputText::new(crate::guardrails::output::DEFAULT_MAX_OUTPUT_BYTES);
    for p in pieces {
        out.observe(&ChatEvent::Delta {
            text: Some((*p).to_owned()),
            tool_calls: Vec::new(),
        });
    }
    out
}
fn actions(d: &Decision) -> Vec<(Action, Category, Option<Kind>, u32)> {
    d.events
        .iter()
        .map(|e| (e.action, e.category, e.kind, e.count))
        .collect()
}

#[test]
fn an_output_rule_runs_on_output_only_and_monitors_what_it_finds() {
    let p = policy(vec![rule(&[Category::Secret], &[], &[])]);
    assert!(p.watches_output());
    // Its input action is off: the request's input is not checked at all.
    assert!(!p.applies_to(Workload::Generation));
    let s = secret();
    let (head, tail) = s.split_at(7);
    let text = format!("use {head}");
    let d = p.decide_output(&streamed(&[&text, tail, " twice: ", &s]));
    assert!(d.refusal.is_none(), "monitor never refuses");
    assert_eq!(
        actions(&d),
        vec![(Action::Monitored, Category::Secret, None, 1)]
    );
    assert!(!d.events[0].refused && !d.events[0].refuses);
    // Nothing found: nothing recorded.
    assert!(p.decide_output(&streamed(&["all clear"])).events.is_empty());
}

#[test]
fn input_rules_and_output_rules_are_compiled_apart() {
    let mut both = rule(&[Category::Secret], &[], &[]);
    both.input_action = InputAction::Block;
    let mut input_only = rule(&[Category::Secret], &[], &[]);
    input_only.input_action = InputAction::Monitor;
    input_only.output_mode = OutputMode::Off;
    let mut elsewhere = rule(&[Category::Secret], &[], &[]);
    elsewhere.workloads = [Workload::Embeddings].into_iter().collect();
    let p = policy(vec![both, input_only, elsewhere]);
    // Input: the block rule and the input-only rule (and the embeddings
    // rule, which has no input action, does not run there either).
    let s = secret();
    let input = crate::guardrails::enforce::texts_inspection([&s]);
    assert_eq!(p.decide(Workload::Generation, Some(&input)).events.len(), 2);
    // Output: only the block rule, which also monitors output; a rule that
    // does not cover generation has no output. A Block rule's output finding
    // is monitored, never refused (#845 blocks output).
    let d = p.decide_output(&streamed(&[&s]));
    assert_eq!(
        actions(&d),
        vec![(Action::Monitored, Category::Secret, None, 1)]
    );
    assert!(d.refusal.is_none());
}

#[test]
fn personal_data_counts_per_kind_and_tool_arguments_are_read() {
    let p = policy(vec![rule(
        &[Category::PersonalData],
        &[Kind::Email, Kind::Card],
        &[],
    )]);
    let mut out = streamed(&["write to ana.lima@", "acme-corp.io"]);
    out.observe(&ChatEvent::Delta {
        text: None,
        tool_calls: vec![ToolCallDelta {
            index: 0,
            id: Some("call_1".into()),
            name: Some("pay".into()),
            arguments: Some("{\"card\":\"4111 1111 1111 1111\"}".into()),
        }],
    });
    let d = p.decide_output(&out);
    assert_eq!(
        actions(&d),
        vec![
            (
                Action::Monitored,
                Category::PersonalData,
                Some(Kind::Email),
                1
            ),
            (
                Action::Monitored,
                Category::PersonalData,
                Some(Kind::Card),
                1
            ),
        ]
    );
}

#[test]
fn output_past_the_cap_is_skipped_once_per_rule_and_the_rest_still_counts() {
    let p = policy(vec![
        rule(&[Category::Secret], &[], &[]),
        rule(&[Category::Custom], &[], &["PROJECT-[A-Z]{4}"]),
    ]);
    let cap = crate::guardrails::output::MIN_MAX_OUTPUT_BYTES;
    let mut out = OutputText::new(cap);
    let s = secret();
    out.observe(&ChatEvent::Delta {
        text: Some(s.clone()),
        tool_calls: Vec::new(),
    });
    out.observe(&ChatEvent::Delta {
        text: Some(format!(" {}", "x".repeat(cap))),
        tool_calls: Vec::new(),
    });
    out.observe(&ChatEvent::Delta {
        text: Some("PROJECT-ABCD".into()),
        tool_calls: Vec::new(),
    });
    assert!(out.overflowed());
    let d = p.decide_output(&out);
    assert_eq!(
        actions(&d),
        vec![
            (Action::Skipped, Category::Secret, None, 1),
            (Action::Monitored, Category::Secret, None, 1),
            (Action::Skipped, Category::Custom, None, 1),
        ]
    );
    assert!(d.refusal.is_none());
}

#[test]
fn a_spent_budget_or_no_slot_is_recorded_never_refused() {
    let p = policy(vec![rule(&[Category::Custom], &[], &["PROJECT-[A-Z]{4}"])]);
    let d = p.decide_output_with(&streamed(&["PROJECT-ABCD"]), &Budget::steps(0));
    assert_eq!(
        actions(&d),
        vec![(Action::DetectorFailed, Category::Custom, None, 1)]
    );
    assert!(d.refusal.is_none());
    let d = p.output_skipped();
    assert_eq!(
        actions(&d),
        vec![(Action::Skipped, Category::Custom, None, 1)]
    );
    assert!(d.refusal.is_none());
    assert!(p.output_has_custom() && !p.output_has_personal());
}

#[test]
fn a_workspace_without_output_rules_collects_nothing() {
    let mut r = rule(&[Category::Secret], &[], &[]);
    r.input_action = InputAction::Block;
    r.output_mode = OutputMode::Off;
    assert!(!policy(vec![r]).watches_output());
    assert!(!Policy::default().watches_output());
}

fn blocking(categories: &[Category], kinds: &[Kind], patterns: &[&str], on_error: OnError) -> Rule {
    let mut r = rule(categories, kinds, patterns);
    r.output_mode = OutputMode::Block;
    r.on_error = on_error;
    r
}

#[test]
fn a_block_rule_refuses_the_output_it_finds_something_in() {
    let p = policy(vec![
        blocking(&[Category::Secret], &[], &[], OnError::FailClosed),
        rule(&[Category::PersonalData], &[Kind::Email], &[]),
    ]);
    assert!(p.holds_output() && p.holds_fail_closed());
    let s = secret();
    let d = p.decide_output(&streamed(&["mail ana.lima@acme-corp.io and ", &s]));
    let refusal = d.refusal.expect("blocked");
    assert_eq!(refusal.kind, RefusalKind::OutputBlocked);
    assert!(refusal.output);
    assert_eq!(refusal.json()["stage"], "output");
    // The block rule's finding is the refused one; the monitor rule's is monitored.
    assert_eq!(
        actions(&d),
        vec![
            (Action::Blocked, Category::Secret, None, 1),
            (
                Action::Monitored,
                Category::PersonalData,
                Some(Kind::Email),
                1
            ),
        ]
    );
    assert!(d.events[0].refused && d.events[0].refuses);
    assert!(!d.events[1].refused && !d.events[1].refuses);
    // Nothing found: released, nothing refused.
    assert!(p.decide_output(&streamed(&["all clear"])).refusal.is_none());
}

#[test]
fn a_fail_closed_block_rule_refuses_what_it_could_not_check_a_fail_open_one_releases_it() {
    let cap = crate::guardrails::output::MIN_MAX_OUTPUT_BYTES;
    let mut over = OutputText::new(cap);
    over.observe(&ChatEvent::Delta {
        text: Some("x".repeat(cap + 1)),
        tool_calls: Vec::new(),
    });
    for (on_error, refused) in [(OnError::FailClosed, true), (OnError::FailOpen, false)] {
        let p = policy(vec![blocking(
            &[Category::Custom],
            &[],
            &["PROJECT-[A-Z]{4}"],
            on_error,
        )]);
        // Past the cap.
        let d = p.decide_output(&over);
        assert_eq!(
            d.refusal.map(|r| r.kind),
            refused.then_some(RefusalKind::OutputTooLarge)
        );
        assert_eq!(actions(&d)[0].0, Action::Skipped);
        // A spent budget.
        let d = p.decide_output_with(&streamed(&["PROJECT-ABCD"]), &Budget::steps(0));
        assert_eq!(
            d.refusal.map(|r| r.kind),
            refused.then_some(RefusalKind::Unavailable)
        );
        // No slot, or no room to hold it: retryable, and says nothing was scanned.
        let d = p.output_skipped();
        assert_eq!(
            d.refusal.map(|r| (r.kind, r.scanned)),
            refused.then_some((RefusalKind::Unavailable, false))
        );
        // Every refused decision is a refusing one (the 0100 CHECK).
        assert!(d.events.iter().all(|e| !e.refused || e.refuses));
    }
}

#[test]
fn output_that_never_reached_the_client_refuses_nothing() {
    let p = policy(vec![blocking(
        &[Category::Secret],
        &[],
        &[],
        OnError::FailClosed,
    )]);
    let d = p.decide_output(&streamed(&[&secret()])).undelivered();
    assert!(d.refusal.is_none());
    assert_eq!(
        actions(&d),
        vec![(Action::Monitored, Category::Secret, None, 1)]
    );
    assert!(d.events.iter().all(|e| !e.refused && !e.refuses));
    assert_eq!(p.output_released().len(), 1);
}

#[test]
fn a_native_batch_under_a_block_rule_is_refused_unread() {
    let p = policy(vec![blocking(
        &[Category::Secret],
        &[],
        &[],
        OnError::FailOpen,
    )]);
    let d = p.output_unread().expect("a block rule refuses it");
    assert_eq!(
        d.refusal.map(|r| (r.kind, r.output)),
        Some((RefusalKind::NotSupported, true))
    );
    assert!(d.events[0].refused && d.events[0].refuses);
    assert!(
        policy(vec![rule(&[Category::Secret], &[], &[])])
            .output_unread()
            .is_none()
    );
}

#[test]
fn output_past_the_cap_while_held_is_stopped_without_a_scan() {
    for (on_error, refused) in [(OnError::FailClosed, true), (OnError::FailOpen, false)] {
        let p = policy(vec![
            blocking(&[Category::Secret], &[], &[], on_error),
            rule(&[Category::Secret], &[], &[]),
        ]);
        let d = p.output_too_large();
        assert_eq!(
            d.refusal.map(|r| (r.kind, r.output)),
            refused.then_some((RefusalKind::OutputTooLarge, true))
        );
        assert!(d.events.iter().all(|e| e.action == Action::Skipped));
        assert_eq!(d.events.len(), 2);
        assert!(d.events.iter().all(|e| !e.refused || e.refuses));
    }
}

#[test]
fn personal_data_after_a_failed_candidate_blocks_output() {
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
        let mut r = blocking(&[Category::PersonalData], &[kind], &[], OnError::FailClosed);
        r.protection = Protection::PersonalData;
        let d = policy(vec![r]).decide_output(&streamed(&[body]));
        let refusal = d.refusal.unwrap_or_else(|| panic!("{kind:?} not blocked"));
        assert_eq!(refusal.kind, RefusalKind::OutputBlocked, "{kind:?}");
        assert!(refusal.output, "{kind:?}");
        assert_eq!(
            actions(&d),
            vec![(Action::Blocked, Category::PersonalData, Some(kind), 1)],
            "{kind:?}"
        );
    }
}
