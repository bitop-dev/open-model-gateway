//! The `stop` windows (no database). Values are assembled at test time
//! (the secret corpus's positives); helpers report offsets, never values.
use super::*;
use crate::guardrails::enforce::{Action, Policy, RefusalKind, StopCheck};
use crate::guardrails::policy::{
    Category, Detector, DetectorKind, Entry, InputAction, Kind, Layer, OnError, OutputMode,
    Protection, RedactScope, Rule, RuleSet, StoredRule, Uninspectable, Workload, compose,
};
use uuid::Uuid;

fn policy(categories: &[Category], kinds: &[Kind], patterns: &[&str], on_error: OnError) -> Policy {
    let rule = Rule {
        name: "R".into(),
        protection: Protection::Secrets,
        detector: Detector {
            kind: DetectorKind::Pattern,
            categories: categories.iter().copied().collect(),
            patterns: patterns.iter().map(|p| (*p).to_owned()).collect(),
            kinds: kinds.iter().copied().collect(),
            reference: None,
            rubric: None,
            scope: None,
        },
        input_action: InputAction::Off,
        redact_scope: RedactScope::UserText,
        output_mode: OutputMode::Stop,
        threshold: None,
        on_error,
        timeout_ms: None,
        workloads: [Workload::Generation].into_iter().collect(),
        uninspectable: Uninspectable::Deny,
    };
    let set = RuleSet {
        id: Uuid::now_v7(),
        layer: Layer::TypeDefault,
        revision: 1,
        local_only: Some(false),
        rules: vec![StoredRule {
            id: Uuid::now_v7(),
            entry: Entry::Rule(Box::new(rule)),
        }],
    };
    Policy::compile(&compose(Some(&set), None))
}
fn secrets() -> Policy {
    policy(&[Category::Secret], &[], &[], OnError::FailClosed)
}

/// What feeding `text` in pieces of `piece` bytes did: the offset fed when
/// the stream stopped (with its decision's refusal kind and action), and
/// the furthest the window let go before that.
struct Fed {
    stopped: Option<(usize, RefusalKind, Action)>,
    released: usize,
}
fn feed(policy: &Policy, text: &str, piece: usize) -> Fed {
    feed_with(policy, text, piece, DEFAULT_HOLDBACK)
}
fn feed_with(policy: &Policy, text: &str, piece: usize, holdback: usize) -> Fed {
    let mut scan = StopScan::new(holdback);
    let mut released = 0;
    let mut at = 0;
    while at < text.len() {
        let mut end = (at + piece).min(text.len());
        while !text.is_char_boundary(end) {
            end += 1;
        }
        scan.push(Stream::Text, &text[at..end]);
        at = end;
        if let Some(d) = scan.read(policy) {
            let refusal = d.refusal.expect("a stop refuses");
            let action = d.events.iter().find(|e| e.refused).unwrap().action;
            return Fed {
                stopped: Some((at, refusal.kind, action)),
                released,
            };
        }
        let safe = scan.safe(Stream::Text);
        assert!(safe >= released, "what was let go stays let go");
        released = safe;
    }
    Fed {
        stopped: None,
        released,
    }
}
fn filler(n: usize) -> String {
    "and then the answer goes on in plain words. "
        .chars()
        .cycle()
        .take(n)
        .collect()
}

/// Every built-in shape in prose is cut before any byte of it is let go,
/// whether it arrives a byte at a time or in larger pieces; the stop is a
/// `stopped` refusal of the output.
#[test]
fn every_builtin_shape_is_stopped_before_any_byte_of_it_leaves() {
    let p = secrets();
    for (name, value) in crate::guardrails::secrets::tests::positives() {
        let lead = filler(700);
        let text = format!("{lead}value: {value} {}", filler(DEFAULT_HOLDBACK * 2));
        let start = lead.len() + "value: ".len();
        for piece in [1, 7, 64, 300] {
            let fed = feed(&p, &text, piece);
            let (_, kind, action) = fed
                .stopped
                .unwrap_or_else(|| panic!("{name} in pieces of {piece}"));
            assert_eq!(
                (kind, action),
                (RefusalKind::OutputBlocked, Action::Stopped),
                "{name}"
            );
            assert!(
                fed.released <= start,
                "{name} in pieces of {piece}: {} > {start}",
                fed.released
            );
        }
        // The text before it did leave.
        assert!(feed(&p, &text, 7).released > 0, "{name}");
    }
}

/// The secret corpus's negatives (code, identifiers, hashes, encoded data,
/// a megabyte of random base64 each way) stop nothing in a window either:
/// the window reads the same context around a match as the whole scan.
#[test]
fn the_negatives_stop_nothing() {
    let p = secrets();
    for text in crate::guardrails::secrets::tests::negatives() {
        let text = format!("{text} {}", filler(DEFAULT_HOLDBACK));
        for piece in [97, 1000] {
            let fed = feed(&p, &text, piece);
            assert!(fed.stopped.is_none(), "{}", &text[..text.len().min(80)]);
        }
    }
}

/// A custom pattern and a personal-data kind are found across any cut.
#[test]
fn custom_patterns_and_personal_data_are_stopped_across_cuts() {
    let custom = policy(
        &[Category::Custom],
        &[],
        &["NEVER-[0-9]{9}"],
        OnError::FailClosed,
    );
    let personal = policy(
        &[Category::PersonalData],
        &[Kind::Email],
        &[],
        OnError::FailClosed,
    );
    for (p, value) in [
        (&custom, format!("{}-{}", "NEVER", "123456789")),
        (&personal, format!("{}@{}", "ana.lima", "acme-corp.io")),
    ] {
        let lead = filler(900);
        let text = format!("{lead}{value} {}", filler(DEFAULT_HOLDBACK * 2));
        for piece in [1, 5, 128] {
            let fed = feed(p, &text, piece);
            assert!(fed.stopped.is_some(), "pieces of {piece}");
            assert!(fed.released <= lead.len());
        }
    }
}

#[test]
fn personal_data_after_a_failed_candidate_is_stopped_in_stream() {
    for (kind, payload, value) in [
        (
            Kind::Card,
            "Order 1234 5678 9012 3456. Ref 1234 4111 1111 1111 1111",
            "4111 1111 1111 1111",
        ),
        (
            Kind::Iban,
            "AB12 3456 DE00 0000. ef12 DE89 3704 0044 0532 0130 00",
            "DE89 3704 0044 0532 0130 00",
        ),
        (Kind::Ip, "aa:bb:cc fe80:2606:4700::1111", "2606:4700::1111"),
        (Kind::Phone, "+2026-11-27 415-555-2671", "415-555-2671"),
        (Kind::Phone, "+2026-11-27 (415) 555-2671", "(415) 555-2671"),
        (Kind::Phone, "+12  415-555-2671", "415-555-2671"),
        (
            Kind::Phone,
            "+9999999999999999 415-555-2671",
            "415-555-2671",
        ),
        (Kind::Phone, "+12  0044 20 7946 0958", "0044 20 7946 0958"),
        (Kind::Card, "4000 0000 0000 6 1 1 1 1 1", "4000 0000 0000 6"),
        (
            Kind::Card,
            "5000 0000 0000 09 1 1 1 1 1",
            "5000 0000 0000 09",
        ),
        (Kind::Email, "x@alice.test@acme.com", "alice.test@acme.com"),
        (Kind::Email, "x@alice.log@acme.com", "alice.log@acme.com"),
    ] {
        let p = policy(&[Category::PersonalData], &[kind], &[], OnError::FailClosed);
        let lead = filler(700);
        let text = format!("{lead}{payload} {}", filler(DEFAULT_HOLDBACK * 2));
        let value_start = lead.len() + payload.find(value).unwrap();
        for piece in [1, 13, 64] {
            let fed = feed(&p, &text, piece);
            let (_, refusal_kind, action) = fed
                .stopped
                .unwrap_or_else(|| panic!("{kind:?} not stopped in pieces of {piece}"));
            assert_eq!(
                (refusal_kind, action),
                (RefusalKind::OutputBlocked, Action::Stopped),
                "{kind:?}"
            );
            assert!(
                fed.released <= value_start,
                "{kind:?} in pieces of {piece}: {} > {value_start}",
                fed.released
            );
        }
    }
}

/// A `stop` rule whose custom pattern can match more than the window holds
/// fails under its `on_error`: closed, the stream stops at the first read
/// (nothing let go, `detector_failed`); open, the window lets it be.
#[test]
fn a_pattern_longer_than_the_window_fails_under_its_on_error() {
    let text = filler(DEFAULT_HOLDBACK * 3);
    let closed = policy(&[Category::Custom], &[], &["a.+b"], OnError::FailClosed);
    let fed = feed(&closed, &text, 16);
    let (_, kind, action) = fed.stopped.expect("fails closed");
    assert_eq!(
        (kind, action),
        (RefusalKind::DetectorFailed, Action::DetectorFailed)
    );
    assert_eq!(fed.released, 0);
    let open = policy(&[Category::Custom], &[], &["a.+b"], OnError::FailOpen);
    assert!(feed(&open, &text, 16).stopped.is_none());
}

/// What fits a window, and the holdback's range.
#[test]
fn patterns_fit_by_their_longest_match() {
    assert!(fits("NEVER-[0-9]{9}", MIN_HOLDBACK));
    assert!(!fits("a+", MAX_HOLDBACK));
    assert!(!fits("a.*", MAX_HOLDBACK));
    // `[a-z]` is one byte a character (`.` may be four).
    let long = format!("x[a-z]{{0,{}}}y", DEFAULT_HOLDBACK - CONTEXT - 2);
    assert!(fits(&long, DEFAULT_HOLDBACK) && !fits(&long, MIN_HOLDBACK));
    let get = |v: &'static str| move |_: &str| Some(v.to_owned());
    assert_eq!(holdback_from_lookup(|_| None).unwrap(), DEFAULT_HOLDBACK);
    assert_eq!(holdback_from_lookup(get("320")).unwrap(), 320);
    assert!(holdback_from_lookup(get("319")).is_err());
    assert!(holdback_from_lookup(get("4097")).is_err());
}

/// A built-in shape that keeps growing is held back only until it reaches
/// the holdback, then stops the stream: the window stays bounded.
#[test]
fn a_growing_match_stops_at_the_holdback() {
    let p = secrets();
    let mut scan = StopScan::new(DEFAULT_HOLDBACK);
    scan.push(Stream::Text, &format!("{} {}-", filler(900), "glpat"));
    let mut stopped = false;
    for _ in 0..1000 {
        scan.push(Stream::Text, "aB3dE5gH7j");
        assert!(scan.len() < 3 * DEFAULT_HOLDBACK, "{} kept", scan.len());
        if scan.read(&p).is_some() {
            stopped = true;
            break;
        }
    }
    assert!(stopped);
}

/// An address followed by `:` and a path that runs to the window's end is
/// read as an address while the path may still go on: a window ending just
/// after `….git` (an SSH remote's shape, were the text to end there) still
/// stops the stream when the path goes on as `….github/x`.
#[test]
fn an_address_with_an_open_path_is_held_as_an_address() {
    let p = policy(
        &[Category::PersonalData],
        &[Kind::Email],
        &[],
        OnError::FailClosed,
    );
    let mut scan = StopScan::new(DEFAULT_HOLDBACK);
    scan.push(Stream::Text, &filler(800));
    assert!(scan.read(&p).is_none());
    let released = scan.safe(Stream::Text);
    // The window's read ends right after `.git`, the address far enough
    // back to be read.
    let address = format!("{}@{}:{}.git", "ana.lima", "acme-corp.io", "r".repeat(40));
    scan.push(Stream::Text, &format!("{}{address}", "w".repeat(200)));
    assert!(scan.read(&p).is_some(), "the address is held as one");
    assert!(released <= 800);
}

/// An AWS secret key's value comes after its label and any whitespace: a
/// label still open at a window's end (only whitespace, a separator, part
/// of a value after it) is held back from its start, and stops the stream
/// once it grows to the holdback. So a label padded with hundreds of spaces
/// or newlines never lets the value go after it, at the smallest holdback
/// and the default, in any pieces.
#[test]
fn a_padded_aws_secret_key_never_leaves() {
    let p = secrets();
    let key: String = "aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zaB3dE5gH7j"
        .chars()
        .take(40)
        .collect();
    for padding in ["  ".repeat(260), "\n".repeat(470), " \t\n ".repeat(150)] {
        let lead = filler(700);
        let text = format!(
            "{lead}aws_secret_{}_key ={padding}{key} {}",
            "access",
            filler(MAX_HOLDBACK)
        );
        let label = lead.len();
        for holdback in [MIN_HOLDBACK, DEFAULT_HOLDBACK] {
            for piece in [1, 7, 300] {
                let fed = feed_with(&p, &text, piece, holdback);
                assert!(fed.stopped.is_some(), "H={holdback} pieces of {piece}");
                assert!(
                    fed.released <= label,
                    "H={holdback} pieces of {piece}: {} > {label}",
                    fed.released
                );
            }
        }
    }
}

/// A stop rule's pattern must also fit the custom-pattern scan's overlap,
/// so a match across the scan's horizon in a long window is never missed.
#[test]
fn a_pattern_must_fit_the_scan_overlap() {
    assert!(!fits("(?s)A.{0,2500}B", MAX_HOLDBACK));
    assert!(
        !fits("A[a-z]{0,2500}B", MAX_HOLDBACK),
        "within the holdback, past the overlap"
    );
    assert!(fits("A[a-z]{0,1000}B", MAX_HOLDBACK));
}

/// A fail-open stop rule that cannot read a window lets it go unread, and
/// says so: its `skipped` event.
#[test]
fn a_fail_open_rule_that_cannot_read_a_window_is_skipped() {
    let open = policy(&[Category::Custom], &[], &["a.+b"], OnError::FailOpen);
    let mut scan = StopScan::new(DEFAULT_HOLDBACK);
    scan.push(Stream::Text, &filler(400));
    let due = scan.due().unwrap();
    let StopCheck::Clear { skipped, .. } = open.stop_window(
        &due,
        DEFAULT_HOLDBACK,
        crate::guardrails::enforce::StopPart::Slot { personal: true },
        &crate::guardrails::detector::Budget::time(crate::guardrails::enforce::CUSTOM_BUDGET),
    ) else {
        panic!("fail-open never stops");
    };
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0].action, Action::Skipped);
}

/// A cut's after-check reads only the rules that do not enforce, and runs
/// only when there are some: a stop-only policy's cut reads nothing more.
#[test]
fn a_cut_is_checked_after_only_by_rules_that_do_not_enforce() {
    let stop_only = secrets();
    assert!(!stop_only.has_unenforced_output());
    assert!(stop_only.unenforced_output().is_none());
}
