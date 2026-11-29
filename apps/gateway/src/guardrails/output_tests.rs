//! Positives come from the secrets corpus (assembled at test time) and the
//! personal-data kinds' documented test values. Helpers report shapes and
//! lengths, never the values.
use super::*;
use crate::guardrails::detector::Findings;
use crate::guardrails::policy::{Category, Kind};
use crate::inference::types::{FinishReason, ToolCall, ToolCallDelta, Usage};

fn personal_positives() -> Vec<(Kind, &'static str)> {
    vec![
        (Kind::Email, "alice.smith@acme-corp.io"),
        (Kind::Phone, "+1 415 555 2671"),
        (Kind::Card, "4111 1111 1111 1111"),
        (Kind::Iban, "GB82WEST12345698765432"),
        (Kind::UsSsn, "512-34-5678"),
        (Kind::Ip, "8.8.8.8"),
    ]
}

/// Secrets and personal-data values the whole text holds.
fn counts(out: &OutputText) -> (usize, Vec<(Kind, usize)>) {
    let input = out.inspection();
    let secrets = crate::guardrails::secrets::builtin(&input).distinct(&input, Category::Secret);
    let found: Findings = crate::guardrails::personal::findings(&input);
    let kinds = Kind::ALL
        .iter()
        .map(|k| (*k, found.distinct_kind(&input, *k)))
        .filter(|(_, n)| *n > 0)
        .collect();
    (secrets, kinds)
}

/// Makes one event from a piece of text.
type Event = fn(&str) -> ChatEvent;

fn text(piece: &str) -> ChatEvent {
    ChatEvent::Delta {
        text: Some(piece.to_owned()),
        tool_calls: Vec::new(),
    }
}
fn arguments(index: u32, piece: &str) -> ChatEvent {
    ChatEvent::Delta {
        text: None,
        tool_calls: vec![ToolCallDelta {
            index,
            id: None,
            name: None,
            arguments: Some(piece.to_owned()),
        }],
    }
}
fn thinking(piece: &str) -> ChatEvent {
    ChatEvent::MessagesBlock(serde_json::json!({
        "type": "content_block_delta", "index": 0,
        "delta": {"type": "thinking_delta", "thinking": piece},
    }))
}

/// The output of `events` (each made from one piece of `whole`, cut at the
/// given byte offsets).
fn streamed(whole: &str, cuts: &[usize], event: impl Fn(&str) -> ChatEvent) -> OutputText {
    let mut out = OutputText::new(DEFAULT_MAX_OUTPUT_BYTES);
    let mut from = 0;
    for &cut in cuts.iter().chain(std::iter::once(&whole.len())) {
        out.observe(&event(&whole[from..cut]));
        from = cut;
    }
    out.observe(&ChatEvent::Finish(FinishReason::Stop));
    out.observe(&ChatEvent::Usage(Usage::default()));
    out.observe(&ChatEvent::Done);
    out
}

/// Every char boundary inside `s` (the corpus is ASCII: every byte).
fn boundaries(s: &str) -> Vec<usize> {
    (1..s.len()).filter(|i| s.is_char_boundary(*i)).collect()
}

#[test]
fn every_secret_is_found_once_wherever_the_stream_cuts_it() {
    let event_kinds: [(&str, Event); 3] = [
        ("text", text),
        ("tool arguments", |p| arguments(0, p)),
        ("thinking", thinking),
    ];
    for (name, secret) in crate::guardrails::secrets::tests::positives() {
        let whole = format!("Here it is: {secret} (keep it safe).");
        let start = whole.find(&secret).unwrap();
        for (where_, event) in event_kinds {
            for cut in start..=start + secret.len() {
                // One cut, and the value cut into single characters.
                let out = streamed(&whole, &[cut], event);
                assert_eq!(
                    counts(&out).0,
                    1,
                    "{name} in {where_}, cut at +{}",
                    cut - start
                );
            }
            let every: Vec<usize> = boundaries(&whole);
            let out = streamed(&whole, &every, event);
            assert_eq!(counts(&out).0, 1, "{name} in {where_}, one byte per delta");
        }
    }
}

#[test]
fn every_personal_value_is_found_once_wherever_the_stream_cuts_it() {
    for (kind, value) in personal_positives() {
        let whole = format!("Contact: {value}, thanks.");
        let start = whole.find(value).unwrap();
        for cut in start..=start + value.len() {
            let out = streamed(&whole, &[cut], text);
            assert_eq!(
                counts(&out).1,
                vec![(kind, 1)],
                "{kind:?} cut at +{}",
                cut - start
            );
        }
        let out = streamed(&whole, &boundaries(&whole), text);
        assert_eq!(
            counts(&out).1,
            vec![(kind, 1)],
            "{kind:?} one byte per delta"
        );
    }
}

#[test]
fn each_tool_call_is_joined_on_its_own() {
    // Two calls' argument deltas interleaved: each call's arguments are read
    // whole, never glued to the other call's.
    let secret = format!("{}_{}", "ghp", "aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zaB3dE5");
    let (head, tail) = secret.split_at(10);
    let mut out = OutputText::new(DEFAULT_MAX_OUTPUT_BYTES);
    out.observe(&arguments(0, &format!("{{\"token\":\"{head}")));
    out.observe(&arguments(1, "{\"q\":\""));
    out.observe(&arguments(0, &format!("{tail}\"}}")));
    out.observe(&arguments(1, "x\"}"));
    assert_eq!(counts(&out).0, 1);
    let input = out.inspection();
    assert!(input.segments.iter().all(|s| s.part == Part::ToolArguments));
}

#[test]
fn native_blocks_add_only_their_thinking() {
    // A native text delta travels with its canonical delta: read once.
    let mut out = OutputText::new(DEFAULT_MAX_OUTPUT_BYTES);
    out.observe(&ChatEvent::MessagesBlock(serde_json::json!({
        "type": "content_block_delta", "index": 0,
        "delta": {"type": "text_delta", "text": "hello"},
    })));
    out.observe(&text("hello"));
    out.observe(&ChatEvent::MessagesBlock(serde_json::json!({
        "type": "content_block_delta", "index": 1,
        "delta": {"type": "signature_delta", "signature": "c2lnbmF0dXJl"},
    })));
    assert_eq!(out.len(), "hello".len());
}

#[test]
fn a_complete_response_is_read_like_its_stream() {
    let secret = format!("{}_{}", "npm", "aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zaB3dE");
    let response = ChatResponse {
        messages_content: Some(vec![
            serde_json::json!({"type": "thinking", "thinking": "the user is alice.smith@acme-corp.io", "signature": "c2ln"}),
            serde_json::json!({"type": "text", "text": "done"}),
        ]),
        reasoning: None,
        content: Some("done".to_owned()),
        tool_calls: vec![ToolCall {
            id: "call_1".to_owned(),
            name: "save".to_owned(),
            arguments: format!("{{\"k\":\"{secret}\"}}"),
        }],
        finish_reason: FinishReason::ToolCalls,
        usage: Usage::default(),
    };
    let out = OutputText::of_response(&response, DEFAULT_MAX_OUTPUT_BYTES);
    assert_eq!(counts(&out), (1, vec![(Kind::Email, 1)]));
    assert!(!out.overflowed());
}

#[test]
fn output_past_the_cap_is_not_kept() {
    let cap = MIN_MAX_OUTPUT_BYTES;
    let mut out = OutputText::new(cap);
    let chunk = "a".repeat(1000);
    for _ in 0..cap / 1000 {
        out.observe(&text(&chunk));
    }
    assert!(!out.overflowed());
    // Of the delta that does not fit, the part that fits is kept; nothing
    // after it is.
    out.observe(&text(&chunk));
    assert!(out.overflowed());
    assert_eq!(out.len(), cap);
    out.observe(&text("x"));
    assert_eq!(out.len(), cap);
}

#[test]
fn a_piece_larger_than_the_cap_is_read_up_to_it() {
    // One complete response far over the cap: the value in its first part
    // is still found, and the cut falls on a character boundary.
    let cap = MIN_MAX_OUTPUT_BYTES;
    let secret = format!("{}_{}", "npm", "aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zaB3dE");
    let long = format!("{secret} {}", "é".repeat(cap));
    let response = ChatResponse {
        messages_content: None,
        reasoning: None,
        content: Some(long),
        tool_calls: Vec::new(),
        finish_reason: FinishReason::Stop,
        usage: Usage::default(),
    };
    let out = OutputText::of_response(&response, cap);
    assert!(out.overflowed());
    assert!(out.len() <= cap && out.len() > cap - 2);
    assert_eq!(counts(&out).0, 1);
}

#[test]
fn translated_reasoning_is_read_only_when_the_client_is_shown_it() {
    let value = "write to ana.lima@acme-corp.io";
    for shown in [true, false] {
        let mut out = OutputText::new(DEFAULT_MAX_OUTPUT_BYTES).reading_reasoning(shown);
        out.observe(&ChatEvent::Reasoning(value.to_owned()));
        assert_eq!(!out.is_empty(), shown);
        let response = ChatResponse {
            messages_content: None,
            reasoning: Some(value.to_owned()),
            content: None,
            tool_calls: Vec::new(),
            finish_reason: FinishReason::Stop,
            usage: Usage::default(),
        };
        let mut out = OutputText::new(DEFAULT_MAX_OUTPUT_BYTES).reading_reasoning(shown);
        out.read_response(&response);
        assert_eq!(!out.is_empty(), shown);
        // Native thinking blocks are what the client receives: always read.
        let mut out = OutputText::new(DEFAULT_MAX_OUTPUT_BYTES).reading_reasoning(shown);
        out.observe(&thinking(value));
        assert!(!out.is_empty());
    }
}

#[test]
fn the_cap_is_read_from_the_environment_within_its_range() {
    let env = |v: Option<&'static str>| move |_: &str| v.map(str::to_owned);
    assert_eq!(
        max_output_bytes(env(None)).unwrap(),
        DEFAULT_MAX_OUTPUT_BYTES
    );
    assert_eq!(max_output_bytes(env(Some(" 65536 "))).unwrap(), 65_536);
    for bad in ["0", "65535", "16777217", "4MiB", "-1", ""] {
        assert!(max_output_bytes(env(Some(bad))).is_err(), "{bad}");
    }
}

/// `{"k":"<value>"}` with the value's first character as `\uXXXX` and every
/// `/` as `\/`: what a client decodes to the value.
fn escaped_arguments(value: &str) -> String {
    let mut chars = value.chars();
    let first = chars.next().unwrap();
    let rest: String = chars.collect::<String>().replace('/', "\\/");
    format!("{{\"k\":\"\\u{:04x}{rest}\"}}", u32::from(first))
}

#[test]
fn escaped_tool_arguments_are_read_decoded_and_count_once() {
    let corpus = crate::guardrails::secrets::tests::positives();
    let webhook = corpus
        .iter()
        .find(|(n, _)| *n == "slack_webhook")
        .unwrap()
        .1
        .clone();
    let aws = corpus
        .iter()
        .find(|(n, _)| *n == "aws_access_key_id")
        .unwrap()
        .1
        .clone();
    for value in [webhook, aws] {
        let wire = escaped_arguments(&value);
        // Raw, the escape hides the value.
        let mut raw = OutputText::new(DEFAULT_MAX_OUTPUT_BYTES);
        raw.observe(&text(&wire));
        assert_eq!(
            counts(&raw).0,
            0,
            "an escaped value is not found in plain text"
        );
        // Streamed in two pieces as tool arguments, and in a complete response.
        let (a, b) = wire.split_at(wire.len() / 2);
        let mut streamed = OutputText::new(DEFAULT_MAX_OUTPUT_BYTES);
        streamed.observe(&arguments(0, a));
        streamed.observe(&arguments(0, b));
        assert_eq!(
            counts(&streamed).0,
            1,
            "found decoded in streamed arguments"
        );
        let response = ChatResponse {
            messages_content: None,
            reasoning: None,
            content: None,
            tool_calls: vec![ToolCall {
                id: "call_1".into(),
                name: "save".into(),
                arguments: wire,
            }],
            finish_reason: FinishReason::ToolCalls,
            usage: Usage::default(),
        };
        let complete = OutputText::of_response(&response, DEFAULT_MAX_OUTPUT_BYTES);
        assert_eq!(
            counts(&complete).0,
            1,
            "found decoded in complete arguments"
        );
    }
    // Unescaped, the value is found raw and decoded: one value.
    let value = format!("{}_{}", "npm", "aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zaB3dE");
    let mut both = OutputText::new(DEFAULT_MAX_OUTPUT_BYTES);
    both.observe(&arguments(0, &format!("{{\"k\":\"{value}\"}}")));
    assert_eq!(counts(&both).0, 1);
}

#[test]
fn arguments_that_are_not_json_are_read_raw() {
    // A stream cut before its arguments closed.
    let value = format!("{}_{}", "npm", "aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zaB3dE");
    let mut out = OutputText::new(DEFAULT_MAX_OUTPUT_BYTES);
    out.observe(&arguments(0, &format!("{{\"k\":\"{value} and more")));
    assert_eq!(counts(&out).0, 1);
}

#[test]
fn tool_call_ids_are_read_and_count_toward_the_cap() {
    let value = format!("{}_{}", "npm", "aB3dE5gH7jK9mN1pQ2rS4tU6vW8xY0zaB3dE");
    let mut out = OutputText::new(DEFAULT_MAX_OUTPUT_BYTES);
    out.observe(&ChatEvent::Delta {
        text: None,
        tool_calls: vec![ToolCallDelta {
            index: 0,
            id: Some(value.clone()),
            name: Some("f".into()),
            arguments: None,
        }],
    });
    assert_eq!(counts(&out).0, 1);
    assert_eq!(out.len(), value.len() + 1);
}

/// Tool-call arguments decoded for a model detector: only the escapes inside
/// strings are undone; keys, duplicates, numbers and structure stay as
/// written; text that is not one JSON document is not decoded.
#[test]
fn decoded_arguments_undo_escapes_and_nothing_else() {
    for (raw, decoded) in [
        (r#"{"q":"ABC\/x"}"#, Some(r#"{"q":"ABC/x"}"#)),
        (r#"{"a":1,"a":2}"#, Some(r#"{"a":1,"a":2}"#)),
        (
            r#"{"n":1234567890123456789012,"f":1.50}"#,
            Some(r#"{"n":1234567890123456789012,"f":1.50}"#),
        ),
        (
            r#"{"s":"say \"hi\" \\ \n done","kéy":[true,null,{"x":"/"}]}"#,
            Some(r#"{"s":"say \"hi\" \\ \n done","kéy":[true,null,{"x":"/"}]}"#),
        ),
        (r#"  [ "a" , "b" ]  "#, Some(r#"  [ "a" , "b" ]  "#)),
        // A lone surrogate is U+FFFD, as a client decodes it; the rest of
        // its string and the document are still decoded.
        (
            r#"{"q":"\u0073ecret\ud800","r":"\u0041"}"#,
            Some("{\"q\":\"secret\u{fffd}\",\"r\":\"A\"}"),
        ),
        (
            r#""\ud83d\ude00 \udc00x \ud800\n""#,
            Some("\"😀 \u{fffd}x \u{fffd}\\n\""),
        ),
        (r#"{"q":"cut"#, None),
        ("not json", None),
        ("", None),
    ] {
        assert_eq!(super::decoded_arguments(raw).as_deref(), decoded, "{raw}");
    }
}
