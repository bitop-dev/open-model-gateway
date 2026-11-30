//! #931: mid-conversation `role: "system"` messages on the Messages frontend
//! (Anthropic's `SystemMessageParam`: a string or text blocks, after a user
//! turn, last or followed by an assistant turn, never first).
use super::*;
use crate::inference::types::Role;
use crate::providers::messages::{ProviderClass, validate};
use serde_json::json;

fn parse(v: Value) -> Result<ChatRequest> {
    request::parse_request(v)
}
fn count(v: Value) -> Result<ChatRequest> {
    serde_json::from_value::<CountRequest>(v)
        .map_err(|_| InferenceError::InvalidRequest)?
        .normalize()
}
fn body(messages: Value) -> Value {
    json!({"model":"m","max_tokens":32,"system":"leading","messages":messages})
}
fn roles(r: &ChatRequest) -> Vec<&'static str> {
    r.messages
        .iter()
        .map(|m| match m.role {
            Role::System => "system",
            Role::Developer => "developer",
            Role::User => "user",
            Role::Assistant => "assistant",
            Role::Tool => "tool",
        })
        .collect()
}
fn field(e: InferenceError) -> String {
    match e {
        InferenceError::InvalidField(f) => f.to_owned(),
        InferenceError::UnknownField(f) => format!("unknown:{}", f.as_str()),
        other => format!("{:?}", other.message()),
    }
}

#[test]
fn a_system_message_after_a_user_turn_keeps_its_place() {
    for system in [json!("mid"), json!([{"type":"text","text":"mid"}])] {
        for tail in [json!([]), json!([{"role":"assistant","content":"ok"}])] {
            let mut messages = vec![
                json!({"role":"user","content":"hi"}),
                json!({"role":"system","content":system}),
            ];
            messages.extend(tail.as_array().unwrap().iter().cloned());
            let r = parse(body(Value::Array(messages.clone()))).unwrap();
            // The leading top-level system comes first; the mid-conversation
            // one stays after the user turn it follows.
            let mut expected = vec!["system", "user", "system"];
            if messages.len() == 3 {
                expected.push("assistant");
            }
            assert_eq!(roles(&r), expected);
            assert_eq!(
                r.messages[2].content.as_ref().and_then(|c| c.text()),
                Some("mid")
            );
            // The native envelope carries it in place, as a system message.
            let native = &r.messages_options.as_ref().unwrap().native_messages;
            assert_eq!(native[1]["role"], "system");
            assert_eq!(native[1]["content"], json!([{"type":"text","text":"mid"}]));
            // count_tokens takes the same grammar.
            let mut counted = body(Value::Array(messages));
            counted.as_object_mut().unwrap().remove("max_tokens");
            assert_eq!(roles(&count(counted).unwrap()), expected);
        }
    }
}

#[test]
fn a_misplaced_system_message_is_refused_naming_the_role() {
    for messages in [
        // First.
        json!([{"role":"system","content":"x"},{"role":"user","content":"hi"}]),
        // After an assistant turn.
        json!([{"role":"user","content":"hi"},{"role":"assistant","content":"ok"},{"role":"system","content":"x"}]),
        // Followed by a user turn.
        json!([{"role":"user","content":"hi"},{"role":"system","content":"x"},{"role":"user","content":"again"}]),
        // After another system message.
        json!([{"role":"user","content":"hi"},{"role":"system","content":"x"},{"role":"system","content":"y"}]),
    ] {
        assert_eq!(field(parse(body(messages)).err().unwrap()), "messages.role");
    }
    assert_eq!(
        field(
            parse(body(json!([{"role":"tool","content":"x"}])))
                .err()
                .unwrap()
        ),
        "messages.role"
    );
}

#[test]
fn only_text_content_is_accepted_and_anything_else_is_named() {
    let at = |system: Value| {
        parse(body(json!([{"role":"user","content":"hi"},system])))
            .map(|_| ())
            .map_err(field)
    };
    assert_eq!(
        at(json!({"role":"system","content":[]})),
        Err("messages.content".into())
    );
    assert_eq!(
        at(json!({"role":"system","content":""})),
        Err("messages.content".into())
    );
    for block in [
        json!({"type":"image","source":{"type":"base64","media_type":"image/png","data":"AA=="}}),
        json!({"type":"tool_result","tool_use_id":"t","content":"x"}),
        json!({"type":"thinking","thinking":"x","signature":"s"}),
    ] {
        assert_eq!(
            at(json!({"role":"system","content":[block]})),
            Err("messages.content.type".into())
        );
    }
    // A tool change has only its own shape (#562, `mid_conversation_tests`).
    for (block, named) in [
        (json!({"type":"tool_addition","tools":[]}), "unknown:tools"),
        (
            json!({"type":"tool_removal","tool_names":["x"]}),
            "unknown:tool_names",
        ),
    ] {
        assert_eq!(
            at(json!({"role":"system","content":[block]})),
            Err(named.into())
        );
    }
    // A text block's documented `citations` is taken only as `null`, its
    // omission (#562); any other value is refused by name.
    assert_eq!(
        at(json!({"role":"system","content":[{"type":"text","text":"x","citations":[]}]})),
        Err("citations".into())
    );
    assert_eq!(
        at(json!({"role":"system","content":[{"type":"text","text":"x","citations":null}]})),
        Ok(())
    );
    // A system message's own beta fields in a shape outside their grammar
    // are named (#562, `mid_conversation_tests`); any other field is unknown.
    for extra in ["clear_at", "output_config"] {
        let mut m = json!({"role":"system","content":"x"});
        m[extra] = json!({});
        assert_eq!(at(m), Err(extra.to_owned()));
    }
    assert_eq!(
        at(json!({"role":"system","content":"x","name":"n"})),
        Err("unknown:name".into())
    );
    let mut user = json!({"role":"user","content":"hi","name":"x"});
    assert_eq!(
        parse(body(json!([user.take()]))).map(|_| ()).map_err(field),
        Err("unknown:name".into())
    );
}

/// A cache hint on a system message's text block follows the rule of every
/// other cache hint: kept for a native route (and priced there, as one of
/// `cache_controls`), validated and dropped on OpenAI-style and local routes,
/// refused on Bedrock.
#[test]
fn a_cache_hint_on_a_system_message_follows_the_cache_hint_rule() {
    let r = parse(body(json!([{"role":"user","content":"hi"},{"role":"system","content":[{"type":"text","text":"x","cache_control":{"type":"ephemeral"}}]}]))).unwrap();
    let options = r.messages_options.as_ref().unwrap();
    assert_eq!(options.cache_controls, vec![json!({"type":"ephemeral"})]);
    assert_eq!(
        options.native_messages[1]["content"][0]["cache_control"],
        json!({"type":"ephemeral"}),
        "kept in the native envelope"
    );
    for class in [
        ProviderClass::Anthropic,
        ProviderClass::OpenAi,
        ProviderClass::Local,
    ] {
        assert!(validate(&r, class).is_ok());
    }
    // An invalid hint is refused on every route, as any cache hint is.
    let bad = parse(body(
        json!([{"role":"user","content":"hi"},{"role":"system","content":[{"type":"text","text":"x","cache_control":{"type":"ephemeral","ttl":"2h"}}]}]),
    ));
    assert_eq!(field(bad.err().unwrap()), "cache_control");
    // Bedrock refuses every cache hint.
    assert_eq!(
        field(validate(&r, ProviderClass::Bedrock).err().unwrap()),
        "cache_control"
    );
    // A text-only system message passes every translated route.
    let plain = parse(body(
        json!([{"role":"user","content":"hi"},{"role":"system","content":"x"}]),
    ))
    .unwrap();
    for class in [
        ProviderClass::OpenAi,
        ProviderClass::Local,
        ProviderClass::Bedrock,
        ProviderClass::Anthropic,
    ] {
        assert!(validate(&plain, class).is_ok());
    }
}

/// Guardrails read a mid-conversation system message as system text, in its
/// canonical form and in the native envelope a native route forwards.
#[test]
fn guardrails_read_a_system_message_as_system_text() {
    use crate::guardrails::detector::Part;
    let r = parse(body(json!([{"role":"user","content":"hi"},{"role":"system","content":[{"type":"text","text":"mid-note"}]}]))).unwrap();
    let input = crate::guardrails::enforce::chat_inspection(&r);
    let parts: Vec<Part> = input
        .segments
        .iter()
        .filter(|s| s.text.contains("mid-note"))
        .map(|s| s.part)
        .collect();
    assert!(!parts.is_empty());
    assert!(parts.iter().all(|p| *p == Part::System), "{parts:?}");
}

/// The gateway's token estimate counts a mid-conversation system message's
/// text, like every other message's.
#[test]
fn the_token_estimate_counts_a_system_message() {
    let without = parse(body(json!([{"role":"user","content":"hi"}]))).unwrap();
    let with = parse(body(
        json!([{"role":"user","content":"hi"},{"role":"system","content":"x".repeat(400)}]),
    ))
    .unwrap();
    assert_eq!(
        crate::inference::count::estimate(&with) - crate::inference::count::estimate(&without),
        100
    );
}

/// The message parser reads the positional `[role, content]` form (exactly
/// two items) and refuses a repeated `role` or `content`. A system message's
/// blank, missing or non-string text is named.
#[test]
fn the_message_parser_keeps_its_forms_and_names_a_bad_text() {
    let positional = parse(body(json!([["user", "hi"], ["system", "mid"]]))).unwrap();
    assert_eq!(roles(&positional), ["system", "user", "system"]);
    let raw = |messages: &str| {
        let text = format!(r#"{{"model":"m","max_tokens":32,"messages":{messages}}}"#);
        let value: Value = serde_json::from_str(&text).unwrap_or(Value::Null);
        // Duplicate keys must fail before a Value would merge them: parse the text itself.
        serde_json::from_str::<Request>(&text)
            .map_err(|_| InferenceError::InvalidRequest)
            .and_then(Request::normalize)
            .map(|_| value)
    };
    for duplicated in [
        r#"[{"role":"user","content":"hi","content":"hi"}]"#,
        r#"[{"role":"user","role":"user","content":"hi"}]"#,
        r#"[["user","hi","extra"]]"#,
        r#"[["user"]]"#,
    ] {
        assert!(
            matches!(raw(duplicated), Err(InferenceError::InvalidRequest)),
            "{duplicated}"
        );
    }
    let at = |system: Value| {
        parse(body(json!([{"role":"user","content":"hi"},system])))
            .map(|_| ())
            .map_err(field)
    };
    for text in [json!(null), json!(""), json!(3)] {
        assert_eq!(
            at(json!({"role":"system","content":[{"type":"text","text":text}]})),
            Err("messages.content.text".into())
        );
    }
}

/// A leading system text and a later one are also read joined: Bedrock sends
/// them next to each other in its system prompt.
#[test]
fn a_leading_and_a_later_system_text_are_read_joined() {
    let r = parse(
        json!({"model":"m","max_tokens":32,"system":"first-half","messages":[
        {"role":"user","content":"hi"},{"role":"system","content":"second-half"}]}),
    )
    .unwrap();
    let input = crate::guardrails::enforce::chat_inspection(&r);
    assert!(
        input
            .segments
            .iter()
            .any(|s| s.text == "first-halfsecond-half")
    );
}

/// A token count names a misplaced or malformed system message as a
/// generation request does.
#[test]
fn a_count_names_what_it_refuses() {
    for (messages, named) in [
        (
            json!([{"role":"system","content":"x"},{"role":"user","content":"hi"}]),
            "messages.role",
        ),
        (
            json!([{"role":"user","content":"hi"},{"role":"system","content":[{"type":"image","source":{}}]}]),
            "messages.content.type",
        ),
    ] {
        let refused = count(json!({"model":"m","messages":messages}))
            .err()
            .unwrap();
        assert_eq!(field(refused), named);
    }
}
