//! The three beta parts of a mid-conversation system message (#562), on a
//! native Anthropic route only, each with its own `anthropic-beta`:
//! per-message effort (`output_config`), turn-scoped text (`clear_at`) and
//! tool changes by reference (`tool_addition`, `tool_removal`). Without its
//! beta, or on a translated route, each is refused by its field's name.
use super::*;
use crate::inference::types::Role;
use crate::providers::messages::{ProviderClass, validate};
use serde_json::json;

const EFFORT: &str = "mid-conversation-output-config-2026-07-01";
const CLEAR_AT: &str = "mid-conversation-system-clear-at-2026-08-21";
const TOOLS: &str = "mid-conversation-tool-changes-2026-07-01";

fn body(messages: Value) -> Value {
    json!({"model":"m","max_tokens":32,"messages":messages,
        "tools":[{"name":"lookup","input_schema":{"type":"object"}},{"name":"search","input_schema":{"type":"object"}}]})
}
fn parse(messages: Value) -> Result<ChatRequest> {
    request::parse_request(body(messages))
}
fn field(e: InferenceError) -> String {
    match e {
        InferenceError::InvalidField(f) => f.to_owned(),
        InferenceError::UnknownField(f) => format!("unknown:{}", f.as_str()),
        other => format!("{:?}", other.message()),
    }
}
/// The request as a route of `class` judges it, with these `anthropic-beta`
/// header values.
fn on(mut r: ChatRequest, class: ProviderClass, betas: &[&str]) -> Result<ChatRequest> {
    if let Some(options) = &mut r.messages_options {
        std::sync::Arc::make_mut(options).beta_headers =
            betas.iter().map(|b| (*b).to_owned()).collect();
    }
    validate(&r, class)?;
    Ok(r)
}
/// Parsed and judged on a native route with `betas`.
fn native(messages: Value, betas: &[&str]) -> std::result::Result<ChatRequest, String> {
    on(
        parse(messages).map_err(field)?,
        ProviderClass::Anthropic,
        betas,
    )
    .map_err(field)
}
fn effort(level: &str) -> Value {
    json!({"role":"system","content":[],"output_config":{"effort":level}})
}
fn user(text: &str) -> Value {
    json!({"role":"user","content":text})
}
fn assistant(text: &str) -> Value {
    json!({"role":"assistant","content":text})
}
fn change(kind: &str, name: &str) -> Value {
    json!({"type":kind,"tool":{"type":"tool_reference","name":name}})
}

#[test]
fn a_per_message_effort_stands_anywhere_and_reaches_the_native_route() {
    for messages in [
        json!([effort("low"), user("hi")]),
        json!([user("hi"), effort("high")]),
        json!([user("hi"), effort("max"), assistant("ok"), user("again")]),
        json!([user("hi"), assistant("ok"), effort("xhigh"), user("again")]),
        json!([user("hi"), assistant("ok"), effort("medium")]),
    ] {
        let r = native(messages.clone(), &[EFFORT]).unwrap_or_else(|e| panic!("{messages}: {e}"));
        let at = messages
            .as_array()
            .unwrap()
            .iter()
            .position(|m| m.get("output_config").is_some())
            .unwrap();
        // In place, as sent, in the native envelope.
        let envelope = &r.messages_options.as_ref().unwrap().native_messages;
        assert_eq!(envelope[at], messages[at]);
        // No canonical turn: it holds no text.
        assert!(r.messages.iter().all(|m| m.role != Role::System));
    }
}

#[test]
fn an_effort_has_only_its_own_shape() {
    for (message, named) in [
        (
            json!({"role":"system","content":"x","output_config":{"effort":"low"}}),
            "output_config",
        ),
        (
            json!({"role":"system","content":[{"type":"text","text":"x"}],"output_config":{"effort":"low"}}),
            "output_config",
        ),
        (
            json!({"role":"system","content":[],"output_config":{}}),
            "output_config",
        ),
        (
            json!({"role":"system","content":[],"output_config":{"effort":"turbo"}}),
            "output_config.effort",
        ),
        (
            json!({"role":"system","content":[],"output_config":{"effort":null}}),
            "output_config.effort",
        ),
        (
            json!({"role":"system","content":[],"output_config":{"effort":"low","format":{"type":"json_schema","schema":{}}}}),
            "unknown:format",
        ),
        (
            json!({"role":"system","content":[],"output_config":"low"}),
            "output_config",
        ),
        (
            json!({"role":"system","content":[],"output_config":{"effort":"low"},"clear_at":"never"}),
            "clear_at",
        ),
        (
            json!({"role":"system","content":[],"output_config":null}),
            "messages.content",
        ),
    ] {
        assert_eq!(
            native(json!([user("hi"), message.clone()]), &[EFFORT, CLEAR_AT]).map(|_| ()),
            Err(named.to_owned()),
            "{message}"
        );
    }
    // Only a system message takes one.
    let mut turn = user("hi");
    turn["output_config"] = json!({"effort":"low"});
    assert_eq!(
        native(json!([turn]), &[EFFORT]).map(|_| ()),
        Err("unknown:output_config".to_owned())
    );
}

#[test]
fn next_to_a_system_message_with_content_both_follow_the_placement_rules() {
    let text = json!({"role":"system","content":"note"});
    for messages in [
        json!([user("hi"), text.clone(), effort("low")]),
        json!([user("hi"), effort("low"), text.clone(), assistant("ok")]),
    ] {
        native(messages.clone(), &[EFFORT]).unwrap_or_else(|e| panic!("{messages}: {e}"));
    }
    for messages in [
        // The pair first.
        json!([effort("low"), text.clone(), user("hi")]),
        // The pair followed by a user turn.
        json!([user("hi"), text.clone(), effort("low"), user("again")]),
        // The pair after an assistant turn.
        json!([user("hi"), assistant("ok"), effort("low"), text.clone()]),
    ] {
        assert_eq!(
            native(messages.clone(), &[EFFORT]).map(|_| ()),
            Err("messages.role".to_owned()),
            "{messages}"
        );
    }
    // Efforts alone are no conversation.
    assert_eq!(
        native(json!([effort("low"), effort("high")]), &[EFFORT]).map(|_| ()),
        Err("messages.role".to_owned())
    );
    // Two system messages with content stay refused side by side.
    assert_eq!(
        native(json!([user("hi"), text.clone(), text]), &[EFFORT]).map(|_| ()),
        Err("messages.role".to_owned())
    );
}

#[test]
fn a_turn_scoped_message_is_text_and_reaches_the_native_route() {
    for (content, clear_at) in [
        (json!("note"), "next_user_message"),
        (json!([{"type":"text","text":"note"}]), "next_user_message"),
        (
            json!([{"type":"text","text":"note","cache_control":{"type":"ephemeral"}}]),
            "never",
        ),
        (json!("note"), "never"),
    ] {
        let message = json!({"role":"system","content":content,"clear_at":clear_at});
        let r = native(
            json!([user("hi"), message.clone(), assistant("ok")]),
            &[CLEAR_AT],
        )
        .unwrap_or_else(|e| panic!("{message}: {e}"));
        let envelope = &r.messages_options.as_ref().unwrap().native_messages;
        assert_eq!(envelope[1]["clear_at"], clear_at);
        assert_eq!(envelope[1]["role"], "system");
        // Its text is a canonical system message, as any system text.
        assert_eq!(
            r.messages.iter().filter(|m| m.role == Role::System).count(),
            1
        );
    }
    for (message, named) in [
        (
            json!({"role":"system","content":[{"type":"text","text":"x","cache_control":{"type":"ephemeral"}}],"clear_at":"next_user_message"}),
            "cache_control",
        ),
        (
            json!({"role":"system","content":[change("tool_addition", "lookup")],"clear_at":"next_user_message"}),
            "clear_at",
        ),
        (
            json!({"role":"system","content":"x","clear_at":"later"}),
            "clear_at",
        ),
        (
            json!({"role":"system","content":"x","clear_at":true}),
            "clear_at",
        ),
    ] {
        assert_eq!(
            native(json!([user("hi"), message.clone()]), &[CLEAR_AT, TOOLS]).map(|_| ()),
            Err(named.to_owned()),
            "{message}"
        );
    }
    // The placement rules hold.
    assert_eq!(
        native(
            json!([{"role":"system","content":"x","clear_at":"never"}, user("hi")]),
            &[CLEAR_AT]
        )
        .map(|_| ()),
        Err("messages.role".to_owned())
    );
    let mut turn = user("hi");
    turn["clear_at"] = json!("never");
    assert_eq!(
        native(json!([turn]), &[CLEAR_AT]).map(|_| ()),
        Err("unknown:clear_at".to_owned())
    );
}

#[test]
fn tool_changes_name_declared_tools_and_reach_the_native_route() {
    for messages in [
        json!([user("hi"), {"role":"system","content":[change("tool_addition", "lookup")]}, assistant("ok")]),
        json!([user("hi"), {"role":"system","content":[change("tool_removal", "search")]}]),
        json!([user("hi"), {"role":"system","content":[{"type":"text","text":"now"}, change("tool_addition", "lookup"), change("tool_removal", "search")]}, assistant("ok")]),
    ] {
        let r = native(messages.clone(), &[TOOLS]).unwrap_or_else(|e| panic!("{messages}: {e}"));
        let envelope = &r.messages_options.as_ref().unwrap().native_messages;
        assert_eq!(envelope[1]["content"], messages[1]["content"]);
    }
    for (content, named) in [
        (
            json!([change("tool_addition", "missing")]),
            "messages.content.tool.name",
        ),
        (
            json!([{"type":"tool_addition","tool":{"type":"tool_definition","name":"x","input_schema":{"type":"object"}}}]),
            "messages.content.tool.type",
        ),
        (
            json!([{"type":"tool_addition","tool":{"type":"mcp_tool_reference","server_name":"s","name":"lookup"}}]),
            "messages.content.tool.type",
        ),
        (
            json!([{"type":"tool_addition","tool":{"type":"tool_reference","name":"lookup"},"cache_control":{"type":"ephemeral"}}]),
            "unknown:cache_control",
        ),
        (
            json!([{"type":"tool_addition","tool":{"type":"tool_reference","name":"lookup","extra":1}}]),
            "unknown:extra",
        ),
        (json!([{"type":"tool_addition"}]), "messages.content.tool"),
    ] {
        assert_eq!(
            native(
                json!([user("hi"), {"role":"system","content":content.clone()}]),
                &[TOOLS]
            )
            .map(|_| ()),
            Err(named.to_owned()),
            "{content}"
        );
    }
    // A removal stands right before an assistant turn or last.
    assert_eq!(
        native(json!([user("hi"), {"role":"system","content":[change("tool_removal", "search")]}, effort("low")]), &[TOOLS, EFFORT]).map(|_| ()),
        Err("tool_removal".to_owned())
    );
}

#[test]
fn without_its_beta_or_on_a_translated_route_each_part_is_refused_by_name() {
    let parts = [
        (json!([user("hi"), effort("low")]), "output_config", EFFORT),
        (
            json!([user("hi"), {"role":"system","content":"x","clear_at":"never"}]),
            "clear_at",
            CLEAR_AT,
        ),
        (
            json!([user("hi"), {"role":"system","content":[change("tool_addition", "lookup")]}]),
            "tool_addition",
            TOOLS,
        ),
        (
            json!([user("hi"), {"role":"system","content":[change("tool_removal", "lookup")]}]),
            "tool_removal",
            TOOLS,
        ),
    ];
    for (messages, named, beta) in parts {
        let request = || parse(messages.clone()).unwrap();
        // Another part's beta is not this part's.
        let others: Vec<&str> = [EFFORT, CLEAR_AT, TOOLS]
            .into_iter()
            .filter(|b| *b != beta)
            .collect();
        for betas in [vec![], others, vec!["claude-code-20250219"]] {
            assert_eq!(
                on(request(), ProviderClass::Anthropic, &betas)
                    .map(|_| ())
                    .map_err(field),
                Err(named.to_owned()),
                "{messages} with {betas:?}"
            );
        }
        // Its beta among others, in one or several header values.
        on(
            request(),
            ProviderClass::Anthropic,
            &[&format!("claude-code-20250219, {beta}")],
        )
        .unwrap();
        on(
            request(),
            ProviderClass::Anthropic,
            &["claude-code-20250219", beta],
        )
        .unwrap();
        for class in [
            ProviderClass::OpenAi,
            ProviderClass::Bedrock,
            ProviderClass::Local,
        ] {
            assert_eq!(
                on(request(), class, &[beta]).map(|_| ()).map_err(field),
                Err(named.to_owned()),
                "{messages} on a translated route"
            );
        }
    }
}

#[test]
fn a_count_takes_the_same_grammar() {
    let counted = |messages: Value| {
        let mut v = body(messages);
        v.as_object_mut().unwrap().remove("max_tokens");
        serde_json::from_value::<CountRequest>(v)
            .map_err(|_| InferenceError::InvalidRequest)?
            .normalize()
    };
    // An effort beside a turn-scoped message, the pair after a user turn.
    let r = counted(
        json!([user("hi"), effort("low"), {"role":"system","content":"x","clear_at":"never"}]),
    )
    .unwrap();
    on(r, ProviderClass::Anthropic, &[EFFORT, CLEAR_AT]).unwrap();
    let r = counted(
        json!([user("hi"), {"role":"system","content":[change("tool_addition", "lookup")]}]),
    )
    .unwrap();
    on(r, ProviderClass::Anthropic, &[TOOLS]).unwrap();
}

/// A Message Batches line carries no `anthropic-beta`: each part is the
/// line's own refusal, by name.
#[test]
fn a_batch_line_refuses_each_part_by_name() {
    for (messages, named) in [
        (json!([user("hi"), effort("low")]), "output_config"),
        (
            json!([user("hi"), {"role":"system","content":"x","clear_at":"never"}]),
            "clear_at",
        ),
        (
            json!([user("hi"), {"role":"system","content":[change("tool_removal", "lookup")]}]),
            "tool_removal",
        ),
    ] {
        assert_eq!(
            super::batch_request(body(messages))
                .map(|_| ())
                .map_err(field),
            Err(named.to_owned())
        );
    }
    assert!(super::batch_request(body(json!([user("hi")]))).is_ok());
}

#[test]
fn guardrails_and_the_estimate_see_what_they_saw_before() {
    let r = native(
        json!([user("hi"), {"role":"system","content":[{"type":"text","text":"turn-note"}, change("tool_addition", "lookup")],"clear_at":"never"}]),
        &[CLEAR_AT, TOOLS],
    );
    // Text with tool changes is not turn-scoped text: refused by name.
    assert_eq!(r.map(|_| ()), Err("clear_at".to_owned()));
    let r = native(
        json!([user("hi"), {"role":"system","content":[{"type":"text","text":"turn-note"}, change("tool_addition", "lookup")]}]),
        &[TOOLS],
    )
    .unwrap();
    let input = crate::guardrails::enforce::chat_inspection(&r);
    // The system text is read as system text; the referenced tool is a
    // declared tool, whose definition is read as before.
    assert!(input.segments.iter().any(|s| s.text.contains("turn-note")));
    assert!(input.segments.iter().any(|s| s.text.contains("lookup")));
    // The tool change itself is read, as system content.
    assert!(
        input
            .segments
            .iter()
            .any(|s| s.text == "tool_reference"
                && s.part == crate::guardrails::detector::Part::System)
    );
    let plain = native(
        json!([user("hi"), {"role":"system","content":[{"type":"text","text":"turn-note"}]}]),
        &[],
    )
    .unwrap();
    assert_eq!(
        crate::inference::count::estimate(&r),
        crate::inference::count::estimate(&plain)
    );
}
