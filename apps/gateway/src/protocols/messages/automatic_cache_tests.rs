//! Two documented Messages controls under rules the matrix already has
//! (#562): a top-level `cache_control` (automatic prompt caching) is a cache
//! hint like every other, and `thinking: {type: "between_tools"}` is a
//! thinking control translated routes treat as `disabled`.
use super::*;
use crate::providers::messages::{ProviderClass, validate};
use serde_json::json;

fn body(extra: Value) -> Value {
    let mut body = json!({"model":"m","max_tokens":32,"messages":[{"role":"user","content":"hi"}]});
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    body
}
fn parse(extra: Value) -> std::result::Result<ChatRequest, String> {
    request::parse_request(body(extra)).map_err(field)
}
fn count(extra: Value) -> std::result::Result<ChatRequest, String> {
    let mut body = body(extra);
    body.as_object_mut().unwrap().remove("max_tokens");
    serde_json::from_value::<CountRequest>(body)
        .map_err(|_| "generic".to_owned())?
        .normalize()
        .map_err(field)
}
fn field(e: InferenceError) -> String {
    match e {
        InferenceError::InvalidField(f) => f.to_owned(),
        InferenceError::UnknownField(f) => format!("unknown:{}", f.as_str()),
        other => format!("{:?}", other.message()),
    }
}
fn on(r: &ChatRequest, class: ProviderClass) -> std::result::Result<(), String> {
    validate(r, class).map_err(field)
}

#[test]
fn a_top_level_cache_hint_is_a_cache_hint() {
    for hint in [
        json!({"type":"ephemeral"}),
        json!({"type":"ephemeral","ttl":"5m"}),
        json!({"type":"ephemeral","ttl":"1h"}),
    ] {
        for r in [
            parse(json!({"cache_control":hint})).unwrap(),
            count(json!({"cache_control":hint})).unwrap(),
        ] {
            let options = r.messages_options.as_ref().unwrap();
            // Seen by the cache price gate and the hold, as every hint is,
            // and kept for the native envelope.
            assert_eq!(options.cache_controls, vec![hint.clone()]);
            assert_eq!(options.cache_control.as_ref(), Some(&hint));
            for class in [
                ProviderClass::Anthropic,
                ProviderClass::OpenAi,
                ProviderClass::Local,
            ] {
                assert_eq!(on(&r, class), Ok(()));
            }
            assert_eq!(on(&r, ProviderClass::Bedrock), Err("cache_control".into()));
        }
    }
    // Beside the block hints, each is one of `cache_controls`.
    let r = parse(json!({"cache_control":{"type":"ephemeral"},
        "system":[{"type":"text","text":"s","cache_control":{"type":"ephemeral","ttl":"1h"}}]}))
    .unwrap();
    assert_eq!(r.messages_options.as_ref().unwrap().cache_controls.len(), 2);
    // `null` is its omission.
    let r = parse(json!({"cache_control":null})).unwrap();
    let options = r.messages_options.as_ref().unwrap();
    assert!(options.cache_controls.is_empty() && options.cache_control.is_none());
    assert_eq!(on(&r, ProviderClass::Bedrock), Ok(()));
    // Any other shape is refused by name, as a block's hint is.
    for (hint, named) in [
        (json!({"type":"ephemeral","ttl":"2h"}), "cache_control"),
        (json!({"type":"persistent"}), "cache_control"),
        (json!("ephemeral"), "cache_control"),
        (json!({"type":"ephemeral","scope":"x"}), "unknown:scope"),
    ] {
        assert_eq!(
            parse(json!({"cache_control":hint})).map(|_| ()),
            Err(named.into())
        );
        assert_eq!(
            count(json!({"cache_control":hint})).map(|_| ()),
            Err(named.into())
        );
    }
}

#[test]
fn between_tools_is_thinking_turned_off_on_translated_routes() {
    for r in [
        parse(json!({"thinking":{"type":"between_tools"}})).unwrap(),
        count(json!({"thinking":{"type":"between_tools"}})).unwrap(),
    ] {
        let options = r.messages_options.as_ref().unwrap();
        assert_eq!(options.thinking, Some(json!({"type":"between_tools"})));
        // Translated reasoning is withheld, as with `disabled`.
        assert!(!r.shows_thinking());
        for class in [
            ProviderClass::Anthropic,
            ProviderClass::OpenAi,
            ProviderClass::Local,
        ] {
            assert_eq!(on(&r, class), Ok(()));
        }
        // Bedrock refuses every thinking control.
        assert_eq!(on(&r, ProviderClass::Bedrock), Err("thinking".into()));
    }
    // It takes no other field.
    for thinking in [
        json!({"type":"between_tools","budget_tokens":1024}),
        json!({"type":"between_tools","display":"omitted"}),
        json!({"type":"between_tools","display":null}),
    ] {
        assert_eq!(
            parse(json!({"max_tokens":2048,"thinking":thinking})).map(|_| ()),
            Err("thinking".into()),
            "{thinking}"
        );
    }
}
