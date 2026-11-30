//! Mid-conversation `role: "system"` messages (Anthropic's
//! `SystemMessageParam`): where one may stand, what it may hold, and the
//! message parser that names any field beyond `role` and `content`.
use super::*;
use crate::providers::messages::{
    MID_CONVERSATION_CLEAR_AT, MID_CONVERSATION_EFFORT, MID_CONVERSATION_TOOL_CHANGES,
};

/// The efforts a per-message `output_config` names.
const EFFORTS: [&str; 5] = ["low", "medium", "high", "xhigh", "max"];

/// An object `{role, content, ...}`, or the positional form `[role, content]`
/// (exactly two items). A repeated `role` or `content`, or an ill-typed one,
/// fails deserialization (the generic 400). Other object keys are kept by
/// name only, for `refuse_extra`; `output_config` and `clear_at` are kept as
/// sent (a system message's beta parts, `system_message`).
impl<'de> Deserialize<'de> for WireMessage {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = WireMessage;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a message object or a [role, content] pair")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<WireMessage, A::Error> {
                use serde::de::Error;
                let role: String = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(0, &self))?;
                let content: Value = seq
                    .next_element()?
                    .ok_or_else(|| A::Error::invalid_length(1, &self))?;
                if seq.next_element::<serde::de::IgnoredAny>()?.is_some() {
                    return Err(A::Error::invalid_length(3, &self));
                }
                Ok(WireMessage {
                    role,
                    content,
                    output_config: None,
                    clear_at: None,
                    extra: vec![],
                })
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<WireMessage, A::Error> {
                use serde::de::Error;
                let (mut role, mut content, mut extra) = (None, None, Vec::new());
                let (mut output_config, mut clear_at) = (None, None);
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "output_config" if output_config.is_some() => {
                            return Err(A::Error::duplicate_field("output_config"));
                        }
                        "clear_at" if clear_at.is_some() => {
                            return Err(A::Error::duplicate_field("clear_at"));
                        }
                        "output_config" => output_config = Some(map.next_value::<Value>()?),
                        "clear_at" => clear_at = Some(map.next_value::<Value>()?),
                        "role" if role.is_some() => return Err(A::Error::duplicate_field("role")),
                        "content" if content.is_some() => {
                            return Err(A::Error::duplicate_field("content"));
                        }
                        "role" => role = Some(map.next_value::<String>()?),
                        "content" => content = Some(map.next_value::<Value>()?),
                        _ => {
                            map.next_value::<serde::de::IgnoredAny>()?;
                            if extra.len() < 8 {
                                extra.push(key);
                            }
                        }
                    }
                }
                Ok(WireMessage {
                    role: role.ok_or_else(|| A::Error::missing_field("role"))?,
                    content: content.ok_or_else(|| A::Error::missing_field("content"))?,
                    output_config,
                    clear_at,
                    extra,
                })
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}
/// A field of a wire message beyond `role` and `content`, refused by name;
/// `output_config` and `clear_at` are a system message's only.
pub(super) fn refuse_extra(wire: &WireMessage) -> Result<()> {
    let own = [
        ("output_config", &wire.output_config),
        ("clear_at", &wire.clear_at),
    ]
    .into_iter()
    .filter(|(_, v)| wire.role != "system" && v.is_some())
    .map(|(name, _)| name);
    match wire.extra.iter().map(String::as_str).chain(own).next() {
        None => Ok(()),
        Some(name) => Err(crate::inference::error::FieldName::parse(name)
            .map_or_else(|| invalid("messages"), InferenceError::UnknownField)),
    }
}
/// A per-message effort (`content: []` with a non-null `output_config`):
/// it holds no text, so it may stand anywhere in `messages`.
fn effort_only(m: &WireMessage) -> bool {
    m.content.as_array().is_some_and(Vec::is_empty)
        && m.output_config.as_ref().is_some_and(|v| !v.is_null())
}
/// Where a mid-conversation `system` message may stand (#931, Anthropic's
/// `SystemMessageParam`), judged by runs of adjacent system messages. In a
/// run, at most one message has content; that run must follow a user turn
/// and be last or followed by an assistant turn, never first. A run of
/// per-message efforts alone stands anywhere (#562). A leading top-level
/// `system` and system text therefore never share a position in the
/// canonical turns. (Anthropic also allows one after an assistant turn
/// ending in server-tool use; server tools are refused here, so that turn
/// never occurs.) A message removing a tool stands right before an
/// assistant turn or last. `messages` made of efforts alone is refused.
pub(super) fn check_placement(wire: &[WireMessage]) -> Result<()> {
    wire.iter().try_for_each(refuse_extra)?;
    // Efforts alone are no conversation: one needs a turn.
    if wire.iter().all(effort_only) {
        return Err(invalid("messages.role"));
    }
    let mut i = 0;
    while i < wire.len() {
        if wire[i].role != "system" {
            i += 1;
            continue;
        }
        let start = i;
        while wire.get(i).is_some_and(|m| m.role == "system") {
            i += 1;
        }
        let with_content = wire[start..i].iter().filter(|m| !effort_only(m)).count();
        let after_user = start > 0 && wire[start - 1].role == "user";
        let before = wire.get(i).is_none_or(|next| next.role == "assistant");
        if with_content > 1 || (with_content == 1 && !(after_user && before)) {
            return Err(invalid("messages.role"));
        }
    }
    for (i, m) in wire.iter().enumerate() {
        let removes = m.role == "system"
            && m.content
                .as_array()
                .is_some_and(|blocks| blocks.iter().any(|b| b["type"] == "tool_removal"));
        if removes && !wire.get(i + 1).is_none_or(|next| next.role == "assistant") {
            return Err(invalid("tool_removal"));
        }
    }
    Ok(())
}
/// A mid-conversation system message: a nonempty string, or text blocks
/// (each with an optional cache hint, which only a native route forwards).
/// Each text is its own canonical system message, at this position. Its
/// beta parts (#562), each recorded with its beta for
/// `providers::messages::validate`: a per-message effort (`content: []`,
/// `output_config` with `effort` only), `clear_at` (`never`, or
/// `next_user_message` on text without cache hints), and tool changes
/// naming a declared tool by reference (`check_declared`). They hold no
/// text and make no canonical message.
pub(super) fn system_message(
    wire: WireMessage,
    options: &mut MessagesOptions,
    messages: &mut Vec<Message>,
) -> Result<()> {
    let set = |v: &Option<Value>| v.clone().filter(|v| !v.is_null());
    let (effort, clear_at) = (set(&wire.output_config), set(&wire.clear_at));
    if let Some(config) = effort {
        if clear_at.is_some() {
            return Err(invalid("clear_at"));
        }
        if wire.content != json!([]) {
            return Err(invalid("output_config"));
        }
        object(&config, &["effort"], "output_config")?;
        match config.get("effort") {
            None => return Err(invalid("output_config")),
            Some(e) if e.as_str().is_some_and(|e| EFFORTS.contains(&e)) => {}
            Some(_) => return Err(invalid("output_config.effort")),
        }
        options
            .mid_conversation
            .push(("output_config", MID_CONVERSATION_EFFORT));
        return Ok(());
    }
    let turn_scoped = match clear_at.as_ref().map(Value::as_str) {
        None => false,
        Some(Some("never")) => false,
        Some(Some("next_user_message")) => true,
        Some(_) => return Err(invalid("clear_at")),
    };
    if clear_at.is_some() {
        options
            .mid_conversation
            .push(("clear_at", MID_CONVERSATION_CLEAR_AT));
    }
    let texts = match &wire.content {
        Value::String(s) if !s.is_empty() => vec![s.clone()],
        Value::Array(blocks) if !blocks.is_empty() && blocks.len() <= 256 => {
            let mut texts = vec![];
            for block in blocks {
                match block["type"].as_str() {
                    Some("text") => {}
                    Some(kind @ ("tool_addition" | "tool_removal")) => {
                        if clear_at.is_some() {
                            return Err(invalid("clear_at"));
                        }
                        tool_change(block)?;
                        let kind = if kind == "tool_addition" {
                            "tool_addition"
                        } else {
                            "tool_removal"
                        };
                        options
                            .mid_conversation
                            .push((kind, MID_CONVERSATION_TOOL_CHANGES));
                        continue;
                    }
                    _ => return Err(invalid("messages.content.type")),
                }
                object(
                    block,
                    &["type", "text", "cache_control", "citations"],
                    "text",
                )?;
                null_only(block, &["citations"])?;
                if turn_scoped && block.get("cache_control").is_some_and(|v| !v.is_null()) {
                    return Err(invalid("cache_control"));
                }
                cache(block, options)?;
                let text = block["text"].as_str().filter(|t| !t.is_empty());
                texts.push(
                    text.ok_or_else(|| invalid("messages.content.text"))?
                        .to_owned(),
                );
            }
            texts
        }
        _ => return Err(invalid("messages.content")),
    };
    messages.extend(texts.into_iter().map(|t| message(Role::System, t)));
    Ok(())
}
/// A tool change's shape: `{type, tool: {type: "tool_reference", name}}`.
/// Other references (MCP tools and toolsets) and the by-value
/// `tool_definition` (its own beta) are refused by name.
fn tool_change(block: &Value) -> Result<()> {
    object(block, &["type", "tool"], "messages.content")?;
    let tool = block
        .get("tool")
        .filter(|t| t.is_object())
        .ok_or_else(|| invalid("messages.content.tool"))?;
    if tool["type"] != "tool_reference" {
        return Err(invalid("messages.content.tool.type"));
    }
    object(tool, &["type", "name"], "messages.content.tool")?;
    match tool["name"].as_str() {
        Some(name) if !name.is_empty() => Ok(()),
        _ => Err(invalid("messages.content.tool.name")),
    }
}
/// A tool change names a tool the request declares in `tools`.
pub(super) fn check_declared(options: &MessagesOptions, tools: &[FunctionTool]) -> Result<()> {
    if !options
        .mid_conversation
        .iter()
        .any(|(_, beta)| *beta == MID_CONVERSATION_TOOL_CHANGES)
    {
        return Ok(());
    }
    let changes = options
        .native_messages
        .iter()
        .filter(|m| m["role"] == "system")
        .filter_map(|m| m["content"].as_array())
        .flatten()
        .filter(|b| b["type"] == "tool_addition" || b["type"] == "tool_removal");
    for change in changes {
        let name = change["tool"]["name"].as_str();
        if !tools.iter().any(|t| Some(t.name.as_str()) == name) {
            return Err(invalid("messages.content.tool.name"));
        }
    }
    Ok(())
}
