//! Mid-conversation `role: "system"` messages (Anthropic's
//! `SystemMessageParam`): where one may stand, what it may hold, and the
//! message parser that names any field beyond `role` and `content`.
use super::*;

/// An object `{role, content, ...}`, or the positional form `[role, content]`
/// (exactly two items). A repeated `role` or `content`, or an ill-typed one,
/// fails deserialization (the generic 400). Other object keys are kept by
/// name only, for `refuse_extra`.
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
                    extra: vec![],
                })
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<WireMessage, A::Error> {
                use serde::de::Error;
                let (mut role, mut content, mut extra) = (None, None, Vec::new());
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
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
                    extra,
                })
            }
        }
        deserializer.deserialize_any(Visitor)
    }
}
/// A field of a wire message beyond `role` and `content`, refused by name.
pub(super) fn refuse_extra(wire: &WireMessage) -> Result<()> {
    match wire.extra.first() {
        None => Ok(()),
        Some(name) => Err(crate::inference::error::FieldName::parse(name)
            .map_or_else(|| invalid("messages"), InferenceError::UnknownField)),
    }
}
/// Where a mid-conversation `system` message may stand (#931, Anthropic's
/// `SystemMessageParam`): never first, right after a user turn, and either
/// last or followed by an assistant turn. A leading top-level `system` and
/// one of these therefore never share a position in the canonical turns.
/// (Anthropic also allows one after an assistant turn ending in server-tool
/// use; server tools are refused here, so that turn never occurs.)
pub(super) fn check_placement(wire: &[WireMessage]) -> Result<()> {
    for (i, m) in wire.iter().enumerate() {
        refuse_extra(m)?;
        if m.role != "system" {
            continue;
        }
        let after_user = i > 0 && wire[i - 1].role == "user";
        let before = wire.get(i + 1).is_none_or(|next| next.role == "assistant");
        if !after_user || !before {
            return Err(invalid("messages.role"));
        }
    }
    Ok(())
}
/// A mid-conversation system message: a nonempty string, or text blocks
/// (each with an optional cache hint, which only a native route forwards).
/// Each text is its own canonical system message, at this position.
pub(super) fn system_message(
    wire: WireMessage,
    options: &mut MessagesOptions,
    messages: &mut Vec<Message>,
) -> Result<()> {
    let texts = match &wire.content {
        Value::String(s) if !s.is_empty() => vec![s.clone()],
        Value::Array(blocks) if !blocks.is_empty() && blocks.len() <= 256 => {
            let mut texts = vec![];
            for block in blocks {
                if block["type"] != "text" {
                    return Err(invalid("messages.content.type"));
                }
                object(
                    block,
                    &["type", "text", "cache_control", "citations"],
                    "text",
                )?;
                null_only(block, &["citations"])?;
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
