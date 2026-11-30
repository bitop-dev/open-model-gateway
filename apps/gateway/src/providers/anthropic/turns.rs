//! A canonical request's turns in Anthropic's Messages form: the leading
//! system blocks, and the conversation with any later system message in
//! place, under Anthropic's placement rule.
use super::*;

/// Splits the messages into the leading system blocks and the conversation,
/// where a later system or developer message stays in place as a system
/// message.
pub(super) fn system_and_messages(request: &ChatRequest) -> Result<(Vec<Value>, Vec<Value>)> {
    let mut system = vec![];
    let mut messages: Vec<Value> = vec![];
    let mut conversation = false;
    let mut images = 0;
    for message in &request.messages {
        if matches!(message.role, Role::System | Role::Developer) {
            if !message.tool_calls.is_empty() {
                return Err(InferenceError::Unsupported);
            }
            if let Some(text) = &message.content {
                let block = json!({"type":"text","text":text.require_text()?});
                if conversation {
                    // After the conversation started: in place, as Anthropic's
                    // mid-conversation system message, consecutive ones as
                    // one message of several text blocks. Its placement is
                    // checked below; model support is the upstream's.
                    match messages.last_mut() {
                        Some(last) if last["role"] == "system" => {
                            if let Some(blocks) = last["content"].as_array_mut() {
                                blocks.push(block);
                            }
                        }
                        _ => messages.push(json!({"role":"system","content":[block]})),
                    }
                } else {
                    system.push(block);
                }
            }
            continue;
        }
        conversation = true;
        let content = content_blocks(message, &mut images)?;
        messages.push(json!({"role":if message.role == Role::Assistant { "assistant" } else { "user" },"content":content}));
    }
    check_system_placement(&messages)?;
    Ok((system, messages))
}
/// Anthropic's placement rule for a system message in `messages`, checked
/// before admission so a request it would refuse is never reserved or sent:
/// it follows a user message and is either last or followed by an assistant
/// message. (Consecutive ones are already one message.)
fn check_system_placement(messages: &[Value]) -> Result<()> {
    let role = |i: usize| messages.get(i).and_then(|m| m["role"].as_str());
    for i in (0..messages.len()).filter(|&i| role(i) == Some("system")) {
        let after_user = i > 0 && role(i - 1) == Some("user");
        if !after_user || !matches!(role(i + 1), None | Some("assistant")) {
            return Err(InferenceError::InvalidField("messages.role"));
        }
    }
    Ok(())
}
