//! A canonical request's turns in Anthropic's Messages form: the leading
//! system blocks, and the conversation with any later system message in
//! place, under Anthropic's placement rule.
use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
enum TurnRole {
    System,
    User,
    Assistant,
}

/// Validates a non-system message's content and tool calls without allocating
/// JSON value blocks, enforcing the exact same checks as `content_blocks`.
fn validate_content_blocks(message: &Message) -> Result<()> {
    if message.role == Role::Tool {
        message
            .content
            .as_ref()
            .map(Content::require_text)
            .transpose()?;
        return Ok(());
    }
    match &message.content {
        Some(Content::Parts(_)) | None => {}
        Some(text) => {
            text.require_text()?;
        }
    }
    for call in &message.tool_calls {
        let input = crate::inference::json_weight::parse_document(&call.arguments)
            .ok_or(InferenceError::InvalidRequest)?;
        if !input.is_object() {
            return Err(InferenceError::InvalidRequest);
        }
    }
    Ok(())
}

/// Pure validation for Anthropic requests without building the wire JSON body
/// on text-only requests; requests carrying images or documents still check
/// the exact serialized request-size limit via `encode_within`.
pub(super) fn validate_within(
    request: &ChatRequest,
    limits: &crate::providers::image_body::ImageLimits,
) -> Result<()> {
    if request.has_images() || request.has_documents() {
        return encode_within("", request, limits).map(|_| ());
    }
    crate::providers::messages::validate(
        request,
        crate::providers::messages::ProviderClass::Anthropic,
    )?;
    check_supported(request)?;
    let native = request
        .messages_options
        .as_ref()
        .is_some_and(|o| !o.native_messages.is_empty());
    if !native {
        validate_system_and_messages(request)?;
    }
    let native_tools = request
        .messages_options
        .as_ref()
        .map_or(0, |o| o.native_tools.len());
    if native_tools > 0 && native_tools != request.tools.len() {
        tracing::error!("native and canonical tool definitions differ in count");
        return Err(InferenceError::InvalidRequest);
    }
    Ok(())
}

/// Validates canonical turns without constructing the wire JSON payload.
/// Enforces the exact same rules and errors as [`system_and_messages`].
pub(super) fn validate_system_and_messages(request: &ChatRequest) -> Result<()> {
    let mut roles = Vec::with_capacity(request.messages.len());
    let mut conversation = false;
    for message in &request.messages {
        if matches!(message.role, Role::System | Role::Developer) {
            if !message.tool_calls.is_empty() {
                return Err(InferenceError::Unsupported);
            }
            if let Some(text) = &message.content {
                text.require_text()?;
                if conversation && roles.last() != Some(&TurnRole::System) {
                    roles.push(TurnRole::System);
                }
            }
            continue;
        }
        conversation = true;
        validate_content_blocks(message)?;
        roles.push(if message.role == Role::Assistant {
            TurnRole::Assistant
        } else {
            TurnRole::User
        });
    }
    check_role_placement(&roles)
}

/// Splits the messages into the leading system blocks and the conversation,
/// where a later system or developer message stays in place as a system
/// message.
pub(super) fn system_and_messages(request: &ChatRequest) -> Result<(Vec<Value>, Vec<Value>)> {
    let mut system = vec![];
    let mut messages: Vec<Value> = vec![];
    let mut roles = Vec::with_capacity(request.messages.len());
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
                        _ => {
                            messages.push(json!({"role":"system","content":[block]}));
                            roles.push(TurnRole::System);
                        }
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
        roles.push(if message.role == Role::Assistant {
            TurnRole::Assistant
        } else {
            TurnRole::User
        });
    }
    check_role_placement(&roles)?;
    Ok((system, messages))
}

/// Anthropic's placement rule for a system message in `messages`, checked
/// before admission so a request it would refuse is never reserved or sent:
/// it follows a user message and is either last or followed by an assistant
/// message. (Consecutive ones are already one message.)
fn check_role_placement(roles: &[TurnRole]) -> Result<()> {
    for (i, &role) in roles.iter().enumerate() {
        if role != TurnRole::System {
            continue;
        }
        let after_user = i > 0 && roles[i - 1] == TurnRole::User;
        if !after_user || !matches!(roles.get(i + 1), None | Some(TurnRole::Assistant)) {
            return Err(InferenceError::InvalidField("messages.role"));
        }
    }
    Ok(())
}
