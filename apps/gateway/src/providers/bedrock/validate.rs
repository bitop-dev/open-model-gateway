//! Pure pre-admission validation for Bedrock Converse requests. Enforces the
//! exact same rules and error classes as [`super::encode`] without allocating
//! AWS SDK types, `Document` trees, string copies or base64 byte buffers.
use std::collections::BTreeSet;

use serde_json::Value;

use super::{MAX_TOOLS, OUTPUT_LIMIT, Result, check_request, identifier, images, invalid};
use crate::inference::{error::InferenceError, types::*};

pub(super) fn validate(request: &ChatRequest) -> Result<()> {
    crate::providers::messages::validate(
        request,
        crate::providers::messages::ProviderClass::Bedrock,
    )?;
    check_request(request)?;
    crate::providers::image_body::check_limits(request, &images::LIMITS)?;
    crate::providers::image_body::check_documents(request, &images::DOCUMENTS)?;
    let mut size = 0usize;
    let names = validate_tool_specs(request, &mut size)?;
    validate_tool_choice(request, &names)?;
    validate_output_config(request, &mut size)?;
    validate_turns(request, size)
}

fn validate_tool_specs<'a>(
    request: &'a ChatRequest,
    size: &mut usize,
) -> Result<BTreeSet<&'a str>> {
    let mut names = BTreeSet::new();
    for tool in request.tools.iter() {
        if !identifier(&tool.name)
            || !names.insert(tool.name.as_str())
            || !tool.parameters.is_object()
            || tool.parameters.get("type").and_then(Value::as_str) != Some("object")
        {
            return Err(invalid());
        }
        *size += tool.name.len()
            + tool.description.as_ref().map_or(0, String::len)
            + crate::providers::image_body::json_byte_len(&tool.parameters)?;
        if *size > OUTPUT_LIMIT {
            return Err(invalid());
        }
        validate_document(&tool.parameters)?;
    }
    Ok(names)
}

fn validate_tool_choice(request: &ChatRequest, names: &BTreeSet<&str>) -> Result<()> {
    match &request.tool_choice {
        None => Ok(()),
        Some(_) if request.tools.is_empty() => Err(invalid()),
        Some(ToolChoice::None) => Err(InferenceError::Unsupported),
        Some(ToolChoice::Auto | ToolChoice::Required) => Ok(()),
        Some(ToolChoice::Function(name)) => {
            if !names.contains(name.as_str()) {
                return Err(invalid());
            }
            Ok(())
        }
    }
}

fn validate_output_config(request: &ChatRequest, size: &mut usize) -> Result<()> {
    let Some(format) = request
        .messages_options
        .as_ref()
        .and_then(|o| o.output_config.as_ref())
        .and_then(|c| c.get("format"))
    else {
        return Ok(());
    };
    let refuse = || InferenceError::InvalidField("output_config.format");
    if format["type"] != "json_schema" || !format["schema"].is_object() {
        return Err(refuse());
    }
    let schema_len =
        crate::providers::image_body::json_byte_len(&format["schema"]).map_err(|_| refuse())?;
    *size = size.saturating_add(schema_len);
    if *size > OUTPUT_LIMIT {
        return Err(invalid());
    }
    Ok(())
}

fn validate_turns(request: &ChatRequest, mut size: usize) -> Result<()> {
    let mut pending = BTreeSet::<&str>::new();
    let mut seen_ids = BTreeSet::<&str>::new();
    let mut first_user = None;
    let mut last_user = None;
    for message in &request.messages {
        size = size
            .checked_add(message.content.as_ref().map_or(0, Content::text_len))
            .ok_or_else(invalid)?;
        if size > OUTPUT_LIMIT {
            return Err(invalid());
        }
        if message.role == Role::Developer {
            return Err(InferenceError::Unsupported);
        }
        if message.role == Role::System {
            if !message.tool_calls.is_empty() || message.tool_call_id.is_some() {
                return Err(invalid());
            }
            message
                .content
                .as_ref()
                .map(Content::require_text)
                .transpose()?
                .filter(|s| !s.is_empty())
                .ok_or_else(invalid)?;
            continue;
        }
        if message.role != Role::Tool && !pending.is_empty() {
            return Err(invalid());
        }
        if message.role != Role::Tool && message.tool_call_id.is_some() {
            return Err(invalid());
        }
        if message.role != Role::Assistant && !message.tool_calls.is_empty() {
            return Err(invalid());
        }
        let is_user = message.role != Role::Assistant;
        if message.role == Role::Tool {
            let id = message.tool_call_id.as_deref().ok_or_else(invalid)?;
            if !pending.remove(id) {
                return Err(invalid());
            }
            match message.content.as_ref().ok_or_else(invalid)? {
                Content::Parts(parts) => images::validate_tool_result_parts(parts)?,
                text => {
                    text.require_text()?;
                }
            }
        } else {
            let mut has_content = false;
            if let Some(Content::Parts(parts)) = &message.content {
                has_content |= images::validate_parts(parts)?;
            } else if let Some(text) = message
                .content
                .as_ref()
                .map(Content::require_text)
                .transpose()?
                && !text.is_empty()
            {
                has_content = true;
            }
            if message.tool_calls.len() > MAX_TOOLS {
                return Err(invalid());
            }
            for call in &message.tool_calls {
                if !identifier(&call.id)
                    || !identifier(&call.name)
                    || !seen_ids.insert(call.id.as_str())
                {
                    return Err(invalid());
                }
                let args = crate::inference::json_weight::parse_document(&call.arguments)
                    .ok_or_else(invalid)?;
                if !args.is_object() {
                    return Err(invalid());
                }
                size = size.checked_add(call.arguments.len()).ok_or_else(invalid)?;
                pending.insert(call.id.as_str());
                validate_document(&args)?;
                has_content = true;
            }
            if !has_content {
                return Err(invalid());
            }
        }
        first_user.get_or_insert(is_user);
        last_user = Some(is_user);
    }
    crate::providers::image_body::check_request_size(request, size, &images::LIMITS)?;
    if !pending.is_empty()
        || first_user != Some(true)
        || last_user != Some(true)
        || size > OUTPUT_LIMIT
    {
        return Err(invalid());
    }
    Ok(())
}

fn validate_document(value: &Value) -> Result<()> {
    match value {
        Value::Null | Value::Bool(_) | Value::String(_) => Ok(()),
        Value::Array(items) => {
            for item in items {
                validate_document(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for val in map.values() {
                validate_document(val)?;
            }
            Ok(())
        }
        Value::Number(v) => {
            if v.as_u64().is_some() || v.as_i64().is_some() || v.as_f64().is_some() {
                Ok(())
            } else {
                Err(InferenceError::InvalidRequest)
            }
        }
    }
}
