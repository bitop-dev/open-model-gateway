//! Responses request checks: field lists, names, the canonical request's
//! bounds, function tools and `tool_choice`.
use super::{Function, Result};
use crate::inference::{error::InferenceError, types::*};
use serde_json::{Value, json};

pub(in crate::protocols) fn fields(value: &Value, allowed: &[&str]) -> Result<()> {
    if value
        .as_object()
        .is_none_or(|v| v.keys().any(|k| !allowed.contains(&k.as_str())))
    {
        return Err(InferenceError::InvalidRequest);
    }
    Ok(())
}
pub(in crate::protocols) fn string(value: &Value) -> Result<String> {
    value
        .as_str()
        .map(String::from)
        .ok_or(InferenceError::InvalidRequest)
}
pub(in crate::protocols) fn name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
pub(in crate::protocols) fn message(role: Role, text: String) -> Message {
    Message {
        role,
        content: Some(Content::Text(text)),
        tool_calls: vec![],
        tool_call_id: None,
        tool_result_is_error: false,
    }
}
pub(in crate::protocols) fn validate(request: ChatRequest) -> Result<ChatRequest> {
    if request.model.trim().is_empty()
        || request.model.len() > 200
        || request.messages.is_empty()
        || request.messages.len() > 4096
        || request.tools.len() > 128
        || request.max_output_tokens == Some(0)
        || request
            .temperature
            .is_some_and(|t| !(0.0..=2.0).contains(&t))
    {
        return Err(InferenceError::InvalidRequest);
    }
    let mut names = std::collections::BTreeSet::new();
    for tool in request.tools.iter() {
        if !name(&tool.name) || !tool.parameters.is_object() || !names.insert(&tool.name) {
            return Err(InferenceError::InvalidRequest);
        }
    }
    match &request.tool_choice {
        Some(ToolChoice::Required) if names.is_empty() => {
            return Err(InferenceError::InvalidRequest);
        }
        Some(ToolChoice::Function(n)) if !names.contains(n) => {
            return Err(InferenceError::InvalidRequest);
        }
        _ => {}
    }
    Ok(request)
}
/// Only function tools; `validate` checks names and parameters afterwards.
pub(super) fn function_tools(tools: Vec<Function>) -> Result<Vec<FunctionTool>> {
    tools
        .into_iter()
        .map(|t| {
            if t.kind != "function" {
                return Err(InferenceError::InvalidRequest);
            }
            Ok(FunctionTool {
                name: t.name,
                description: t.description,
                // Null is the SDK's no-parameter function: the empty
                // parameter list Chat's omission means too.
                parameters: if t.parameters.is_null() {
                    json!({"type":"object","properties":{},"additionalProperties":false})
                } else {
                    t.parameters
                },
                strict: t.strict,
            })
        })
        .collect::<Result<_>>()
}
/// `tool_choice`: a mode string, or a named function.
pub(super) fn tool_choice(choice: Option<Value>) -> Result<Option<ToolChoice>> {
    Ok(match choice {
        None => None,
        Some(Value::String(s)) => Some(match s.as_str() {
            "auto" => ToolChoice::Auto,
            "none" => ToolChoice::None,
            "required" => ToolChoice::Required,
            _ => return Err(InferenceError::InvalidRequest),
        }),
        Some(v) => {
            fields(&v, &["type", "name"])?;
            if v["type"] != "function" {
                return Err(InferenceError::InvalidRequest);
            }
            Some(ToolChoice::Function(string(&v["name"])?))
        }
    })
}
