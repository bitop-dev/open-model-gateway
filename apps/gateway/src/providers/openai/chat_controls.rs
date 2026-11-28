//! OpenAI Chat's controls for Messages fields (docs/protocol-matrix.md,
//! "Reasoning and structured output on OpenAI-style routes"), and what the
//! OpenAI wires take of a request before admission.
use super::{ChatRequest, Value, encode, json};
use crate::providers::image_body::{DocumentLimits, check_documents};

/// OpenAI's file input guide: at most 32 MB of file content per request
/// (the page limit is not checked: the gateway does not read a PDF's pages).
const DOCUMENTS: DocumentLimits = DocumentLimits {
    per_document: usize::MAX,
    count: usize::MAX,
    total: 32_000_000,
    request_bytes: usize::MAX,
};

/// What Chat Completions and Responses on OpenAI take, checked before
/// admission: the Messages fields' rules, then the documents' limits.
pub(in crate::providers) fn validate(
    request: &ChatRequest,
) -> Result<(), crate::inference::error::InferenceError> {
    crate::providers::messages::validate(
        request,
        crate::providers::messages::ProviderClass::OpenAi,
    )?;
    check_documents(request, &DOCUMENTS)
}

/// OpenAI Chat's own wire: the shared encoding plus OpenAI's controls for
/// Messages fields. Interactive requests and native batch lines both use it.
pub(in crate::providers) fn encode_chat(model: &str, request: &ChatRequest) -> Value {
    let mut value = encode(model, request);
    let config = request
        .messages_options
        .as_ref()
        .and_then(|o| o.output_config.as_ref());
    // `reasoning_effort` takes the same five values as Messages effort. Chat
    // has no thinking budget and no on/off switch every reasoning model
    // accepts, so `thinking` itself is dropped (docs/protocol-matrix.md).
    if let Some(effort) = config.and_then(|c| c.get("effort")) {
        value["reasoning_effort"] = effort.clone();
    }
    if let Some(format) = config.and_then(|c| c.get("format")) {
        value["response_format"] = json_schema_format(&format["schema"]);
    }
    value
}

/// OpenAI-wire structured output for a Messages `output_config.format`.
/// Messages output is schema-constrained, so `strict` is always true; the
/// Messages format has no name and OpenAI requires one, so it is fixed.
pub(in crate::providers) fn json_schema_format(schema: &Value) -> Value {
    json!({"type":"json_schema","json_schema":{"name":"output","schema":schema,"strict":true}})
}
