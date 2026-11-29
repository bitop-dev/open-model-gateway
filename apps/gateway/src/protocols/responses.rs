//! Stateless Responses frontend. Streaming snapshots are bounded and committed only on Engine Done.
use crate::http::json_body::JsonBodyRejection;
use crate::{
    auth::Principal,
    http::RequestId,
    inference::{Engine, client, error::InferenceError, types::*},
};
use axum::{
    Extension, Json,
    http::StatusCode,
    response::{
        IntoResponse, Response, Sse,
        sse::{Event, KeepAlive},
    },
};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    convert::Infallible,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
pub(super) type Result<T> = std::result::Result<T, InferenceError>;
const OUTPUT_LIMIT: usize = 4 * 1024 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    model: String,
    input: Value,
    instructions: Option<String>,
    #[serde(default, deserialize_with = "super::false_if_null")]
    stream: bool,
    #[serde(default, deserialize_with = "super::false_if_null")]
    store: bool,
    max_output_tokens: Option<u32>,
    temperature: Option<f64>,
    #[serde(default)]
    tools: Vec<Function>,
    tool_choice: Option<Value>,
    text: Option<TextConfig>,
    /// Client labels only (session id source for Logs); not forwarded upstream.
    user: Option<String>,
    metadata: Option<client::OpenAiMetadata>,
    /// Referenced PDF documents (`file_input`), set by the handler.
    #[serde(skip)]
    documents: super::file_input::Documents,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TextConfig {
    format: TextFormat,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TextFormat {
    #[serde(rename = "type")]
    kind: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Function {
    #[serde(rename = "type")]
    kind: String,
    name: String,
    description: Option<String>,
    parameters: Value,
    strict: Option<bool>,
}
pub(super) fn fields(value: &Value, allowed: &[&str]) -> Result<()> {
    if value
        .as_object()
        .is_none_or(|v| v.keys().any(|k| !allowed.contains(&k.as_str())))
    {
        return Err(InferenceError::InvalidRequest);
    }
    Ok(())
}
pub(super) fn string(value: &Value) -> Result<String> {
    value
        .as_str()
        .map(String::from)
        .ok_or(InferenceError::InvalidRequest)
}
pub(super) fn name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
pub(super) fn message(role: Role, text: String) -> Message {
    Message {
        role,
        content: Some(Content::Text(text)),
        tool_calls: vec![],
        tool_call_id: None,
        tool_result_is_error: false,
    }
}
pub(super) fn validate(request: ChatRequest) -> Result<ChatRequest> {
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
/// Echoed item IDs/statuses are read-only wire metadata, not conversation
/// references or tool correlation IDs. Validate before discarding them; only
/// function-call outputs permit explicit null (matching the public SDK types).
fn item_metadata(item: &Value, nullable: bool) -> Result<()> {
    if item
        .get("id")
        .is_some_and(|v| !v.is_string() && !(nullable && v.is_null()))
        || item.get("status").is_some_and(|v| {
            !matches!(v.as_str(), Some("in_progress" | "completed" | "incomplete"))
                && !(nullable && v.is_null())
        })
    {
        return Err(InferenceError::InvalidRequest);
    }
    Ok(())
}
/// The `input`: a user text, or 1 to 4096 items.
fn input_messages(
    input: Value,
    messages: &mut Vec<Message>,
    mut documents: super::file_input::Documents,
) -> Result<()> {
    let mut images = super::image_input::Images::default();
    match input {
        Value::String(text) => messages.push(message(Role::User, text)),
        Value::Array(items) if !items.is_empty() && items.len() <= 4096 => {
            for item in items {
                input_item(item, messages, &mut images, &mut documents)?;
            }
        }
        _ => return Err(InferenceError::InvalidRequest),
    }
    documents.finished()
}
/// One input item, by its type (owned, so an image's data URL moves into
/// the request without a copy).
fn input_item(
    item: Value,
    messages: &mut Vec<Message>,
    images: &mut super::image_input::Images,
    documents: &mut super::file_input::Documents,
) -> Result<()> {
    match item["type"].as_str() {
        None | Some("message") => message_item(item, messages, images, documents),
        Some("function_call") => function_call_item(&item, messages),
        Some("function_call_output") => function_call_output_item(&item, messages),
        _ => Err(InferenceError::InvalidRequest),
    }
}
fn message_item(
    mut item: Value,
    messages: &mut Vec<Message>,
    images: &mut super::image_input::Images,
    documents: &mut super::file_input::Documents,
) -> Result<()> {
    fields(&item, &["type", "role", "content", "id", "status"])?;
    item_metadata(&item, false)?;
    if item
        .get("type")
        .is_some_and(|v| v.as_str() != Some("message"))
    {
        return Err(InferenceError::InvalidRequest);
    }
    let role = match item["role"].as_str() {
        Some("user") => Role::User,
        Some("assistant") => Role::Assistant,
        Some("system") => Role::System,
        Some("developer") => Role::Developer,
        _ => return Err(InferenceError::InvalidRequest),
    };
    let content = message_content(role, item["content"].take(), images, documents)?;
    messages.push(Message {
        role,
        content: Some(content),
        tool_calls: vec![],
        tool_call_id: None,
        tool_result_is_error: false,
    });
    Ok(())
}
/// A message's content: a string, or a non-empty list of parts (assistant
/// messages may echo `output_text` parts without annotations). Text parts
/// join into one text; content with an `input_image` (user messages only)
/// keeps its ordered parts.
fn message_content(
    role: Role,
    content: Value,
    images: &mut super::image_input::Images,
    documents: &mut super::file_input::Documents,
) -> Result<Content> {
    let parts = match content {
        Value::String(s) => return Ok(Content::Text(s)),
        Value::Array(parts) if !parts.is_empty() => parts,
        _ => return Err(InferenceError::InvalidRequest),
    };
    let mut out: Vec<Part> = Vec::new();
    for mut part in parts {
        if let Some(document) = part["type"]
            .as_str()
            .and_then(|kind| documents.take(kind, role))
        {
            // The handler's marked part holds nothing else.
            fields(&part, &["type"])?;
            out.push(document?);
            continue;
        }
        if part["type"] == "input_image" {
            if role != Role::User {
                return Err(InferenceError::InvalidField("input.content.input_image"));
            }
            fields(&part, &["type", "image_url", "file_id", "detail"])?;
            if part.get("file_id").is_some() {
                return Err(InferenceError::InvalidField("input.content.file_id"));
            }
            let detail = match part.get("detail") {
                None | Some(Value::Null) => None,
                Some(Value::String(d)) => Some(d.clone()),
                Some(_) => return Err(InferenceError::InvalidField("input.content.detail")),
            };
            let Value::String(url) = part["image_url"].take() else {
                return Err(InferenceError::InvalidField("input.content.image_url"));
            };
            out.push(Part::Image(images.take(
                url,
                detail.as_deref(),
                "input.content.image_url",
            )?));
            continue;
        }
        // A file reference that reached here was not resolved (outside a
        // user message, in a batch line, or with inline data or a URL):
        // refused by name, never dropped.
        if part["type"] == "input_file" {
            return Err(InferenceError::InvalidField(
                if part.get("file_data").is_some() {
                    "input.content.file_data"
                } else if part.get("file_url").is_some() {
                    "input.content.file_url"
                } else if part.get("filename").is_some() {
                    "input.content.filename"
                } else if part.get("file_id").is_some() {
                    FILE_ID_FIELD
                } else {
                    "input.content.input_file"
                },
            ));
        }
        if role == Role::Assistant && part["type"] == "output_text" {
            fields(&part, &["type", "text", "annotations"])?;
            if part
                .get("annotations")
                .is_some_and(|v| v.as_array().is_none_or(|a| !a.is_empty()))
            {
                return Err(InferenceError::InvalidRequest);
            }
        } else {
            fields(&part, &["type", "text"])?;
        }
        if part["type"] != "input_text"
            && !(role == Role::Assistant && part["type"] == "output_text")
        {
            return Err(InferenceError::InvalidRequest);
        }
        let text = string(&part["text"])?;
        match out.last_mut() {
            Some(Part::Text(previous)) => previous.push_str(&text),
            _ => out.push(Part::Text(text)),
        }
    }
    if let [Part::Text(_)] = out.as_slice() {
        let Some(Part::Text(text)) = out.pop() else {
            unreachable!("one text part")
        };
        return Ok(Content::Text(text));
    }
    Ok(Content::Parts(out))
}
fn function_call_item(item: &Value, messages: &mut Vec<Message>) -> Result<()> {
    fields(
        item,
        &["type", "call_id", "name", "arguments", "id", "status"],
    )?;
    item_metadata(item, false)?;
    let id = string(&item["call_id"])?;
    let n = string(&item["name"])?;
    if id.is_empty() || !name(&n) {
        return Err(InferenceError::InvalidRequest);
    }
    messages.push(Message {
        role: Role::Assistant,
        content: None,
        tool_call_id: None,
        tool_result_is_error: false,
        tool_calls: vec![ToolCall {
            id,
            name: n,
            arguments: string(&item["arguments"])?,
        }],
    });
    Ok(())
}
fn function_call_output_item(item: &Value, messages: &mut Vec<Message>) -> Result<()> {
    fields(item, &["type", "call_id", "output", "id", "status"])?;
    item_metadata(item, true)?;
    let id = string(&item["call_id"])?;
    if id.is_empty() {
        return Err(InferenceError::InvalidRequest);
    }
    messages.push(Message {
        role: Role::Tool,
        content: Some(Content::Text(string(&item["output"])?)),
        tool_calls: vec![],
        tool_call_id: Some(id),
        tool_result_is_error: false,
    });
    Ok(())
}
/// Only function tools; `validate` checks names and parameters afterwards.
fn function_tools(tools: Vec<Function>) -> Result<Vec<FunctionTool>> {
    tools
        .into_iter()
        .map(|t| {
            if t.kind != "function" {
                return Err(InferenceError::InvalidRequest);
            }
            Ok(FunctionTool {
                name: t.name,
                description: t.description,
                parameters: t.parameters,
                strict: t.strict,
            })
        })
        .collect::<Result<_>>()
}
/// `tool_choice`: a mode string, or a named function.
fn tool_choice(choice: Option<Value>) -> Result<Option<ToolChoice>> {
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
impl Request {
    fn normalize(self) -> Result<ChatRequest> {
        if self.store || self.text.is_some_and(|t| t.format.kind != "text") {
            return Err(InferenceError::InvalidRequest);
        }
        let mut messages = vec![];
        if let Some(instructions) = self.instructions {
            messages.push(message(Role::System, instructions));
        }
        input_messages(self.input, &mut messages, self.documents)?;
        let tools = function_tools(self.tools)?;
        let tool_choice = tool_choice(self.tool_choice)?;
        validate(ChatRequest {
            messages_options: None,
            model: self.model,
            messages,
            tools: std::sync::Arc::new(tools),
            tool_choice,
            temperature: self.temperature,
            max_output_tokens: self.max_output_tokens,
            stream: self.stream,
        })
    }
}
/// The field a Responses file reference is named by.
pub(crate) const FILE_ID_FIELD: &str = "input.content.file_id";

impl Request {
    /// The file references of user message items, in order: what
    /// `file_input` resolves.
    fn file_parts(&mut self) -> impl Iterator<Item = &mut Value> {
        super::file_input::responses_references(&mut self.input)
    }
}

pub async fn handle(
    files_context: super::file_input::Context,
    Extension(engine): Extension<Engine>,
    Extension(principal): Extension<Principal>,
    Extension(request_id): Extension<RequestId>,
    large: Option<Extension<crate::inference::image_buffer::LargeBody>>,
    weight: Option<Extension<crate::http::BodyWeight>>,
    input: std::result::Result<crate::http::json_body::JsonBody<Request>, JsonBodyRejection>,
) -> Response {
    let mut wire = match input {
        Ok(crate::http::json_body::JsonBody(v)) => v,
        Err(e) => return rejection(e),
    };
    if !client::valid_openai_metadata(wire.metadata.as_ref()) {
        return error_response(InferenceError::InvalidRequest);
    }
    // Referenced files become inline images before normalization checks
    // them as such (`file_input`).
    let references: Vec<super::file_input::Reference> = wire
        .file_parts()
        .filter_map(|part| {
            let images_only = part.get("type").and_then(Value::as_str) == Some("input_image");
            Some((part.get("file_id")?.as_str()?.to_owned(), images_only))
        })
        .map(|(id, images_only)| super::file_input::Reference {
            id,
            field: FILE_ID_FIELD,
            images_only,
        })
        .collect();
    let files = match files_context.resolve(&principal, &references).await {
        Ok(files) => files,
        Err(refused) => return refused.response(),
    };
    let permit = files.permit;
    let from_files = (files.data_bytes, files.text_bytes);
    let mut documents = super::file_input::Documents::default();
    for (part, resolved) in wire.file_parts().zip(files.contents) {
        super::file_input::responses_part(part, resolved, &mut documents);
    }
    wire.documents = documents;

    let after = engine.limits().request_timeout + crate::inference::SETTLEMENT_DEADLINE;
    let response = respond(
        engine, principal, request_id, large, weight, wire, from_files,
    )
    .await;
    super::file_input::holding(response, permit, after)
}

async fn respond(
    engine: Engine,
    principal: Principal,
    request_id: RequestId,
    large: Option<Extension<crate::inference::image_buffer::LargeBody>>,
    weight: Option<Extension<crate::http::BodyWeight>>,
    wire: Request,
    (from_files, file_text): (usize, usize),
) -> Response {
    let labels = client::current().with_body_session(client::openai_session(
        wire.metadata.as_ref(),
        wire.user.as_deref(),
    ));
    let request = match wire.normalize() {
        Ok(v) => v,
        Err(e) => return error_response(e),
    };
    // Only image data may take a body past the shared text limit.
    if large.is_some_and(|Extension(large)| !large.allows(&request, from_files, file_text)) {
        crate::metrics::METRICS.image_input_refused("too_large");
        return super::payload_too_large();
    }
    // Referenced text counts in the body's structure estimate as its bytes.
    let weight = weight.map(|Extension(crate::http::BodyWeight(w))| {
        Extension(crate::http::BodyWeight(w.saturating_add(file_text)))
    });
    if let Some(refused) = crate::http::inner_refusal("/v1/responses", weight, &request) {
        return refused;
    }
    let model = request.model.clone();
    let id = format!("resp_{}", request_id.0.simple());
    let created = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let output = match labels
        .scope(engine.execute_protocol(principal, request, request_id.0, ApiProtocol::Responses))
        .await
    {
        Ok(v) => v,
        Err(e) => return error_response(e),
    };
    render(output, id, model, created)
}
/// `/v1/batches` line body (`crate::jobs::lines`): the interactive contract,
/// never streamed.
pub(crate) fn batch_request(body: Value) -> Result<ChatRequest> {
    let wire: Request = serde_json::from_value(body).map_err(|_| InferenceError::InvalidRequest)?;
    if wire.stream || !client::valid_openai_metadata(wire.metadata.as_ref()) {
        return Err(InferenceError::InvalidRequest);
    }
    let request = wire.normalize()?;
    // Batch files are not under the image buffer budget: image input is for
    // interactive requests only.
    if request.has_images() {
        return Err(InferenceError::InvalidField("input.content.input_image"));
    }
    Ok(request)
}
/// `/v1/batches` line result body (a completed `response` object).
pub(crate) fn batch_response(
    id: &str,
    created: u64,
    model: &str,
    response: &ChatResponse,
) -> Value {
    snapshot(id, model, created, response)
}
fn snapshot(id: &str, model: &str, created: u64, response: &ChatResponse) -> Value {
    let mut output = vec![];
    if let Some(text) = &response.content {
        output.push(json!({"id":format!("msg_{id}"),"type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":text,"annotations":[]}]}));
    }
    for (i, call) in response.tool_calls.iter().enumerate() {
        output.push(json!({"id":format!("fc_{id}_{i}"),"type":"function_call","status":"completed","call_id":call.id,"name":call.name,"arguments":call.arguments}));
    }
    // Text has already streamed as output_text. These are coarse terminal
    // mappings, not typed refusal parts or retrospective content relabeling.
    let incomplete_reason = match response.finish_reason {
        FinishReason::Length | FinishReason::ContextWindowExceeded => Some("max_output_tokens"),
        FinishReason::ContentFilter | FinishReason::Refusal => Some("content_filter"),
        FinishReason::Stop | FinishReason::ToolCalls => None,
    };
    let incomplete = incomplete_reason.is_some();
    if incomplete {
        for item in &mut output {
            item["status"] = "incomplete".into();
        }
    }
    let mut v = json!({"id":id,"object":"response","created_at":created,"model":model,"status":if incomplete { "incomplete" } else { "completed" },"error":null,"incomplete_details":null,"output":output,"store":false,"usage":null});
    if let Some(reason) = incomplete_reason {
        v["incomplete_details"] = json!({"reason":reason});
    }
    let input = match response.usage.billing {
        Some(b) => b.total_input_tokens,
        None => response.usage.input_tokens,
    };
    if let (Some(input), Some(output)) = (input, response.usage.output_tokens)
        && let Some(total) = input.checked_add(output)
    {
        v["usage"] = json!({"input_tokens":input,"output_tokens":output,"total_tokens":total});
        if let Some(b) = response.usage.billing {
            let mut details = json!({});
            if let Some(n) = b.cache_read_input_tokens {
                details["cached_tokens"] = n.into();
            }
            if let Some(n) = b.cache_write_input_tokens {
                details["cache_write_tokens"] = n.into();
            }
            if details.as_object().is_some_and(|d| !d.is_empty()) {
                v["usage"]["input_tokens_details"] = details;
            }
        }
    }
    v
}
pub(super) fn event(kind: &str, mut value: Value) -> Event {
    value["type"] = kind.into();
    Event::default().event(kind).data(value.to_string())
}
/// A stream's terminal `error` event: the error's code and message, and a
/// guardrail refusal's `guardrail` object (a blocked output, #845), as the
/// other protocols' error bodies carry it.
fn stream_error(e: InferenceError) -> Value {
    let mut v = json!({"code":e.code(),"message":e.message(),"param":null});
    if let InferenceError::Guardrail(r) = e {
        v["guardrail"] = r.json();
    }
    v
}
fn numbered(kind: &str, mut value: Value, sequence: &mut u64) -> Event {
    value["sequence_number"] = (*sequence).into();
    *sequence += 1;
    event(kind, value)
}
fn render(output: ProviderOutput, id: String, model: String, created: u64) -> Response {
    match output {
        ProviderOutput::Complete(response) => {
            Json(snapshot(&id, &model, created, &response)).into_response()
        }
        ProviderOutput::Stream(mut stream) => {
            let events = async_stream::stream! {
                let mut seq = 0; let mut start = snapshot(&id, &model, created, &ChatResponse { messages_content: None, reasoning: None, content: None, tool_calls: vec![], finish_reason: FinishReason::Stop, usage: Usage::default() }); start["status"] = "in_progress".into();
                yield Ok::<_,Infallible>(numbered("response.created", json!({"response":start}), &mut seq));
                yield Ok(numbered("response.in_progress", json!({"response":start}), &mut seq));
                // Text is forwarded as it arrives (message item at index 0, as in the
                // snapshot). Tool calls stay buffered and are emitted whole after it, so
                // parallel calls never interleave. Every event is still validated first.
                let message_id = format!("msg_{id}");
                let mut accumulator = Accumulator::default(); let mut done = false; let mut message_open = false;
                while let Some(next) = stream.next().await {
                    let delta = match &next { Ok(ChatEvent::Delta { text: Some(text), .. }) => Some(text.clone()), _ => None };
                    match next.and_then(|event| accumulator.push(event)) {
                        Ok(finished) => {
                            if let Some(delta) = delta {
                                if !message_open {
                                    message_open = true;
                                    yield Ok(numbered("response.output_item.added", json!({"output_index":0,"item":{"id":message_id,"type":"message","role":"assistant","status":"in_progress","content":[]}}), &mut seq));
                                    yield Ok(numbered("response.content_part.added", json!({"output_index":0,"item_id":message_id,"content_index":0,"part":{"type":"output_text","text":"","annotations":[]}}), &mut seq));
                                }
                                yield Ok(numbered("response.output_text.delta", json!({"output_index":0,"item_id":message_id,"content_index":0,"delta":delta}), &mut seq));
                            }
                            if finished { done = true; break; }
                        }
                        Err(e) => { yield Ok(numbered("error", stream_error(e), &mut seq)); return; }
                    }
                }
                if !done { let e = InferenceError::InvalidUpstream; yield Ok(numbered("error", stream_error(e), &mut seq)); return; }
                let response = match accumulator.finish() { Ok(r) => r, Err(e) => { yield Ok(numbered("error", stream_error(e), &mut seq)); return; } };
                let terminal = snapshot(&id, &model, created, &response);
                for (i, item) in terminal["output"].as_array().unwrap().iter().enumerate() {
                    if item["type"] == "message" {
                        let part = &item["content"][0];
                        yield Ok(numbered("response.output_text.done", json!({"output_index":i,"item_id":item["id"],"content_index":0,"text":part["text"]}), &mut seq));
                        yield Ok(numbered("response.content_part.done", json!({"output_index":i,"item_id":item["id"],"content_index":0,"part":part}), &mut seq));
                    } else {
                        let mut initial = item.clone(); initial["status"] = "in_progress".into(); initial["arguments"] = "".into();
                        yield Ok(numbered("response.output_item.added", json!({"output_index":i,"item":initial}), &mut seq));
                        yield Ok(numbered("response.function_call_arguments.delta", json!({"output_index":i,"item_id":item["id"],"delta":item["arguments"]}), &mut seq));
                        yield Ok(numbered("response.function_call_arguments.done", json!({"output_index":i,"item_id":item["id"],"arguments":item["arguments"],"name":item["name"]}), &mut seq));
                    }
                    yield Ok(numbered("response.output_item.done", json!({"output_index":i,"item":item}), &mut seq));
                }
                let kind = if terminal["status"] == "completed" { "response.completed" } else { "response.incomplete" };
                yield Ok(numbered(kind, json!({"response":terminal}), &mut seq));
            };
            Sse::new(events)
                .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
                .into_response()
        }
    }
}
/// Bounded canonical output buffer shared by native frontends. No network task is spawned.
#[derive(Default)]
pub(super) struct Accumulator {
    text: Option<String>,
    reasoning: Option<String>,
    tools: std::collections::BTreeMap<u32, ToolCall>,
    reason: Option<FinishReason>,
    usage: Usage,
    bytes: usize,
    native_bytes: usize,
    limit: Option<usize>,
}
impl Accumulator {
    pub(super) fn with_limit(limit: usize) -> Self {
        Self {
            limit: Some(limit),
            ..Self::default()
        }
    }
    pub(super) fn push(&mut self, event: ChatEvent) -> Result<bool> {
        match event {
            ChatEvent::MessagesBlock(value) if self.reason.is_none() => {
                if !matches!(
                    value["type"].as_str(),
                    Some("content_block_start" | "content_block_delta" | "content_block_stop")
                ) {
                    return Err(InferenceError::InvalidUpstream);
                }
                self.native_bytes = self
                    .native_bytes
                    .checked_add(value.to_string().len())
                    .ok_or(InferenceError::InvalidUpstream)?;
                if self.native_bytes > self.limit.unwrap_or(OUTPUT_LIMIT) {
                    return Err(InferenceError::InvalidUpstream);
                }
            }
            ChatEvent::Delta { text, tool_calls } if self.reason.is_none() => {
                let size = text.as_ref().map_or(0, String::len)
                    + tool_calls
                        .iter()
                        .map(|t| {
                            t.id.as_ref().map_or(0, String::len)
                                + t.name.as_ref().map_or(0, String::len)
                                + t.arguments.as_ref().map_or(0, String::len)
                        })
                        .sum::<usize>();
                self.bytes = self
                    .bytes
                    .checked_add(size)
                    .ok_or(InferenceError::InvalidUpstream)?;
                if self.bytes > self.limit.unwrap_or(OUTPUT_LIMIT) {
                    return Err(InferenceError::InvalidUpstream);
                }
                if let Some(text) = text {
                    self.text.get_or_insert_with(String::new).push_str(&text);
                }
                for delta in tool_calls {
                    if delta.index >= 128 {
                        return Err(InferenceError::InvalidUpstream);
                    }
                    let call = self.tools.entry(delta.index).or_insert_with(|| ToolCall {
                        id: String::new(),
                        name: String::new(),
                        arguments: String::new(),
                    });
                    if let Some(id) = delta.id {
                        call.id.push_str(&id);
                    }
                    if let Some(name) = delta.name {
                        call.name.push_str(&name);
                    }
                    if let Some(args) = delta.arguments {
                        call.arguments.push_str(&args);
                    }
                }
            }
            // Translated reasoning shares the output bound with text and tools.
            ChatEvent::Reasoning(text) if self.reason.is_none() => {
                self.bytes = self
                    .bytes
                    .checked_add(text.len())
                    .ok_or(InferenceError::InvalidUpstream)?;
                if self.bytes > self.limit.unwrap_or(OUTPUT_LIMIT) {
                    return Err(InferenceError::InvalidUpstream);
                }
                self.reasoning
                    .get_or_insert_with(String::new)
                    .push_str(&text);
            }
            ChatEvent::Finish(reason) if self.reason.is_none() => self.reason = Some(reason),
            ChatEvent::Usage(usage) => self.usage = usage,
            ChatEvent::Done if self.reason.is_some() => return Ok(true),
            _ => return Err(InferenceError::InvalidUpstream),
        }
        Ok(false)
    }
    pub(super) fn finish(self) -> Result<ChatResponse> {
        let mut ids = std::collections::BTreeSet::new();
        for tool in self.tools.values() {
            if tool.id.is_empty() || !name(&tool.name) || !ids.insert(&tool.id) {
                return Err(InferenceError::InvalidUpstream);
            }
        }
        Ok(ChatResponse {
            messages_content: None,
            reasoning: self.reasoning,
            content: self.text,
            tool_calls: self.tools.into_values().collect(),
            finish_reason: self.reason.ok_or(InferenceError::InvalidUpstream)?,
            usage: self.usage,
        })
    }
}
pub(super) fn status(error: InferenceError) -> StatusCode {
    super::http_status(error)
}
fn error_body(e: InferenceError) -> Value {
    super::openai_error_body(e)
}
fn error_response(e: InferenceError) -> Response {
    super::error_with_body(e, error_body(e))
}
fn rejection(e: JsonBodyRejection) -> Response {
    if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
        super::payload_too_large()
    } else {
        error_response(InferenceError::InvalidRequest)
    }
}
#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) fn openapi_normalize(value: Value) -> Result<ChatRequest> {
    let mut wire =
        serde_json::from_value::<Request>(value).map_err(|_| InferenceError::InvalidRequest)?;
    // No stored file can be read offline: each reference the handler would
    // resolve stands in as the inline image it becomes when its file holds one.
    for part in wire.file_parts() {
        super::file_input::responses_part(
            part,
            super::file_input::Resolved::Image(format!(
                "data:image/png;base64,{}",
                crate::inference::images::fixtures::PNG_1X1
            )),
            &mut super::file_input::Documents::default(),
        );
    }

    wire.normalize()
}
