//! Native, stateless OpenAI Responses transport. Never sends Chat Completions JSON.
use super::{framing::*, openai::OpenAiAdapter};
use crate::inference::{error::InferenceError, types::*};
use futures_util::StreamExt;
use serde_json::{Value, json};

mod evidence;

pub(super) async fn execute(
    adapter: &OpenAiAdapter,
    target: &Deployment,
    request: ChatRequest,
) -> Result<ProviderOutput> {
    if target.provider != "openai"
        || target.credential_ref == "none"
        || target
            .endpoint
            .as_deref()
            .is_some_and(|v| v != "https://api.openai.com/v1" && v != "https://api.openai.com/v1/")
        || target.region.as_deref().is_some_and(|v| !v.is_empty())
    {
        return Err(InferenceError::Configuration);
    }
    let secret = adapter.resolver.resolve(&target.credential_ref)?;
    let mut auth = reqwest::header::HeaderValue::from_str(&format!("Bearer {}", secret.expose()))
        .map_err(|_| InferenceError::Configuration)?;
    auth.set_sensitive(true);
    let response = adapter
        .client
        .post(format!("{}/responses", adapter.base))
        .header(reqwest::header::AUTHORIZATION, auth)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(super::image_body::json_body(
            &encode(&target.upstream_model, &request),
            &request,
        )?)
        .send()
        .await
        .map_err(send_error(crate::egress::UpstreamClient::Openai))?;
    status(response.status())?;
    if !request.stream {
        return Ok(ProviderOutput::Complete(Box::new(decode(
            &body(response).await?,
        )?)));
    }
    check_sse(&response)?;
    Ok(ProviderOutput::Stream(Box::pin(
        async_stream::try_stream! {
            let frames = frames_with(response, |frame| Ok((frame_json(&frame)?, frame)));
            futures_util::pin_mut!(frames);
            let mut state = State::default();
            while let Some(frame) = frames.next().await {
                let events = {
                    let (value, bytes) = frame?;
                    state.push_frame(value, &bytes)?
                };
                for event in events {
                    let done = matches!(event, ChatEvent::Done);
                    yield event;
                    if done { return; }
                }
            }
        },
    )))
}
/// Responses message content: a string, or `input_text`, `input_image` and
/// `input_file` parts whose images and documents are placeholders the body
/// splices (`image_body`).
fn content(content: &Content, images: &mut usize) -> Value {
    match content {
        Content::Text(text) => json!(text),
        Content::Parts(parts) => Value::Array(
            parts
                .iter()
                .map(|part| match part {
                    Part::Text(text) => json!({"type":"input_text","text":text}),
                    Part::Image(image) => {
                        let mut value = json!({"type":"input_image","image_url":super::image_body::placeholder(*images)});
                        *images += 1;
                        if let Some(detail) = image.detail() {
                            value["detail"] = json!(detail.as_str());
                        }
                        value
                    }
                    Part::Document(document) => {
                        let data = super::image_body::placeholder(*images);
                        *images += 1;
                        json!({"type":"input_file","filename":format!("{}.pdf", document.name()),"file_data":data})
                    }
                })
                .collect(),
        ),
    }
}
fn encode(model: &str, request: &ChatRequest) -> Value {
    let mut input = vec![];
    let mut images = 0;
    for message in &request.messages {
        if message.role == Role::Tool {
            input.push(json!({"type":"function_call_output","call_id":message.tool_call_id,"output":message.content.as_ref().and_then(Content::text).unwrap_or("")}));
        } else {
            if let Some(c) = &message.content {
                input.push(json!({"role":message.role,"content":content(c, &mut images)}));
            }
            for call in &message.tool_calls {
                input.push(json!({"type":"function_call","call_id":call.id,"name":call.name,"arguments":call.arguments}));
            }
        }
    }
    let mut value = json!({"model":model,"input":input,"store":false,"stream":request.stream});
    if let Some(n) = request.max_output_tokens {
        value["max_output_tokens"] = n.into();
    }
    if let Some(n) = request.temperature {
        value["temperature"] = json!(n);
    }
    if !request.tools.is_empty() {
        value["tools"] = Value::Array(
            request
                .tools
                .iter()
                .map(|t| {
                    let mut v = json!({"type":"function","name":t.name,"parameters":t.parameters});
                    if let Some(s) = &t.description {
                        v["description"] = s.clone().into();
                    }
                    if let Some(s) = t.strict {
                        v["strict"] = s.into();
                    }
                    v
                })
                .collect(),
        );
    }
    if let Some(choice) = &request.tool_choice {
        value["tool_choice"] = match choice {
            ToolChoice::Auto => json!("auto"),
            ToolChoice::None => json!("none"),
            ToolChoice::Required => json!("required"),
            ToolChoice::Function(name) => json!({"type":"function","name":name}),
        };
    }
    value
}
fn usage(value: &Value) -> Result<Usage> {
    super::metering::inclusive(
        value,
        "input_tokens",
        "output_tokens",
        "input_tokens_details",
        "cache_write_tokens",
    )
}
fn decode(value: &Value) -> Result<ChatResponse> {
    preserve_usage_on_error(value, decode_shape(value))
}

fn preserve_usage_on_error<T>(value: &Value, result: Result<T>) -> Result<T> {
    crate::inference::evidence::preserve(result, || {
        value["usage"].is_object().then(|| {
            usage(&value["usage"]).map(|u| super::metering::with_model(u, &value["model"]))
        })
    })
}

/// Responses message `phase` labels assistant text: `commentary` (preamble) or
/// `final_answer`. Both are assistant output text, kept in output order; any
/// other phase is an unsupported capability and fails rather than being dropped.
fn message_fields(item: &Value) -> Result<()> {
    fields(item, &["type", "id", "status", "role", "content", "phase"])?;
    match &item["phase"] {
        Value::Null => Ok(()),
        Value::String(s) if s == "final_answer" || s == "commentary" => Ok(()),
        _ => Err(InferenceError::InvalidUpstream),
    }
}
/// Reasoning models emit opaque `reasoning` items (encrypted content, no summary
/// unless requested). They are not answer content and the gateway never asks for
/// summaries, so only the opaque empty shape is accepted; reasoning tokens are
/// accounted through `usage.output_tokens_details`. Visible reasoning text or a
/// summary is an unsupported capability and fails rather than being dropped.
fn reasoning_fields(item: &Value) -> Result<()> {
    fields(
        item,
        &[
            "type",
            "id",
            "status",
            "content",
            "encrypted_content",
            "summary",
        ],
    )?;
    for key in ["content", "summary"] {
        if !item[key].is_null() && item[key].as_array().is_none_or(|v| !v.is_empty()) {
            return Err(InferenceError::InvalidUpstream);
        }
    }
    if !item["encrypted_content"].is_null() && !item["encrypted_content"].is_string() {
        return Err(InferenceError::InvalidUpstream);
    }
    Ok(())
}
fn decode_shape(value: &Value) -> Result<ChatResponse> {
    // A failed response carries its `ResponseError` at `error`
    // (`error_envelope`), classified as the stream's `response.failed` is.
    // A terminal state other than `failed` (or none) says generation ran.
    if !super::error_envelope::empty(&value["error"])
        && !matches!(value["status"].as_str(), None | Some("failed"))
    {
        return Err(InferenceError::InvalidUpstream);
    }
    super::error_envelope::check(
        value,
        &["output", "incomplete_details"],
        &["usage"],
        status_error,
    )?;
    let reason = match value["status"].as_str() {
        Some("completed") => FinishReason::Stop,
        Some("incomplete") => match value["incomplete_details"]["reason"].as_str() {
            Some("max_output_tokens") => FinishReason::Length,
            Some("content_filter") => FinishReason::ContentFilter,
            _ => return Err(InferenceError::InvalidUpstream),
        },
        _ => return Err(InferenceError::InvalidUpstream),
    };
    let mut text = String::new();
    let mut calls = vec![];
    let output = value["output"]
        .as_array()
        .ok_or(InferenceError::InvalidUpstream)?;
    if output.len() > 129 {
        return Err(InferenceError::InvalidUpstream);
    }
    for item in output {
        match item["type"].as_str() {
            Some("message") => {
                message_fields(item)?;
                if item["role"] != "assistant" {
                    return Err(InferenceError::InvalidUpstream);
                }
                for part in item["content"]
                    .as_array()
                    .ok_or(InferenceError::InvalidUpstream)?
                {
                    fields(part, &["type", "text", "annotations", "logprobs"])?;
                    if part["type"] != "output_text"
                        || ["annotations", "logprobs"].iter().any(|key| {
                            !part[key].is_null()
                                && part[key].as_array().is_none_or(|v| !v.is_empty())
                        })
                    {
                        return Err(InferenceError::InvalidUpstream);
                    }
                    text.push_str(string(&part["text"])?);
                }
            }
            Some("function_call") => {
                fields(
                    item,
                    &["type", "id", "status", "call_id", "name", "arguments"],
                )?;
                let id = nonempty(&item["call_id"])?;
                if calls.iter().any(|c: &ToolCall| c.id == id) {
                    return Err(InferenceError::InvalidUpstream);
                }
                calls.push(ToolCall {
                    id,
                    name: nonempty(&item["name"])?,
                    arguments: string(&item["arguments"])?.into(),
                });
            }
            Some("reasoning") => reasoning_fields(item)?,
            _ => return Err(InferenceError::InvalidUpstream),
        }
    }
    Ok(ChatResponse {
        messages_content: None,
        reasoning: None,
        content: if text.is_empty() { None } else { Some(text) },
        finish_reason: if reason == FinishReason::Stop && !calls.is_empty() {
            FinishReason::ToolCalls
        } else {
            reason
        },
        tool_calls: calls,
        usage: super::metering::with_model(usage(&value["usage"])?, &value["model"]),
    })
}
// Native output is validated incrementally; the final native snapshot is checked
// against streamed content so unsupported output cannot be silently discarded.
#[derive(Default)]
struct State {
    started: bool,
    done: bool,
    items: std::collections::BTreeMap<u64, Value>,
    bytes: usize,
    text: String,
    calls: std::collections::BTreeMap<u64, ToolCall>,
    stopped: std::collections::BTreeSet<u64>,
    parts: std::collections::BTreeSet<u64>,
    closed_parts: std::collections::BTreeSet<u64>,
}
/// A provider error event is classified as the same error is as an HTTP
/// response (`super::stream_error`): the status its documented code stands
/// for, in `framing::status_error`, the table `status` applies to this
/// adapter's responses. `response.incomplete` is not an error: it is a
/// terminal event that finishes with `max_output_tokens` or `content_filter`.
fn stream_error(error: &Value) -> InferenceError {
    super::stream_error::classify(error, status_error)
}
impl State {
    #[cfg(test)]
    fn push(&mut self, value: Value) -> Result<Vec<ChatEvent>> {
        let frame = serde_json::to_vec(&value).unwrap();
        self.push_frame(value, &frame)
    }

    fn push_frame(&mut self, value: Value, frame: &[u8]) -> Result<Vec<ChatEvent>> {
        if self.done {
            return Err(InferenceError::InvalidUpstream);
        }
        let kind = string(&value["type"])?;
        match kind {
            "response.created" => self.created(),
            "response.in_progress" if self.started => Ok(vec![]),
            "response.output_item.added" if self.started => self.output_item_added(&value),
            "response.output_text.delta" | "response.function_call_arguments.delta"
                if self.started =>
            {
                self.delta(kind, &value)
            }
            "response.content_part.added" | "response.content_part.done" if self.started => {
                self.content_part(kind, &value)
            }
            "response.output_text.done" | "response.function_call_arguments.done"
                if self.started =>
            {
                self.output_done(&value)
            }
            "response.output_item.done" if self.started => self.output_item_done(&value),
            "response.completed" | "response.incomplete" => {
                // A rejected terminal snapshot still closes the stream.
                self.done = true;
                if !self.started {
                    return Err(InferenceError::InvalidUpstream);
                }
                self.terminal(kind, &value, frame)
            }
            // `error` carries the code at the top level; `response.failed`
            // carries it in the response's `error`. Neither needs a started
            // response: a provider failure is reported whenever it happens.
            "error" | "response.failed" => {
                self.done = true;
                let error = if kind == "error" {
                    &value
                } else {
                    &value["response"]["error"]
                };
                Err(stream_error(error))
            }
            _ => Err(InferenceError::InvalidUpstream),
        }
    }
    fn created(&mut self) -> Result<Vec<ChatEvent>> {
        if self.started {
            return Err(InferenceError::InvalidUpstream);
        }
        self.started = true;
        Ok(vec![])
    }
    fn output_item_added(&mut self, value: &Value) -> Result<Vec<ChatEvent>> {
        let mut events = vec![];
        let index = value["output_index"]
            .as_u64()
            .ok_or(InferenceError::InvalidUpstream)?;
        if index != self.items.len() as u64 || index >= 129 {
            return Err(InferenceError::InvalidUpstream);
        }
        let item = &value["item"];
        nonempty(&item["id"])?;
        self.bytes = self
            .bytes
            .checked_add(item.to_string().len())
            .ok_or(InferenceError::InvalidUpstream)?;
        if self.bytes > BODY_LIMIT {
            return Err(InferenceError::InvalidUpstream);
        }
        match item["type"].as_str() {
            Some("message") if item["role"] == "assistant" => {
                message_fields(item)?;
                if item["content"].as_array().is_none_or(|v| !v.is_empty()) {
                    return Err(InferenceError::InvalidUpstream);
                }
            }
            Some("function_call") => events.push(self.function_call_added(index, item)?),
            Some("reasoning") => reasoning_fields(item)?,
            _ => return Err(InferenceError::InvalidUpstream),
        }
        self.items.insert(index, item.clone());
        Ok(events)
    }
    fn function_call_added(&mut self, index: u64, item: &Value) -> Result<ChatEvent> {
        fields(
            item,
            &["type", "id", "status", "call_id", "name", "arguments"],
        )?;
        if !string(&item["arguments"])?.is_empty() || self.calls.len() >= 128 {
            return Err(InferenceError::InvalidUpstream);
        }
        let call = ToolCall {
            id: nonempty(&item["call_id"])?,
            name: nonempty(&item["name"])?,
            arguments: String::new(),
        };
        let event = ChatEvent::Delta {
            text: None,
            tool_calls: vec![ToolCallDelta {
                index: self.calls.len() as u32,
                id: Some(call.id.clone()),
                name: Some(call.name.clone()),
                arguments: None,
            }],
        };
        self.calls.insert(index, call);
        Ok(event)
    }
    fn delta(&mut self, kind: &str, value: &Value) -> Result<Vec<ChatEvent>> {
        let index = value["output_index"]
            .as_u64()
            .ok_or(InferenceError::InvalidUpstream)?;
        if self.stopped.contains(&index) {
            return Err(InferenceError::InvalidUpstream);
        }
        let item = self
            .items
            .get_mut(&index)
            .ok_or(InferenceError::InvalidUpstream)?;
        if value["item_id"] != item["id"] {
            return Err(InferenceError::InvalidUpstream);
        }
        let delta = string(&value["delta"])?;
        self.bytes = self
            .bytes
            .checked_add(delta.len())
            .ok_or(InferenceError::InvalidUpstream)?;
        if self.bytes > BODY_LIMIT {
            return Err(InferenceError::InvalidUpstream);
        }
        if kind == "response.output_text.delta" {
            if item["type"] != "message"
                || value["content_index"].as_u64() != Some(0)
                || !self.parts.contains(&index)
                || self.closed_parts.contains(&index)
            {
                return Err(InferenceError::InvalidUpstream);
            }
            self.text.push_str(delta);
            Ok(vec![ChatEvent::Delta {
                text: Some(delta.into()),
                tool_calls: vec![],
            }])
        } else {
            if item["type"] != "function_call" {
                return Err(InferenceError::InvalidUpstream);
            }
            self.arguments_delta(index, delta)
        }
    }
    fn arguments_delta(&mut self, index: u64, delta: &str) -> Result<Vec<ChatEvent>> {
        let tool_index = self
            .calls
            .keys()
            .position(|key| *key == index)
            .ok_or(InferenceError::InvalidUpstream)? as u32;
        self.calls
            .get_mut(&index)
            .ok_or(InferenceError::InvalidUpstream)?
            .arguments
            .push_str(delta);
        Ok(vec![ChatEvent::Delta {
            text: None,
            tool_calls: vec![ToolCallDelta {
                index: tool_index,
                id: None,
                name: None,
                arguments: Some(delta.into()),
            }],
        }])
    }
    fn content_part(&mut self, kind: &str, value: &Value) -> Result<Vec<ChatEvent>> {
        let index = value["output_index"]
            .as_u64()
            .ok_or(InferenceError::InvalidUpstream)?;
        if value["content_index"].as_u64() != Some(0)
            || self
                .items
                .get(&index)
                .is_none_or(|item| item["type"] != "message")
            || self.stopped.contains(&index)
            || value["part"]["type"] != "output_text"
        {
            return Err(InferenceError::InvalidUpstream);
        }
        fields(&value["part"], &["type", "text", "annotations", "logprobs"])?;
        string(&value["part"]["text"])?;
        for key in ["annotations", "logprobs"] {
            if !value["part"][key].is_null()
                && value["part"][key].as_array().is_none_or(|v| !v.is_empty())
            {
                return Err(InferenceError::InvalidUpstream);
            }
        }
        if kind == "response.content_part.added" {
            if !self.parts.insert(index) || value["part"]["text"] != "" {
                return Err(InferenceError::InvalidUpstream);
            }
        } else if !self.parts.contains(&index) || !self.closed_parts.insert(index) {
            return Err(InferenceError::InvalidUpstream);
        }
        Ok(vec![])
    }
    fn output_done(&self, value: &Value) -> Result<Vec<ChatEvent>> {
        let index = value["output_index"]
            .as_u64()
            .ok_or(InferenceError::InvalidUpstream)?;
        if !self.items.contains_key(&index) {
            return Err(InferenceError::InvalidUpstream);
        }
        Ok(vec![])
    }
    fn output_item_done(&mut self, value: &Value) -> Result<Vec<ChatEvent>> {
        let index = value["output_index"]
            .as_u64()
            .ok_or(InferenceError::InvalidUpstream)?;
        let item = self
            .items
            .get(&index)
            .ok_or(InferenceError::InvalidUpstream)?;
        decode(&json!({"status":"completed","output":[value["item"]]}))?;
        if value["item"]["id"] != item["id"]
            || value["item"]["type"] != item["type"]
            // A phase announced at item start must not change at done.
            || (!item["phase"].is_null() && value["item"]["phase"] != item["phase"])
            || (item["type"] == "message"
                && self.parts.contains(&index)
                && !self.closed_parts.contains(&index))
            || !self.stopped.insert(index)
        {
            return Err(InferenceError::InvalidUpstream);
        }
        Ok(vec![])
    }
    fn terminal(&mut self, kind: &str, value: &Value, frame: &[u8]) -> Result<Vec<ChatEvent>> {
        let snapshot = &value["response"];
        let reject_snapshot = || {
            crate::inference::evidence::preserve(Err(InferenceError::InvalidUpstream), || {
                Some(evidence::rejected_terminal_usage(frame))
            })
        };
        if (kind == "response.completed" && snapshot["status"] != "completed")
            || (kind == "response.incomplete" && snapshot["status"] != "incomplete")
        {
            return reject_snapshot();
        }
        let response = decode(snapshot)?;
        if self.stopped.len() != self.items.len()
            || snapshot["output"].as_array().map(Vec::len) != Some(self.items.len())
            || response.content.as_deref().unwrap_or("") != self.text
            || response.tool_calls.len() != self.calls.len()
            || response
                .tool_calls
                .iter()
                .zip(self.calls.values())
                .any(|(a, b)| a.id != b.id || a.name != b.name || a.arguments != b.arguments)
        {
            return reject_snapshot();
        }
        Ok(vec![
            ChatEvent::Finish(response.finish_reason),
            ChatEvent::Usage(Box::new(response.usage)),
            ChatEvent::Done,
        ])
    }
}
#[cfg(test)]
mod stream_property_tests;
#[cfg(test)]
mod tests;
