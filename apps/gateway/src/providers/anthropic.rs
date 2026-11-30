//! Anthropic's fixed-origin Messages transport, restricted to text and function tools.
use super::{ProviderAdapter, framing::*, secrets::SecretResolver};
use crate::inference::{error::InferenceError, types::*};
use crate::jobs::types::{
    BatchEndpoint, BatchRequest, ByteStream, NativeResult, UpstreamBatch, UpstreamId,
};
use async_trait::async_trait;
use futures_util::StreamExt;
use serde_json::{Value, json};
use std::{sync::Arc, time::Duration};
const BASE: &str = "https://api.anthropic.com/v1";
pub struct AnthropicAdapter {
    client: crate::egress::HttpClient,
    resolver: Arc<dyn SecretResolver>,
    base: String,
}
impl AnthropicAdapter {
    pub fn new(resolver: Arc<dyn SecretResolver>) -> anyhow::Result<Self> {
        Ok(Self {
            // Every resolved address must pass the egress policy (#33).
            client: crate::egress::client_builder(crate::egress::resolver(
                crate::egress::Purpose::Provider,
            ))
            .connect_timeout(Duration::from_secs(10))
            .pool_idle_timeout(crate::egress::UpstreamClient::Anthropic.pool_idle_timeout())
            .count_connections(crate::egress::UpstreamClient::Anthropic)
            .build()
            .map_err(|_| anyhow::anyhow!("Unable to initialize provider transport"))?,
            resolver,
            base: BASE.into(),
        })
    }
    #[cfg(test)]
    pub(crate) fn for_test(resolver: Arc<dyn SecretResolver>, base: String) -> Self {
        let url = reqwest::Url::parse(&base).unwrap();
        assert_eq!(url.scheme(), "http");
        assert_eq!(url.host_str(), Some("127.0.0.1"));
        let mut adapter = Self::new(resolver).unwrap();
        adapter.base = base;
        adapter
    }
}
/// A token count reply is one small object.
const COUNT_RESPONSE_LIMIT: usize = 16 * 1024;
impl AnthropicAdapter {
    /// POSTs `payload` to the fixed origin with the connection's own key.
    /// The connection is validated before the credential is resolved.
    async fn send(
        &self,
        target: &Deployment,
        request: &ChatRequest,
        path: &str,
        payload: &Value,
    ) -> Result<reqwest::Response> {
        if target.provider != "anthropic"
            || target.credential_ref == "none"
            || target.endpoint.is_some()
            || target.region.as_deref().is_some_and(|v| !v.is_empty())
        {
            return Err(InferenceError::Configuration);
        }
        let secret = self.resolver.resolve(&target.credential_ref)?;
        let mut key = reqwest::header::HeaderValue::from_str(secret.expose())
            .map_err(|_| InferenceError::Configuration)?;
        key.set_sensitive(true);
        let mut outbound = self
            .client
            .post(format!("{}{path}", self.base))
            .header("anthropic-version", "2023-06-01")
            .header("x-api-key", key);
        if let Some(options) = &request.messages_options {
            // Header name is fixed; append each original value, never synthesize
            // betas or copy arbitrary headers (especially inference credentials).
            for beta in &options.beta_headers {
                outbound = outbound.header("anthropic-beta", beta);
            }
        }
        // Images are spliced into the serialized body, not the value.
        outbound
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(super::image_body::json_body_base64(payload, request)?)
            .send()
            .await
            .map_err(send_error(crate::egress::UpstreamClient::Anthropic))
    }
}
#[async_trait]
impl ProviderAdapter for AnthropicAdapter {
    fn id(&self) -> &'static str {
        "anthropic"
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            image_input: true,
            document_input: true,
            text_chat: true,
            streaming: true,
            tools: true,
        }
    }
    fn supports_protocol(&self, protocol: ApiProtocol) -> bool {
        super::capabilities::serves(self.id(), protocol)
    }
    /// The native Messages encoding keeps the request's `cache_control`
    /// hints (`set_native_overrides`).
    fn forwards_cache_controls(&self) -> bool {
        true
    }
    /// Reuses the real, pure request-encoding conversion (`encode`) so
    /// pre-admission validation can never drift from what `execute` would
    /// actually reject: the model id is irrelevant to validation (it is only
    /// ever copied verbatim into the payload), so a placeholder is safe and
    /// the encoded payload itself is discarded.
    fn validate_chat_request(&self, request: &ChatRequest) -> Result<()> {
        encode("", request).map(|_| ())
    }
    fn native_batch(&self, target: &Deployment, endpoint: BatchEndpoint) -> bool {
        batches::native_batch(target, endpoint)
    }
    fn encode_native_line(
        &self,
        target: &Deployment,
        endpoint: BatchEndpoint,
        custom_id: &str,
        request: &BatchRequest,
    ) -> Result<Vec<u8>> {
        batches::encode_native_line(target, endpoint, custom_id, request)
    }
    async fn submit_native_batch(
        &self,
        target: &Deployment,
        endpoint: BatchEndpoint,
        records: ByteStream,
    ) -> Result<UpstreamBatch> {
        batches::submit_native_batch(self, target, endpoint, records).await
    }
    async fn retrieve_batch(
        &self,
        target: &Deployment,
        batch: &UpstreamId,
    ) -> Result<UpstreamBatch> {
        batches::batch_action(self, target, batch, false).await
    }
    async fn cancel_batch(&self, target: &Deployment, batch: &UpstreamId) -> Result<UpstreamBatch> {
        batches::batch_action(self, target, batch, true).await
    }
    async fn native_batch_results(
        &self,
        target: &Deployment,
        batch: &UpstreamBatch,
    ) -> Result<ByteStream> {
        batches::native_batch_results(self, target, batch).await
    }
    fn decode_native_result(
        &self,
        _target: &Deployment,
        endpoint: BatchEndpoint,
        line: &[u8],
    ) -> Result<NativeResult> {
        batches::decode_native_result(endpoint, line)
    }
    async fn delete_native_batch(&self, target: &Deployment, batch: &UpstreamBatch) -> Result<()> {
        batches::delete_native_batch(self, target, batch).await
    }
    /// Anthropic's own count (`POST /v1/messages/count_tokens`): the same
    /// validated encoding as generation without `max_tokens` and `stream`,
    /// which the counting endpoint does not take. Never billed upstream and
    /// never an attempt here; errors keep the Messages classification.
    async fn count_input_tokens(
        &self,
        target: &Deployment,
        request: &ChatRequest,
    ) -> Result<Option<u64>> {
        let mut payload = encode(&target.upstream_model, request)?;
        if let Some(fields) = payload.as_object_mut() {
            fields.remove("max_tokens");
            fields.remove("stream");
        }
        let response = self
            .send(target, request, "/messages/count_tokens", &payload)
            .await?;
        let response = super::framing::anthropic_generation_status(response).await?;
        let value = super::framing::body_limit(response, COUNT_RESPONSE_LIMIT).await?;
        // Only the count is read; nothing else from the reply is returned.
        let count = value
            .as_object()
            .and_then(|o| o.get("input_tokens"))
            .and_then(Value::as_u64)
            .filter(|n| *n <= i64::MAX as u64)
            .ok_or(InferenceError::InvalidUpstream)?;
        Ok(Some(count))
    }
    fn counts_input_tokens(&self) -> bool {
        true
    }
    fn forwards_native_messages(&self) -> bool {
        true
    }
    async fn execute(&self, target: &Deployment, request: ChatRequest) -> Result<ProviderOutput> {
        let payload = encode(&target.upstream_model, &request)?;
        let response = self.send(target, &request, "/messages", &payload).await?;
        let response = if request.messages_options.is_some() {
            super::framing::anthropic_generation_status(response).await?
        } else {
            status(response.status())?;
            response
        };
        if !request.stream {
            return Ok(ProviderOutput::Complete(decode_for(
                &super::framing::body_limit(response, request.response_limit()).await?,
                request.messages_options.is_some(),
            )?));
        }
        check_sse(&response)?;
        Ok(ProviderOutput::Stream(Box::pin(
            async_stream::try_stream! {
                let frames = frames(response); futures_util::pin_mut!(frames); let mut state = State { limit: Some(request.response_limit()), messages: request.messages_options.is_some(), ..State::default() };
                while let Some(value) = frames.next().await {
                    for event in state.push(value?)? { let done = matches!(event, ChatEvent::Done); yield event; if done { return; } }
                }
            },
        )))
    }
}
/// Refuses a temperature outside 0..=1, and a strict tool from a client
/// protocol other than Messages: only Messages tool definitions are forwarded
/// with their `strict` field (`native_tools`); the translated tool encoding
/// has none, so a strict Chat or Responses tool would lose its constraint.
fn check_supported(request: &ChatRequest) -> Result<()> {
    if request
        .temperature
        .is_some_and(|t| !(0.0..=1.0).contains(&t))
        || (request.messages_options.is_none()
            && request.tools.iter().any(|t| t.strict == Some(true)))
    {
        return Err(InferenceError::Unsupported);
    }
    Ok(())
}
/// The content blocks of one non-system message: a tool result, or text
/// (and images, numbered in message order for the body's splice) then tool
/// calls.
fn content_blocks(message: &Message, images: &mut usize) -> Result<Vec<Value>> {
    let mut content = vec![];
    if message.role == Role::Tool {
        let text = message
            .content
            .as_ref()
            .map(Content::require_text)
            .transpose()?;
        content
            .push(json!({"type":"tool_result","tool_use_id":message.tool_call_id,"content":text}));
    } else {
        match &message.content {
            Some(Content::Parts(parts)) => {
                content.extend(super::image_body::messages_blocks(parts, images));
            }
            Some(text) => content.push(json!({"type":"text","text":text.require_text()?})),
            None => {}
        }
        for call in &message.tool_calls {
            let input = crate::inference::json_weight::parse_document(&call.arguments)
                .ok_or(InferenceError::InvalidRequest)?;
            if !input.is_object() {
                return Err(InferenceError::InvalidRequest);
            }
            // The parsed input moves into the block: `json!` would copy it.
            let mut block = serde_json::Map::new();
            block.insert("type".into(), "tool_use".into());
            block.insert("id".into(), call.id.clone().into());
            block.insert("name".into(), call.name.clone().into());
            block.insert("input".into(), input);
            content.push(Value::Object(block));
        }
    }
    Ok(content)
}
/// Splits the messages into the leading system blocks and the conversation,
/// where a later system or developer message stays in place as a system
/// message.
fn system_and_messages(request: &ChatRequest) -> Result<(Vec<Value>, Vec<Value>)> {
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
/// Sampling fields carried from the Messages-API options.
fn set_sampling(value: &mut Value, request: &ChatRequest) {
    if let Some(t) = request.temperature {
        value["temperature"] = json!(t);
    }
    if let Some(options) = &request.messages_options {
        if let Some(p) = options.top_p {
            value["top_p"] = json!(p);
        }
        if let Some(k) = options.top_k {
            value["top_k"] = json!(k);
        }
        if let Some(stops) = &options.stop_sequences {
            value["stop_sequences"] = json!(stops);
        }
    }
}
/// The function tools in Messages form.
fn set_tools(value: &mut Value, request: &ChatRequest) {
    if !request.tools.is_empty() {
        value["tools"] = Value::Array(
            request
                .tools
                .iter()
                .map(|t| {
                    let mut v = json!({"name":t.name,"input_schema":t.parameters});
                    if let Some(d) = &t.description {
                        v["description"] = d.clone().into();
                    }
                    v
                })
                .collect(),
        );
    }
}
fn set_tool_choice(value: &mut Value, request: &ChatRequest) {
    if let Some(choice) = &request.tool_choice {
        value["tool_choice"] = match choice {
            ToolChoice::Auto => json!({"type":"auto"}),
            ToolChoice::None => json!({"type":"none"}),
            ToolChoice::Required => json!({"type":"any"}),
            ToolChoice::Function(name) => json!({"type":"tool","name":name}),
        };
    }
}
fn encode(model: &str, request: &ChatRequest) -> Result<Value> {
    encode_within(model, request, &images::LIMITS)
}
/// [`encode`] against the image `limits` given.
fn encode_within(
    model: &str,
    request: &ChatRequest,
    limits: &super::image_body::ImageLimits,
) -> Result<Value> {
    super::messages::validate(request, super::messages::ProviderClass::Anthropic)?;
    check_supported(request)?;
    super::image_body::check_limits(request, limits)?;
    super::image_body::check_documents(request, &images::DOCUMENTS)?;
    // A native Messages request is sent as its own validated envelope
    // (`set_native_overrides`), whose image blocks hold the placeholders the
    // body splices; its canonical turns are not encoded.
    let native = request
        .messages_options
        .as_ref()
        .is_some_and(|o| !o.native_messages.is_empty());
    let (system, messages) = if native {
        (vec![], vec![])
    } else {
        system_and_messages(request)?
    };
    let mut value = json!({"model":model,"messages":messages,"max_tokens":request.max_output_tokens.unwrap_or(1024),"stream":request.stream});
    if !system.is_empty() {
        value["system"] = system.into();
    }
    set_sampling(&mut value, request);
    // A native request's tools are its validated envelope
    // (`set_native_overrides`): the translated copy would only be replaced.
    let native_tools = request
        .messages_options
        .as_ref()
        .map_or(0, |o| o.native_tools.len());
    // The native definitions take their schemas from the canonical tools,
    // one for one: a request where the two differ is not encoded.
    if native_tools > 0 && native_tools != request.tools.len() {
        // Only a change to the request after it was normalized can do this.
        tracing::error!("native and canonical tool definitions differ in count");
        return Err(InferenceError::InvalidRequest);
    }
    if native_tools == 0 {
        set_tools(&mut value, request);
    }
    set_native_overrides(&mut value, request);
    set_tool_choice(&mut value, request);
    if request.has_images() || request.has_documents() {
        // The body without its images' and documents' data (each still a
        // placeholder).
        let other = serde_json::to_vec(&value).map_or(usize::MAX, |b| b.len());
        super::image_body::check_request_size(request, other, limits)?;
        super::image_body::check_document_request_size(request, other, &images::DOCUMENTS)?;
    }
    Ok(value)
}
fn finish(value: &Value) -> Result<FinishReason> {
    match value.as_str() {
        Some("end_turn" | "stop_sequence") => Ok(FinishReason::Stop),
        Some("max_tokens") => Ok(FinishReason::Length),
        Some("tool_use") => Ok(FinishReason::ToolCalls),
        Some("refusal") => Ok(FinishReason::Refusal),
        Some("model_context_window_exceeded") => Ok(FinishReason::ContextWindowExceeded),
        _ => Err(InferenceError::InvalidUpstream),
    }
}
/// Structural failure still fails, but a valid usage object is kept as evidence.
#[cfg(test)]
fn decode(value: &Value) -> Result<ChatResponse> {
    decode_for(value, false)
}
fn decode_for(value: &Value, messages: bool) -> Result<ChatResponse> {
    crate::inference::evidence::preserve(decode_shape(value, messages), || {
        value["usage"].is_object().then(|| {
            usage(&value["usage"]).map(|u| super::metering::with_model(u, &value["model"]))
        })
    })
}
fn decode_shape(value: &Value, messages: bool) -> Result<ChatResponse> {
    // `{"type":"error","error":{...}}` in a 200 (`error_envelope`), classified
    // as the same `error` event in a stream is.
    super::error_envelope::check(value, &["content"], &["usage"], |code| {
        error_status(value, messages, code)
    })?;
    fields(
        value,
        &[
            "id",
            "type",
            "role",
            "model",
            "content",
            "stop_reason",
            "stop_sequence",
            "usage",
        ],
    )?;
    if value["type"] != "message" || value["role"] != "assistant" {
        return Err(InferenceError::InvalidUpstream);
    }
    let mut text = String::new();
    let mut calls = vec![];
    let blocks = value["content"]
        .as_array()
        .ok_or(InferenceError::InvalidUpstream)?;
    if blocks.len() > 256 {
        return Err(InferenceError::InvalidUpstream);
    }
    for block in blocks {
        match block["type"].as_str() {
            Some("text") => {
                fields(block, &["type", "text"])?;
                text.push_str(string(&block["text"])?);
            }
            Some("tool_use") => {
                fields(block, &["type", "id", "name", "input"])?;
                if !block["input"].is_object() {
                    return Err(InferenceError::InvalidUpstream);
                }
                let id = nonempty(&block["id"])?;
                if calls.iter().any(|c: &ToolCall| c.id == id) || calls.len() == 128 {
                    return Err(InferenceError::InvalidUpstream);
                }
                calls.push(ToolCall {
                    id,
                    name: nonempty(&block["name"])?,
                    arguments: block["input"].to_string(),
                });
            }
            Some("thinking") if messages => {
                fields(block, &["type", "thinking", "signature"])?;
                string(&block["thinking"])?;
                string(&block["signature"])?;
            }
            Some("redacted_thinking") if messages => {
                fields(block, &["type", "data"])?;
                string(&block["data"])?;
            }
            _ => return Err(InferenceError::InvalidUpstream),
        }
    }
    Ok(ChatResponse {
        messages_content: messages.then(|| blocks.clone()),
        reasoning: None,
        content: if text.is_empty() { None } else { Some(text) },
        tool_calls: calls,
        finish_reason: finish(&value["stop_reason"])?,
        usage: super::metering::with_model(usage(&value["usage"])?, &value["model"]),
    })
}
#[derive(Default)]
struct State {
    messages: bool,
    started: bool,
    finished: bool,
    done: bool,
    active: Option<(u64, BlockKind)>,
    blocks: u64,
    tools: u32,
    usage: Usage,
    arguments: String,
    native_bytes: usize,
    limit: Option<usize>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum BlockKind {
    Text,
    Tool,
    Thinking,
    Redacted,
}
/// An `error` event is classified as the same error is as an HTTP response
/// (`super::stream_error`): the status its documented `type` stands for, then
/// this adapter's response path: `status` for a chat or Responses client, and
/// for a Messages client `generation_error` with the `prompt is too long`
/// refinement (`anthropic_error`), exactly as `anthropic_generation_status`.
fn stream_error(event: &Value, messages: bool) -> InferenceError {
    super::stream_error::classify(&event["error"], |code| error_status(event, messages, code))
}
/// The response path's class of HTTP `code` for the error body `event`.
fn error_status(event: &Value, messages: bool, code: u16) -> InferenceError {
    if messages {
        generation_error(code, Some(event), anthropic_error)
    } else {
        status_error(code)
    }
}
impl State {
    fn push(&mut self, value: Value) -> Result<Vec<ChatEvent>> {
        if self.done {
            return Err(InferenceError::InvalidUpstream);
        }
        let mut events = vec![];
        if value["type"] == "error" {
            self.done = true;
            return Err(stream_error(&value, self.messages));
        }
        match value["type"].as_str() {
            Some("ping") => {}
            Some("message_start") if !self.started => self.message_start(&value["message"])?,
            Some("content_block_start")
                if self.started && !self.finished && self.active.is_none() =>
            {
                self.block_start(&value, &mut events)?;
            }
            Some("content_block_delta") if self.started && !self.finished => {
                self.block_delta(&value, &mut events)?;
            }
            Some("content_block_stop") if self.active.is_some() => {
                self.block_stop(&value, &mut events)?;
            }
            Some("message_delta") if self.started && !self.finished && self.active.is_none() => {
                self.message_delta(&value, &mut events)?;
            }
            Some("message_stop") => {
                self.done = true;
                if !self.finished {
                    return Err(InferenceError::InvalidUpstream);
                }
                events.push(ChatEvent::Usage(self.usage));
                events.push(ChatEvent::Done);
            }
            _ => return Err(InferenceError::InvalidUpstream),
        }
        self.preserve_native(value, &mut events)?;
        Ok(events)
    }
    fn message_start(&mut self, message: &Value) -> Result<()> {
        fields(
            message,
            &[
                "id",
                "type",
                "role",
                "model",
                "content",
                "stop_reason",
                "stop_sequence",
                "usage",
            ],
        )?;
        if message["type"] != "message"
            || message["role"] != "assistant"
            || message["content"].as_array().is_none_or(|v| !v.is_empty())
            || !message["stop_reason"].is_null()
        {
            return Err(InferenceError::InvalidUpstream);
        }
        self.started = true;
        self.usage = super::metering::with_model(usage(&message["usage"])?, &message["model"]);
        // Start counts are preliminary; only cumulative message_delta usage
        // is evidence of generated output. Do not settle a missing final
        // output count (or its thinking breakdown) using a start-event zero.
        self.usage.output_tokens = None;
        self.usage.reasoning_tokens = None;
        Ok(())
    }
    fn block_start(&mut self, value: &Value, events: &mut Vec<ChatEvent>) -> Result<()> {
        let index = value["index"]
            .as_u64()
            .ok_or(InferenceError::InvalidUpstream)?;
        if index != self.blocks || index >= 256 {
            return Err(InferenceError::InvalidUpstream);
        }
        let kind = self.block_kind(&value["content_block"], events)?;
        self.active = Some((index, kind));
        self.blocks += 1;
        Ok(())
    }
    fn block_kind(&mut self, block: &Value, events: &mut Vec<ChatEvent>) -> Result<BlockKind> {
        Ok(match block["type"].as_str() {
            Some("text") => {
                fields(block, &["type", "text"])?;
                let text = string(&block["text"])?;
                if !text.is_empty() {
                    events.push(ChatEvent::Delta {
                        text: Some(text.into()),
                        tool_calls: vec![],
                    });
                }
                BlockKind::Text
            }
            Some("tool_use") => {
                fields(block, &["type", "id", "name", "input"])?;
                if self.tools >= 128 || block["input"].as_object().is_none_or(|v| !v.is_empty()) {
                    return Err(InferenceError::InvalidUpstream);
                }
                events.push(ChatEvent::Delta {
                    text: None,
                    tool_calls: vec![ToolCallDelta {
                        index: self.tools,
                        id: Some(nonempty(&block["id"])?),
                        name: Some(nonempty(&block["name"])?),
                        arguments: None,
                    }],
                });
                self.tools += 1;
                BlockKind::Tool
            }
            Some("thinking") if self.messages => {
                fields(block, &["type", "thinking", "signature"])?;
                string(&block["thinking"])?;
                string(&block["signature"])?;
                BlockKind::Thinking
            }
            Some("redacted_thinking") if self.messages => {
                fields(block, &["type", "data"])?;
                string(&block["data"])?;
                BlockKind::Redacted
            }
            _ => return Err(InferenceError::InvalidUpstream),
        })
    }
    fn block_delta(&mut self, value: &Value, events: &mut Vec<ChatEvent>) -> Result<()> {
        let (index, kind) = self.active.ok_or(InferenceError::InvalidUpstream)?;
        if value["index"].as_u64() != Some(index) {
            return Err(InferenceError::InvalidUpstream);
        }
        let delta = &value["delta"];
        if kind == BlockKind::Tool {
            self.tool_delta(delta, events)
        } else if kind == BlockKind::Thinking {
            thinking_delta(delta)
        } else if kind == BlockKind::Text {
            text_delta(delta, events)
        } else {
            Err(InferenceError::InvalidUpstream)
        }
    }
    fn tool_delta(&mut self, delta: &Value, events: &mut Vec<ChatEvent>) -> Result<()> {
        fields(delta, &["type", "partial_json"])?;
        if delta["type"] != "input_json_delta" {
            return Err(InferenceError::InvalidUpstream);
        }
        let partial = string(&delta["partial_json"])?;
        if partial.len()
            > self
                .limit
                .unwrap_or(BODY_LIMIT)
                .saturating_sub(self.arguments.len())
        {
            return Err(InferenceError::InvalidUpstream);
        }
        self.arguments.push_str(partial);
        events.push(ChatEvent::Delta {
            text: None,
            tool_calls: vec![ToolCallDelta {
                index: self.tools - 1,
                id: None,
                name: None,
                arguments: Some(partial.into()),
            }],
        });
        Ok(())
    }
    fn block_stop(&mut self, value: &Value, events: &mut Vec<ChatEvent>) -> Result<()> {
        if value["index"].as_u64() != self.active.map(|v| v.0) {
            return Err(InferenceError::InvalidUpstream);
        }
        if self.active.is_some_and(|v| v.1 == BlockKind::Tool) {
            if self.arguments.is_empty() {
                events.push(ChatEvent::Delta {
                    text: None,
                    tool_calls: vec![ToolCallDelta {
                        index: self.tools - 1,
                        id: None,
                        name: None,
                        arguments: Some("{}".into()),
                    }],
                });
            } else if !serde_json::from_str::<Value>(&self.arguments)
                .map_err(|_| InferenceError::InvalidUpstream)?
                .is_object()
            {
                return Err(InferenceError::InvalidUpstream);
            }
            self.arguments.clear();
        }
        self.active = None;
        Ok(())
    }
    fn message_delta(&mut self, value: &Value, events: &mut Vec<ChatEvent>) -> Result<()> {
        fields(&value["delta"], &["stop_reason", "stop_sequence"])?;
        self.usage = super::metering::merge(self.usage, usage(&value["usage"])?)?;
        if !value["delta"]["stop_reason"].is_null() {
            events.push(ChatEvent::Finish(finish(&value["delta"]["stop_reason"])?));
            self.finished = true;
        }
        Ok(())
    }
    fn preserve_native(&mut self, value: Value, events: &mut Vec<ChatEvent>) -> Result<()> {
        // Preserve only the reviewed content-block lifecycle, after structural
        // validation. Native start precedes canonical deltas so the codec knows
        // to use the native view without duplicating text or tools.
        if self.messages
            && matches!(
                value["type"].as_str(),
                Some("content_block_start" | "content_block_delta" | "content_block_stop")
            )
        {
            let allowed = match value["type"].as_str() {
                Some("content_block_start") => &["type", "index", "content_block"][..],
                Some("content_block_delta") => &["type", "index", "delta"][..],
                _ => &["type", "index"][..],
            };
            fields(&value, allowed)?;
            self.native_bytes = self
                .native_bytes
                .checked_add(value.to_string().len())
                .ok_or(InferenceError::InvalidUpstream)?;
            if self.native_bytes > self.limit.unwrap_or(BODY_LIMIT) {
                return Err(InferenceError::InvalidUpstream);
            }
            events.insert(0, ChatEvent::MessagesBlock(value));
        }
        Ok(())
    }
}
fn thinking_delta(delta: &Value) -> Result<()> {
    match delta["type"].as_str() {
        Some("thinking_delta") => {
            fields(delta, &["type", "thinking"])?;
            string(&delta["thinking"])?;
        }
        Some("signature_delta") => {
            fields(delta, &["type", "signature"])?;
            string(&delta["signature"])?;
        }
        _ => return Err(InferenceError::InvalidUpstream),
    }
    Ok(())
}
fn text_delta(delta: &Value, events: &mut Vec<ChatEvent>) -> Result<()> {
    fields(delta, &["type", "text"])?;
    if delta["type"] != "text_delta" {
        return Err(InferenceError::InvalidUpstream);
    }
    events.push(ChatEvent::Delta {
        text: Some(string(&delta["text"])?.into()),
        tool_calls: vec![],
    });
    Ok(())
}
/// Native Message Batches (`jobs::native`).
mod batches;
#[cfg(test)]
mod fidelity_tests;
mod images;
/// The native Messages envelope in the body (`set_native_overrides`).
mod native;
use native::set_native_overrides;
#[cfg(test)]
mod stream_property_tests;
#[cfg(all(test, feature = "integration-tests"))]
mod terminal_tests;
#[cfg(test)]
mod tests;
