use super::super::secrets::Secret;
use super::*;
use axum::{
    Router,
    body::{Body, Bytes},
    http::{HeaderMap, Response, Uri},
};
use std::{
    convert::Infallible,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

#[derive(Default)]
struct Resolver {
    calls: AtomicUsize,
}
impl SecretResolver for Resolver {
    fn resolve(&self, reference: &str) -> Result<Secret> {
        assert_eq!(reference, "env:FIXTURE_ONLY");
        self.calls.fetch_add(1, Ordering::SeqCst);
        Secret::new("local-mock-key".into())
    }
}

struct Captured {
    headers: HeaderMap,
    uri: Uri,
    body: Value,
}
struct Mock {
    base: String,
    requests: Arc<Mutex<Vec<Captured>>>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Mock {
    async fn serve(
        status: u16,
        content_type: &'static str,
        chunks: Vec<Vec<u8>>,
        redirect: Option<String>,
    ) -> Self {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let capture = requests.clone();
        let app = Router::new().fallback(move |headers: HeaderMap, uri: Uri, body: Bytes| {
            let capture = capture.clone();
            let chunks = chunks.clone();
            let redirect = redirect.clone();
            async move {
                capture.lock().unwrap().push(Captured {
                    headers,
                    uri,
                    body: serde_json::from_slice(&body).unwrap_or(Value::Null),
                });
                let mut response = Response::builder()
                    .status(status)
                    .header(header::CONTENT_TYPE, content_type);
                if let Some(location) = redirect {
                    response = response.header(header::LOCATION, location);
                }
                let stream = futures_util::stream::iter(
                    chunks
                        .into_iter()
                        .map(|v| Ok::<_, Infallible>(Bytes::from(v))),
                );
                response.body(Body::from_stream(stream)).unwrap()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/v1", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Self {
            base,
            requests,
            task,
        }
    }

    async fn json(value: Value) -> Self {
        Self::serve(
            200,
            "application/json",
            vec![serde_json::to_vec(&value).unwrap()],
            None,
        )
        .await
    }

    async fn sse(bytes: Vec<u8>, chunk_size: usize) -> Self {
        Self::serve(
            200,
            "text/event-stream; charset=utf-8",
            bytes.chunks(chunk_size).map(Vec::from).collect(),
            None,
        )
        .await
    }

    fn adapter(&self) -> OpenAiAdapter {
        OpenAiAdapter::for_test(Arc::new(Resolver::default()), self.base.clone())
    }
}

fn target() -> Deployment {
    Deployment {
        image_input: false,
        document_input: false,
        id: uuid::Uuid::new_v4(),
        provider: "openai".into(),
        upstream_model: "private-upstream-model".into(),
        credential_ref: "env:FIXTURE_ONLY".into(),
        endpoint: None,
        region: None,
        supported_protocols: vec![
            "chat_completions".into(),
            "responses".into(),
            "embeddings".into(),
        ],
    }
}

fn request(stream: bool) -> ChatRequest {
    ChatRequest {
        messages_options: None,
        model: "public-model".into(),
        messages: vec![Message {
            role: Role::User,
            content: Some("Hello".into()),
            tool_calls: vec![],
            tool_call_id: None,
            tool_result_is_error: false,
        }],
        tools: std::sync::Arc::new(vec![]),
        tool_choice: None,
        temperature: None,
        max_output_tokens: None,
        stream,
    }
}

fn complete() -> Value {
    json!({"id":"private-id", "model":"private-model", "choices":[{"index":0, "message":{"role":"assistant", "content":"Hello 世界", "refusal": null}, "finish_reason":"stop"}]})
}

fn chunk(delta: Value, reason: Value) -> Value {
    json!({"id":"private-id", "model":"private-model", "choices":[{"index":0,"delta":delta,"finish_reason":reason}],"usage":null})
}

fn event(value: Value) -> String {
    format!("data: {value}\n\n")
}
fn finished() -> String {
    event(chunk(json!({}), json!("stop")))
}

async fn stream_results(mock: &Mock) -> Vec<Result<ChatEvent>> {
    let output = mock
        .adapter()
        .execute(&target(), request(true))
        .await
        .unwrap();
    let ProviderOutput::Stream(stream) = output else {
        panic!("expected stream")
    };
    stream.collect().await
}

fn assert_error<T>(result: Result<T>, expected: InferenceError) {
    match result {
        Err(error) => assert_eq!(error, expected),
        Ok(_) => panic!("expected sanitized error"),
    }
}

#[tokio::test]
async fn a_mid_conversation_system_message_keeps_its_place_on_openai() {
    let mock = Mock::json(complete()).await;
    let request = super::super::contract::mid_system_cached_request();
    mock.adapter().execute(&target(), request).await.unwrap();
    let capture = mock.requests.lock().unwrap();
    super::super::contract::assert_mid_system_chat_wire(&capture[0].body);
}

#[tokio::test]
async fn messages_parallel_calls_and_results_preserve_openai_turns() {
    let mock = Mock::json(complete()).await;
    let request = super::super::contract::parallel_messages_request();
    mock.adapter().execute(&target(), request).await.unwrap();
    let capture = mock.requests.lock().unwrap();
    assert_eq!(capture.len(), 1);
    super::super::contract::assert_parallel_chat_wire(&capture[0].body);
}

/// A clean 200 rate limit is `Busy` for every profile that shares this
/// decoder (#665); next to output it is an invalid response.
#[test]
fn a_200_rate_limit_is_busy_for_every_profile_unless_it_has_output() {
    let value = json!({"error":{"code":"rate_limit_exceeded","message":"prompt is too long"}});
    let mut with_output = value.clone();
    with_output["choices"] =
        json!([{"index":0,"message":{"role":"assistant","content":"x"},"finish_reason":"stop"}]);
    for profile in [None, Some("vllm"), Some("ollama")] {
        assert_error(
            decode_complete_profile(&value, profile),
            InferenceError::Busy,
        );
        assert_error(
            decode_complete_profile(&with_output, profile),
            InferenceError::InvalidUpstream,
        );
    }
}

/// #614: a provider `error` in a stream frame is classified
/// like the same error as an HTTP response, for every client protocol and
/// profile, by its documented code or type (or numeric status) alone.
#[test]
fn error_decoding_is_classified_like_the_same_http_error() {
    use InferenceError as E;
    // (error object, chat client, Messages client)
    let cases = [
        // The quoted text never reinterprets the code.
        (
            json!({"code":"rate_limit_exceeded","message":"prompt is too long"}),
            E::Busy,
            E::Busy,
        ),
        (
            json!({"code":"insufficient_quota","type":"insufficient_quota"}),
            E::Busy,
            E::Busy,
        ),
        (json!({"type":"rate_limit_error"}), E::Busy, E::Busy),
        (
            json!({"code":"server_error"}),
            E::UpstreamUnavailable,
            E::UpstreamUnavailable,
        ),
        (
            json!({"type":"server_error","code":null}),
            E::UpstreamUnavailable,
            E::UpstreamUnavailable,
        ),
        // The context refinement is the Messages response path's own.
        (
            json!({"code":"context_length_exceeded"}),
            E::UpstreamRejected,
            E::ContextLength,
        ),
        (
            json!({"type":"invalid_request_error"}),
            E::UpstreamRejected,
            E::UpstreamRejected,
        ),
        (
            json!({"code":"invalid_prompt"}),
            E::UpstreamRejected,
            E::UpstreamRejected,
        ),
        (
            json!({"code":"invalid_api_key"}),
            E::Configuration,
            E::Configuration,
        ),
        (
            json!({"code":"model_not_found"}),
            E::UpstreamRejected,
            E::UpstreamRejected,
        ),
        (
            json!({"code":"overloaded_error"}),
            E::UpstreamUnavailable,
            E::Overloaded,
        ),
        // Numeric codes are statuses (vLLM, llama.cpp, OpenRouter).
        (json!({"code":429}), E::Busy, E::Busy),
        (
            json!({"code":500,"type":"server_error"}),
            E::UpstreamUnavailable,
            E::UpstreamUnavailable,
        ),
        (
            json!({"code":400}),
            E::UpstreamRejected,
            E::UpstreamRejected,
        ),
        (json!({"code":503}), E::UpstreamUnavailable, E::Overloaded),
        // Unknown string codes fall back to a documented type.
        (
            json!({"code":"brand_new","type":"rate_limit_error"}),
            E::Busy,
            E::Busy,
        ),
        (
            json!({"message":"slow down"}),
            E::UpstreamUnavailable,
            E::UpstreamUnavailable,
        ),
        (
            json!("text"),
            E::UpstreamUnavailable,
            E::UpstreamUnavailable,
        ),
    ];
    for (error, chat, messages) in cases {
        let value = json!({"error": error});
        let bytes = serde_json::to_vec(&value).unwrap();
        assert_error(StreamState::default().decode(&bytes), chat);
        let mut state = StreamState::new(None, true);
        assert_error(state.decode(&bytes), messages);
    }
    // An empty `error` is no error at all.
    assert_error(
        StreamState::default().decode(br#"{"error":{},"choices":[]}"#),
        InferenceError::InvalidUpstream,
    );
}

#[tokio::test]
async fn messages_embedded_error_codes_override_quoted_context_phrases() {
    let mock = Mock::json(
        json!({"error":{"code":"rate_limit_exceeded","message":"Client text: prompt is too long"}}),
    )
    .await;
    let mut r = request(false);
    r.messages_options = Some(std::sync::Arc::default());
    assert_error(
        mock.adapter().execute(&target(), r).await,
        InferenceError::Busy,
    );
}

#[tokio::test]
async fn no_argument_tool_defaults_preserve_openai_wire_and_explicit_strict() {
    let mock = Mock::json(complete()).await;
    for request in super::super::contract::no_argument_tool_requests() {
        for strict in [None, Some(false), Some(true)] {
            let mut r = request.clone();
            std::sync::Arc::make_mut(&mut r.tools)[0].strict = strict;
            mock.adapter().execute(&target(), r).await.unwrap();
        }
    }
    let capture = mock.requests.lock().unwrap();
    assert_eq!(capture.len(), 9);
    for (i, captured) in capture.iter().enumerate() {
        assert_eq!(captured.uri.path(), "/v1/chat/completions");
        let body = &captured.body;
        let function = &body["tools"][0]["function"];
        assert_eq!(
            function["parameters"],
            json!({"type":"object","properties":{},"additionalProperties":false})
        );
        match i % 3 {
            0 => assert!(function.get("strict").is_none()),
            1 => assert_eq!(function["strict"], false),
            _ => assert_eq!(function["strict"], true),
        }
        assert_eq!(body["messages"][1]["tool_calls"][0]["id"], "ping-call");
        assert_eq!(body["messages"][2]["tool_call_id"], "ping-call");
        assert_eq!(body["messages"][2]["content"], "");
    }
}
#[tokio::test]
async fn satisfies_shared_adapter_contract_against_local_http() {
    let usage = json!({"prompt_tokens":1,"completion_tokens":2,"completion_tokens_details":{"reasoning_tokens":1}});
    let app = Router::new().fallback(move |axum::Json(body): axum::Json<Value>| {
        let usage = usage.clone();
        async move { contract_reply(body, usage) }
    });
    fn contract_reply(body: Value, usage: Value) -> Response<Body> {
        if body["stream"] == true {
            assert_eq!(body["stream_options"]["include_usage"], true);
            let stream = format!(
                "{}{}{}data: [DONE]\n\n",
                event(chunk(json!({"content":"hello"}), Value::Null)),
                finished(),
                // The usage frame need not repeat the model reported earlier.
                event(json!({"choices":[],"usage":usage}))
            );
            Response::builder()
                .header(header::CONTENT_TYPE, "text/event-stream")
                .body(Body::from(stream))
                .unwrap()
        } else {
            let mut body = complete();
            body["usage"] = usage;
            Response::builder()
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap()
        }
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock = Mock {
        base: format!("http://{}/v1", listener.local_addr().unwrap()),
        requests: Arc::new(Mutex::new(Vec::new())),
        task: tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        }),
    };
    crate::providers::contract::assert_text_chat_contract(
        &mock.adapter(),
        &target(),
        request(false),
        crate::providers::contract::Telemetry {
            // Reported by the provider, distinct from the configured id.
            reported_model: Some("private-model"),
            reasoning_tokens: Some(1),
        },
    )
    .await;
}

#[tokio::test]
async fn translates_payload_and_owns_authentication() {
    let mock = Mock::json(complete()).await;
    let adapter = mock.adapter();
    assert_eq!(adapter.id(), "openai");
    let caps = adapter.capabilities();
    assert!(caps.text_chat && caps.streaming && caps.tools);
    let mut req = request(false);
    req.messages = vec![
        Message {
            role: Role::System,
            content: Some("system".into()),
            tool_calls: vec![],
            tool_call_id: None,
            tool_result_is_error: false,
        },
        Message {
            role: Role::Developer,
            content: Some("developer".into()),
            tool_calls: vec![],
            tool_call_id: None,
            tool_result_is_error: false,
        },
        req.messages[0].clone(),
        Message {
            role: Role::Assistant,
            content: None,
            tool_calls: vec![ToolCall {
                id: "call-1".into(),
                name: "weather".into(),
                arguments: "{ \"city\": \"NYC\" }".into(),
            }],
            tool_call_id: None,
            tool_result_is_error: false,
        },
        Message {
            role: Role::Tool,
            content: Some("sunny".into()),
            tool_calls: vec![],
            tool_call_id: Some("call-1".into()),
            tool_result_is_error: false,
        },
    ];
    req.tools = std::sync::Arc::new(vec![FunctionTool {
        name: "weather".into(),
        description: Some("Get weather".into()),
        parameters: json!({"type":"object"}),
        strict: Some(true),
    }]);
    req.tool_choice = Some(ToolChoice::Function("weather".into()));
    req.temperature = Some(0.25);
    req.max_output_tokens = Some(123);
    adapter.execute(&target(), req).await.unwrap();
    let captured = mock.requests.lock().unwrap();
    assert_eq!(captured.len(), 1);
    let got = &captured[0];
    assert_eq!(got.uri.path(), "/v1/chat/completions");
    assert_eq!(got.headers[header::AUTHORIZATION], "Bearer local-mock-key");
    assert_eq!(
        got.body,
        json!({
            "model":"private-upstream-model", "stream":false, "temperature":0.25, "max_completion_tokens":123,
            "messages":[
                {"role":"system","content":"system"},
                {"role":"developer","content":"developer"},
                {"role":"user","content":"Hello"},
                {"role":"assistant","content":null,"tool_calls":[{"id":"call-1","type":"function","function":{"name":"weather","arguments":"{ \"city\": \"NYC\" }"}}]},
                {"role":"tool","content":"sunny","tool_call_id":"call-1"}
            ],
            "tools":[{"type":"function","function":{"name":"weather","description":"Get weather","parameters":{"type":"object"},"strict":true}}],
            "tool_choice":{"type":"function","function":{"name":"weather"}}
        })
    );
}

#[test]
fn tool_choice_variants_and_absent_options() {
    for (choice, expected) in [
        (ToolChoice::Auto, "auto"),
        (ToolChoice::None, "none"),
        (ToolChoice::Required, "required"),
    ] {
        let mut req = request(false);
        req.tool_choice = Some(choice);
        let value = encode("upstream", &req);
        assert_eq!(value["tool_choice"], expected);
        for omitted in [
            "stream_options",
            "temperature",
            "tools",
            "max_tokens",
            "max_completion_tokens",
        ] {
            assert!(value.get(omitted).is_none());
        }
    }
}

#[tokio::test]
async fn nonstream_tools_usage_and_unknown_usage() {
    let mut value = complete();
    value["choices"][0]["message"]["tool_calls"] = json!([{"id":"call-2","type":"function","function":{"name":"weather","arguments":"{  \"city\":\"東京\" }"}}]);
    value["choices"][0]["finish_reason"] = json!("tool_calls");
    value["usage"] = json!({"prompt_tokens": 12,"completion_tokens":7,"total_tokens":19,"prompt_tokens_details":{"cached_tokens":3}});
    let mock = Mock::json(value).await;
    let ProviderOutput::Complete(response) = mock
        .adapter()
        .execute(&target(), request(false))
        .await
        .unwrap()
    else {
        panic!("expected complete")
    };
    assert_eq!(response.content.as_deref(), Some("Hello 世界"));
    assert_eq!(response.finish_reason, FinishReason::ToolCalls);
    assert_eq!(
        response.usage,
        Usage {
            input_tokens: Some(12),
            output_tokens: Some(7),
            billing: usage(&json!({"prompt_tokens":12,"completion_tokens":7,"prompt_tokens_details":{"cached_tokens":3}})).unwrap().billing,
            reported_model: ReportedModel::parse("private-model"),
            ..Default::default() }
    );
    assert_eq!(response.tool_calls.len(), 1);
    assert_eq!(response.tool_calls[0].id, "call-2");
    assert_eq!(response.tool_calls[0].name, "weather");
    assert_eq!(response.tool_calls[0].arguments, "{  \"city\":\"東京\" }");
    let mock = Mock::json(complete()).await;
    let ProviderOutput::Complete(response) = mock
        .adapter()
        .execute(&target(), request(false))
        .await
        .unwrap()
    else {
        panic!("expected complete")
    };
    // Missing usage stays unknown; only the served model is observed.
    assert_eq!(
        response.usage,
        Usage {
            reported_model: ReportedModel::parse("private-model"),
            ..Usage::default()
        }
    );
    // An invalid or absent reported model is unknown and never fails the request.
    for model in [
        json!(null),
        json!(""),
        json!("two words"),
        json!(42),
        json!("x".repeat(257)),
    ] {
        let mut body = complete();
        body["model"] = model;
        let mock = Mock::json(body).await;
        let ProviderOutput::Complete(response) = mock
            .adapter()
            .execute(&target(), request(false))
            .await
            .unwrap()
        else {
            panic!("expected complete")
        };
        assert_eq!(response.usage, Usage::default());
    }
    assert_eq!(
        usage(&json!({"completion_tokens":0})).unwrap(),
        Usage {
            input_tokens: None,
            output_tokens: Some(0),
            billing: Some(crate::billing::BillingUsage {
                cache_write_5m_input_tokens: Some(0),
                cache_write_1h_input_tokens: Some(0),
                ..Default::default()
            }),
            ..Default::default()
        }
    );
}

#[tokio::test]
async fn nonstream_rejects_lossy_or_malformed_responses() {
    let mut cases = Vec::new();
    for field in [
        "refusal",
        "audio",
        "reasoning_content",
        "function_call",
        "future_modality",
    ] {
        let mut value = complete();
        value["choices"][0]["message"][field] = json!("not safe to drop");
        cases.push(value);
    }
    for content in [json!([{"type":"text","text":"not canonical"}]), json!(42)] {
        let mut value = complete();
        value["choices"][0]["message"]["content"] = content;
        cases.push(value);
    }
    for reason in [json!(null), json!("future"), json!("function_call")] {
        let mut value = complete();
        value["choices"][0]["finish_reason"] = reason;
        cases.push(value);
    }
    let mut value = complete();
    value["choices"][0]["message"]["role"] = json!("user");
    cases.push(value);
    let mut value = complete();
    value["choices"][0]["index"] = json!(1);
    cases.push(value);
    let mut value = complete();
    let extra = value["choices"][0].clone();
    value["choices"].as_array_mut().unwrap().push(extra);
    cases.push(value);
    let mut value = complete();
    value["choices"] = json!([]);
    cases.push(value);
    let mut value = complete();
    value["usage"] = json!({"prompt_tokens":-1});
    cases.push(value);
    let mut value = complete();
    value["choices"][0]["message"]["tool_calls"] = Value::Array((0..=MAX_TOOL_CALLS).map(|i| json!({"id":format!("call-{i}"),"type":"function","function":{"name":"f","arguments":"{}"}})).collect());
    cases.push(value);
    for value in cases {
        let mock = Mock::json(value).await;
        assert_error(
            mock.adapter().execute(&target(), request(false)).await,
            InferenceError::InvalidUpstream,
        );
    }
}

#[tokio::test]
async fn chunked_sse_preserves_unicode_tools_usage_and_done() {
    let mut text = String::from("\u{feff}: comment\r\nid: ignored\r\n\r\n");
    text.push_str(
        &event(chunk(
            json!({"role":"assistant","content":"Hé世界"}),
            Value::Null,
        ))
        .replace('\n', "\r\n"),
    );
    text.push_str(&event(chunk(json!({"tool_calls":[{"index":0,"id":"call-1","type":"function","function":{"name":"weather","arguments":"{ \"city\":"}}]}), Value::Null)));
    text.push_str(&event(chunk(
        json!({"tool_calls":[{"index":0,"function":{"arguments":"\"東京\" }"}}]}),
        Value::Null,
    )));
    text.push_str(&event(chunk(json!({}), json!("tool_calls"))));
    // A JSON event split across data fields is joined with a newline.
    text.push_str("data: {\"choices\": [],\r\ndata: \"usage\":{\"prompt_tokens\":9,\"completion_tokens\":4}}\r\n\r\n");
    text.push_str(": keepalive\n\ndata: [DONE]\r\n\r\n");
    for size in [1, 2, 7, 31, 4096] {
        let mock = Mock::sse(text.as_bytes().to_vec(), size).await;
        let events: Vec<_> = stream_results(&mock)
            .await
            .into_iter()
            .map(|r| r.unwrap())
            .collect();
        assert_eq!(events.len(), 6);
        assert!(
            matches!(&events[0], ChatEvent::Delta { text: Some(text), tool_calls } if text == "Hé世界" && tool_calls.is_empty())
        );
        let ChatEvent::Delta {
            text: None,
            tool_calls,
        } = &events[1]
        else {
            panic!("expected tool delta")
        };
        assert_eq!(tool_calls[0].index, 0);
        assert_eq!(tool_calls[0].id.as_deref(), Some("call-1"));
        assert_eq!(tool_calls[0].name.as_deref(), Some("weather"));
        assert_eq!(tool_calls[0].arguments.as_deref(), Some("{ \"city\":"));
        let ChatEvent::Delta { tool_calls, .. } = &events[2] else {
            panic!("expected tool delta")
        };
        assert_eq!(tool_calls[0].arguments.as_deref(), Some("\"東京\" }"));
        assert!(tool_calls[0].id.is_none() && tool_calls[0].name.is_none());
        assert!(matches!(
            events[3],
            ChatEvent::Finish(FinishReason::ToolCalls)
        ));
        assert!(matches!(
            events[4],
            ChatEvent::Usage(Usage {
                input_tokens: Some(9),
                output_tokens: Some(4),
                ..
            })
        ));
        assert!(matches!(events[5], ChatEvent::Done));
        let captured = mock.requests.lock().unwrap();
        assert_eq!(
            captured[0].body["stream_options"],
            json!({"include_usage":true})
        );
    }
}

#[tokio::test]
async fn malformed_truncated_and_out_of_order_streams_fail_closed() {
    let cases = vec![
        Vec::new(),
        b"data: {bad json}\n\n".to_vec(),
        b"data: \xff\n\n".to_vec(),
        b"data: [DONE]\n\n".to_vec(),
        finished().into_bytes(),
        format!("{}data: [DONE]", finished()).into_bytes(),
        format!("{}data: [DONE]\n", finished()).into_bytes(),
        format!("{}{}data: [DONE]\n\n", finished(), finished()).into_bytes(),
        format!(
            "{}{}",
            finished(),
            event(chunk(json!({"content":"late"}), Value::Null))
        )
        .into_bytes(),
        event(chunk(json!({"audio":{"data":"unsupported"}}), Value::Null)).into_bytes(),
        event(chunk(json!({"refusal":"refused"}), Value::Null)).into_bytes(),
        event(chunk(
            json!({"reasoning_content":"must not drop"}),
            Value::Null,
        ))
        .into_bytes(),
        event(chunk(json!({"role":"user"}), Value::Null)).into_bytes(),
        event(json!({"choices":[]})).into_bytes(),
        event(json!({"choices":[{"index":1,"delta":{},"finish_reason":"stop"}]})).into_bytes(),
        event(json!({"choices":[{"index":0,"delta":{}},{"index":1,"delta":{}}]})).into_bytes(),
        event(chunk(json!({"tool_calls":[{"index":-1}]}), Value::Null)).into_bytes(),
        event(chunk(
            json!({"tool_calls":[{"index":u32::MAX}]}),
            Value::Null,
        ))
        .into_bytes(),
        event(chunk(
            json!({"tool_calls":[{"index":0,"function":{"arguments":{}}}]}),
            Value::Null,
        ))
        .into_bytes(),
        event(chunk(json!({}), json!("future_reason"))).into_bytes(),
    ];
    // EOF before `[DONE]` (cases 0, 4, 5 and 6, including partial frames)
    // is a transport failure; complete malformed lines remain invalid.
    for (n, bytes) in cases.into_iter().enumerate() {
        let mock = Mock::sse(bytes, 7).await;
        let results = stream_results(&mock).await;
        let expected = if [0, 4, 5, 6].contains(&n) {
            InferenceError::UpstreamUnavailable
        } else {
            InferenceError::InvalidUpstream
        };
        assert!(
            matches!(results.last(), Some(Err(e)) if *e == expected),
            "case {n}"
        );
        assert!(!results.iter().any(|v| matches!(v, Ok(ChatEvent::Done))));
    }
}

#[tokio::test]
async fn nonstream_and_sse_bodies_are_bounded() {
    // Valid JSON padded with legal whitespace proves the cap, not a JSON error.
    let mut boundary = serde_json::to_vec(&complete()).unwrap();
    boundary.resize(BODY_LIMIT, b' ');
    let mock = Mock::serve(200, "application/json", vec![boundary.clone()], None).await;
    assert!(
        mock.adapter()
            .execute(&target(), request(false))
            .await
            .is_ok()
    );
    let mock = Mock::serve(200, "application/json", vec![boundary, vec![b' ']], None).await;
    assert_error(
        mock.adapter().execute(&target(), request(false)).await,
        InferenceError::InvalidUpstream,
    );
    for payload in [
        format!("data: {}", "x".repeat(SSE_LIMIT)).into_bytes(),
        format!(
            "{}\n{}data: [DONE]\n\n",
            ": many bounded comment lines\n".repeat(SSE_LIMIT / 20),
            finished()
        )
        .into_bytes(),
        format!("{}\n", "data: x\n".repeat(SSE_LIMIT / 7)).into_bytes(),
    ] {
        let mock = Mock::sse(payload, 8192).await;
        let results = stream_results(&mock).await;
        assert!(matches!(
            results.last(),
            Some(Err(InferenceError::InvalidUpstream))
        ));
    }
    // The limit is per-event, not a limit on the full lifetime of a stream.
    let text = format!(
        "{}{}data: [DONE]\n\n",
        ": comment\n\n".repeat(SSE_LIMIT / 10 + 1),
        finished()
    );
    let mock = Mock::sse(text.into_bytes(), 8192).await;
    let results = stream_results(&mock).await;
    assert_eq!(results.len(), 2);
    assert!(matches!(results.last(), Some(Ok(ChatEvent::Done))));
}

#[tokio::test]
async fn statuses_are_sanitized_and_never_retried() {
    for (status, expected) in [
        (400, InferenceError::UpstreamRejected),
        (401, InferenceError::Configuration),
        (403, InferenceError::Configuration),
        (404, InferenceError::UpstreamRejected),
        (408, InferenceError::Timeout),
        (422, InferenceError::UpstreamRejected),
        (429, InferenceError::Busy),
        (500, InferenceError::UpstreamUnavailable),
        (502, InferenceError::UpstreamUnavailable),
        (503, InferenceError::UpstreamUnavailable),
        (504, InferenceError::UpstreamUnavailable),
    ] {
        let mock = Mock::serve(
            status,
            "application/json",
            vec![b"private upstream body, key, prompt, URL".to_vec()],
            None,
        )
        .await;
        assert_error(
            mock.adapter().execute(&target(), request(false)).await,
            expected,
        );
        assert_eq!(mock.requests.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn redirects_are_not_followed_or_given_credentials() {
    let destination = Mock::json(complete()).await;
    for status in [301, 302, 303, 307, 308] {
        let mock = Mock::serve(
            status,
            "application/json",
            vec![],
            Some(format!("{}/chat/completions", destination.base)),
        )
        .await;
        assert_error(
            mock.adapter().execute(&target(), request(false)).await,
            InferenceError::Configuration,
        );
        assert_eq!(mock.requests.lock().unwrap().len(), 1);
        assert!(destination.requests.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn endpoint_and_region_rejected_before_credentials_or_network() {
    let resolver = Arc::new(Resolver::default());
    let adapter = OpenAiAdapter::new(resolver.clone()).unwrap();
    for endpoint in [
        "http://127.0.0.1:1/v1",
        "http://api.openai.com/v1",
        "https://api.openai.com/v1//",
        "https://api.openai.com/v1?x=1",
        "https://api.openai.com/v1#fragment",
        "https://api.openai.com.evil/v1",
        "https://api.openai.com/v1/other",
        "",
    ] {
        let mut target = target();
        target.endpoint = Some(endpoint.into());
        assert_error(
            adapter.execute(&target, request(false)).await,
            InferenceError::Configuration,
        );
    }
    for region in ["us-east-1", " "] {
        let mut target = target();
        target.region = Some(region.into());
        assert_error(
            adapter.execute(&target, request(false)).await,
            InferenceError::Configuration,
        );
    }
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
    let mock = Mock::json(complete()).await;
    for endpoint in [None, Some(BASE.into()), Some(format!("{BASE}/"))] {
        let mut target = target();
        target.endpoint = endpoint;
        target.region = Some(String::new());
        mock.adapter()
            .execute(&target, request(false))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn invalid_nonstream_json_and_stream_content_type_are_rejected() {
    for bytes in [b"not json".to_vec(), b"\xff".to_vec(), b"{}".to_vec()] {
        let mock = Mock::serve(200, "application/json", vec![bytes], None).await;
        assert_error(
            mock.adapter().execute(&target(), request(false)).await,
            InferenceError::InvalidUpstream,
        );
    }
    let mock = Mock::json(complete()).await;
    assert_error(
        mock.adapter().execute(&target(), request(true)).await,
        InferenceError::InvalidUpstream,
    );
}

#[tokio::test]
async fn dropping_stream_or_pending_completion_cancels_the_response_body() {
    struct DropNotice(Arc<tokio::sync::Notify>);
    impl Drop for DropNotice {
        fn drop(&mut self) {
            self.0.notify_one();
        }
    }

    for streaming in [true, false] {
        let dropped = Arc::new(tokio::sync::Notify::new());
        let started = Arc::new(tokio::sync::Notify::new());
        let notify_drop = dropped.clone();
        let notify_start = started.clone();
        let app = Router::new().fallback(move || {
            let guard = DropNotice(notify_drop.clone());
            let notify_start = notify_start.clone();
            async move {
                let stream = async_stream::stream! {
                    let _guard = guard;
                    notify_start.notify_one();
                    yield Ok::<Bytes, Infallible>(Bytes::from(event(chunk(json!({"content":"start"}), Value::Null))));
                    std::future::pending::<()>().await;
                };
                Response::builder().header(header::CONTENT_TYPE, "text/event-stream")
                    .body(Body::from_stream(stream)).unwrap()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/v1", listener.local_addr().unwrap());
        let server = Mock {
            base,
            requests: Arc::new(Mutex::new(Vec::new())),
            task: tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            }),
        };
        let adapter = server.adapter();
        let deployment = target();
        if streaming {
            let ProviderOutput::Stream(mut stream) =
                adapter.execute(&deployment, request(true)).await.unwrap()
            else {
                panic!("expected stream")
            };
            assert!(matches!(
                stream.next().await,
                Some(Ok(ChatEvent::Delta { .. }))
            ));
            drop(stream);
        } else {
            let mut future = Box::pin(adapter.execute(&deployment, request(false)));
            tokio::select! {
                _ = &mut future => panic!("body should remain pending"),
                _ = started.notified() => {},
                _ = tokio::time::sleep(Duration::from_secs(3)) => panic!("request did not start"),
            }
            drop(future);
        }
        tokio::time::timeout(Duration::from_secs(3), dropped.notified())
            .await
            .expect("dropping the consumer must release the upstream response");
    }
}

#[test]
fn sse_line_and_event_accumulation_fail_at_the_limit() {
    let mut decoder = SseDecoder::new();
    for _ in 0..SSE_LIMIT {
        assert!(decoder.push(b'x').unwrap().is_none());
    }
    assert_error(decoder.push(b'x'), InferenceError::InvalidUpstream);
    let mut decoder = SseDecoder::new();
    // Repeated short data lines must not evade the per-event limit.
    for byte in b"data: x\n".iter().cycle().take(SSE_LIMIT) {
        assert!(decoder.push(*byte).unwrap().is_none());
    }
    assert_error(decoder.push(b'x'), InferenceError::InvalidUpstream);
}

#[test]
fn supported_finish_reasons_and_sse_cr_framing() {
    for (wire, expected) in [
        ("stop", FinishReason::Stop),
        ("length", FinishReason::Length),
        ("tool_calls", FinishReason::ToolCalls),
        ("content_filter", FinishReason::ContentFilter),
    ] {
        let mut value = complete();
        value["choices"][0]["finish_reason"] = json!(wire);
        assert_eq!(decode_complete(&value).unwrap().finish_reason, expected);
    }
    let mut decoder = SseDecoder::new();
    let mut output = Vec::new();
    for &byte in b":comment\rid: 123\rdata: first\rdata:second\r\rdata\r\r" {
        if let Some(data) = decoder.push(byte).unwrap() {
            output.push(data);
        }
    }
    assert_eq!(output, vec![b"first\nsecond".to_vec(), vec![]]);
}

#[tokio::test]
async fn cloud_embeddings_native_path_auth_payload_and_numeric_usage() {
    let mock = Mock::json(json!({"object":"list","model":"private","data":[{"object":"embedding","index":0,"embedding":[0.1,0.2]}],"usage":{"prompt_tokens":4,"total_tokens":4}})).await;
    let adapter = mock.adapter();
    let request = EmbeddingRequest {
        model: "public".into(),
        input: vec!["hello".into()],
        dimensions: Some(2),
    };
    let response = adapter
        .execute_embeddings(&target(), request.clone())
        .await
        .unwrap();
    assert_eq!(response.embeddings[0].len(), 2);
    assert_eq!(response.usage.input_tokens, Some(4));
    assert_eq!(response.usage.output_tokens, Some(0));
    assert!(response.usage.billing.unwrap().is_complete());
    {
        let captured = mock.requests.lock().unwrap();
        assert_eq!(captured[0].uri.path(), "/v1/embeddings");
        assert_eq!(
            captured[0].headers["authorization"],
            "Bearer local-mock-key"
        );
        assert_eq!(captured[0].body["encoding_format"], "float");
        assert_eq!(captured[0].body["dimensions"], 2);
        assert_eq!(captured[0].body["model"], "private-upstream-model");
    }
    let mut target = target();
    target.credential_ref = "none".into();
    assert!(matches!(
        adapter.execute_embeddings(&target, request).await,
        Err(InferenceError::Configuration)
    ));
    assert_eq!(mock.requests.lock().unwrap().len(), 1);
}
#[tokio::test]
async fn invalid_chat_body_preserves_validated_usage_as_evidence() {
    use crate::inference::evidence::capture;
    let bad = serde_json::json!({"choices":[{"index":0,"message":{"role":"assistant","content":"hi","audio":{"id":"x"}},"finish_reason":"stop"}],
        "usage":{"prompt_tokens":9,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":0}}});
    let (result, observed) = capture(async { decode_complete(&bad) }).await;
    assert_eq!(result.err(), Some(InferenceError::InvalidUpstream));
    let observed = observed.unwrap();
    assert_eq!(
        (observed.input_tokens, observed.output_tokens),
        (Some(9), Some(5))
    );
    let (result, observed) = capture(async { decode_complete_profile(&bad, Some("vllm")) }).await;
    assert!(result.is_err());
    assert_eq!(observed.unwrap().input_tokens, Some(9));
}

#[tokio::test]
async fn error_tool_results_use_explicit_openai_marker() {
    let mock = Mock::json(complete()).await;
    for (request, error, text) in super::super::contract::error_tool_result_requests() {
        mock.adapter().execute(&target(), request).await.unwrap();
        let capture = mock.requests.lock().unwrap();
        super::super::contract::assert_error_tool_chat_wire(
            &capture.last().unwrap().body,
            error,
            &text,
        );
    }
}

#[cfg(feature = "integration-tests")]
#[dbtest::test]
async fn error_tool_sdk_openai(pool: sqlx::PgPool) {
    let mock = Mock::json(complete()).await;
    super::super::contract::assert_error_tool_sdk(pool, Arc::new(mock.adapter()), target()).await;
    let capture = mock.requests.lock().unwrap();
    assert_eq!(capture.len(), 6);
    for (captured, (_, error, text)) in capture
        .iter()
        .zip(super::super::contract::error_tool_result_requests())
    {
        super::super::contract::assert_error_tool_chat_wire(&captured.body, error, &text);
    }
}

/// Messages effort/format/strict reach OpenAI Chat's own controls. Thinking has
/// no Chat control (no budget or on/off switch), so it never reaches the wire.
#[tokio::test]
async fn messages_reasoning_and_structured_output_use_openai_chat_controls() {
    use super::super::contract::{messages_request, output_schema};
    let mock = Mock::json(complete()).await;
    let format = json!({"type":"json_schema","json_schema":{"name":"output","schema":output_schema(),"strict":true}});
    for (extra, effort, structured, strict) in [
        (
            json!({"thinking":{"type":"enabled","budget_tokens":2048},
                "output_config":{"effort":"max","format":{"type":"json_schema","schema":output_schema()}},
                "tools":[{"name":"lookup","input_schema":{"type":"object"},"strict":true}]}),
            Some("max"),
            true,
            Some(true),
        ),
        (
            json!({"tools":[{"name":"lookup","input_schema":{"type":"object"},"strict":false}]}),
            None,
            false,
            Some(false),
        ),
        (json!({"thinking":{"type":"adaptive"}}), None, false, None),
        (
            json!({"thinking":{"type":"disabled"},"output_config":{"effort":"low"}}),
            Some("low"),
            false,
            None,
        ),
        // `between_tools` is dropped as `disabled` is (#562).
        (
            json!({"thinking":{"type":"between_tools"},"output_config":{"effort":"low"}}),
            Some("low"),
            false,
            None,
        ),
        (
            json!({"output_config":{"effort":"xhigh"}}),
            Some("xhigh"),
            false,
            None,
        ),
    ] {
        let request = messages_request(extra.clone());
        mock.adapter().validate_chat_request(&request).unwrap();
        mock.adapter().execute(&target(), request).await.unwrap();
        let capture = mock.requests.lock().unwrap();
        let body = &capture.last().unwrap().body;
        assert_eq!(
            body.get("reasoning_effort"),
            effort.map(|e| json!(e)).as_ref(),
            "{extra}"
        );
        assert_eq!(
            body.get("response_format"),
            structured.then_some(&format),
            "{extra}"
        );
        assert_eq!(
            body["tools"][0]["function"].get("strict"),
            strict.map(|s| json!(s)).as_ref()
        );
        for absent in ["reasoning", "thinking", "output_config", "budget_tokens"] {
            assert!(body.get(absent).is_none(), "{absent}");
        }
    }
    // Chat Completions requests never carry these controls upstream.
    mock.adapter()
        .execute(&target(), request(false))
        .await
        .unwrap();
    let capture = mock.requests.lock().unwrap();
    let body = &capture.last().unwrap().body;
    assert!(body.get("reasoning_effort").is_none() && body.get("response_format").is_none());
}

fn structured_messages(stream: bool) -> ChatRequest {
    use super::super::contract::{messages_request, output_schema};
    let mut request = messages_request(
        json!({"output_config":{"format":{"type":"json_schema","schema":output_schema()}}}),
    );
    request.stream = stream;
    request
}
fn refusal_frames(pieces: &[Value]) -> Vec<u8> {
    let mut frames = vec![event(chunk(
        json!({"role":"assistant","content":null,"refusal":""}),
        Value::Null,
    ))];
    frames.extend(pieces.iter().map(|d| event(chunk(d.clone(), Value::Null))));
    frames.push(finished());
    frames.push(event(
        json!({"id":"private-id","model":"private-model","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2}}),
    ));
    frames.push("data: [DONE]\n\n".into());
    frames.concat().into_bytes()
}
async fn collect_events(mock: &Mock, request: ChatRequest) -> Vec<Result<ChatEvent>> {
    let ProviderOutput::Stream(stream) = mock.adapter().execute(&target(), request).await.unwrap()
    else {
        panic!("expected stream")
    };
    stream.collect().await
}

/// Strict structured output lets a model decline with `refusal` and no
/// content. A Messages client gets `stop_reason: "refusal"`; the refusal
/// text is never returned (it is not content) and usage settles as reported.
/// Chat Completions and Responses clients still refuse it as lossy.
#[tokio::test]
async fn messages_refusal_ends_the_reply_without_its_text() {
    let mut value = complete();
    value["choices"][0]["message"] =
        json!({"role":"assistant","content":null,"refusal":"I can't help with that."});
    value["usage"] = json!({"prompt_tokens":3,"completion_tokens":2});
    let mock = Mock::json(value).await;
    let ProviderOutput::Complete(response) = mock
        .adapter()
        .execute(&target(), structured_messages(false))
        .await
        .unwrap()
    else {
        panic!("expected complete")
    };
    assert_eq!(response.finish_reason, FinishReason::Refusal);
    assert!(response.content.is_none() && response.tool_calls.is_empty());
    assert!(response.reasoning.is_none());
    assert_eq!(
        (response.usage.input_tokens, response.usage.output_tokens),
        (Some(3), Some(2))
    );
    assert_error(
        mock.adapter().execute(&target(), request(false)).await,
        InferenceError::InvalidUpstream,
    );

    let mock = Mock::sse(
        refusal_frames(&[json!({"refusal":"I can't "}), json!({"refusal":"help."})]),
        7,
    )
    .await;
    let events = collect_events(&mock, structured_messages(true)).await;
    let (mut finish, mut usage, mut done) = (None, 0, false);
    for event in events {
        match event.unwrap() {
            ChatEvent::Delta { text, tool_calls } => {
                assert!(text.is_none_or(|t| t.is_empty()) && tool_calls.is_empty())
            }
            ChatEvent::Reasoning(_) => panic!("a refusal is never reasoning"),
            ChatEvent::Finish(reason) => finish = Some(reason),
            ChatEvent::Usage(_) => usage += 1,
            ChatEvent::Done => done = true,
            ChatEvent::MessagesBlock(_) => panic!("translated stream"),
        }
    }
    assert_eq!(
        (finish, usage, done),
        (Some(FinishReason::Refusal), 1, true)
    );
    let results = collect_events(&mock, request(true)).await;
    assert!(
        results
            .iter()
            .any(|e| matches!(e, Err(InferenceError::InvalidUpstream))),
        "Chat Completions streams still refuse a refusal"
    );
}

/// A refusal is the whole reply: with content or tool calls, or as anything
/// but a string, it is an invalid upstream response on every protocol.
#[tokio::test]
async fn messages_refusal_with_output_or_of_the_wrong_kind_is_invalid() {
    let call = json!([{"id":"c","type":"function","function":{"name":"f","arguments":"{}"}}]);
    for message in [
        json!({"role":"assistant","content":"partial","refusal":"no"}),
        json!({"role":"assistant","content":null,"refusal":"no","tool_calls":call}),
        json!({"role":"assistant","content":null,"refusal":7}),
        json!({"role":"assistant","content":null,"refusal":{"text":"no"}}),
    ] {
        let mut value = complete();
        value["choices"][0]["message"] = message.clone();
        let mock = Mock::json(value).await;
        assert_error(
            mock.adapter()
                .execute(&target(), structured_messages(false))
                .await,
            InferenceError::InvalidUpstream,
        );
    }
    for pieces in [
        vec![json!({"content":"partial"}), json!({"refusal":"no"})],
        vec![json!({"refusal":"no"}), json!({"content":"partial"})],
        vec![
            json!({"refusal":"no"}),
            json!({"tool_calls":[{"index":0,"id":"c","type":"function","function":{"name":"f","arguments":"{}"}}]}),
        ],
        vec![json!({"refusal":7})],
    ] {
        let mock = Mock::sse(refusal_frames(&pieces), 64).await;
        let events = collect_events(&mock, structured_messages(true)).await;
        assert!(
            events
                .iter()
                .any(|e| matches!(e, Err(InferenceError::InvalidUpstream))),
            "{pieces:?}"
        );
        assert!(!events.iter().any(|e| matches!(e, Ok(ChatEvent::Done))));
    }
}

/// Streamed refusal text is never emitted, so it is bounded where it is
/// received: at the Messages output limit, like returned output.
#[test]
fn streamed_refusal_text_is_bounded_by_the_messages_output_limit() {
    let frame = serde_json::to_vec(&chunk(json!({"refusal":"x"}), Value::Null)).unwrap();
    let mut state = StreamState::new(None, true);
    state.refusal_bytes = crate::protocols::messages::OUTPUT_LIMIT - 1;
    assert!(state.decode(&frame).is_ok());
    assert_eq!(
        state.decode(&frame).err(),
        Some(InferenceError::InvalidUpstream)
    );
}

/// A refusal decides the finish whatever reason the provider sent with it,
/// only on the cloud wire and only when the reply has no output at all;
/// an absent, null or empty `refusal` is an ordinary reply.
#[test]
fn a_refusal_overrides_the_finish_reason_and_is_not_read_from_local_servers() {
    let complete_with = |message: Value, reason: &str| {
        let mut value = complete();
        value["choices"][0]["message"] = message;
        value["choices"][0]["finish_reason"] = json!(reason);
        value
    };
    let refused = json!({"role":"assistant","content":null,"refusal":"no"});
    for reason in ["stop", "length", "content_filter", "tool_calls"] {
        let response =
            decode_complete_protocol(&complete_with(refused.clone(), reason), None, true).unwrap();
        assert_eq!(response.finish_reason, FinishReason::Refusal, "{reason}");
        assert!(response.content.is_none(), "{reason}");

        let mut state = StreamState::new(None, true);
        let piece = serde_json::to_vec(&chunk(json!({"refusal":"no"}), Value::Null)).unwrap();
        assert!(state.decode(&piece).unwrap().is_empty());
        let last = serde_json::to_vec(&chunk(json!({}), json!(reason))).unwrap();
        assert!(
            matches!(
                state.decode(&last).unwrap()[..],
                [ChatEvent::Finish(FinishReason::Refusal)]
            ),
            "{reason}"
        );
    }

    for profile in ["vllm", "ollama"] {
        assert_error(
            decode_complete_protocol(&complete_with(refused.clone(), "stop"), Some(profile), true),
            InferenceError::InvalidUpstream,
        );
        let mut state = StreamState::new(Some(profile), true);
        let piece = serde_json::to_vec(&chunk(json!({"refusal":"no"}), Value::Null)).unwrap();
        assert_eq!(
            state.decode(&piece).err(),
            Some(InferenceError::InvalidUpstream),
            "{profile}"
        );
    }

    let blank = json!({"role":"assistant","content":" ","refusal":"no"});
    assert_error(
        decode_complete_protocol(&complete_with(blank, "stop"), None, true),
        InferenceError::InvalidUpstream,
    );
    let mut state = StreamState::new(None, true);
    let blank = serde_json::to_vec(&chunk(json!({"content":" ","refusal":"no"}), Value::Null));
    assert_eq!(
        state.decode(&blank.unwrap()).err(),
        Some(InferenceError::InvalidUpstream)
    );

    for none in [json!(""), Value::Null] {
        let message = json!({"role":"assistant","content":"answer","refusal":none});
        let response = decode_complete_protocol(&complete_with(message, "length"), None, true);
        let response = response.unwrap();
        assert_eq!(response.finish_reason, FinishReason::Length);
        assert_eq!(response.content.as_deref(), Some("answer"));
    }
}

#[tokio::test]
async fn inline_images_reach_the_chat_wire_as_image_url_parts() {
    use super::super::contract::{IMAGE_URL, image_request};
    let mock = Mock::json(complete()).await;
    let adapter = mock.adapter();
    assert!(adapter.capabilities().image_input);
    assert!(adapter.supports_chat_request(&image_request(false)));
    adapter
        .execute(&target(), image_request(false))
        .await
        .unwrap();
    let captured = mock.requests.lock().unwrap();
    assert_eq!(
        captured[0].headers[header::CONTENT_TYPE],
        "application/json"
    );
    assert_eq!(
        captured[0].body["messages"][0]["content"],
        json!([
            {"type":"text","text":"what is"},
            {"type":"image_url","image_url":{"url":IMAGE_URL,"detail":"low"}},
            {"type":"text","text":"this?"}
        ])
    );
}
