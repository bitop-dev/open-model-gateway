use super::super::secrets::Secret;
use super::*;
use axum::{
    Router,
    body::{Body, Bytes},
    http::{HeaderMap, Response, Uri},
};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

const USER_ID: &str = "user_2xSecretAccountIdentifier";

#[derive(Default)]
struct Resolver {
    calls: AtomicUsize,
}
impl SecretResolver for Resolver {
    fn resolve(&self, reference: &str) -> Result<Secret> {
        assert_eq!(reference, "env:OPENROUTER_TEST_KEY");
        self.calls.fetch_add(1, Ordering::SeqCst);
        Secret::new("local-mock-openrouter-key".into())
    }
}

struct Captured {
    headers: HeaderMap,
    uri: Uri,
    body: Value,
}
type Reply = (u16, &'static str, Vec<Vec<u8>>, Option<String>);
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
    async fn reply(f: impl Fn(&Value) -> Reply + Clone + Send + Sync + 'static) -> Self {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let capture = requests.clone();
        let app = Router::new().fallback(move |headers: HeaderMap, uri: Uri, body: Bytes| {
            let capture = capture.clone();
            let f = f.clone();
            async move {
                let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
                let (status, content_type, chunks, location) = f(&body);
                capture
                    .lock()
                    .unwrap()
                    .push(Captured { headers, uri, body });
                let mut response = Response::builder()
                    .status(status)
                    .header(header::CONTENT_TYPE, content_type);
                if let Some(location) = location {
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
        let base = format!("http://{}/api/v1", listener.local_addr().unwrap());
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
        let bytes = serde_json::to_vec(&value).unwrap();
        Self::reply(move |_| (200, "application/json", vec![bytes.clone()], None)).await
    }
    async fn raw(status: u16, body: &'static str) -> Self {
        Self::reply(move |_| {
            (
                status,
                "application/json",
                vec![body.as_bytes().to_vec()],
                None,
            )
        })
        .await
    }
    async fn sse(text: String, chunk: usize) -> Self {
        let chunks: Vec<Vec<u8>> = text.as_bytes().chunks(chunk).map(Vec::from).collect();
        Self::reply(move |_| (200, "text/event-stream", chunks.clone(), None)).await
    }
    fn adapter(&self) -> OpenRouterAdapter {
        self.adapter_with(OpenRouterConfig::default())
    }
    fn adapter_with(&self, config: OpenRouterConfig) -> OpenRouterAdapter {
        OpenRouterAdapter::for_test(Arc::new(Resolver::default()), config, self.base.clone())
    }
    fn last(&self) -> (HeaderMap, String, Value) {
        let requests = self.requests.lock().unwrap();
        let c = requests.last().unwrap();
        (c.headers.clone(), c.uri.path().to_owned(), c.body.clone())
    }
    fn count(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

fn target(model: &str) -> Deployment {
    Deployment {
        image_input: false,
        document_input: false,
        id: uuid::Uuid::new_v4(),
        provider: "openrouter".into(),
        upstream_model: model.into(),
        credential_ref: "env:OPENROUTER_TEST_KEY".into(),
        endpoint: Some(BASE.into()),
        region: None,
        supported_protocols: vec![],
    }
}
fn chat(stream: bool) -> ChatRequest {
    ChatRequest {
        messages_options: None,
        model: "company/glm".into(),
        messages: vec![Message {
            role: Role::User,
            content: Some("Do not log this prompt".into()),
            tool_calls: vec![],
            tool_call_id: None,
            tool_result_is_error: false,
        }],
        tools: std::sync::Arc::new(vec![]),
        tool_choice: None,
        temperature: None,
        max_output_tokens: Some(16),
        stream,
    }
}
#[tokio::test]
async fn a_mid_conversation_system_message_keeps_its_place_on_openrouter() {
    let mock = Mock::json(glm_complete()).await;
    let request = super::super::contract::mid_system_cached_request();
    mock.adapter()
        .execute(&target("private"), request)
        .await
        .unwrap();
    super::super::contract::assert_mid_system_chat_wire(&mock.last().2);
}
#[tokio::test]
async fn messages_parallel_calls_and_results_preserve_openrouter_turns() {
    let mock = Mock::json(glm_complete()).await;
    let request = super::super::contract::parallel_messages_request();
    mock.adapter()
        .execute(&target("private"), request)
        .await
        .unwrap();
    super::super::contract::assert_parallel_chat_wire(&mock.last().2);
    assert_eq!(mock.count(), 1);
}

#[tokio::test]
async fn named_200_errors_have_one_class_for_every_client() {
    let value = json!({"error":{"code":"rate_limit_exceeded","message":"prompt is too long"}});
    for messages in [false, true] {
        let mock = Mock::json(value.clone()).await;
        let mut request = chat(false);
        if messages {
            request.messages_options = Some(std::sync::Arc::default());
        }
        // A named rate limit is `Busy` in a 200 body as in a stream (#665).
        let expected = InferenceError::Busy;
        assert!(
            matches!(mock.adapter().execute(&target("private"), request).await, Err(error) if error == expected)
        );
        let mock = Mock::sse(format!("data: {value}\n\n"), 1).await;
        let mut request = chat(true);
        if messages {
            request.messages_options = Some(std::sync::Arc::default());
        }
        let ProviderOutput::Stream(mut stream) = mock
            .adapter()
            .execute(&target("private"), request)
            .await
            .unwrap()
        else {
            panic!("stream expected");
        };
        assert!(matches!(stream.next().await, Some(Err(error)) if error == InferenceError::Busy));
    }
}

/// #614: a named (string) code is classified like its numeric status, for every
/// client protocol, in a stream frame: through this adapter's own
/// status table.
#[tokio::test]
async fn named_errors_are_classified_like_the_same_http_error() {
    // (error object, chat client, Messages client)
    let cases = [
        (
            json!({"code":"rate_limit_exceeded","message":"prompt is too long"}),
            InferenceError::Busy,
            InferenceError::Busy,
        ),
        (
            json!({"code":"server_error"}),
            InferenceError::UpstreamUnavailable,
            InferenceError::UpstreamUnavailable,
        ),
        (
            json!({"code":"invalid_prompt"}),
            InferenceError::UpstreamRejected,
            InferenceError::UpstreamRejected,
        ),
        (
            json!({"code":"context_length_exceeded"}),
            InferenceError::UpstreamRejected,
            InferenceError::ContextLength,
        ),
        (
            json!({"code":"invalid_api_key"}),
            InferenceError::Configuration,
            InferenceError::Configuration,
        ),
        // Numeric codes keep this provider's own meanings.
        (
            json!({"code":402}),
            InferenceError::Configuration,
            InferenceError::Configuration,
        ),
        (
            json!({"code":403}),
            InferenceError::UpstreamRejected,
            InferenceError::UpstreamRejected,
        ),
        (
            json!({"code":524}),
            InferenceError::Timeout,
            InferenceError::Timeout,
        ),
        // Unrecognised: an unavailable provider.
        (
            json!({"code":"brand_new"}),
            InferenceError::UpstreamUnavailable,
            InferenceError::UpstreamUnavailable,
        ),
    ];
    for (error, chat_class, messages_class) in cases {
        let value = json!({"error": error});
        for (messages, expected) in [(false, chat_class), (true, messages_class)] {
            let mock = Mock::sse(format!("data: {value}\n\n"), 1).await;
            let mut request = chat(true);
            if messages {
                request.messages_options = Some(std::sync::Arc::default());
            }
            let ProviderOutput::Stream(mut stream) = mock
                .adapter()
                .execute(&target("private"), request)
                .await
                .unwrap()
            else {
                panic!("stream expected");
            };
            assert!(
                matches!(stream.next().await, Some(Err(error)) if error == expected),
                "{value} messages={messages}"
            );
        }
    }
}

#[tokio::test]
async fn messages_openrouter_status_meanings_survive_body_classification() {
    for (status, expected) in [
        (402, InferenceError::Configuration),
        (403, InferenceError::UpstreamRejected),
        (524, InferenceError::Timeout),
    ] {
        let mock = Mock::raw(status, r#"{"error":{"code":"context_length_exceeded","message":"prompt is too long: SECRET"}}"#).await;
        let mut request = chat(false);
        request.messages_options = Some(std::sync::Arc::default());
        assert!(
            matches!(mock.adapter().execute(&target("private"), request).await, Err(error) if error == expected)
        );
        assert_eq!(mock.count(), 1);
    }
    for (code, expected) in [
        (json!(402), InferenceError::Configuration),
        (json!(403), InferenceError::UpstreamRejected),
        (json!(524), InferenceError::Timeout),
        (json!("rate_limit_exceeded"), InferenceError::Busy),
    ] {
        let mock = Mock::json(
            json!({"error":{"code":code,"message":"Client quoted: prompt is too long"}}),
        )
        .await;
        let mut request = chat(false);
        request.messages_options = Some(std::sync::Arc::default());
        assert!(
            matches!(mock.adapter().execute(&target("private"), request).await, Err(error) if error == expected)
        );
    }
}

#[tokio::test]
async fn no_argument_tool_defaults_preserve_openrouter_wire_and_explicit_strict() {
    let mock = Mock::json(glm_complete()).await;
    for request in super::super::contract::no_argument_tool_requests() {
        for strict in [None, Some(false), Some(true)] {
            let mut r = request.clone();
            std::sync::Arc::make_mut(&mut r.tools)[0].strict = strict;
            mock.adapter().execute(&target("private"), r).await.unwrap();
        }
    }
    let capture = mock.requests.lock().unwrap();
    assert_eq!(capture.len(), 9);
    for (i, captured) in capture.iter().enumerate() {
        assert_eq!(captured.uri.path(), "/api/v1/chat/completions");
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
        // A strict tool from any client protocol may only be routed to a
        // provider that honours `strict`; others would ignore it silently.
        let mut provider = json!({"data_collection":"deny"});
        if i % 3 == 2 {
            provider["require_parameters"] = json!(true);
        }
        assert_eq!(body["provider"], provider, "case {i}");
        assert_eq!(body["messages"][1]["tool_calls"][0]["id"], "ping-call");
        assert_eq!(body["messages"][2]["tool_call_id"], "ping-call");
        assert_eq!(body["messages"][2]["content"], "");
    }
}
fn glm_usage() -> Value {
    json!({"prompt_tokens":14,"completion_tokens":16,"total_tokens":30,"cost":1.01e-05,"is_byok":false,
        "prompt_tokens_details":{"cached_tokens":0,"cache_write_tokens":0,"audio_tokens":0,"video_tokens":0},
        "cost_details":{"upstream_inference_cost":1.01e-05,"upstream_inference_prompt_cost":2.1e-06,"upstream_inference_completions_cost":8e-06},
        "completion_tokens_details":{"reasoning_tokens":16,"image_tokens":0,"audio_tokens":0}})
}
fn glm_complete() -> Value {
    json!({"id":"gen-1-abc","object":"chat.completion","created":0,"model":"z-ai/glm-5.3-flash-20260301","provider":"Parasail",
        "system_fingerprint":null,"service_tier":null,
        "choices":[{"index":0,"logprobs":null,"finish_reason":"length","native_finish_reason":"length",
            "message":{"role":"assistant","content":null,"refusal":null,"reasoning":"thinking",
                "reasoning_details":[{"type":"reasoning.text","text":"thinking","format":"unknown","index":0}]}}],
        "usage": glm_usage()})
}
fn chunk(delta: Value, finish: Option<&str>, usage: Option<Value>) -> String {
    let mut v = json!({"id":"gen-1","object":"chat.completion.chunk","created":0,"model":"z-ai/glm-5.3-flash-20260301","provider":"Parasail",
        "choices":[{"index":0,"delta":delta,"finish_reason":finish,"native_finish_reason":finish}]});
    if let Some(u) = usage {
        v["usage"] = u;
    }
    format!("data: {v}\n\n")
}
fn glm_stream() -> String {
    [
        ": OPENROUTER PROCESSING\n\n".to_owned(),
        chunk(
            json!({"content":"","role":"assistant","reasoning":"plan","reasoning_details":[{"type":"reasoning.text","text":"plan","format":"unknown","index":0}]}),
            None,
            None,
        ),
        chunk(json!({"content":"Hé 世界","role":"assistant"}), None, None),
        chunk(
            json!({"content":"","role":"assistant","reasoning":null}),
            Some("length"),
            None,
        ),
        // OpenRouter's accounting frame repeats the finish choice.
        chunk(
            json!({"content":"","role":"assistant"}),
            Some("length"),
            Some(glm_usage()),
        ),
        "data: [DONE]\n\n".to_owned(),
    ]
    .concat()
}
async fn collect(adapter: &OpenRouterAdapter, request: ChatRequest) -> Vec<Result<ChatEvent>> {
    let ProviderOutput::Stream(mut stream) = adapter
        .execute(&target("z-ai/glm-5.3-flash"), request)
        .await
        .unwrap()
    else {
        panic!("expected stream")
    };
    let mut events = vec![];
    while let Some(e) = stream.next().await {
        let err = e.is_err();
        events.push(e);
        if err {
            break;
        }
    }
    events
}

#[tokio::test]
async fn chat_complete_normalizes_reasoning_usage_and_exact_cost() {
    let mock = Mock::json(glm_complete()).await;
    let config = OpenRouterConfig::new(
        Some("https://gateway.example.test"),
        Some("Open Model Gateway"),
        DataCollection::Deny,
    )
    .unwrap();
    let ProviderOutput::Complete(response) = mock
        .adapter_with(config)
        .execute(&target("z-ai/glm-5.3-flash"), chat(false))
        .await
        .unwrap()
    else {
        panic!("expected complete")
    };
    assert_eq!(response.content, None);
    assert_eq!(response.finish_reason, FinishReason::Length);
    let usage = response.usage;
    assert_eq!(
        (usage.input_tokens, usage.output_tokens),
        (Some(14), Some(16))
    );
    let billing = usage.billing.unwrap();
    assert_eq!(
        (
            billing.total_input_tokens,
            billing.uncached_input_tokens,
            billing.cache_read_input_tokens,
            billing.cache_write_default_input_tokens
        ),
        (Some(14), Some(14), Some(0), Some(0))
    );
    // 1.01e-05 USD = 10.1 µUSD, rounded up; evidence only.
    assert_eq!(usage.provider_cost_microusd, Some(11));
    let (headers, path, body) = mock.last();
    assert_eq!(path, "/api/v1/chat/completions");
    assert_eq!(headers["authorization"], "Bearer local-mock-openrouter-key");
    assert_eq!(headers["http-referer"], "https://gateway.example.test");
    assert_eq!(headers["x-title"], "Open Model Gateway");
    assert_eq!(body["model"], "z-ai/glm-5.3-flash");
    assert_eq!(body["provider"], json!({"data_collection":"deny"}));
    assert_eq!(body["usage"], json!({"include":true}));
    assert_eq!(body["max_completion_tokens"], 16);
    assert!(body.get("max_tokens").is_none());
}

#[tokio::test]
async fn chat_cached_tokens_and_cache_writes_follow_research_normalization() {
    let mut value = glm_complete();
    value["choices"][0]["message"]["content"] = json!("ok");
    value["choices"][0]["finish_reason"] = json!("stop");
    value["usage"] = json!({"prompt_tokens":13208,"completion_tokens":4,"total_tokens":13212,"cost":0.00013507,
        "prompt_tokens_details":{"cached_tokens":13000,"cache_write_tokens":197}});
    let mock = Mock::json(value).await;
    let ProviderOutput::Complete(r) = mock
        .adapter()
        .execute(&target("anthropic/claude-haiku-5.5"), chat(false))
        .await
        .unwrap()
    else {
        panic!()
    };
    let b = r.usage.billing.unwrap();
    assert_eq!(b.total_input_tokens, Some(13208));
    assert_eq!(b.cache_read_input_tokens, Some(13000));
    // OpenRouter reports no TTL split; writes are the default category.
    assert_eq!(b.cache_write_default_input_tokens, Some(197));
    assert_eq!(b.uncached_input_tokens, Some(11));
    assert_eq!(r.usage.provider_cost_microusd, Some(136));
}

#[tokio::test]
async fn shared_text_chat_contract_and_fragmented_stream() {
    let complete = serde_json::to_vec(&glm_complete()).unwrap();
    let stream = glm_stream().into_bytes();
    let mock = Mock::reply(move |body| {
        if body["stream"] == true {
            (
                200,
                "text/event-stream",
                stream.chunks(3).map(Vec::from).collect(),
                None,
            )
        } else {
            (200, "application/json", vec![complete.clone()], None)
        }
    })
    .await;
    // OpenRouter reports the served (versioned) slug, distinct from the
    // configured route id, and `completion_tokens_details.reasoning_tokens`.
    super::super::contract::assert_text_chat_contract(
        &mock.adapter(),
        &target("z-ai/glm-5.3-flash"),
        chat(false),
        super::super::contract::Telemetry {
            reported_model: Some("z-ai/glm-5.3-flash-20260301"),
            reasoning_tokens: Some(16),
        },
    )
    .await;
    assert_eq!(
        mock.last().2["stream_options"],
        json!({"include_usage":true})
    );
    for size in [1, 2, 7, 64] {
        let mock = Mock::sse(glm_stream(), size).await;
        let events = collect(&mock.adapter(), chat(true)).await;
        let text: String = events
            .iter()
            .filter_map(|e| match e {
                Ok(ChatEvent::Delta { text, .. }) => text.clone(),
                _ => None,
            })
            .collect();
        assert_eq!(text, "Hé 世界", "chunk {size}");
        let usage: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                Ok(ChatEvent::Usage(u)) => Some(**u),
                _ => None,
            })
            .collect();
        assert_eq!(usage.len(), 1);
        assert_eq!(usage[0].input_tokens, Some(14));
        assert_eq!(usage[0].provider_cost_microusd, Some(11));
        assert_eq!(
            events
                .iter()
                .filter(|e| matches!(e, Ok(ChatEvent::Finish(FinishReason::Length))))
                .count(),
            1
        );
        assert!(matches!(events.last(), Some(Ok(ChatEvent::Done))));
    }
}

#[tokio::test]
async fn stream_errors_eof_and_unknown_content_fail_without_success() {
    let error_frame = format!(
        "{}data: {}\n\n",
        chunk(json!({"content":"partial"}), None, None),
        json!({"id":"gen-1","error":{"code":502,"message":"provider died","metadata":{"error_type":"provider_unavailable"}},"user_id":USER_ID,
            "choices":[{"index":0,"delta":{"content":""},"finish_reason":"error"}]})
    );
    let truncated = chunk(json!({"content":"hi"}), Some("stop"), Some(glm_usage()));
    let images = chunk(
        json!({"content":"hi","images":[{"type":"image_url"}]}),
        None,
        None,
    );
    let finish_error = chunk(json!({"content":""}), Some("error"), None);
    for (body, expected) in [
        (error_frame, InferenceError::UpstreamUnavailable),
        (truncated, InferenceError::UpstreamUnavailable),
        (images, InferenceError::InvalidUpstream),
        (finish_error, InferenceError::InvalidUpstream),
    ] {
        let mock = Mock::sse(body, 5).await;
        let events = collect(&mock.adapter(), chat(true)).await;
        assert!(!events.iter().any(|e| matches!(e, Ok(ChatEvent::Done))));
        let error = events.last().unwrap().as_ref().err().copied().unwrap();
        assert_eq!(error, expected);
        assert!(!format!("{error} {}", error.code()).contains(USER_ID));
    }
}

#[tokio::test]
async fn error_statuses_are_sanitized_and_bodies_never_read() {
    let body = r#"{"error":{"message":"nope/not-a-model is not a valid model ID","code":400},"user_id":"user_2xSecretAccountIdentifier"}"#;
    for (status, expected) in [
        (400, InferenceError::UpstreamRejected),
        (401, InferenceError::Configuration),
        (402, InferenceError::Configuration),
        (403, InferenceError::UpstreamRejected),
        (404, InferenceError::UpstreamRejected),
        (408, InferenceError::Timeout),
        (413, InferenceError::UpstreamRejected),
        (429, InferenceError::Busy),
        (500, InferenceError::UpstreamUnavailable),
        (502, InferenceError::UpstreamUnavailable),
        (503, InferenceError::UpstreamUnavailable),
        (524, InferenceError::Timeout),
        (529, InferenceError::UpstreamUnavailable),
    ] {
        let mock = Mock::raw(status, body).await;
        let adapter = mock.adapter();
        let t = target("m");
        let results = [
            adapter.execute(&t, chat(false)).await.err(),
            adapter.execute_rerank(&t, rerank_request(None)).await.err(),
            adapter
                .execute_systemone(&t, systemone_request())
                .await
                .err(),
        ];
        for error in results {
            let error = error.unwrap();
            assert_eq!(error, expected, "{status}");
            let rendered = format!("{error:?} {error} {}", error.code());
            assert!(!rendered.contains(USER_ID) && !rendered.contains("valid model ID"));
        }
    }
    // A 200 carrying only an error object fails by its code, never passes it through.
    let mock = Mock::raw(
        200,
        r#"{"error":{"code":402,"message":"Insufficient credits","metadata":{"limit_source":"openrouter_credits"}},"user_id":"user_2xSecretAccountIdentifier"}"#,
    )
    .await;
    assert_eq!(
        mock.adapter()
            .execute(&target("m"), chat(false))
            .await
            .err(),
        Some(InferenceError::Configuration)
    );
    // Non-JSON 200 (e.g. HTML from a wrong path) is invalid, not success.
    let mock = Mock::reply(|_| {
        (
            200,
            "text/html",
            vec![b"<html>models</html>".to_vec()],
            None,
        )
    })
    .await;
    assert_eq!(
        mock.adapter()
            .execute(&target("m"), chat(false))
            .await
            .err(),
        Some(InferenceError::InvalidUpstream)
    );
}

#[tokio::test]
async fn redirects_are_refused_and_never_followed() {
    let landing = Mock::json(glm_complete()).await;
    let location = format!("{}/chat/completions", landing.base);
    for status in [301, 302, 307, 308] {
        let location = location.clone();
        let mock =
            Mock::reply(move |_| (status, "application/json", vec![], Some(location.clone())))
                .await;
        assert_eq!(
            mock.adapter()
                .execute(&target("m"), chat(false))
                .await
                .err(),
            Some(InferenceError::Configuration)
        );
    }
    assert_eq!(landing.count(), 0);
}

#[tokio::test]
async fn oversize_bodies_are_rejected() {
    let big = vec![b' '; BODY_LIMIT + 1];
    let mock = Mock::reply(move |_| (200, "application/json", vec![big.clone()], None)).await;
    assert_eq!(
        mock.adapter()
            .execute(&target("m"), chat(false))
            .await
            .err(),
        Some(InferenceError::InvalidUpstream)
    );
    let frame = format!("data: {}\n\n", "x".repeat(1024 * 1024 + 1));
    let mock = Mock::sse(frame, 65536).await;
    let events = collect(&mock.adapter(), chat(true)).await;
    assert_eq!(
        events.last().unwrap().as_ref().err(),
        Some(&InferenceError::InvalidUpstream)
    );
}

#[tokio::test]
async fn connection_is_validated_before_credentials() {
    let mock = Mock::json(glm_complete()).await;
    let resolver = Arc::new(Resolver::default());
    let adapter = OpenRouterAdapter::for_test(
        resolver.clone(),
        OpenRouterConfig::default(),
        mock.base.clone(),
    );
    for mutate in [
        (|t: &mut Deployment| t.provider = "openai".into()) as fn(&mut Deployment),
        |t| t.credential_ref = "none".into(),
        |t| t.credential_ref = "aws:default".into(),
        |t| t.endpoint = Some("https://evil.example/api/v1".into()),
        |t| t.endpoint = Some("http://openrouter.ai/api/v1".into()),
        |t| t.region = Some("us-east-1".into()),
    ] {
        let mut t = target("m");
        mutate(&mut t);
        assert_eq!(
            adapter.execute(&t, chat(false)).await.err(),
            Some(InferenceError::Configuration)
        );
    }
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
    assert_eq!(mock.count(), 0);
    let mut t = target("m");
    t.endpoint = None;
    assert!(adapter.execute(&t, chat(false)).await.is_ok());
}

#[test]
fn server_config_is_validated() {
    assert!(OpenRouterConfig::new(Some("ftp://x"), None, DataCollection::Deny).is_err());
    assert!(OpenRouterConfig::new(Some("https://a b"), None, DataCollection::Deny).is_err());
    assert!(OpenRouterConfig::new(None, Some(" padded"), DataCollection::Deny).is_err());
    assert!(OpenRouterConfig::new(None, Some("bad\nline"), DataCollection::Deny).is_err());
    assert!(OpenRouterConfig::new(None, Some(&"x".repeat(129)), DataCollection::Deny).is_err());
    assert!(
        OpenRouterConfig::new(
            Some("https://ok.test/app"),
            Some("OK"),
            DataCollection::Allow
        )
        .is_ok()
    );
}

#[tokio::test]
async fn data_collection_is_configurable_and_present_on_every_workload() {
    let mock = Mock::json(rerank_body()).await;
    let adapter =
        mock.adapter_with(OpenRouterConfig::new(None, None, DataCollection::Allow).unwrap());
    adapter
        .execute_rerank(
            &target("nvidia/llama-nemotron-rerank-vl-1b-v2:free"),
            rerank_request(Some(2)),
        )
        .await
        .unwrap();
    let (headers, _, body) = mock.last();
    assert_eq!(body["provider"], json!({"data_collection":"allow"}));
    assert!(headers.get("http-referer").is_none() && headers.get("x-title").is_none());
}

#[tokio::test]
async fn dropping_the_request_cancels_upstream() {
    use std::time::Duration;
    struct Guard(Arc<tokio::sync::Notify>);
    impl Drop for Guard {
        fn drop(&mut self) {
            self.0.notify_one();
        }
    }
    for streaming in [false, true] {
        let dropped = Arc::new(tokio::sync::Notify::new());
        let began = Arc::new(tokio::sync::Notify::new());
        let (d, b) = (dropped.clone(), began.clone());
        let app = Router::new().fallback(move || {
            let guard = Guard(d.clone());
            let began = b.clone();
            async move {
                let stream = async_stream::stream! {
                    let _guard = guard;
                    began.notify_one();
                    yield Ok::<_, Infallible>(Bytes::from_static(b": OPENROUTER PROCESSING\n\n"));
                    std::future::pending::<()>().await;
                };
                Response::builder()
                    .header(
                        "content-type",
                        if streaming {
                            "text/event-stream"
                        } else {
                            "application/json"
                        },
                    )
                    .body(Body::from_stream(stream))
                    .unwrap()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}/api/v1", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let adapter = OpenRouterAdapter::for_test(
            Arc::new(Resolver::default()),
            OpenRouterConfig::default(),
            base,
        );
        if streaming {
            let ProviderOutput::Stream(mut stream) =
                adapter.execute(&target("m"), chat(true)).await.unwrap()
            else {
                panic!()
            };
            tokio::select! {
                _ = stream.next() => panic!("stream unexpectedly yielded"),
                _ = began.notified() => {}
            }
            drop(stream);
        } else {
            let t = target("m");
            let mut future = Box::pin(adapter.execute_systemone(&t, systemone_request()));
            tokio::select! {
                _ = &mut future => panic!("request unexpectedly completed"),
                _ = began.notified() => {}
            }
            drop(future);
        }
        let cancelled = tokio::time::timeout(Duration::from_secs(3), dropped.notified()).await;
        task.abort();
        assert!(
            cancelled.is_ok(),
            "drop must cancel upstream (streaming={streaming})"
        );
    }
}

fn embed_request(dimensions: Option<u32>) -> EmbeddingRequest {
    EmbeddingRequest {
        model: "company/embed".into(),
        input: vec!["hello".into(), "world".into()],
        dimensions,
    }
}
fn embed_body(width: usize) -> Value {
    json!({"object":"list","data":[
            {"object":"embedding","embedding":vec![0.01; width],"index":0},
            {"object":"embedding","embedding":vec![0.02; width],"index":1}],
        "model":"private/openrouter/nvidia/nemotron-3-embed-1b",
        "usage":{"prompt_tokens":6,"total_tokens":6,"cost":0,"is_byok":false},
        "provider":"Nvidia","id":"gen-emb-1"})
}

#[tokio::test]
async fn nemotron_embeddings_have_fixed_2048_dimensions() {
    let mock = Mock::json(embed_body(2048)).await;
    let adapter = mock.adapter();
    let nemotron = target("nvidia/nemotron-3-embed-1b:free");
    assert!(adapter.supports_embedding_target(&nemotron, &embed_request(None)));
    assert!(adapter.supports_embedding_target(&nemotron, &embed_request(Some(2048))));
    assert!(!adapter.supports_embedding_target(&nemotron, &embed_request(Some(256))));
    assert!(!adapter.supports_embedding_target(
        &target("openai/text-embedding-3-small"),
        &embed_request(Some(256))
    ));
    assert_eq!(
        adapter
            .execute_embeddings(&nemotron, embed_request(Some(256)))
            .await
            .err(),
        Some(InferenceError::Unsupported)
    );
    assert_eq!(mock.count(), 0);
    let response = adapter
        .execute_embeddings(&nemotron, embed_request(None))
        .await
        .unwrap();
    // The reported `private/...` model differs from the slug; never compared.
    assert_eq!(response.embeddings.len(), 2);
    assert_eq!(response.embeddings[0].len(), 2048);
    assert_eq!(response.usage.input_tokens, Some(6));
    assert_eq!(response.usage.output_tokens, Some(0));
    assert_eq!(response.usage.provider_cost_microusd, Some(0));
    assert_eq!(response.usage.meters.unwrap().requests, Some(1));
    let (_, path, body) = mock.last();
    assert_eq!(path, "/api/v1/embeddings");
    assert_eq!(body["encoding_format"], "float");
    assert_eq!(body["provider"], json!({"data_collection":"deny"}));
    assert!(body.get("dimensions").is_none());
    let mock = Mock::json(embed_body(256)).await;
    assert_eq!(
        mock.adapter()
            .execute_embeddings(&nemotron, embed_request(None))
            .await
            .err(),
        Some(InferenceError::InvalidUpstream)
    );
}

fn rerank_request(top_n: Option<u32>) -> RerankRequest {
    RerankRequest {
        model: "company/rerank".into(),
        query: "cat".into(),
        documents: vec!["kitten".into(), "airplane".into(), "dog".into()],
        top_n,
    }
}
fn rerank_body() -> Value {
    json!({"model":"nvidia/llama-nemotron-rerank-vl-1b-v2",
        "results":[{"index":0,"relevance_score":0.038683497086407705,"document":{"text":"kitten"}},
                   {"index":2,"relevance_score":0.016785489890063697,"document":{"text":"dog"}}],
        "usage":{"total_tokens":25,"cost":0},"provider":"Nvidia","id":"gen-rerank-1"})
}

#[tokio::test]
async fn shared_rerank_and_systemone_contracts() {
    let mock = Mock::json(rerank_body()).await;
    crate::providers::contract::assert_rerank_contract(
        &mock.adapter(),
        &target("m"),
        rerank_request(Some(2)),
        Some(25),
        None,
    )
    .await;
    let mock = Mock::json(json!({"answers":{"is_q":{"type":"noul","noul":0.5}},
        "usage":{"input_tokens":145,"output_tokens":0}}))
    .await;
    crate::providers::contract::assert_systemone_contract(
        &mock.adapter(),
        &target("m"),
        systemone_request(),
        145,
        0,
    )
    .await;
}

#[tokio::test]
async fn rerank_wire_results_and_meters() {
    let mock = Mock::json(rerank_body()).await;
    let response = mock
        .adapter()
        .execute_rerank(
            &target("nvidia/llama-nemotron-rerank-vl-1b-v2:free"),
            rerank_request(Some(5)),
        )
        .await
        .unwrap();
    assert_eq!(
        response.results,
        vec![
            RerankResult {
                index: 0,
                relevance_score: 0.038683497086407705
            },
            RerankResult {
                index: 2,
                relevance_score: 0.016785489890063697
            }
        ]
    );
    let u = response.usage;
    assert_eq!((u.input_tokens, u.output_tokens), (Some(25), Some(0)));
    let m = u.meters.unwrap();
    // Search units are not reported by this provider: unknown, not zero.
    assert_eq!(
        (m.requests, m.search_units, m.output_images),
        (Some(1), None, Some(0))
    );
    assert_eq!(u.provider_cost_microusd, Some(0));
    let (_, path, body) = mock.last();
    assert_eq!(path, "/api/v1/rerank");
    assert_eq!(body["top_n"], 3, "top_n is clamped to the document count");
    assert_eq!(body["documents"], json!(["kitten", "airplane", "dog"]));
    // Cohere-style search units are observed when present.
    let mut cohere = rerank_body();
    cohere["usage"] = json!({"search_units":1,"cost":0.002});
    let mock = Mock::json(cohere).await;
    let u = mock
        .adapter()
        .execute_rerank(&target("cohere/rerank-4-fast"), rerank_request(None))
        .await
        .unwrap()
        .usage;
    assert_eq!(u.meters.unwrap().search_units, Some(1));
    assert_eq!(u.input_tokens, None);
    assert_eq!(u.provider_cost_microusd, Some(2000));
    // Invalid results fail but keep valid usage evidence.
    let mut bad = rerank_body();
    bad["results"][1]["index"] = json!(0);
    let mock = Mock::json(bad).await;
    let adapter = mock.adapter();
    let t = target("m");
    let (result, evidence) =
        crate::inference::evidence::capture(adapter.execute_rerank(&t, rerank_request(None))).await;
    assert_eq!(result.err(), Some(InferenceError::InvalidUpstream));
    assert_eq!(evidence.unwrap().input_tokens, Some(25));
    for mutate in [
        (|v: &mut Value| v["results"][0]["relevance_score"] = json!("high")) as fn(&mut Value),
        |v| v["results"][0]["index"] = json!(3),
        |v| v["results"][0]["extra"] = json!(1),
        |v| v["results"] = json!([]),
        |v| v["usage"]["total_tokens"] = json!(-1),
        |v| v["usage"]["cost"] = json!("0.1"),
    ] {
        let mut body = rerank_body();
        mutate(&mut body);
        let mock = Mock::json(body).await;
        assert_eq!(
            mock.adapter()
                .execute_rerank(&target("m"), rerank_request(None))
                .await
                .err(),
            Some(InferenceError::InvalidUpstream)
        );
    }
}

fn systemone_request() -> SystemoneRequest {
    SystemoneRequest {
        model: "company/clef".into(),
        state: json!("hello there"),
        questions: BTreeMap::from([(
            "is_q".to_owned(),
            Question {
                kind: QuestionKind::Noul,
                instructions: json!("Is the text a greeting?"),
                criteria: None,
            },
        )]),
    }
}

#[tokio::test]
async fn systemone_wire_answers_usage_and_cost() {
    let mock = Mock::json(json!({"model":"cloudflare/clef-flash","answers":{"is_q":{"type":"noul","noul":0.9566}},
        "usage":{"input_tokens":145,"output_tokens":0,"cost":3.045e-06},"id":"gen-dec-1","provider":"PrimeIntellect"}))
    .await;
    let response = mock
        .adapter()
        .execute_systemone(&target("cloudflare/clef-flash"), systemone_request())
        .await
        .unwrap();
    assert!(response.answers["is_q"] == Answer::Noul { noul: 0.9566 });
    let u = response.usage;
    assert_eq!((u.input_tokens, u.output_tokens), (Some(145), Some(0)));
    assert_eq!(u.billing.unwrap().uncached_input_tokens, Some(145));
    assert_eq!(u.meters.unwrap().requests, Some(1));
    assert_eq!(u.provider_cost_microusd, Some(4));
    let (_, path, body) = mock.last();
    assert_eq!(path, "/api/v1/systemone");
    assert_eq!(
        body,
        json!({"model":"cloudflare/clef-flash","state":"hello there",
            "questions":{"is_q":{"type":"noul","instructions":"Is the text a greeting?"}},
            "provider":{"data_collection":"deny"}})
    );
    // Jev reports free output tokens; they are observed, not dropped.
    let mock = Mock::json(
        json!({"model":"typesafe/jev-1.13-20260917","answers":{"is_q":{"type":"noul","noul":0.99}},
        "usage":{"input_tokens":274,"output_tokens":21,"cost":1.1508e-05}}),
    )
    .await;
    let u = mock
        .adapter()
        .execute_systemone(&target("jev-latest"), systemone_request())
        .await
        .unwrap()
        .usage;
    assert_eq!(
        (u.output_tokens, u.provider_cost_microusd),
        (Some(21), Some(12))
    );
    // Missing usage counters or invalid answers fail.
    for body in [
        json!({"answers":{"is_q":{"type":"noul","noul":0.5}},"usage":{"input_tokens":1}}),
        json!({"answers":{"is_q":{"type":"noul","noul":0.5}}}),
        json!({"answers":{"is_q":{"type":"choice","choice":"a"}},"usage":{"input_tokens":1,"output_tokens":0}}),
        json!({"answers":{},"usage":{"input_tokens":1,"output_tokens":0}}),
    ] {
        let mock = Mock::json(body).await;
        assert_eq!(
            mock.adapter()
                .execute_systemone(&target("m"), systemone_request())
                .await
                .err(),
            Some(InferenceError::InvalidUpstream)
        );
    }
}

#[tokio::test]
async fn provider_cost_is_parsed_from_source_text_not_f64() {
    // f64 would round 1.0000000000000001e-6 USD down to exactly 1 µUSD.
    let body = r#"{"model":"m","answers":{"is_q":{"type":"noul","noul":0.5}},"usage":{"input_tokens":1,"output_tokens":0,"cost":0.0000010000000000000001}}"#;
    let mock = Mock::raw(200, body).await;
    let u = mock
        .adapter()
        .execute_systemone(&target("m"), systemone_request())
        .await
        .unwrap()
        .usage;
    assert_eq!(u.provider_cost_microusd, Some(2));
    let body = r#"{"model":"m","answers":{"is_q":{"type":"noul","noul":0.5}},"usage":{"input_tokens":1,"output_tokens":0,"cost":null}}"#;
    let mock = Mock::raw(200, body).await;
    let u = mock
        .adapter()
        .execute_systemone(&target("m"), systemone_request())
        .await
        .unwrap()
        .usage;
    assert_eq!(u.provider_cost_microusd, None);
    let body = r#"{"model":"m","answers":{"is_q":{"type":"noul","noul":0.5}},"usage":{"input_tokens":1,"output_tokens":0,"cost":-0.5}}"#;
    let mock = Mock::raw(200, body).await;
    assert_eq!(
        mock.adapter()
            .execute_systemone(&target("m"), systemone_request())
            .await
            .err(),
        Some(InferenceError::InvalidUpstream)
    );
}

#[test]
fn registry_protocols() {
    let adapter =
        OpenRouterAdapter::new(Arc::new(Resolver::default()), OpenRouterConfig::default()).unwrap();
    assert_eq!(adapter.id(), "openrouter");
    for p in [
        ApiProtocol::ChatCompletions,
        ApiProtocol::Messages,
        ApiProtocol::Embeddings,
        ApiProtocol::Rerank,
        ApiProtocol::Systemone,
        ApiProtocol::Images,
        ApiProtocol::AudioSpeech,
        ApiProtocol::AudioTranscriptions,
    ] {
        assert!(adapter.supports_protocol(p));
    }
    assert!(!adapter.supports_protocol(ApiProtocol::Responses));
    let mut registry = crate::providers::ProviderRegistry::default();
    registry.register(Arc::new(adapter)).unwrap();
    assert!(registry.get("openrouter").is_some());
}

#[test]
fn management_profile_and_adapter_share_the_fixed_origin() {
    assert_eq!(crate::management::resources::OPENROUTER_BASE, BASE);
}

#[tokio::test]
async fn error_tool_results_use_explicit_openrouter_marker() {
    let mock = Mock::json(glm_complete()).await;
    for (request, error, text) in super::super::contract::error_tool_result_requests() {
        mock.adapter()
            .execute(&target("private"), request)
            .await
            .unwrap();
        super::super::contract::assert_error_tool_chat_wire(&mock.last().2, error, &text);
    }
}

#[cfg(feature = "integration-tests")]
#[dbtest::test]
async fn error_tool_sdk_openrouter(pool: sqlx::PgPool) {
    let mut reply = glm_complete();
    reply["choices"][0]["finish_reason"] = json!("stop");
    reply["choices"][0]["native_finish_reason"] = json!("stop");
    let mock = Mock::json(reply).await;
    super::super::contract::assert_error_tool_sdk(
        pool,
        Arc::new(mock.adapter()),
        target("private"),
    )
    .await;
    let capture = mock.requests.lock().unwrap();
    assert_eq!(capture.len(), 6);
    for (captured, (_, error, text)) in capture
        .iter()
        .zip(super::super::contract::error_tool_result_requests())
    {
        super::super::contract::assert_error_tool_chat_wire(&captured.body, error, &text);
    }
}

/// Messages thinking/effort map to OpenRouter's unified `reasoning` object.
/// It takes an effort or a token budget, never both, so an explicit effort
/// wins over a thinking budget. Structured output and strict tools require
/// every routed provider to support the sent parameters.
#[tokio::test]
async fn messages_reasoning_and_structured_output_use_openrouter_controls() {
    use super::super::contract::{messages_request, output_schema};
    let mock = Mock::json(glm_complete()).await;
    let budget = json!({"type":"enabled","budget_tokens":2048});
    let format = json!({"type":"json_schema","schema":output_schema()});
    let strict_tool =
        |strict: bool| json!([{"name":"lookup","input_schema":{"type":"object"},"strict":strict}]);
    for (extra, reasoning, required) in [
        (
            json!({"thinking":budget}),
            Some(json!({"max_tokens":2048})),
            false,
        ),
        (
            json!({"thinking":{"type":"adaptive"}}),
            Some(json!({"enabled":true})),
            false,
        ),
        (
            json!({"thinking":{"type":"adaptive","display":"omitted"}}),
            Some(json!({"enabled":true,"exclude":true})),
            false,
        ),
        (
            json!({"thinking":{"type":"enabled","budget_tokens":2048,"display":"summarized"}}),
            Some(json!({"max_tokens":2048})),
            false,
        ),
        (
            json!({"thinking":{"type":"adaptive"},"output_config":{"effort":"high"}}),
            Some(json!({"effort":"high"})),
            false,
        ),
        (
            json!({"thinking":budget,"output_config":{"effort":"max"}}),
            Some(json!({"effort":"max"})),
            false,
        ),
        (
            json!({"output_config":{"effort":"xhigh"}}),
            Some(json!({"effort":"xhigh"})),
            false,
        ),
        (
            json!({"thinking":{"type":"disabled"}}),
            Some(json!({"enabled":false})),
            false,
        ),
        (
            json!({"thinking":{"type":"disabled"},"output_config":{"effort":"low"}}),
            Some(json!({"enabled":false})),
            false,
        ),
        // `between_tools` turns thinking off as `disabled` does (#562).
        (
            json!({"thinking":{"type":"between_tools"},"output_config":{"effort":"low"}}),
            Some(json!({"enabled":false})),
            false,
        ),
        (json!({}), None, false),
        (json!({"output_config":{"format":format}}), None, true),
        (json!({"tools":strict_tool(true)}), None, true),
        (json!({"tools":strict_tool(false)}), None, false),
    ] {
        let request = messages_request(extra.clone());
        mock.adapter().validate_chat_request(&request).unwrap();
        mock.adapter()
            .execute(&target("private"), request)
            .await
            .unwrap();
        let (_, _, body) = mock.last();
        assert_eq!(body.get("reasoning"), reasoning.as_ref(), "{extra}");
        let mut provider = json!({"data_collection":"deny"});
        if required {
            provider["require_parameters"] = json!(true);
        }
        assert_eq!(body["provider"], provider, "{extra}");
        let structured = extra["output_config"].get("format").is_some();
        assert_eq!(
            body.get("response_format"),
            structured
                .then(|| json!({"type":"json_schema","json_schema":{"name":"output","schema":output_schema(),"strict":true}}))
                .as_ref(),
            "{extra}"
        );
        assert_eq!(
            body["tools"][0]["function"].get("strict"),
            extra["tools"][0].get("strict")
        );
        for absent in ["reasoning_effort", "thinking", "output_config"] {
            assert!(body.get(absent).is_none(), "{absent}");
        }
    }
    // Chat Completions requests are unchanged.
    mock.adapter()
        .execute(&target("private"), chat(false))
        .await
        .unwrap();
    let (_, _, body) = mock.last();
    assert!(body.get("reasoning").is_none() && body.get("response_format").is_none());
    assert_eq!(body["provider"], json!({"data_collection":"deny"}));
}

/// OpenRouter's `reasoning` text reaches Messages clients as reasoning (the
/// codec renders it as unsigned `thinking`), complete and streamed, before
/// the answer. Other clients still never receive it. `reasoning_details`
/// duplicates the text with provider-specific envelopes and is not returned.
#[tokio::test]
async fn messages_receive_openrouter_reasoning_text() {
    use super::super::contract::{messages_request, reasoning_and_text};
    let mut complete = glm_complete();
    complete["choices"][0]["message"]["content"] = json!("answer");
    complete["choices"][0]["finish_reason"] = json!("stop");
    for messages in [true, false] {
        let mock = Mock::json(complete.clone()).await;
        let mut request = messages_request(json!({"thinking":{"type":"adaptive"}}));
        if !messages {
            request = chat(false);
        }
        let output = mock
            .adapter()
            .execute(&target("private"), request)
            .await
            .unwrap();
        let expected = messages.then(|| "thinking".to_owned());
        assert_eq!(
            reasoning_and_text(output).await,
            (expected, Some("answer".into()))
        );
        let mock = Mock::sse(glm_stream(), 7).await;
        let mut request = messages_request(json!({"stream":true,"thinking":{"type":"adaptive"}}));
        if !messages {
            request = chat(true);
        }
        let output = mock
            .adapter()
            .execute(&target("private"), request)
            .await
            .unwrap();
        let expected = messages.then(|| "plan".to_owned());
        assert_eq!(
            reasoning_and_text(output).await,
            (expected, Some("Hé 世界".into()))
        );
    }
    // Without a thinking request (or with it disabled or its display
    // omitted) the text is withheld, as a native route would never return it.
    for thinking in [
        None,
        Some(json!({"type":"disabled"})),
        Some(json!({"type":"between_tools"})),
        Some(json!({"type":"adaptive","display":"omitted"})),
    ] {
        for stream in [false, true] {
            let mock = if stream {
                Mock::sse(glm_stream(), 7).await
            } else {
                Mock::json(complete.clone()).await
            };
            let mut extra = json!({"stream":stream});
            if let Some(thinking) = &thinking {
                extra["thinking"] = thinking.clone();
            }
            let output = mock
                .adapter()
                .execute(&target("private"), messages_request(extra))
                .await
                .unwrap();
            // A complete reply drops it here; a stream keeps its events for
            // the attempt and bound checks, and the Messages codec withholds them.
            let expected = stream.then(|| "plan".to_owned());
            assert_eq!(reasoning_and_text(output).await.0, expected, "{thinking:?}");
        }
    }
    // Reasoning still has to be a string or null.
    complete["choices"][0]["message"]["reasoning"] = json!(["not", "text"]);
    let mock = Mock::json(complete).await;
    let request = messages_request(json!({}));
    assert!(matches!(
        mock.adapter().execute(&target("private"), request).await,
        Err(InferenceError::InvalidUpstream)
    ));
}

/// Official Anthropic SDK -> listening gateway -> OpenRouter adapter -> mock.
#[cfg(feature = "integration-tests")]
#[dbtest::test]
async fn translated_reasoning_sdk_openrouter(pool: sqlx::PgPool) {
    let mut complete = glm_complete();
    complete["choices"][0]["message"]["content"] = json!("answer");
    complete["choices"][0]["message"]["reasoning"] = json!("plan");
    complete["choices"][0]["finish_reason"] = json!("stop");
    complete["choices"][0]["native_finish_reason"] = json!("stop");
    let complete = serde_json::to_vec(&complete).unwrap();
    let stream = [
        chunk(
            json!({"role":"assistant","content":"","reasoning":"plan"}),
            None,
            None,
        ),
        chunk(json!({"content":"answer"}), None, None),
        chunk(json!({"content":""}), Some("stop"), None),
        chunk(json!({"content":""}), Some("stop"), Some(glm_usage())),
        "data: [DONE]\n\n".to_owned(),
    ]
    .concat()
    .into_bytes();
    let mock = Mock::reply(move |body| {
        if body["stream"] == true {
            (200, "text/event-stream", vec![stream.clone()], None)
        } else {
            (200, "application/json", vec![complete.clone()], None)
        }
    })
    .await;
    let attempts = super::super::contract::run_messages_sdk(
        pool,
        Arc::new(mock.adapter()),
        target("private"),
        "translated-reasoning.mjs",
        &[],
        false,
    )
    .await;
    assert_eq!(attempts, 4, "one attempt per SDK request");
    let capture = mock.requests.lock().unwrap();
    assert_eq!(capture.len(), 4);
    for asked in &capture[..3] {
        assert_eq!(asked.body["reasoning"], json!({"effort":"high"}));
        assert_eq!(asked.body["provider"], json!({"data_collection":"deny"}));
    }
    // The replayed unsigned thinking block never reaches the upstream.
    assert_eq!(
        capture[2].body["messages"],
        json!([{"role":"user","content":"hello"},{"role":"assistant","content":"answer"},{"role":"user","content":"continue"}])
    );
    let structured = &capture[3].body;
    assert_eq!(
        structured["response_format"]["json_schema"]["schema"],
        super::super::contract::output_schema()
    );
    assert_eq!(structured["tools"][0]["function"]["strict"], true);
    assert_eq!(structured["provider"]["require_parameters"], true);
}

fn structured_messages(stream: bool) -> ChatRequest {
    let mut request = super::super::contract::messages_request(
        json!({"output_config":{"format":{"type":"json_schema","schema":super::super::contract::output_schema()}}}),
    );
    request.stream = stream;
    request
}
fn refusal_complete() -> Value {
    let mut value = glm_complete();
    value["choices"][0]["finish_reason"] = json!("stop");
    value["choices"][0]["native_finish_reason"] = json!("stop");
    value["choices"][0]["message"] = json!({"role":"assistant","content":null,"refusal":"I can't help with that.","reasoning":null});
    value
}
fn refusal_stream() -> String {
    [
        chunk(
            json!({"role":"assistant","content":"","refusal":"I can't "}),
            None,
            None,
        ),
        chunk(json!({"refusal":"help."}), None, None),
        chunk(json!({"content":""}), Some("stop"), None),
        chunk(
            json!({"content":"","role":"assistant"}),
            Some("stop"),
            Some(glm_usage()),
        ),
        "data: [DONE]\n\n".to_owned(),
    ]
    .concat()
}

/// OpenRouter uses the OpenAI Chat wire: a Messages request under strict
/// structured output may be declined with `refusal`. It ends the reply with
/// `stop_reason: "refusal"`, the text is never returned, and the accounting
/// repeat settles once. Chat Completions clients still refuse it as lossy.
#[tokio::test]
async fn messages_refusal_on_openrouter_ends_the_reply_without_its_text() {
    let mock = Mock::json(refusal_complete()).await;
    let ProviderOutput::Complete(response) = mock
        .adapter()
        .execute(&target("private"), structured_messages(false))
        .await
        .unwrap()
    else {
        panic!("expected complete")
    };
    assert_eq!(response.finish_reason, FinishReason::Refusal);
    assert!(response.content.is_none() && response.tool_calls.is_empty());
    assert_eq!(response.usage.output_tokens, Some(16));
    assert!(matches!(
        mock.adapter()
            .execute(&target("private"), chat(false))
            .await,
        Err(InferenceError::InvalidUpstream)
    ));

    let mock = Mock::sse(refusal_stream(), 9).await;
    let events = collect(&mock.adapter(), structured_messages(true)).await;
    let (mut finish, mut usage, mut done) = (vec![], 0, false);
    for event in events {
        match event.unwrap() {
            ChatEvent::Delta { text, tool_calls } => {
                assert!(text.is_none_or(|t| t.is_empty()) && tool_calls.is_empty())
            }
            ChatEvent::Finish(reason) => finish.push(reason),
            ChatEvent::Usage(_) => usage += 1,
            ChatEvent::Done => done = true,
            _ => panic!("no reasoning or native block in a refusal"),
        }
    }
    assert_eq!(
        (finish, usage, done),
        (vec![FinishReason::Refusal], 1, true)
    );
    let events = collect(&mock.adapter(), chat(true)).await;
    assert!(matches!(
        events.last(),
        Some(Err(InferenceError::InvalidUpstream))
    ));
}

/// A Chat Completions request with a strict tool is sent as the shared
/// OpenAI encoding plus OpenRouter's fixed provider preferences, usage
/// accounting and `require_parameters` (a provider without strict support
/// would ignore `strict`); there is no `reasoning`.
#[tokio::test]
async fn chat_strict_tools_require_parameter_support() {
    let mock = Mock::json(glm_complete()).await;
    let mut request = chat(false);
    request.tools = std::sync::Arc::new(vec![FunctionTool {
        name: "lookup".into(),
        description: Some("Look it up".into()),
        parameters: json!({"type":"object","properties":{"q":{"type":"string"}},"required":["q"],"additionalProperties":false}),
        strict: Some(true),
    }]);
    mock.adapter()
        .execute(&target("private"), request.clone())
        .await
        .unwrap();
    let (_, _, body) = mock.last();
    let mut expected = super::super::openai::encode("private", &request);
    expected["provider"] = json!({"data_collection":"deny","require_parameters":true});
    expected["usage"] = json!({"include":true});
    assert_eq!(body, expected);
    assert_eq!(body["tools"][0]["function"]["strict"], true);
    assert!(body.get("reasoning").is_none());
}

/// For Messages, a frame that carries reasoning is content, never the
/// accounting repeat, so reasoning after the finish frame is refused.
/// Reasoning before the finish and a plain accounting repeat settle once.
#[tokio::test]
async fn messages_reasoning_frames_and_the_accounting_repeat() {
    let thinking = || {
        let mut r = super::super::contract::messages_request(
            json!({"thinking":{"type":"enabled","budget_tokens":1024}}),
        );
        r.stream = true;
        r
    };
    let late = [
        chunk(json!({"role":"assistant","content":"answer"}), None, None),
        chunk(json!({"content":""}), Some("stop"), None),
        chunk(
            json!({"content":"","reasoning":"late"}),
            Some("stop"),
            Some(glm_usage()),
        ),
        "data: [DONE]\n\n".to_owned(),
    ]
    .concat();
    let mock = Mock::sse(late, 11).await;
    let events = collect(&mock.adapter(), thinking()).await;
    assert!(matches!(
        events.last(),
        Some(Err(InferenceError::InvalidUpstream))
    ));
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, Ok(ChatEvent::Reasoning(_))))
    );

    let mock = Mock::sse(glm_stream(), 11).await;
    let events = collect(&mock.adapter(), thinking()).await;
    let count =
        |f: fn(&ChatEvent) -> bool| events.iter().filter(|e| e.as_ref().is_ok_and(f)).count();
    assert_eq!(count(|e| matches!(e, ChatEvent::Reasoning(_))), 1);
    assert_eq!(count(|e| matches!(e, ChatEvent::Finish(_))), 1);
    assert_eq!(count(|e| matches!(e, ChatEvent::Usage(_))), 1);
    assert_eq!(count(|e| matches!(e, ChatEvent::Done)), 1);
}

/// Official Anthropic SDK -> listening gateway (PostgreSQL admission and
/// settlement) -> OpenRouter adapter -> mock that declines structured output.
#[cfg(feature = "integration-tests")]
#[dbtest::test]
async fn refusal_sdk_openrouter(pool: sqlx::PgPool) {
    let mut complete = refusal_complete();
    complete["choices"][0]["message"]["refusal"] = json!("SECRET-REFUSAL");
    let complete = serde_json::to_vec(&complete).unwrap();
    let stream = refusal_stream()
        .replace("help.", "SECRET-REFUSAL")
        .into_bytes();
    let mock = Mock::reply(move |body| {
        if body["stream"] == true {
            (200, "text/event-stream", vec![stream.clone()], None)
        } else {
            (200, "application/json", vec![complete.clone()], None)
        }
    })
    .await;
    let attempts = super::super::contract::run_messages_sdk(
        pool,
        Arc::new(mock.adapter()),
        target("private"),
        "thinking-refusal.mjs",
        &["refusal"],
        false,
    )
    .await;
    assert_eq!(attempts, 2, "one attempt per SDK request");
    let capture = mock.requests.lock().unwrap();
    assert_eq!(capture.len(), 2);
    for request in capture.iter() {
        assert_eq!(
            request.body["response_format"]["json_schema"]["strict"],
            true
        );
    }
}

#[tokio::test]
async fn inline_images_reach_the_openrouter_wire_as_image_url_parts() {
    use super::super::contract::{IMAGE_URL, image_request};
    let mock = Mock::json(glm_complete()).await;
    let adapter = mock.adapter();
    assert!(adapter.capabilities().image_input);
    adapter
        .execute(&target("vendor/vision"), image_request(false))
        .await
        .unwrap();
    let (headers, path, body) = mock.last();
    assert_eq!(path, "/api/v1/chat/completions");
    assert_eq!(headers["content-type"], "application/json");
    assert_eq!(
        body["messages"][0]["content"],
        json!([
            {"type":"text","text":"what is"},
            {"type":"image_url","image_url":{"url":IMAGE_URL,"detail":"low"}},
            {"type":"text","text":"this?"}
        ])
    );
}
