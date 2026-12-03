//! Shared adapter test contract. New adapters run this against their local mock upstream.
use super::ProviderAdapter;
use crate::inference::types::*;
use futures_util::StreamExt;

/// Logs telemetry the mock upstream reports identically for its complete and
/// streamed replies. `None` means the mock reports nothing, so the adapter
/// must leave it unknown (never a fabricated zero or the configured model).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Telemetry<'a> {
    pub reported_model: Option<&'a str>,
    pub reasoning_tokens: Option<u64>,
}
impl Telemetry<'_> {
    pub const UNKNOWN: Telemetry<'static> = Telemetry {
        reported_model: None,
        reasoning_tokens: None,
    };
}
fn observed(usage: &Usage) -> Telemetry<'_> {
    Telemetry {
        reported_model: usage.reported_model.as_ref().map(ReportedModel::as_str),
        reasoning_tokens: usage.reasoning_tokens,
    }
}

/// Input-only token metering the mock reports (`None`: not reported).
fn assert_input_only(usage: &Usage, input_tokens: Option<u64>) {
    assert_eq!(usage.input_tokens, input_tokens, "input tokens");
    let billing = usage.billing.expect("billing categories");
    assert_eq!(billing.total_input_tokens, input_tokens, "total input");
    let meters = usage.meters.expect("non-token meters");
    assert_eq!(meters.requests, Some(1), "one upstream request");
    assert_eq!(
        (meters.output_images, meters.input_characters),
        (Some(0), Some(0)),
        "meters a text workload cannot produce are semantic zeros"
    );
}

/// Rerank: results valid for the request (and accepted by the workload),
/// input-only tokens with semantic output zero, one request, and search units
/// exactly as reported (unknown stays `None`, never zero).
pub async fn assert_rerank_contract(
    adapter: &dyn ProviderAdapter,
    target: &Deployment,
    request: RerankRequest,
    input_tokens: Option<u64>,
    search_units: Option<u64>,
) -> RerankResponse {
    use crate::inference::workload::Workload;
    assert!(adapter.supports_protocol(ApiProtocol::Rerank));
    let response = adapter
        .execute_rerank(target, request.clone())
        .await
        .unwrap_or_else(|e| panic!("rerank failed: {e:?}"));
    assert!(
        response.valid_for(&request),
        "results valid for the request"
    );
    assert!(
        request.valid_response(&response),
        "workload accepts response"
    );
    assert_eq!(response.usage.output_tokens, Some(0), "input-only workload");
    assert_input_only(&response.usage, input_tokens);
    assert_eq!(response.usage.meters.unwrap().search_units, search_units);
    response
}

/// System One: one answer per question, both TypeSafe counters as reported,
/// one request and no search units.
pub async fn assert_systemone_contract(
    adapter: &dyn ProviderAdapter,
    target: &Deployment,
    request: SystemoneRequest,
    input_tokens: u64,
    output_tokens: u64,
) -> SystemoneResponse {
    use crate::inference::workload::Workload;
    assert!(adapter.supports_protocol(ApiProtocol::Systemone));
    let response = adapter
        .execute_systemone(target, request.clone())
        .await
        .unwrap_or_else(|e| panic!("System One failed: {e:?}"));
    assert!(
        request.valid_response(&response),
        "workload accepts response"
    );
    assert_eq!(response.usage.output_tokens, Some(output_tokens));
    assert_input_only(&response.usage, Some(input_tokens));
    assert_eq!(response.usage.meters.unwrap().search_units, Some(0));
    response
}

/// Normalize the public omission/default forms before testing adapter wires.
/// Chat omits parameters; Messages requires input_schema but may omit successful
/// tool-result content and is_error. Every result must keep the actual call ID.
pub fn no_argument_tool_requests() -> Vec<ChatRequest> {
    use crate::protocols::{chat_completions, messages};
    use serde_json::json;
    let schema = json!({"type":"object","properties":{},"additionalProperties":false});
    let mut requests = vec![chat_completions::batch_request(json!({
        "model":"public", "messages":[{"role":"user","content":"ping"},
            {"role":"assistant","tool_calls":[{"id":"ping-call","type":"function","function":{"name":"ping","arguments":"{}"}}]},
            {"role":"tool","tool_call_id":"ping-call","content":""}],
        "tools":[{"type":"function","function":{"name":"ping"}}]
    })).unwrap()];
    for flag in [None, Some(false)] {
        let mut block = json!({"type":"tool_result","tool_use_id":"ping-call"});
        if let Some(flag) = flag {
            block["is_error"] = json!(flag);
        }
        requests.push(messages::batch_request(json!({
            "model":"public", "max_tokens":32,
            "messages":[{"role":"user","content":"ping"},
                {"role":"assistant","content":[{"type":"tool_use","id":"ping-call","name":"ping","input":{}}]},
                {"role":"user","content":[block]}],
            "tools":[{"name":"ping","input_schema":schema}]
        })).unwrap());
    }
    for request in &requests {
        assert_eq!(request.tools[0].parameters, schema);
        assert_eq!(request.tools[0].strict, None);
    }
    requests
}

/// A Claude Code turn with parallel calls, reversed results, and distinct
/// follow-up turns. Text blocks in one message must not create extra turns.
pub fn parallel_messages_request() -> ChatRequest {
    crate::protocols::messages::batch_request(serde_json::json!({
        "model":"public", "max_tokens":32,
        "messages":[
            {"role":"user","content":[{"type":"text","text":"hello"},{"type":"text","text":" there"}]},
            {"role":"assistant","content":[
                {"type":"text","text":"checking "},
                {"type":"tool_use","id":"first-call","name":"ping","input":{"value":1}},
                {"type":"text","text":"both"},
                {"type":"tool_use","id":"second-call","name":"pong","input":{"value":2}},
                {"type":"text","text":"!"}
            ]},
            {"role":"user","content":[
                {"type":"tool_result","tool_use_id":"second-call","content":"second result"},
                {"type":"tool_result","tool_use_id":"first-call","content":"first result"}
            ]},
            {"role":"assistant","content":"done"},
            {"role":"user","content":"continue"}
        ],
        "tools":[
            {"name":"ping","input_schema":{"type":"object","properties":{"value":{"type":"integer"}}}},
            {"name":"pong","input_schema":{"type":"object","properties":{"value":{"type":"integer"}}}}
        ]
    })).unwrap()
}

/// #931: a Messages request with a leading top-level system and a
/// mid-conversation system message after the first user turn.
pub fn mid_system_messages_request() -> ChatRequest {
    crate::protocols::messages::batch_request(serde_json::json!({
        "model":"public", "max_tokens":32, "system":"leading",
        "messages":[
            {"role":"user","content":"hello"},
            {"role":"system","content":"mid"},
            {"role":"assistant","content":"ok"},
            {"role":"user","content":"again"}
        ]
    }))
    .unwrap()
}

/// [`mid_system_messages_request`] with a cache hint on the system message's
/// text block, as Claude Code 2.1.326 sends it by default.
pub fn mid_system_cached_request() -> ChatRequest {
    crate::protocols::messages::batch_request(serde_json::json!({
        "model":"public", "max_tokens":32, "system":"leading",
        "messages":[
            {"role":"user","content":"hello"},
            {"role":"system","content":[{"type":"text","text":"mid","cache_control":{"type":"ephemeral"}}]},
            {"role":"assistant","content":"ok"},
            {"role":"user","content":"again"}
        ]
    }))
    .unwrap()
}

/// A Chat wire carries the mid-conversation system message in place, and no
/// cache hint (a translated route drops them).
pub fn assert_mid_system_chat_wire(body: &serde_json::Value) {
    assert!(
        !body.to_string().contains("cache_control"),
        "no cache hint upstream"
    );
    let turns: Vec<(&str, &str)> = body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (m["role"].as_str().unwrap(), m["content"].as_str().unwrap()))
        .collect();
    assert_eq!(
        turns,
        [
            ("system", "leading"),
            ("user", "hello"),
            ("system", "mid"),
            ("assistant", "ok"),
            ("user", "again")
        ]
    );
}

pub fn assert_parallel_chat_wire(body: &serde_json::Value) {
    use serde_json::json;
    let messages = body["messages"].as_array().unwrap();
    assert_eq!(
        messages.len(),
        6,
        "original turns, with one canonical result per call"
    );
    assert_eq!(messages[0]["content"], "hello there");
    assert_eq!(messages[1]["role"], "assistant");
    assert_eq!(messages[1]["content"], "checking both!");
    let calls = messages[1]["tool_calls"].as_array().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0]["id"], "first-call");
    assert_eq!(calls[0]["function"]["name"], "ping");
    assert_eq!(
        calls[0]["function"]["arguments"],
        json!({"value":1}).to_string()
    );
    assert_eq!(calls[1]["id"], "second-call");
    assert_eq!(calls[1]["function"]["name"], "pong");
    assert_eq!(
        calls[1]["function"]["arguments"],
        json!({"value":2}).to_string()
    );
    for (index, id, text) in [
        (2, "second-call", "second result"),
        (3, "first-call", "first result"),
    ] {
        assert_eq!(messages[index]["role"], "tool");
        assert_eq!(messages[index]["tool_call_id"], id);
        assert_eq!(messages[index]["content"], text);
    }
    assert_eq!(messages[4]["role"], "assistant");
    assert_eq!(messages[4]["content"], "done");
    assert_eq!(messages[5]["role"], "user");
    assert_eq!(messages[5]["content"], "continue");
}

pub async fn assert_text_chat_contract(
    adapter: &dyn ProviderAdapter,
    target: &Deployment,
    mut request: ChatRequest,
    expected: Telemetry<'_>,
) {
    request.stream = false;
    let ProviderOutput::Complete(response) =
        adapter.execute(target, request.clone()).await.unwrap()
    else {
        panic!("adapter did not return requested complete response")
    };
    assert_eq!(
        observed(&response.usage),
        expected,
        "complete response telemetry"
    );
    request.stream = true;
    let ProviderOutput::Stream(mut output) = adapter.execute(target, request).await.unwrap() else {
        panic!("adapter did not return requested stream")
    };
    let mut finished = false;
    let mut done = false;
    let mut usage = None;
    while let Some(event) = output.next().await {
        assert!(!done, "events after Done");
        match event.unwrap() {
            ChatEvent::Delta { .. } | ChatEvent::MessagesBlock(_) | ChatEvent::Reasoning(_) => {
                assert!(!finished, "delta after Finish")
            }
            ChatEvent::Finish(_) => {
                assert!(!finished, "duplicate Finish");
                finished = true;
            }
            ChatEvent::Usage(observed) => {
                assert!(usage.is_none(), "duplicate Usage");
                usage = Some(*observed);
            }
            ChatEvent::Done => {
                assert!(finished, "Done without Finish");
                done = true;
            }
        }
    }
    assert!(done, "EOF without Done");
    assert_eq!(
        usage.as_ref().map_or(Telemetry::UNKNOWN, observed),
        expected,
        "streamed telemetry"
    );
}

/// Mixed results prove the error status belongs to the correlated result only.
pub fn error_tool_result_requests() -> Vec<(ChatRequest, bool, String)> {
    let mut cases = vec![];
    for flag in [None, Some(false), Some(true)] {
        let nonempty = if flag == Some(false) {
            "[tool_error]\n東京"
        } else {
            "failed\n東京"
        };
        for text in ["", nonempty] {
            let mut body = serde_json::json!({"model":"public","max_tokens":32,
                "messages":[{"role":"user","content":"ping"},
                {"role":"assistant","content":[
                    {"type":"tool_use","id":"first-call","name":"ping","input":{}},
                    {"type":"tool_use","id":"second-call","name":"ping","input":{}}]},
                {"role":"user","content":[
                    {"type":"tool_result","tool_use_id":"second-call","content":text},
                    {"type":"tool_result","tool_use_id":"first-call","content":"unchanged"}]}],
                "tools":[{"name":"ping","input_schema":{"type":"object"}}]});
            if let Some(flag) = flag {
                body["messages"][2]["content"][0]["is_error"] = serde_json::json!(flag);
            }
            cases.push((
                crate::protocols::messages::batch_request(body).unwrap(),
                flag == Some(true),
                text.to_owned(),
            ));
        }
    }
    cases
}

pub fn assert_error_tool_chat_wire(body: &serde_json::Value, error: bool, text: &str) {
    let content = if error {
        format!("[tool_error]\n{text}")
    } else {
        text.to_owned()
    };
    assert_eq!(
        body["messages"][2],
        serde_json::json!({"role":"tool","tool_call_id":"second-call","content":content})
    );
    assert_eq!(
        body["messages"][3],
        serde_json::json!({"role":"tool","tool_call_id":"first-call","content":"unchanged"})
    );
}

/// Official SDK -> listening gateway -> production adapter -> controlled upstream.
#[cfg(feature = "integration-tests")]
pub async fn assert_error_tool_sdk(
    pool: sqlx::PgPool,
    adapter: std::sync::Arc<dyn ProviderAdapter>,
    target: Deployment,
) {
    run_error_tool_sdk(pool, adapter, target, false).await;
}

#[cfg(feature = "integration-tests")]
pub async fn run_error_tool_sdk(
    pool: sqlx::PgPool,
    adapter: std::sync::Arc<dyn ProviderAdapter>,
    target: Deployment,
    expect_upstream_refusal: bool,
) {
    let args: &[&str] = if expect_upstream_refusal {
        &[
            "400",
            crate::inference::error::InferenceError::UpstreamRejected.message(),
        ]
    } else {
        &[]
    };
    let attempts = run_messages_sdk(
        pool,
        adapter,
        target,
        "tool-result-errors.mjs",
        args,
        expect_upstream_refusal,
    )
    .await;
    let expected = if expect_upstream_refusal { 2 } else { 6 };
    assert_eq!(attempts, expected, "durable attempts for SDK requests");
}

/// Runs `tests/<script>` with the official Anthropic SDK against a listening
/// gateway whose only route is `adapter`; returns the durable attempt count.
/// `priced` publishes a small price (input limit 100, output limit 50).
#[cfg(feature = "integration-tests")]
pub async fn run_messages_sdk(
    pool: sqlx::PgPool,
    adapter: std::sync::Arc<dyn ProviderAdapter>,
    target: Deployment,
    script: &str,
    args: &[&str],
    priced: bool,
) -> i64 {
    use crate::{
        bootstrap,
        config::Environment,
        http,
        inference::{Engine, EngineLimits},
        store::Store,
    };
    use std::sync::Arc;
    let store = Store::new(pool.clone());
    let keys = bootstrap::seed(&store, Environment::Development)
        .await
        .unwrap()
        .unwrap();
    sqlx::query("UPDATE provider_connections SET provider=$1,enabled=true,credential_ref=$2,endpoint=$3,region=$4")
        .bind(adapter.id()).bind(&target.credential_ref).bind(&target.endpoint).bind(&target.region).execute(&pool).await.unwrap();
    sqlx::query("UPDATE models SET supported_protocols=ARRAY['messages']")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE deployments SET enabled=true,upstream_model=$1")
        .bind(&target.upstream_model)
        .execute(&pool)
        .await
        .unwrap();
    if priced {
        sqlx::query("INSERT INTO deployment_prices(id,deployment_id,input_microusd_per_million,output_microusd_per_million,input_token_limit,output_token_limit,pricing_version) SELECT gen_random_uuid(),id,1000000,1000000,100,50,1 FROM deployments")
            .execute(&pool).await.unwrap();
    }
    let mut registry = crate::providers::ProviderRegistry::default();
    registry.register(adapter).unwrap();
    let engine = Engine::new(Arc::new(store.clone()), registry, EngineLimits::default()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, http::router_with_engine(store, None, engine))
            .await
            .unwrap()
    });
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests")
        .join(script);
    let mut command = tokio::process::Command::new("node");
    command.arg(path).args(args);
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        command
            .env("SDK_TEST_BASE_URL", format!("http://{address}"))
            .env("SDK_TEST_API_KEY", &keys.personal_key.token)
            .kill_on_drop(true)
            .output(),
    )
    .await;
    server.abort();
    let output = result
        .expect("SDK deadline")
        .expect("node and npm ci required");
    assert!(
        output.status.success(),
        "SDK contracts ({script:?}): {}",
        String::from_utf8_lossy(&output.stderr)
    );
    sqlx::query_scalar("SELECT count(*) FROM inference_executions")
        .fetch_one(&pool)
        .await
        .unwrap()
}

/// A Messages request parsed by the real frontend grammar (`extra` replaces
/// top-level fields), for adapter wire tests of the Claude Code field rules.
pub fn messages_request(extra: serde_json::Value) -> ChatRequest {
    let mut body = serde_json::json!({"model":"public","max_tokens":4096,
        "messages":[{"role":"user","content":"hello"}]});
    body.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    crate::protocols::messages::openapi_normalize(body).unwrap()
}

/// The schema every structured-output wire test sends.
pub fn output_schema() -> serde_json::Value {
    serde_json::json!({"type":"object","properties":{"answer":{"type":"string"}},
        "required":["answer"],"additionalProperties":false})
}

/// Reasoning text and answer text of a complete or streamed reply. A stream
/// must deliver every reasoning event before Finish, and Done after Finish.
pub async fn reasoning_and_text(output: ProviderOutput) -> (Option<String>, Option<String>) {
    let mut stream = match output {
        ProviderOutput::Complete(response) => return (response.reasoning, response.content),
        ProviderOutput::Stream(stream) => stream,
    };
    let (mut reasoning, mut text, mut finished, mut done) =
        (None::<String>, None::<String>, false, false);
    while let Some(event) = stream.next().await {
        match event.unwrap() {
            ChatEvent::Reasoning(delta) => {
                assert!(!finished, "reasoning after Finish");
                reasoning.get_or_insert_default().push_str(&delta);
            }
            ChatEvent::Delta {
                text: Some(delta), ..
            } => text.get_or_insert_default().push_str(&delta),
            ChatEvent::Finish(_) => finished = true,
            ChatEvent::Done => done = true,
            _ => {}
        }
    }
    assert!(finished && done, "stream must finish");
    (reasoning, text)
}

/// A one-pixel PNG data URL (a valid signature; providers never see it in
/// these tests).
pub const IMAGE_URL: &str = "data:image/png;base64,iVBORw0KGgoAAAANSUhEUg==";

/// A user turn of text, an inline image (detail `low`) and more text, as the
/// Chat Completions and Responses parsers produce it.
pub fn image_request(stream: bool) -> ChatRequest {
    image_request_with(stream, Some("low"))
}

/// A system message, then images across turns: a user turn of text, image
/// 0, a blank text part and image 1; an assistant turn; a user turn of
/// image 2 and text. Each image is a distinct PNG, so its place in a wire
/// shows the order was kept. Returns the request and the images' base64.
pub fn multi_image_request() -> (ChatRequest, Vec<String>) {
    use base64::Engine as _;
    let mut images = crate::protocols::image_input::Images::default();
    let mut data = Vec::new();
    let mut image = |k: u8| {
        let encoded = base64::engine::general_purpose::STANDARD
            .encode([0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n', k, k, k]);
        data.push(encoded.clone());
        Part::Image(
            images
                .take(format!("data:image/png;base64,{encoded}"), None, "image")
                .expect("valid"),
        )
    };
    let parts = |parts: Vec<Part>| Message {
        role: Role::User,
        content: Some(Content::Parts(parts)),
        tool_calls: vec![],
        tool_call_id: None,
        tool_result_is_error: false,
    };
    let first = parts(vec![
        Part::Text("compare".into()),
        image(0),
        Part::Text(" ".into()),
        image(1),
    ]);
    let last = parts(vec![image(2), Part::Text("and this".into())]);
    let text = |role, text: &str| Message {
        role,
        content: Some(text.into()),
        tool_calls: vec![],
        tool_call_id: None,
        tool_result_is_error: false,
    };
    let request = ChatRequest {
        messages_options: None,
        model: "public".into(),
        messages: vec![
            text(Role::System, "be brief"),
            first,
            text(Role::Assistant, "two images"),
            last,
        ],
        tools: std::sync::Arc::new(vec![]),
        tool_choice: None,
        temperature: None,
        max_output_tokens: Some(16),
        stream: false,
    };
    (request, data)
}

/// [`image_request`] with another `detail` hint, or none.
pub fn image_request_with(stream: bool, detail: Option<&str>) -> ChatRequest {
    let image = crate::protocols::image_input::Images::default()
        .take(IMAGE_URL.into(), detail, "image")
        .expect("the fixture image is valid");
    ChatRequest {
        messages_options: None,
        model: "public".into(),
        messages: vec![Message {
            role: Role::User,
            content: Some(Content::Parts(vec![
                Part::Text("what is".into()),
                Part::Image(image),
                Part::Text("this?".into()),
            ])),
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
