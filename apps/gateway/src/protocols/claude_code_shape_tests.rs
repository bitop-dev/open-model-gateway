//! Claude Code 2.1.326's two recorded request shapes (#932: keys and types
//! as recorded, values chosen) sent as they are to a native Anthropic route
//! (`docs/sdk-inventory/messages.json`, the `(Claude Code …)` rows). Claude
//! Code is not an SDK CI can run, so this test sends the bytes it sends: the
//! default shape (its experimental betas on) and the shape with
//! `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1`, each streamed as recorded and
//! not, and checks what the upstream received.
use super::*;
use axum::http::HeaderMap;

#[path = "mid_conversation_http_tests.rs"]
mod mid_conversation;

/// The default shape: top-level `context_management, max_tokens, messages,
/// metadata, model, output_config, stream, system, thinking, tools`; a user
/// turn of two text blocks, then a mid-conversation system message whose
/// text block has a cache hint.
fn default_shape() -> Value {
    json!({
        "model": "company/smart",
        "max_tokens": 2048,
        "stream": true,
        "system": [
            {"type": "text", "text": "You are Claude Code.", "cache_control": {"type": "ephemeral"}}
        ],
        "messages": [
            {"role": "user", "content": [
                {"type": "text", "text": "<system-reminder>context</system-reminder>"},
                {"type": "text", "text": "list the files"}
            ]},
            {"role": "system", "content": [
                {"type": "text", "text": "reminder", "cache_control": {"type": "ephemeral"}}
            ]}
        ],
        "tools": [{"name": "Read", "description": "Read a file", "input_schema": {
            "type": "object", "properties": {"file_path": {"type": "string"}}, "required": ["file_path"]}}],
        "metadata": {"user_id": "user_0123456789abcdef"},
        "thinking": {"type": "adaptive"},
        "output_config": {"effort": "high"},
        "context_management": {"edits": [{"type": "clear_thinking_20251015", "keep": "all"}]}
    })
}
const DEFAULT_BETAS: &str = "claude-code-20250219,interleaved-thinking-2025-05-14,context-management-2025-06-27,mid-conversation-tool-changes-2026-07-01,thinking-token-count-2026-05-13,advanced-tool-use-2025-11-20,effort-2025-11-24";

/// With `CLAUDE_CODE_DISABLE_EXPERIMENTAL_BETAS=1`: a user turn of one text
/// block with a cache hint, then a system message as a plain string. #932
/// recorded this shape's messages; its top-level keys are the default
/// shape's without `context_management`, whose beta this mode drops.
fn no_betas_shape() -> Value {
    let mut shape = default_shape();
    let object = shape.as_object_mut().unwrap();
    object.remove("context_management");
    object.insert(
        "messages".into(),
        json!([
            {"role": "user", "content": [
                {"type": "text", "text": "list the files", "cache_control": {"type": "ephemeral"}}
            ]},
            {"role": "system", "content": "reminder"}
        ]),
    );
    shape
}
const NO_BETAS: &str = "claude-code-20250219,interleaved-thinking-2025-05-14,effort-2025-11-24";

#[dbtest::test]
async fn claude_code_request_shapes_reach_a_native_route_as_sent(pool: sqlx::PgPool) {
    let seen = Arc::new(Mutex::new(Vec::<(String, Value)>::new()));
    let capture = seen.clone();
    let upstream = Server::start(Router::new().fallback(
        move |uri: Uri, headers: HeaderMap, bytes: Bytes| {
            let capture = capture.clone();
            async move {
                assert_eq!(uri.path(), "/v1/messages");
                let request: Value = serde_json::from_slice(&bytes).unwrap();
                let beta = headers
                    .get("anthropic-beta")
                    .map(|v| v.to_str().unwrap().to_owned())
                    .unwrap_or_default();
                capture.lock().unwrap().push((beta, request.clone()));
                let (stream, body) = echo(uri.path(), &request).expect("a Messages path");
                let media = if stream {
                    "text/event-stream"
                } else {
                    "application/json"
                };
                ([("content-type", media)], body).into_response()
            }
        },
    ))
    .await;
    let store = Store::new(pool.clone());
    let keys = bootstrap::seed(&store, Environment::Development)
        .await
        .unwrap()
        .unwrap();
    native_route(&pool).await;
    let mut registry = ProviderRegistry::default();
    registry
        .register(Arc::new(AnthropicAdapter::for_test(
            Arc::new(Resolver),
            format!("{}/v1", upstream.base),
        )))
        .unwrap();
    let engine = Engine::new(Arc::new(store.clone()), registry, EngineLimits::default()).unwrap();
    let gateway = Server::start(http::router_with_engine(store, None, engine)).await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    for (name, shape, betas) in [
        ("default", default_shape(), DEFAULT_BETAS),
        ("no experimental betas", no_betas_shape(), NO_BETAS),
    ] {
        for stream in [true, false] {
            let mut sent = shape.clone();
            sent["stream"] = json!(stream);
            let reply = client
                .post(format!("{}/v1/messages?beta=true", gateway.base))
                .header("x-api-key", &keys.personal_key.token)
                .header("anthropic-version", "2023-06-01")
                .header("anthropic-beta", betas)
                .json(&sent)
                .send()
                .await
                .unwrap();
            assert_eq!(reply.status(), 200, "{name}, stream {stream}");
            let text = reply.text().await.unwrap();
            assert!(
                !stream || text.contains("event: message_stop"),
                "{name}: a complete stream"
            );
            let (beta, received) = seen.lock().unwrap().pop().expect("one upstream call");
            assert_eq!(beta, betas, "{name}: the betas as sent");
            assert_eq!(received["stream"], stream);
            assert_eq!(received["model"], "private");
            // Every field Claude Code sends reaches the native route as sent,
            // except the client label `metadata`, which is never forwarded.
            for field in [
                "system",
                "tools",
                "thinking",
                "output_config",
                "context_management",
                "max_tokens",
            ] {
                assert_eq!(received.get(field), shape.get(field), "{name}: {field}");
            }
            assert!(received.get("metadata").is_none(), "{name}: metadata");
            // The messages in place, a string content as one text block.
            let mut messages = shape["messages"].clone();
            for message in messages.as_array_mut().unwrap() {
                if let Some(text) = message["content"].as_str() {
                    message["content"] = json!([{"type": "text", "text": text}]);
                }
            }
            assert_eq!(received["messages"], messages, "{name}: messages");
        }
    }
    assert!(seen.lock().unwrap().is_empty());
}

/// The seeded routes as one native Anthropic route, priced with cache rates.
async fn native_route(pool: &sqlx::PgPool) {
    sqlx::query("UPDATE provider_connections SET provider='anthropic',enabled=true,credential_ref='env:FIXTURE_ONLY'")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE deployments SET enabled=true,upstream_model='private'")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE models SET supported_protocols=ARRAY['messages']")
        .execute(pool)
        .await
        .unwrap();
    anthropic_price(pool).await;
}
