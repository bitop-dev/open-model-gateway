//! The beta parts of a mid-conversation system message (#562) over HTTP:
//! sent with their betas to a native Anthropic route, each reaches the
//! upstream in place with the client's `anthropic-beta` values, on
//! `/v1/messages` (streamed and not) and `/v1/messages/count_tokens`.
//! Without its beta, or on a translated route, each is refused with 400
//! naming it and nothing reaches the upstream
//! (`docs/sdk-inventory/messages.json`, the `(mid-conversation …)` rows).
use super::*;

const BETAS: &str = "claude-code-20250219, mid-conversation-output-config-2026-07-01,mid-conversation-system-clear-at-2026-08-21,mid-conversation-tool-changes-2026-07-01";

fn tools() -> Value {
    json!([
        {"name": "lookup", "description": "Look up", "input_schema": {"type": "object"}},
        {"name": "search", "description": "Search", "input_schema": {"type": "object"}}
    ])
}
/// Every part: an effort first, an addition beside text before an
/// assistant turn and a turn-scoped string last; then an effort beside a
/// removal (an `output_config: null` being its omission), the removal last.
fn conversations() -> [Value; 2] {
    [
        json!([
            {"role": "system", "content": [], "output_config": {"effort": "low"}},
            {"role": "user", "content": "hi"},
            {"role": "system", "content": [
                {"type": "text", "text": "lookup is back"},
                {"type": "tool_addition", "tool": {"type": "tool_reference", "name": "lookup"}}
            ]},
            {"role": "assistant", "content": "ok"},
            {"role": "user", "content": "again"},
            {"role": "system", "content": "this turn only", "clear_at": "next_user_message"}
        ]),
        json!([
            {"role": "user", "content": "hi"},
            {"role": "system", "content": [], "output_config": {"effort": "max"}},
            {"role": "system", "content": [
                {"type": "tool_removal", "tool": {"type": "tool_reference", "name": "search"}}
            ], "output_config": null}
        ]),
    ]
}
/// What the upstream receives: the messages in place, a string content as
/// one text block, an `output_config` or `clear_at` sent as `null` absent.
fn forwarded(messages: &Value) -> Value {
    let mut messages = messages.clone();
    for message in messages.as_array_mut().unwrap() {
        if let Some(text) = message["content"].as_str() {
            message["content"] = json!([{"type": "text", "text": text}]);
        }
        let object = message.as_object_mut().unwrap();
        object.retain(|_, v| !v.is_null());
    }
    messages
}

type Seen = Arc<Mutex<Vec<(String, String, Value)>>>;
async fn upstream(seen: &Seen) -> Server {
    let capture = seen.clone();
    Server::start(Router::new().fallback(
        move |uri: Uri, headers: axum::http::HeaderMap, bytes: Bytes| {
            let capture = capture.clone();
            async move {
                let request: Value = serde_json::from_slice(&bytes).unwrap();
                let beta = headers
                    .get_all("anthropic-beta")
                    .iter()
                    .map(|v| v.to_str().unwrap().to_owned())
                    .collect::<Vec<_>>()
                    .join("|");
                capture
                    .lock()
                    .unwrap()
                    .push((uri.path().to_owned(), beta, request.clone()));
                let (stream, body) = echo(uri.path(), &request).expect("a known path");
                let media = if stream {
                    "text/event-stream"
                } else {
                    "application/json"
                };
                ([("content-type", media)], body).into_response()
            }
        },
    ))
    .await
}
async fn gateway(
    pool: &sqlx::PgPool,
    adapter: Arc<dyn crate::providers::ProviderAdapter>,
) -> Server {
    let mut registry = ProviderRegistry::default();
    registry.register(adapter).unwrap();
    let store = Store::new(pool.clone());
    let engine = Engine::new(Arc::new(store.clone()), registry, EngineLimits::default()).unwrap();
    Server::start(http::router_with_engine(store, None, engine)).await
}
async fn send(
    client: &reqwest::Client,
    url: String,
    key: &str,
    betas: &[&str],
    body: &Value,
) -> (u16, Value) {
    let mut request = client
        .post(url)
        .header("x-api-key", key)
        .header("anthropic-version", "2023-06-01");
    for beta in betas {
        request = request.header("anthropic-beta", *beta);
    }
    let reply = request.json(body).send().await.unwrap();
    let status = reply.status().as_u16();
    let text = reply.text().await.unwrap();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

#[dbtest::test]
async fn mid_conversation_beta_parts_reach_a_native_route_with_their_betas(pool: sqlx::PgPool) {
    let seen: Seen = Arc::default();
    let mock = upstream(&seen).await;
    let keys = bootstrap::seed(&Store::new(pool.clone()), Environment::Development)
        .await
        .unwrap()
        .unwrap();
    let key = keys.personal_key.token.as_str();
    native_route(&pool).await;
    let base = format!("{}/v1", mock.base);
    let native = gateway(
        &pool,
        Arc::new(AnthropicAdapter::for_test(Arc::new(Resolver), base.clone())),
    )
    .await;
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let generation = |messages: &Value, stream: bool| {
        json!({"model": "company/smart", "max_tokens": 32, "stream": stream,
            "tools": tools(), "messages": messages})
    };
    for messages in conversations() {
        for stream in [false, true] {
            let (status, reply) = send(
                &client,
                format!("{}/v1/messages", native.base),
                key,
                &[BETAS],
                &generation(&messages, stream),
            )
            .await;
            assert_eq!(status, 200, "{reply}");
            let (path, beta, received) = seen.lock().unwrap().pop().expect("one upstream call");
            assert_eq!(path, "/v1/messages");
            assert_eq!(beta, BETAS, "the betas as sent");
            assert_eq!(received["messages"], forwarded(&messages));
            assert_eq!(received["tools"], tools());
        }
        // A count takes the same grammar, and several header values.
        let (status, reply) = send(
            &client,
            format!("{}/v1/messages/count_tokens", native.base),
            key,
            &["claude-code-20250219", BETAS],
            &json!({"model": "company/smart", "tools": tools(), "messages": messages}),
        )
        .await;
        assert_eq!(status, 200, "{reply}");
        let (path, beta, received) = seen.lock().unwrap().pop().expect("one upstream call");
        assert_eq!(path, "/v1/messages/count_tokens");
        assert_eq!(beta, format!("claude-code-20250219|{BETAS}"));
        assert_eq!(received["messages"], forwarded(&messages));
    }
    // Without its beta (another part's betas only), each part is refused by
    // name, and nothing is sent.
    let parts = [
        (
            json!([{"role": "user", "content": "hi"},
                {"role": "system", "content": [], "output_config": {"effort": "low"}}]),
            "output_config",
            "mid-conversation-output-config-2026-07-01",
        ),
        (
            json!([{"role": "user", "content": "hi"},
                {"role": "system", "content": "x", "clear_at": "never"}]),
            "clear_at",
            "mid-conversation-system-clear-at-2026-08-21",
        ),
        (
            json!([{"role": "user", "content": "hi"},
                {"role": "system", "content": [{"type": "tool_addition", "tool": {"type": "tool_reference", "name": "lookup"}}]}]),
            "tool_addition",
            "mid-conversation-tool-changes-2026-07-01",
        ),
        (
            json!([{"role": "user", "content": "hi"},
                {"role": "system", "content": [{"type": "tool_removal", "tool": {"type": "tool_reference", "name": "lookup"}}]}]),
            "tool_removal",
            "mid-conversation-tool-changes-2026-07-01",
        ),
    ];
    let refused = |reply: &Value, named: &str| {
        assert_eq!(reply["type"], "error");
        assert_eq!(reply["error"]["type"], "invalid_request_error");
        assert_eq!(
            reply["error"]["message"],
            format!("Unsupported or invalid field: {named}")
        );
    };
    let body = |messages: &Value, path: &str| {
        let mut body = generation(messages, false);
        if path.ends_with("count_tokens") {
            body.as_object_mut()
                .unwrap()
                .retain(|k, _| k != "max_tokens" && k != "stream");
        }
        body
    };
    const PATHS: [&str; 2] = ["/v1/messages", "/v1/messages/count_tokens"];
    for (messages, named, beta) in &parts {
        let others = BETAS.replace(beta, "context-management-2025-06-27");
        for path in PATHS {
            let url = format!("{}{path}", native.base);
            let (status, reply) = send(&client, url, key, &[&others], &body(messages, path)).await;
            assert_eq!(status, 400, "{named} on {path}: {reply}");
            refused(&reply, named);
        }
    }
    assert!(seen.lock().unwrap().is_empty(), "nothing was sent");
    // On a translated route each is refused by name, even with its beta.
    sqlx::query("UPDATE provider_connections SET provider='openai'")
        .execute(&pool)
        .await
        .unwrap();
    let translated = gateway(
        &pool,
        Arc::new(OpenAiAdapter::for_test(Arc::new(Resolver), base)),
    )
    .await;
    for (messages, named, _) in &parts {
        for path in PATHS {
            let url = format!("{}{path}", translated.base);
            let (status, reply) = send(&client, url, key, &[BETAS], &body(messages, path)).await;
            assert_eq!(status, 400, "{named} translated, {path}: {reply}");
            refused(&reply, named);
        }
    }
    assert!(seen.lock().unwrap().is_empty(), "nothing was sent");
}
