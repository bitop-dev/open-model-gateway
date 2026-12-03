use std::{sync::atomic::Ordering, time::Duration};

use super::{
    mock::{Init, Mock, Reply, SERVER_SECRET, UPSTREAM_MODEL, usage as mock_usage},
    *,
};
use crate::providers::secrets::{Secret, SecretResolver};
use futures_util::{SinkExt, StreamExt};
use serde_json::json;

struct Resolver;
impl SecretResolver for Resolver {
    fn resolve(&self, reference: &str) -> Result<Secret> {
        assert_eq!(reference, "env:OPENAI_API_KEY");
        Secret::new(SERVER_SECRET.into())
    }
}
fn target() -> Deployment {
    Deployment {
        image_input: false,
        document_input: false,
        id: uuid::Uuid::new_v4(),
        provider: "openai".into(),
        upstream_model: UPSTREAM_MODEL.into(),
        credential_ref: "env:OPENAI_API_KEY".into(),
        endpoint: None,
        region: None,
        supported_protocols: vec!["realtime".into()],
    }
}
fn setup() -> RealtimeSetup {
    RealtimeSetup {
        window_output_tokens: 100,
        connect_timeout: Duration::from_secs(5),
    }
}

#[test]
fn usage_is_complete_and_consistent_or_unknown() {
    let u = usage(&mock_usage(10, 4, 20, 5, 10, 40)).unwrap();
    assert_eq!(
        u,
        RealtimeUsage {
            input_text_tokens: 10,
            cached_text_tokens: 4,
            input_audio_tokens: 20,
            cached_audio_tokens: 5,
            output_text_tokens: 10,
            output_audio_tokens: 40,
        }
    );
    // No cache details is fine only when nothing was cached.
    let mut v = mock_usage(10, 0, 20, 0, 1, 2);
    v["input_token_details"]
        .as_object_mut()
        .unwrap()
        .remove("cached_tokens_details");
    assert!(usage(&v).is_some());
    let mut v = mock_usage(10, 4, 20, 0, 1, 2);
    v["input_token_details"]
        .as_object_mut()
        .unwrap()
        .remove("cached_tokens_details");
    assert_eq!(usage(&v), None);
    for broken in [
        |v: &mut Value| v["input_tokens"] = json!(31),
        |v: &mut Value| v["output_tokens"] = json!(49),
        |v: &mut Value| v["total_tokens"] = json!(1),
        |v: &mut Value| v["input_token_details"]["image_tokens"] = json!(3),
        |v: &mut Value| v["input_token_details"]["cached_tokens"] = json!(8),
        |v: &mut Value| v["input_token_details"]["audio_tokens"] = json!("20"),
        |v: &mut Value| v["output_token_details"] = Value::Null,
        |v: &mut Value| {
            v["input_token_details"]["cached_tokens_details"]["text_tokens"] = json!(11)
        },
        |v: &mut Value| v["input_token_details"]["text_tokens"] = json!(-1),
    ] {
        let mut v = mock_usage(10, 4, 20, 5, 10, 40);
        broken(&mut v);
        assert_eq!(usage(&v), None, "{v}");
    }
    assert_eq!(usage(&Value::Null), None);
}

#[test]
fn classification_bounds_identifiers_and_never_forwards_upstream_messages() {
    let done = json!({"type":"response.done","response":{"id":"resp_1","status":"cancelled","usage":mock_usage(1,0,0,0,1,0)}}).to_string();
    match classify(&done).unwrap() {
        UpstreamEvent::ResponseDone {
            response_id,
            status,
            usage,
            text,
        } => {
            assert_eq!(response_id, "resp_1");
            assert_eq!(status, Some(ResponseStatus::Cancelled));
            assert!(usage.is_some());
            assert_eq!(text, done);
        }
        _ => panic!("response.done"),
    }
    let done = json!({"type":"response.done","response":{"id":"resp_1","status":"in_progress"}});
    assert!(matches!(
        classify(&done.to_string()).unwrap(),
        UpstreamEvent::ResponseDone {
            status: None,
            usage: None,
            ..
        }
    ));
    assert!(classify(&json!({"type":"response.created","response":{}}).to_string()).is_err());
    let error = json!({"type":"error","error":{"type":"invalid_request_error","code":"bad value","message":"org-123","param":"session.model","event_id":"evt 1"}});
    match classify(&error.to_string()).unwrap() {
        UpstreamEvent::Error {
            kind,
            code,
            param,
            event_id,
        } => {
            assert_eq!(kind.as_deref(), Some("invalid_request_error"));
            assert_eq!(code, None, "spaces are not a bounded token");
            assert_eq!(param.as_deref(), Some("session.model"));
            assert_eq!(event_id, None);
        }
        _ => panic!("error"),
    }
    assert!(matches!(
        classify(r#"{"type":"rate_limits.updated","rate_limits":[]}"#).unwrap(),
        UpstreamEvent::Filtered
    ));
    assert!(matches!(
        classify(r#"{"type":"conversation.item.input_audio_transcription.completed","usage":{}}"#)
            .unwrap(),
        UpstreamEvent::Unaccounted
    ));
    assert!(matches!(
        classify(r#"{"type":"response.output_audio.delta","delta":"AA=="}"#).unwrap(),
        UpstreamEvent::Forward(_)
    ));
    assert!(classify("not json").is_err());
    assert!(classify(r#"{"no":"type"}"#).is_err());
}

#[test]
fn only_sessions_without_self_started_work_are_safe() {
    let safe = json!({"audio":{"input":{"turn_detection":{"type":"server_vad","create_response":false,"idle_timeout_ms":null},"transcription":null}}});
    assert!(session_safe(&safe));
    assert!(session_safe(
        &json!({"audio":{"input":{"turn_detection":null}}})
    ));
    assert!(session_safe(&json!({"type":"realtime"})));
    for unsafe_session in [
        json!({"audio":{"input":{"turn_detection":{"type":"server_vad","create_response":true}}}}),
        json!({"audio":{"input":{"turn_detection":{"type":"semantic_vad"}}}}),
        json!({"audio":{"input":{"turn_detection":{"type":"server_vad","create_response":false,"idle_timeout_ms":5000}}}}),
        json!({"audio":{"input":{"turn_detection":null,"transcription":{"model":"gpt-4o-transcribe"}}}}),
    ] {
        assert!(!session_safe(&unsafe_session), "{unsafe_session}");
    }
    let init = init_event(&setup());
    assert_eq!(init["session"]["max_output_tokens"], 100);
    assert!(session_safe(&init["session"]));
}

#[tokio::test]
async fn connect_uses_server_credential_enforces_configuration_and_closes_on_drop() {
    let mock = Mock::start(Init::Safe, vec![Reply::Done(mock_usage(1, 0, 2, 0, 3, 4))]).await;
    let adapter = test_adapter(std::sync::Arc::new(Resolver), mock.base.clone());
    let mut upstream = adapter
        .connect_realtime_for_test(&target(), &setup())
        .await
        .unwrap();
    {
        let handshakes = mock.shared.handshakes.lock().unwrap();
        let (uri, headers) = &handshakes[0];
        assert_eq!(uri, &format!("/v1/realtime?model={UPSTREAM_MODEL}"));
        let auth: Vec<_> = headers
            .iter()
            .filter(|(k, _)| k == "authorization")
            .collect();
        assert_eq!(
            auth,
            [&(
                "authorization".to_owned(),
                format!("Bearer {SERVER_SECRET}")
            )]
        );
        assert!(
            !headers
                .iter()
                .any(|(k, _)| k == "sec-websocket-protocol" || k == "openai-beta")
        );
    }
    assert_eq!(mock.shared.received_types(), ["session.update"]);
    // session.created then the acknowledging session.updated are replayed in order.
    let first = upstream.events.next().await.unwrap().unwrap();
    assert!(
        matches!(&first, UpstreamEvent::Session { event, .. } if event["type"] == "session.created")
    );
    let second = upstream.events.next().await.unwrap().unwrap();
    assert!(
        matches!(&second, UpstreamEvent::Session { event, safe: true } if event["type"] == "session.updated")
    );
    upstream
        .sink
        .send(
            json!({"type":"response.create","event_id":"e1","response":{"max_output_tokens":100}})
                .to_string(),
        )
        .await
        .unwrap();
    assert!(matches!(
        upstream.events.next().await.unwrap().unwrap(),
        UpstreamEvent::ResponseCreated { .. }
    ));
    assert!(matches!(
        upstream.events.next().await.unwrap().unwrap(),
        UpstreamEvent::Forward(_)
    ));
    // Upstream rate limits are filtered, not forwarded.
    assert!(matches!(
        upstream.events.next().await.unwrap().unwrap(),
        UpstreamEvent::Filtered
    ));
    assert!(matches!(
        upstream.events.next().await.unwrap().unwrap(),
        UpstreamEvent::ResponseDone { usage: Some(_), .. }
    ));
    drop(upstream);
    assert!(
        mock.shared.wait_closed().await,
        "dropping the session closes upstream"
    );
}

#[tokio::test]
async fn connect_fails_closed_on_rejected_or_unsafe_configuration_and_maps_handshake_status() {
    let adapter = |mock: &Mock| test_adapter(std::sync::Arc::new(Resolver), mock.base.clone());
    let mock = Mock::start(Init::Reject, vec![]).await;
    assert_eq!(
        adapter(&mock)
            .connect_realtime_for_test(&target(), &setup())
            .await
            .err(),
        Some(InferenceError::UpstreamRejected)
    );
    let mock = Mock::start(Init::Unsafe, vec![]).await;
    assert_eq!(
        adapter(&mock)
            .connect_realtime_for_test(&target(), &setup())
            .await
            .err(),
        Some(InferenceError::InvalidUpstream)
    );
    for (status, error) in [
        (401, InferenceError::Configuration),
        (429, InferenceError::Busy),
        (503, InferenceError::UpstreamUnavailable),
        (302, InferenceError::Configuration),
    ] {
        let mock = Mock::start(Init::Status(status), vec![]).await;
        assert_eq!(
            adapter(&mock)
                .connect_realtime_for_test(&target(), &setup())
                .await
                .err(),
            Some(error),
            "{status}"
        );
    }
    // Connection validation happens before any credential or network use.
    let mock = Mock::start(Init::Safe, vec![]).await;
    for bad in [
        Deployment {
            credential_ref: "none".into(),
            ..target()
        },
        Deployment {
            endpoint: Some("https://evil.example/v1".into()),
            ..target()
        },
        Deployment {
            provider: "openrouter".into(),
            ..target()
        },
        Deployment {
            upstream_model: " ".into(),
            ..target()
        },
    ] {
        assert_eq!(
            adapter(&mock)
                .connect_realtime_for_test(&bad, &setup())
                .await
                .err(),
            Some(InferenceError::Configuration)
        );
    }
    assert_eq!(mock.shared.connections.load(Ordering::SeqCst), 0);
}

impl OpenAiAdapter {
    async fn connect_realtime_for_test(
        &self,
        target: &Deployment,
        setup: &RealtimeSetup,
    ) -> Result<RealtimeUpstream> {
        connect(self, target, setup).await
    }
}

/// The upstream URL is the fixed OpenAI origin and path with the upstream
/// model as one encoded query value: whatever the model says, the host, the
/// path and the set of query keys never change (#196).
#[test]
fn the_realtime_url_never_leaves_the_fixed_origin() {
    let adapter = OpenAiAdapter::new(std::sync::Arc::new(Resolver)).unwrap();
    for model in [
        "gpt-realtime",
        "a&model=b",
        "a#@attacker.invalid",
        "a/../../x",
        "a?api_base=http://attacker.invalid",
        "@attacker.invalid",
        "a b\u{e9}%2F",
        "x\r\nHost: attacker.invalid",
    ] {
        let mut target = target();
        target.upstream_model = model.into();
        let (url, secure) = endpoint(&adapter, &target).unwrap();
        assert!(secure, "{model}");
        let parsed = reqwest::Url::parse(&url).unwrap();
        assert_eq!(parsed.scheme(), "wss", "{model}");
        assert_eq!(parsed.host_str(), Some("api.openai.com"), "{model}");
        assert_eq!(parsed.path(), "/v1/realtime", "{model}");
        assert!(
            parsed.username().is_empty() && parsed.password().is_none() && parsed.port().is_none()
        );
        let pairs: Vec<_> = parsed.query_pairs().collect();
        assert_eq!(pairs.len(), 1, "{model}");
        assert_eq!((&*pairs[0].0, &*pairs[0].1), ("model", model), "{model}");
    }
}

/// #168: the realtime WebSocket goes through the egress policy. A secure
/// (production-shaped) endpoint gets the installation's policy unchanged:
/// no loopback, no metadata, no unlisted private address. Only test builds'
/// plain `ws://` mock may use loopback.
#[test]
fn secure_realtime_endpoints_get_no_egress_exception() {
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    let secure = super::egress_policy(true);
    for refused in ["127.0.0.1", "::1", "169.254.169.254", "10.0.0.1"] {
        assert!(!secure.allows(ip(refused)), "{refused}");
    }
    assert!(secure.allows(ip("8.8.8.8")));
    assert!(
        super::egress_policy(false).allows(ip("127.0.0.1")),
        "test-only plain mock"
    );
    assert!(!super::egress_policy(false).allows(ip("169.254.169.254")));
}

async fn start_pre_ack_server(frames: Vec<String>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}/v1", listener.local_addr().unwrap());
    tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(socket) = tokio_tungstenite::accept_async(tcp).await else {
            return;
        };
        let (mut tx, mut rx) = socket.split();
        // Wait for the gateway's gw_session_init before sending the scripted frames.
        let _ = rx.next().await;
        for frame in frames {
            if tx.send(Message::Text(frame.into())).await.is_err() {
                return;
            }
        }
        // Keep the socket open until the gateway closes it.
        while let Some(Ok(_)) = rx.next().await {}
    });
    base
}

fn safe_session_updated() -> String {
    json!({
        "type": "session.updated",
        "event_id": "event_ack",
        "session": {
            "type": "realtime",
            "audio": {
                "input": {
                    "turn_detection": {"type": "server_vad", "create_response": false},
                    "transcription": null
                }
            }
        }
    })
    .to_string()
}

#[tokio::test]
async fn connect_rejects_pre_ack_event_count_flood() {
    let filler = r#"{"type":"response.output_text.delta","delta":"x"}"#.to_owned();
    let ack = safe_session_updated();

    // At the cap: MAX_PRE_ACK_EVENTS pre-ack events followed by session.updated
    // succeeds and replays all events in order.
    let mut at_cap = vec![filler.clone(); MAX_PRE_ACK_EVENTS];
    at_cap.push(ack.clone());
    let base = start_pre_ack_server(at_cap).await;
    let adapter = test_adapter(std::sync::Arc::new(Resolver), base);
    let mut upstream = adapter
        .connect_realtime_for_test(&target(), &setup())
        .await
        .expect("at-cap pre-ack events must succeed");
    let mut count = 0;
    while let Some(event) = upstream.events.next().await {
        count += 1;
        if matches!(event.unwrap(), UpstreamEvent::Session { event, safe: true } if event["type"] == "session.updated")
        {
            break;
        }
    }
    assert_eq!(count, MAX_PRE_ACK_EVENTS + 1);

    // Above the cap: MAX_PRE_ACK_EVENTS + 1 pre-ack events before
    // session.updated fails closed.
    let mut over_cap = vec![filler; MAX_PRE_ACK_EVENTS + 1];
    over_cap.push(ack);
    let base = start_pre_ack_server(over_cap).await;
    let adapter = test_adapter(std::sync::Arc::new(Resolver), base);
    assert_eq!(
        adapter
            .connect_realtime_for_test(&target(), &setup())
            .await
            .err(),
        Some(InferenceError::InvalidUpstream)
    );
}

#[tokio::test]
async fn connect_rejects_pre_ack_byte_flood() {
    let ack = safe_session_updated();

    // Cumulative bytes across a few frames exceeding MAX_PRE_ACK_BYTES (each
    // frame far below MAX_UPSTREAM_MESSAGE_BYTES = 16 MiB) must fail closed.
    let chunk = json!({
        "type": "response.output_text.delta",
        "delta": "x".repeat(MAX_PRE_ACK_BYTES / 3)
    })
    .to_string();
    let mut multi = vec![chunk; 4];
    multi.push(ack.clone());
    let base = start_pre_ack_server(multi).await;
    let adapter = test_adapter(std::sync::Arc::new(Resolver), base);
    assert_eq!(
        adapter
            .connect_realtime_for_test(&target(), &setup())
            .await
            .err(),
        Some(InferenceError::InvalidUpstream)
    );

    // A single pre-ack frame exceeding MAX_PRE_ACK_BYTES must fail closed.
    let huge = json!({
        "type": "response.output_text.delta",
        "delta": "x".repeat(MAX_PRE_ACK_BYTES + 1024)
    })
    .to_string();
    let base = start_pre_ack_server(vec![huge, ack]).await;
    let adapter = test_adapter(std::sync::Arc::new(Resolver), base);
    assert_eq!(
        adapter
            .connect_realtime_for_test(&target(), &setup())
            .await
            .err(),
        Some(InferenceError::InvalidUpstream)
    );

    // An oversized session.updated frame itself must also respect the byte cap.
    let huge_ack = json!({
        "type": "session.updated",
        "event_id": "event_ack",
        "session": {
            "type": "realtime",
            "instructions": "x".repeat(MAX_PRE_ACK_BYTES + 1024),
            "audio": {
                "input": {
                    "turn_detection": {"type": "server_vad", "create_response": false},
                    "transcription": null
                }
            }
        }
    })
    .to_string();
    let base = start_pre_ack_server(vec![huge_ack]).await;
    let adapter = test_adapter(std::sync::Arc::new(Resolver), base);
    assert_eq!(
        adapter
            .connect_realtime_for_test(&target(), &setup())
            .await
            .err(),
        Some(InferenceError::InvalidUpstream)
    );
}

#[test]
fn classify_rejects_duplicate_keys_and_heavy_upstream_json() {
    for raw in [
        r#"{"type":"response.done","type":"response.output_text.delta"}"#,
        r#"{"type":"response.done","response":{"id":"r1","status":"completed","usage":{"input_tokens":500,"output_tokens":500},"usage":{"input_tokens":0,"output_tokens":0}}}"#,
        r#"{"type":"response.created","response":{"id":"r1","id":"r2"}}"#,
        r#"{"type":"session.updated","session":{"audio":{"input":{"turn_detection":{"type":"server_vad","create_response":true,"create_response":false},"transcription":null}}}}"#,
        r#"{"type":"error","error":{"type":"invalid_request_error","event_id":"gw_session_init","event_id":"other"}}"#,
    ] {
        assert_eq!(
            classify(raw).err(),
            Some(InferenceError::InvalidUpstream),
            "duplicate upstream key must fail closed: {raw}"
        );
    }

    // Valid response.created and response.done forward canonical serialized JSON.
    let raw_created = "  { \"type\" : \"response.created\", \"response\" : { \"id\" : \"r1\" } }  ";
    match classify(raw_created).expect("valid response.created") {
        UpstreamEvent::ResponseCreated { text, .. } => {
            assert_eq!(
                text,
                serde_json::from_str::<Value>(raw_created)
                    .unwrap()
                    .to_string()
            );
        }
        _ => panic!("expected ResponseCreated"),
    }
    let raw = "  { \"type\" : \"response.done\", \"response\" : { \"id\" : \"r1\", \"status\" : \"completed\", \"usage\" : { \"input_tokens\" : 1, \"output_tokens\" : 2 } } }  ";
    match classify(raw).expect("valid response.done") {
        UpstreamEvent::ResponseDone { text, .. } => {
            assert_eq!(
                text,
                serde_json::from_str::<Value>(raw).unwrap().to_string()
            );
        }
        _ => panic!("expected ResponseDone"),
    }

    // Structurally heavy JSON within raw wire byte limits must fail closed
    // before building an oversized Value tree.
    let mut heavy = String::from(r#"{"type":"session.created","session":{"items":["#);
    for i in 0..70_000 {
        if i > 0 {
            heavy.push(',');
        }
        heavy.push_str(r#"{"a":0}"#);
    }
    heavy.push_str("]}}");
    assert!(heavy.len() < MAX_PRE_ACK_BYTES);
    assert_eq!(
        classify(&heavy).err(),
        Some(InferenceError::InvalidUpstream),
        "heavy upstream JSON must fail closed"
    );
}

#[tokio::test]
async fn connect_rejects_pre_ack_control_frame_flood() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut ws = tokio_tungstenite::accept_async(stream).await.unwrap();
        let _ = ws.next().await;
        for _ in 0..=MAX_PRE_ACK_CONTROL_FRAMES {
            if ws.send(Message::Ping(vec![1u8; 8].into())).await.is_err() {
                break;
            }
        }
        let _ = ws.send(Message::Text(safe_session_updated().into())).await;
        let _ = ws.next().await;
    });
    let adapter = test_adapter(std::sync::Arc::new(Resolver), format!("http://{addr}/v1"));
    assert_eq!(
        adapter
            .connect_realtime_for_test(&target(), &setup())
            .await
            .err(),
        Some(InferenceError::InvalidUpstream)
    );
}

#[tokio::test]
async fn connect_rejects_multi_frame_pre_ack_structural_weight_flood() {
    // Each session.created frame stays under json_weight::BUDGET on its own
    // and all frames combined stay under MAX_PRE_ACK_BYTES and MAX_PRE_ACK_EVENTS,
    // but their cumulative parsed Value structure exceeds json_weight::BUDGET.
    let mut part = String::from(r#"{"type":"session.created","session":{"items":["#);
    for i in 0..14_000 {
        if i > 0 {
            part.push(',');
        }
        part.push_str(r#"{"a":0}"#);
    }
    part.push_str("]}}");
    assert!(crate::inference::json_weight::within_budget(
        part.as_bytes()
    ));
    let mut frames = vec![part; 4];
    let total_bytes: usize = frames.iter().map(String::len).sum();
    assert!(total_bytes < MAX_PRE_ACK_BYTES);
    assert!(frames.len() < MAX_PRE_ACK_EVENTS);
    frames.push(safe_session_updated());

    let base = start_pre_ack_server(frames).await;
    let adapter = test_adapter(std::sync::Arc::new(Resolver), base);
    assert_eq!(
        adapter
            .connect_realtime_for_test(&target(), &setup())
            .await
            .err(),
        Some(InferenceError::InvalidUpstream)
    );
}

#[tokio::test]
async fn connect_forwards_max_configured_client_messages() {
    for max_bytes in [
        crate::inference::realtime::RealtimeLimits::default().max_message_bytes,
        crate::inference::realtime::MAX_UPSTREAM_MESSAGE_BYTES,
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx_received, rx_received) = tokio::sync::oneshot::channel::<usize>();
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let config = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default()
                .max_message_size(Some(max_bytes + 1024))
                .max_frame_size(Some(max_bytes + 1024));
            let mut ws = tokio_tungstenite::accept_async_with_config(stream, Some(config))
                .await
                .unwrap();
            let _ = ws.next().await;
            let _ = ws.send(Message::Text(safe_session_updated().into())).await;
            if let Some(Ok(Message::Text(text))) = ws.next().await {
                let _ = tx_received.send(text.len());
            }
        });
        let adapter = test_adapter(std::sync::Arc::new(Resolver), format!("http://{addr}/v1"));
        let mut upstream = adapter
            .connect_realtime_for_test(&target(), &setup())
            .await
            .expect("handshake must succeed");
        let prefix = r#"{"type":"input_audio_buffer.append","audio":""#;
        let suffix = r#""}"#;
        let payload = format!(
            "{prefix}{}{suffix}",
            "A".repeat(max_bytes - prefix.len() - suffix.len())
        );
        assert_eq!(payload.len(), max_bytes);
        upstream
            .sink
            .send(payload)
            .await
            .expect("forwarding a max_message_bytes frame must succeed");
        let received_len = rx_received.await.expect("upstream must receive the frame");
        assert_eq!(received_len, max_bytes);
    }
}
