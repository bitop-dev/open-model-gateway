use super::*;
use axum::http::HeaderValue;

const KEY: &str = "omg_0123456789abcdef0123456789abcdef.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.append(
            axum::http::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    h
}

#[test]
fn exactly_one_inference_key_from_header_or_subprotocol() {
    let bearer = format!("Bearer {KEY}");
    let protocol = format!("realtime, openai-insecure-api-key.{KEY}");
    assert_eq!(
        credential(&headers(&[("authorization", &bearer)])).as_deref(),
        Some(KEY)
    );
    assert_eq!(
        credential(&headers(&[("sec-websocket-protocol", &protocol)])).as_deref(),
        Some(KEY)
    );
    // Split across header lines as browsers may send them.
    assert_eq!(
        credential(&headers(&[
            ("sec-websocket-protocol", "realtime"),
            (
                "sec-websocket-protocol",
                &format!("openai-insecure-api-key.{KEY}")
            )
        ]))
        .as_deref(),
        Some(KEY)
    );
    for ambiguous in [
        headers(&[]),
        headers(&[("sec-websocket-protocol", "realtime")]),
        headers(&[
            ("authorization", &bearer),
            ("sec-websocket-protocol", &protocol),
        ]),
        headers(&[("authorization", &bearer), ("authorization", &bearer)]),
        headers(&[("authorization", &bearer), ("x-api-key", KEY)]),
        headers(&[("x-api-key", KEY)]),
        headers(&[("authorization", &format!("Basic {KEY}"))]),
        headers(&[(
            "sec-websocket-protocol",
            &format!("openai-insecure-api-key.{KEY}, openai-insecure-api-key.other"),
        )]),
        headers(&[("sec-websocket-protocol", "openai-insecure-api-key.")]),
        headers(&[("sec-websocket-protocol", "realtime,,x")]),
    ] {
        assert_eq!(credential(&ambiguous), None, "{ambiguous:?}");
    }
}

#[test]
fn only_one_model_query_parameter() {
    let uri = |q: &str| format!("/v1/realtime{q}").parse::<Uri>().unwrap();
    assert_eq!(
        model_param(&uri("?model=company%2Fvoice")).unwrap(),
        "company/voice"
    );
    assert_eq!(model_param(&uri("?model=a+b")).unwrap(), "a b");
    for bad in [
        "",
        "?model=",
        "?model=a&model=b",
        "?model=a&call_id=x",
        "?call_id=x",
        "?model=%FF",
    ] {
        assert!(model_param(&uri(bad)).is_err(), "{bad}");
    }
}

/// The one thing a realtime client chooses is a model name to look up; no
/// destination or credential parameter is read (#196).
#[test]
fn realtime_query_parameters_cannot_steer_the_upstream() {
    let uri = |q: &str| format!("/v1/realtime{q}").parse::<Uri>().unwrap();
    for param in [
        "api_base",
        "base_url",
        "endpoint",
        "url",
        "api_key",
        "credentials",
        "provider",
        "custom_llm_provider",
        "extra_headers",
        "extra_body",
        "authorization",
        "headers",
        "host",
        "intent",
        "call_id",
    ] {
        let steered = uri(&format!(
            "?model=company%2Fvoice&{param}=http%3A%2F%2Fattacker.invalid%2Fv1"
        ));
        assert_eq!(
            model_param(&steered),
            Err("Only the model query parameter is supported"),
            "{param}"
        );
        assert!(
            model_param(&uri(&format!("?{param}=x&model=a"))).is_err(),
            "{param}"
        );
    }
    // A model name is only ever a name: control characters never reach a lookup.
    for bad in ["?model=a%00b", "?model=a%0Ab", "?model=%7F"] {
        assert!(model_param(&uri(bad)).is_err(), "{bad}");
    }
}

#[test]
fn forwarded_events_are_measured_for_hold_sizing() {
    use crate::inference::realtime::context::EventSize;
    let size = |v: Value| validate_measured(&v.to_string(), 100).unwrap().1;
    // Audio payloads count as decoded audio bytes, the rest as text bytes.
    let append = json!({"type":"input_audio_buffer.append","audio":"A".repeat(400)});
    assert_eq!(
        size(append.clone()),
        EventSize {
            text_bytes: append.to_string().len() as u64 - 400,
            audio_bytes: 300,
            audio_bytes_per_second: None,
        }
    );
    let item = json!({"type":"conversation.item.create","item":{"type":"message","role":"user","content":[{"type":"input_text","text":"hello"},{"type":"input_audio","audio":"AAAA"}]}});
    let s = size(item.clone());
    assert_eq!(
        (s.text_bytes, s.audio_bytes),
        (item.to_string().len() as u64 - 4, 3)
    );
    // A format switch is reported so slower audio is never under-counted.
    let update = json!({"type":"session.update","session":{"type":"realtime","instructions":"long","audio":{"input":{"format":{"type":"audio/pcmu"}}}}});
    let s = size(update.clone());
    assert_eq!(s.text_bytes, update.to_string().len() as u64);
    assert_eq!(s.audio_bytes_per_second, Some(8_000));
    // response.create counts its forwarded (rewritten) text.
    let (action, s) = validate_measured(
        &json!({"type":"response.create","response":{"instructions":"be brief"}}).to_string(),
        100,
    )
    .unwrap();
    let ClientAction::ResponseCreate { text, .. } = action else {
        panic!()
    };
    assert_eq!(s.text_bytes, text.len() as u64);
}

#[test]
fn client_events_follow_the_allowlist() {
    let ok = |v: Value| validate(&v.to_string(), 100).unwrap();
    let err = |v: Value| validate(&v.to_string(), 100).unwrap_err();
    for forward in [
        json!({"type":"input_audio_buffer.append","audio":"AAAA","event_id":"e1"}),
        json!({"type":"input_audio_buffer.commit"}),
        json!({"type":"input_audio_buffer.clear"}),
        json!({"type":"output_audio_buffer.clear"}),
        json!({"type":"conversation.item.create","item":{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"},{"type":"input_audio","audio":"AAAA"}]}}),
        json!({"type":"conversation.item.create","item":{"type":"function_call_output","call_id":"c","output":"{}"}}),
        json!({"type":"conversation.item.delete","item_id":"item_1"}),
        json!({"type":"conversation.item.retrieve","item_id":"item_1"}),
        json!({"type":"conversation.item.truncate","item_id":"item_1","content_index":0,"audio_end_ms":10}),
        json!({"type":"response.cancel"}),
        json!({"type":"session.update","session":{"type":"realtime","instructions":"x","output_modalities":["text"],"max_output_tokens":100,
            "audio":{"input":{"format":{"type":"audio/pcm","rate":24000},"noise_reduction":null,"transcription":null,
                "turn_detection":{"type":"semantic_vad","create_response":false,"eagerness":"low"}},"output":{"voice":"marin","speed":1.1}},
            "tools":[{"type":"function","name":"f","parameters":{}}],"tool_choice":"auto","truncation":"auto"}}),
        json!({"type":"session.update","session":{"type":"realtime","audio":{"input":{"turn_detection":null}}}}),
    ] {
        let text = forward.to_string();
        assert!(matches!(ok(forward), ClientAction::Forward(t) if t == text));
    }
    // response.create gets an explicit per-response ceiling and an event id.
    match ok(json!({"type":"response.create"})) {
        ClientAction::ResponseCreate {
            text,
            event_id,
            max_output_tokens,
        } => {
            let v: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(v["response"]["max_output_tokens"], 100);
            assert_eq!(max_output_tokens, 100);
            assert_eq!(v["event_id"], event_id.as_str());
            assert!(event_id.starts_with("event_gw_"));
        }
        _ => panic!(),
    }
    match ok(
        json!({"type":"response.create","event_id":"mine","response":{"max_output_tokens":7,"conversation":"auto","metadata":{"k":"v"},"audio":{"output":{"voice":"marin"}}}}),
    ) {
        ClientAction::ResponseCreate {
            text,
            event_id,
            max_output_tokens,
        } => {
            assert_eq!(event_id, "mine");
            assert_eq!(max_output_tokens, 7);
            assert_eq!(
                serde_json::from_str::<Value>(&text).unwrap()["response"]["max_output_tokens"],
                7
            );
        }
        _ => panic!(),
    }
    for (event, code) in [
        (
            json!({"type":"transcription_session.update"}),
            "unsupported_event",
        ),
        (
            json!({"type":"response.create","response":{"max_output_tokens":"inf"}}),
            "unsupported_capability",
        ),
        (
            json!({"type":"response.create","response":{"max_output_tokens":101}}),
            "unsupported_capability",
        ),
        (
            json!({"type":"response.create","response":{"conversation":"none"}}),
            "unsupported_capability",
        ),
        (
            json!({"type":"response.create","response":{"input":[]}}),
            "unsupported_capability",
        ),
        (
            json!({"type":"response.create","response":{"tools":[{"type":"mcp","server_url":"https://x"}]}}),
            "unsupported_capability",
        ),
        (
            json!({"type":"session.update","session":{"type":"transcription"}}),
            "unsupported_capability",
        ),
        (
            json!({"type":"session.update","session":{"type":"realtime","model":"gpt-realtime"}}),
            "unsupported_capability",
        ),
        (
            json!({"type":"session.update","session":{"type":"realtime","tracing":"auto"}}),
            "unsupported_capability",
        ),
        (
            json!({"type":"session.update","session":{"type":"realtime","audio":{"input":{"transcription":{"model":"whisper-1"}}}}}),
            "unsupported_capability",
        ),
        (
            json!({"type":"session.update","session":{"type":"realtime","audio":{"input":{"turn_detection":{"type":"server_vad"}}}}}),
            "unsupported_capability",
        ),
        (
            json!({"type":"session.update","session":{"type":"realtime","audio":{"input":{"turn_detection":{"type":"server_vad","create_response":false,"idle_timeout_ms":3000}}}}}),
            "unsupported_capability",
        ),
        (
            json!({"type":"conversation.item.create","item":{"type":"message","role":"user","content":[{"type":"input_image","image_url":"data:"}]}}),
            "unsupported_capability",
        ),
        (
            json!({"type":"input_audio_buffer.append","audio":"AA","extra":1}),
            "unsupported_capability",
        ),
        (
            json!({"type":"input_audio_buffer.append"}),
            "invalid_request_error",
        ),
        (
            json!({"type":"response.cancel","event_id":""}),
            "invalid_request_error",
        ),
        (json!(["not an object"]), "invalid_request_error"),
    ] {
        let rejection = err(event.clone());
        assert_eq!(rejection.code, code, "{event}");
        assert!(rejection.fatal);
    }
    let rejection = err(json!({"type":"nope","event_id":"client-1"}));
    assert_eq!(rejection.event_id.as_deref(), Some("client-1"));
    assert!(validate("{", 100).is_err());
}

#[test]
fn session_events_show_the_public_alias_and_errors_are_generic() {
    let event = json!({"type":"session.created","session":{"model":"gpt-realtime-private","type":"realtime"}});
    let text = session_text(event, "company/voice");
    assert!(text.contains("company/voice") && !text.contains("private"));
    let e: Value = serde_json::from_str(&inference_error_text(InferenceError::BudgetExceeded(
        crate::inference::error::LimitScope::Workspace,
    )))
    .unwrap();
    assert_eq!(e["type"], "error");
    assert_eq!(e["error"]["type"], "insufficient_quota");
    assert_eq!(e["error"]["code"], "budget_exceeded");
    assert!(is_output_delta(
        r#"{"type":"response.output_audio.delta","delta":"x"}"#
    ));
    assert!(!is_output_delta(r#"{"type":"response.done"}"#));
}

#[test]
fn realtime_limits_are_bounded() {
    use crate::inference::realtime::RealtimeLimits;
    assert!(RealtimeLimits::default().validate());
    let get = |pairs: &'static [(&'static str, &'static str)]| {
        move |name: &str| {
            pairs
                .iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| v.to_string())
        }
    };
    let limits = RealtimeLimits::from_lookup(get(&[
        ("GATEWAY_REALTIME_MAX_SESSION_SECONDS", "60"),
        ("GATEWAY_REALTIME_MAX_OUTPUT_TOKENS", "512"),
    ]))
    .unwrap();
    assert_eq!(limits.max_session.as_secs(), 60);
    assert_eq!(limits.max_output_tokens, 512);
    for bad in [
        &[("GATEWAY_REALTIME_MAX_SESSION_SECONDS", "3601")][..],
        &[("GATEWAY_REALTIME_MAX_SESSION_SECONDS", "x")][..],
        &[("GATEWAY_REALTIME_MAX_OUTPUT_TOKENS", "4097")][..],
        &[("GATEWAY_REALTIME_MAX_MESSAGE_BYTES", "10")][..],
        &[("GATEWAY_REALTIME_MAX_EVENTS_PER_SECOND", "0")][..],
        &[("GATEWAY_REALTIME_IDLE_SECONDS", "1")][..],
    ] {
        let pairs: &'static [(&'static str, &'static str)] = bad;
        assert!(RealtimeLimits::from_lookup(get(pairs)).is_err());
    }
}

/// The error Axum's *actual* browser parser returns for `messages` (then a
/// TCP close without a close frame when `drop` is set), not `axum::Error::new`
/// around the upstream transport's type: those are different crates after an
/// upgrade. No database, gateway credentials or external upstream is needed.
async fn axum_error(
    messages: Vec<tokio_tungstenite::tungstenite::Message>,
    drop: bool,
) -> axum::Error {
    let (errors, mut received) = tokio::sync::mpsc::channel(1);
    let app = axum::Router::new().route(
        "/",
        axum::routing::get(move |upgrade: WebSocketUpgrade| {
            let errors = errors.clone();
            async move {
                upgrade
                    .max_message_size(1024)
                    .max_frame_size(1024)
                    .on_upgrade(move |mut socket| async move {
                        while let Some(message) = socket.recv().await {
                            if let Err(error) = message {
                                errors.send(error).await.unwrap();
                                break;
                            }
                        }
                    })
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let (mut client, _) = tokio_tungstenite::connect_async(format!("ws://{address}/"))
        .await
        .unwrap();
    for message in messages {
        client.send(message).await.unwrap();
    }
    if drop {
        std::mem::drop(client);
    }
    let error = timeout(Duration::from_secs(30), received.recv())
        .await
        .expect("Axum must reject the browser message")
        .expect("Axum must return an error");
    server.abort();
    error
}

fn client_frame(
    payload: &[u8],
    opcode: tokio_tungstenite::tungstenite::protocol::frame::coding::Data,
    last: bool,
) -> tokio_tungstenite::tungstenite::Message {
    use tokio_tungstenite::tungstenite::protocol::frame::{Frame, coding::OpCode};
    tokio_tungstenite::tungstenite::Message::Frame(Frame::message(
        payload.to_vec(),
        OpCode::Data(opcode),
        last,
    ))
}

#[tokio::test]
async fn axum_browser_message_and_frame_limits_keep_their_error_identity() {
    use tokio_tungstenite::tungstenite::{Message as ClientMessage, protocol::frame::coding::Data};

    for (messages, oversized) in [
        // A single frame exceeds both caps (text and binary).
        (vec![ClientMessage::Text("x".repeat(1025).into())], true),
        (vec![ClientMessage::Binary(vec![0; 1025].into())], true),
        // Each frame fits, but the assembled message exceeds the message cap.
        (
            vec![
                client_frame(&[b'x'; 600], Data::Text, false),
                client_frame(&[b'x'; 600], Data::Continue, true),
            ],
            true,
        ),
        // A protocol violation must not be mistaken for a size refusal.
        (vec![client_frame(b"x", Data::Continue, true)], false),
    ] {
        let error = axum_error(messages, false).await;
        assert_eq!(too_large(&error), oversized, "{error:?}");
        if oversized {
            assert_eq!(protocol_fault(&error), None, "{error:?}");
        }
    }
}

/// #410: what the client provably broke is a fault; a lost connection is not.
#[tokio::test]
async fn axum_browser_protocol_faults_are_told_from_a_lost_connection() {
    use super::relay::Fault;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::Data;

    for (messages, drop, fault) in [
        (
            vec![client_frame(b"\xff\xfe", Data::Text, true)],
            false,
            Some(Fault::InvalidUtf8),
        ),
        // Invalid UTF-8 split across fragments is still invalid.
        (
            vec![
                client_frame(b"ok\xe2", Data::Text, false),
                client_frame(b"\x28", Data::Continue, true),
            ],
            false,
            Some(Fault::InvalidUtf8),
        ),
        (
            vec![client_frame(b"x", Data::Continue, true)],
            false,
            Some(Fault::Violation),
        ),
        // A new data frame while a fragmented message is open.
        (
            vec![
                client_frame(b"x", Data::Text, false),
                client_frame(b"y", Data::Text, true),
            ],
            false,
            Some(Fault::Violation),
        ),
        // A close frame whose reason is not UTF-8 (1000 + 0xff).
        (
            vec![{
                use tokio_tungstenite::tungstenite::protocol::frame::{
                    Frame, FrameHeader,
                    coding::{Control, OpCode},
                };
                let header = FrameHeader {
                    opcode: OpCode::Control(Control::Close),
                    ..FrameHeader::default()
                };
                let reason = vec![0x03, 0xe8, 0xff];
                tokio_tungstenite::tungstenite::Message::Frame(Frame::from_payload(
                    header,
                    reason.into(),
                ))
            }],
            false,
            Some(Fault::InvalidUtf8),
        ),
        // The TCP connection closes without a close frame.
        (vec![], true, None),
    ] {
        let error = axum_error(messages, drop).await;
        assert_eq!(protocol_fault(&error), fault, "{error:?}");
        assert!(!too_large(&error), "{error:?}");
    }
}

#[test]
fn upstream_errors_are_not_browser_size_refusals() {
    use tokio_tungstenite::tungstenite::{Error, error::CapacityError};
    let upstream = axum::Error::new(Error::Capacity(CapacityError::MessageTooLong {
        size: 1025,
        max_size: 1024,
    }));
    assert!(!too_large(&upstream));
    // Neither arbitrary IO errors nor attacker-controlled error text suffice.
    let io = axum::Error::new(std::io::Error::other("Capacity(MessageTooLong)"));
    assert!(!too_large(&io));
    // Nor are they browser protocol faults (#410).
    use tokio_tungstenite::tungstenite::error::ProtocolError;
    let upstream = axum::Error::new(Error::Protocol(ProtocolError::UnexpectedContinueFrame));
    assert_eq!(protocol_fault(&upstream), None);
    let utf8 = axum::Error::new(Error::Utf8("\u{fffd}".into()));
    assert_eq!(protocol_fault(&utf8), None);
    assert_eq!(protocol_fault(&io), None);
}

#[cfg(feature = "integration-tests")]
mod contract;

#[cfg(feature = "integration-tests")]
pub(crate) use contract::inference_openapi_handshake_fixtures;

/// A client frame that would parse into more structure than any JSON
/// request body may (`inference::json_weight`, #872) is refused before it is
/// parsed, naming no part of it; the same bytes of text are accepted.
#[test]
fn a_frame_that_parses_too_large_is_refused_before_it_is_parsed() {
    let objects = vec![r#"{"a":0}"#; 20_000].join(",");
    let frame = format!(r#"{{"type":"session.update","session":{{"x":[{objects}]}}}}"#);
    assert!(!crate::inference::json_weight::within_budget(
        frame.as_bytes()
    ));
    let before = crate::metrics::METRICS.json_structure_refusal_count("realtime");
    let refused = validate(&frame, 100).unwrap_err();
    assert_eq!(refused.message, "The event is too large");
    assert_eq!(
        crate::metrics::METRICS.json_structure_refusal_count("realtime"),
        before + 1
    );
    let audio = "A".repeat(frame.len() / 4 * 4);
    let text = json!({"type":"input_audio_buffer.append","audio":audio}).to_string();
    assert!(validate(&text, 100).is_ok());
}

/// A server of the unsupported route on a loopback port.
async fn unsupported_server() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app =
        axum::Router::new().route("/v1/realtime/calls", axum::routing::post(unsupported_route));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

fn calls_request(len: usize) -> String {
    format!(
        "POST /v1/realtime/calls HTTP/1.1\r\nhost: gateway\r\ncontent-type: application/sdp\r\ncontent-length: {len}\r\n\r\n"
    )
}

/// One whole response from `stream`: its head, then `content-length` bytes.
async fn read_response(stream: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let complete = |bytes: &[u8]| {
        let text = String::from_utf8_lossy(bytes);
        text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
            head.lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .map(str::to_owned)
                })
                .and_then(|n| n.trim().parse::<usize>().ok())
                .is_some_and(|n| body.len() >= n)
        })
    };
    let (mut whole, mut chunk) = (Vec::new(), [0u8; 4096]);
    while !complete(&whole) {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .expect("an answer")
            .expect("no reset");
        assert!(n > 0, "closed mid-response");
        whole.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8_lossy(&whole).into_owned()
}

/// The refusal comes after the body: a client that sends its body after a
/// pause (as a streamed SDK form may) reads the 400, and the connection is
/// still open for its next request. Answering first would close it with the
/// body unread, which the client can see as a reset mid-request.
#[tokio::test]
async fn an_unsupported_route_answers_after_reading_the_body() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut client = tokio::net::TcpStream::connect(unsupported_server().await)
        .await
        .unwrap();
    let body = vec![b'v'; 4096];
    client
        .write_all(calls_request(body.len()).as_bytes())
        .await
        .unwrap();
    client.write_all(&body[..1024]).await.unwrap();
    // No answer while the body is still coming.
    let mut reply = [0u8; 64];
    let early = tokio::time::timeout(Duration::from_millis(200), client.read(&mut reply)).await;
    assert!(
        early.is_err(),
        "answered before the body was read: {early:?}"
    );
    client.write_all(&body[1024..]).await.unwrap();
    for round in 0..2 {
        let text = read_response(&mut client).await;
        assert!(text.starts_with("HTTP/1.1 400"), "{round}: {text}");
        assert!(text.contains("unsupported_capability"), "{round}: {text}");
        if round == 0 {
            // The same connection takes the next request.
            client.write_all(calls_request(2).as_bytes()).await.unwrap();
            client.write_all(b"v=").await.unwrap();
        }
    }
}

/// The read is bounded: a body that stops arriving is answered once
/// `REFUSED_BODY_TIME` has passed, and one past `REFUSED_BODY_BYTES` as soon
/// as that much is read, without waiting for the rest or the time.
#[tokio::test]
async fn an_unsupported_route_reads_at_most_its_bound() {
    use tokio::io::AsyncWriteExt;
    let addr = unsupported_server().await;
    // A stalled body: answered after the time bound, not before or never.
    let mut stalled = tokio::net::TcpStream::connect(addr).await.unwrap();
    stalled
        .write_all(calls_request(4096).as_bytes())
        .await
        .unwrap();
    stalled.write_all(&[b'v'; 1024]).await.unwrap();
    let started = std::time::Instant::now();
    let text = read_response(&mut stalled).await;
    let waited = started.elapsed();
    assert!(text.starts_with("HTTP/1.1 400"), "{text}");
    assert!(
        waited >= REFUSED_BODY_TIME - Duration::from_millis(100) && waited < Duration::from_secs(4),
        "{waited:?}"
    );
    // A large body sent in full: answered once the byte bound is read, well
    // before the time bound.
    let large = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut read, mut write) = large.into_split();
    let total = 4 * REFUSED_BODY_BYTES;
    write
        .write_all(calls_request(total).as_bytes())
        .await
        .unwrap();
    let writer = tokio::spawn(async move {
        // The server stops reading at its bound; later writes may fail.
        let _ = write.write_all(&vec![b'v'; total]).await;
    });
    let started = std::time::Instant::now();
    let text = {
        use tokio::io::AsyncReadExt;
        let mut whole = Vec::new();
        let mut chunk = [0u8; 4096];
        while !String::from_utf8_lossy(&whole).contains("unsupported_capability") {
            let n = tokio::time::timeout(Duration::from_secs(5), read.read(&mut chunk))
                .await
                .expect("an answer")
                .expect("no reset");
            assert!(n > 0, "closed before the answer");
            whole.extend_from_slice(&chunk[..n]);
        }
        String::from_utf8_lossy(&whole).into_owned()
    };
    let waited = started.elapsed();
    assert!(text.starts_with("HTTP/1.1 400"), "{text}");
    assert!(waited < REFUSED_BODY_TIME / 2, "{waited:?}");
    writer.await.unwrap();
}
