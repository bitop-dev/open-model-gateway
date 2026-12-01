//! The SDK inventory's mock upstream: answers like an OpenAI server (and,
//! for videos, like a server of the OpenAI video contract behind an
//! `openai_compatible` connection; for Messages and its token count, like
//! Anthropic's), and records every request it is sent,
//! which the runners read back at `/__inventory/received`.
//!
//! A recorded body is its JSON, or for a multipart form `{"$form": {field:
//! text, or {"filename", "bytes"} for a file part}}`, or `{"$bytes": n}`,
//! with the request's `$method` and `$path` (path and query) beside it.
use axum::{
    Router,
    body::Bytes,
    http::{HeaderMap, Method, StatusCode, Uri},
    response::IntoResponse,
};
use serde_json::{Map, Value, json};
use std::sync::{Arc, Mutex};

/// A 1×1 PNG, the image every image answer carries.
pub(super) const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==";

/// What the mock upstream has received: how many requests, and the last
/// body.
#[derive(Default)]
pub(super) struct Received {
    pub(super) count: usize,
    pub(super) last: Value,
}

pub(super) fn router(received: Arc<Mutex<Received>>) -> Router {
    let reader = received.clone();
    Router::new()
        .route(
            "/__inventory/received",
            axum::routing::get(move || {
                let r = reader.lock().unwrap();
                std::future::ready(axum::Json(json!({"count": r.count, "last": r.last})))
            }),
        )
        .fallback(
            move |method: Method, uri: Uri, headers: HeaderMap, bytes: Bytes| {
                let received = received.clone();
                async move {
                    // Counted before anything else: a request of any shape
                    // to any path reached the provider.
                    let request = parse(&headers, &bytes);
                    let mut recorded = request.clone();
                    if let Some(fields) = recorded.as_object_mut() {
                        fields.insert("$method".into(), json!(method.as_str()));
                        let target = uri.path_and_query().map_or(uri.path(), |p| p.as_str());
                        fields.insert("$path".into(), json!(target));
                    }
                    let count = {
                        let mut r = received.lock().unwrap();
                        r.count += 1;
                        r.last = recorded;
                        r.count
                    };
                    match answer(&method, uri.path(), &request, count) {
                        Some((media, body)) => ([("content-type", media)], body).into_response(),
                        None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    }
                }
            },
        )
}

fn parse(headers: &HeaderMap, bytes: &[u8]) -> Value {
    let content_type = headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    if let Some(boundary) = content_type
        .strip_prefix("multipart/form-data")
        .and_then(|rest| rest.split("boundary=").nth(1))
    {
        return json!({"$form": form(bytes, boundary.trim_matches('"'))});
    }
    serde_json::from_slice(bytes).unwrap_or_else(|_| json!({"$bytes": bytes.len()}))
}

/// The parts of a multipart form, by name (a repeated name, `image[]`, is a
/// list). Split as bytes: a file part's `bytes` is its exact length.
fn form(bytes: &[u8], boundary: &str) -> Value {
    let delimiter = format!("--{boundary}").into_bytes();
    let mut fields = Map::new();
    for part in split(bytes, &delimiter) {
        let Some(at) = part.windows(4).position(|w| w == b"\r\n\r\n") else {
            continue;
        };
        let head = String::from_utf8_lossy(&part[..at]);
        let data = &part[at + 4..];
        let data = data.strip_suffix(b"\r\n").unwrap_or(data);
        let attribute = |key: &str| {
            head.split(';')
                .find_map(|a| a.trim().strip_prefix(&format!("{key}=\"")))
                .and_then(|v| v.split('"').next())
                .map(str::to_owned)
        };
        let Some(name) = attribute("name") else {
            continue;
        };
        let value = match attribute("filename") {
            Some(filename) => json!({"filename": filename, "bytes": data.len()}),
            None => json!(String::from_utf8_lossy(data)),
        };
        match fields.get_mut(&name) {
            Some(Value::Array(list)) => list.push(value),
            Some(first) => *first = json!([first.take(), value]),
            None => {
                fields.insert(name, value);
            }
        }
    }
    Value::Object(fields)
}

/// `bytes` cut at every `delimiter`.
fn split<'a>(mut bytes: &'a [u8], delimiter: &[u8]) -> Vec<&'a [u8]> {
    let mut out = Vec::new();
    while let Some(at) = bytes.windows(delimiter.len()).position(|w| w == delimiter) {
        out.push(&bytes[..at]);
        bytes = &bytes[at + delimiter.len()..];
    }
    out.push(bytes);
    out
}

fn video(id: &str, request: &Value) -> Value {
    let form = &request["$form"];
    let field = |k: &str| form.get(k).or_else(|| request.get(k)).cloned();
    json!({"id": id, "object": "video", "model": "clip-1", "status": "queued", "progress": 0,
        "seconds": field("seconds").unwrap_or(json!("4")),
        "size": field("size").unwrap_or(json!("1280x720")), "created_at": 0})
}

/// The answer to one upstream request, or `None` for a path no route of
/// this harness sends to.
pub(super) fn answer(
    method: &Method,
    path: &str,
    request: &Value,
    count: usize,
) -> Option<(&'static str, Vec<u8>)> {
    let json = |v: Value| Some(("application/json", v.to_string().into_bytes()));
    let text = request.to_string();
    let stream = request["stream"] == true;
    match (method.as_str(), path) {
        ("POST", "/v1/chat/completions") if !stream => json(json!({
            "id":"upstream","object":"chat.completion","created":0,"model":"private",
            "choices":[{"index":0,"message":{"role":"assistant","content":text},"finish_reason":"stop"}],
            "usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}})),
        ("POST", "/v1/chat/completions") => Some((
            "text/event-stream",
            [
                json!({"id":"upstream","object":"chat.completion.chunk","created":0,"model":"private","choices":[{"index":0,"delta":{"role":"assistant","content":text},"finish_reason":null}]}),
                json!({"id":"upstream","object":"chat.completion.chunk","created":0,"model":"private","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}),
                json!({"id":"upstream","object":"chat.completion.chunk","created":0,"model":"private","choices":[],"usage":{"prompt_tokens":3,"completion_tokens":2,"total_tokens":5}}),
            ]
            .iter()
            .map(|c| format!("data: {c}\n\n"))
            .chain(["data: [DONE]\n\n".to_owned()])
            .collect::<String>()
            .into_bytes(),
        )),
        ("POST", "/v1/responses") => {
            let message = json!({"id":"m","type":"message","role":"assistant","status":"completed","content":[{"type":"output_text","text":text,"annotations":[]}]});
            let response = json!({"id":"upstream","object":"response","created_at":0,"model":"private","status":"completed","output":[message],"usage":{"input_tokens":3,"output_tokens":2,"total_tokens":5}});
            if !stream {
                return json(response);
            }
            let events = [
                json!({"type":"response.created","response":{"id":"upstream","object":"response","created_at":0,"model":"private","status":"in_progress","output":[]}}),
                json!({"type":"response.output_item.added","output_index":0,"item":{"id":"m","type":"message","role":"assistant","status":"in_progress","content":[]}}),
                json!({"type":"response.content_part.added","output_index":0,"item_id":"m","content_index":0,"part":{"type":"output_text","text":"","annotations":[]}}),
                json!({"type":"response.output_text.delta","output_index":0,"item_id":"m","content_index":0,"delta":text}),
                json!({"type":"response.output_text.done","output_index":0,"item_id":"m","content_index":0,"text":text}),
                json!({"type":"response.content_part.done","output_index":0,"item_id":"m","content_index":0,"part":{"type":"output_text","text":text,"annotations":[]}}),
                json!({"type":"response.output_item.done","output_index":0,"item":message}),
                json!({"type":"response.completed","response":response}),
            ];
            Some((
                "text/event-stream",
                events
                    .iter()
                    .map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap()))
                    .collect::<String>()
                    .into_bytes(),
            ))
        }
        ("POST", "/v1/messages") if !stream => json(json!({
            "id":"msg_upstream","type":"message","role":"assistant","model":"private",
            "content":[{"type":"text","text":text}],"stop_reason":"end_turn","stop_sequence":null,
            "usage":anthropic_usage(2)})),
        ("POST", "/v1/messages") => Some((
            "text/event-stream",
            [
                json!({"type":"message_start","message":{"id":"msg_upstream","type":"message","role":"assistant","model":"private","content":[],"stop_reason":null,"stop_sequence":null,"usage":anthropic_usage(0)}}),
                json!({"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}),
                json!({"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":text}}),
                json!({"type":"content_block_stop","index":0}),
                json!({"type":"message_delta","delta":{"stop_reason":"end_turn","stop_sequence":null},"usage":{"output_tokens":2}}),
                json!({"type":"message_stop"}),
            ]
            .iter()
            .map(|e| format!("event: {}\ndata: {e}\n\n", e["type"].as_str().unwrap()))
            .collect::<String>()
            .into_bytes(),
        )),
        ("POST", "/v1/messages/count_tokens") => json(json!({"input_tokens": 7})),
        ("POST", "/v1/embeddings") => {
            let count = request["input"].as_array().map_or(1, Vec::len);
            json(json!({"object":"list","model":"private",
                "data":(0..count).map(|i| json!({"object":"embedding","index":i,"embedding":[0.25,-0.5,1.0]})).collect::<Vec<_>>(),
                "usage":{"prompt_tokens":3,"total_tokens":3}}))
        }
        ("POST", "/v1/images/generations" | "/v1/images/edits") => {
            let n = request["n"]
                .as_u64()
                .or_else(|| request["$form"]["n"].as_str().and_then(|n| n.parse().ok()))
                .unwrap_or(1);
            json(json!({"created":0,
                "data":(0..n).map(|_| json!({"b64_json": PNG})).collect::<Vec<_>>(),
                "usage":{"input_tokens":3,"output_tokens":2,"total_tokens":5,
                    "input_tokens_details":{"text_tokens":2,"image_tokens":1}}}))
        }
        ("POST", "/v1/audio/speech") => {
            let media = match request["response_format"].as_str().unwrap_or("mp3") {
                "wav" => "audio/wav",
                "opus" => "audio/opus",
                "pcm" => "audio/pcm",
                _ => "audio/mpeg",
            };
            Some((media, b"synthetic audio".to_vec()))
        }
        ("POST", "/v1/audio/transcriptions") => {
            json(json!({"text":"hello","usage":{"type":"duration","seconds":1}}))
        }
        ("POST", "/v1/videos") => json(video(&format!("vid_{count}"), request)),
        ("GET", p) if p.starts_with("/v1/videos/") => {
            json(video(p.trim_start_matches("/v1/videos/"), &Value::Null))
        }
        ("DELETE", p) if p.starts_with("/v1/videos/") => json(
            json!({"id": p.trim_start_matches("/v1/videos/"), "object": "video.deleted", "deleted": true}),
        ),
        _ => None,
    }
}

/// Anthropic usage with its cache fields: a route priced with cache rates
/// settles only on known cache usage (here none).
fn anthropic_usage(output: u64) -> Value {
    json!({"input_tokens":3,"output_tokens":output,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,
        "cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":0}})
}
