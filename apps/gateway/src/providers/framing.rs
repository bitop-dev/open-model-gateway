//! Bounded, cancellation-on-drop HTTP/SSE primitives for native adapters.
use crate::inference::error::InferenceError;
use futures_util::{Stream, StreamExt};
use serde_json::Value;
pub(super) type Result<T> = std::result::Result<T, InferenceError>;
pub(super) const BODY_LIMIT: usize = 4 * 1024 * 1024;
pub(super) const SSE_LIMIT: usize = 1024 * 1024;
/// The class of a returned stream that ends before its protocol's terminal
/// event (a clean EOF, with or without a partial frame behind it). That is a
/// transport failure, like a reset or a body error (`transport`), and counts
/// against routing health. A frame that arrived whole but does not parse or
/// violates the protocol is `InvalidUpstream` instead (docs/provider-adapters.md,
/// "Failures inside a returned stream").
pub(super) const TRANSPORT: InferenceError = InferenceError::UpstreamUnavailable;
pub(crate) fn transport(error: reqwest::Error) -> InferenceError {
    if error.is_timeout() {
        InferenceError::Timeout
    } else {
        InferenceError::UpstreamUnavailable
    }
}
/// [`transport`] for the error of a `send()`, which also counts a request
/// lost with its connection under `client` (#483). The returned error is
/// the same as [`transport`]'s.
pub(crate) fn send_error(
    client: crate::egress::UpstreamClient,
) -> impl Fn(reqwest::Error) -> InferenceError + Copy {
    move |error| {
        client.lost_before_response(&error);
        transport(error)
    }
}
pub(super) fn bearer_header(
    secret: &super::secrets::Secret,
) -> Result<reqwest::header::HeaderValue> {
    let mut auth = reqwest::header::HeaderValue::from_str(&format!("Bearer {}", secret.expose()))
        .map_err(|_| InferenceError::Configuration)?;
    auth.set_sensitive(true);
    Ok(auth)
}
pub(super) fn status(status: reqwest::StatusCode) -> Result<()> {
    if status.is_success() {
        return Ok(());
    }
    Err(status_error(status.as_u16()))
}
/// The class of an HTTP error status. The one table behind [`status`] and
/// behind the in-stream path ([`super::stream_error`]), so a provider error
/// has the same class whether it arrives as a response or inside a stream.
pub(super) fn status_error(code: u16) -> InferenceError {
    match code {
        401 | 403 | 300..=399 => InferenceError::Configuration,
        429 => InferenceError::Busy,
        408 => InferenceError::Timeout,
        400..=499 => InferenceError::UpstreamRejected,
        500..=599 => InferenceError::UpstreamUnavailable,
        _ => InferenceError::InvalidUpstream,
    }
}
pub(super) async fn body(response: reqwest::Response) -> Result<Value> {
    body_limit(response, BODY_LIMIT).await
}
pub(super) async fn body_limit(response: reqwest::Response, limit: usize) -> Result<Value> {
    json(&body_bytes(response, limit).await?)
}
pub(super) async fn body_bytes(response: reqwest::Response, limit: usize) -> Result<Vec<u8>> {
    if response.content_length().is_some_and(|n| n > limit as u64) {
        return Err(InferenceError::InvalidUpstream);
    }
    let mut bytes = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(transport)?;
        if chunk.len() > limit.saturating_sub(bytes.len()) {
            return Err(InferenceError::InvalidUpstream);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
/// A complete JSON body. A member name that appears twice in one object, at
/// any depth, makes the body ambiguous (a reader keeps one of the values, so
/// output or usage could hide behind an empty duplicate): it is invalid.
pub(crate) fn json(bytes: &[u8]) -> Result<Value> {
    serde_json::from_slice::<Strict>(bytes)
        .map(|strict| strict.0)
        .map_err(|_| InferenceError::InvalidUpstream)
}
struct Strict(Value);
impl<'de> serde::Deserialize<'de> for Strict {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor).map(Strict)
    }
}
struct StrictVisitor;
impl<'de> serde::de::Visitor<'de> for StrictVisitor {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("JSON without duplicate member names")
    }
    fn visit_bool<E>(self, v: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> std::result::Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_u64<E>(self, v: u64) -> std::result::Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_f64<E>(self, v: f64) -> std::result::Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_str<E>(self, v: &str) -> std::result::Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> std::result::Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: serde::de::SeqAccess<'de>>(
        self,
        mut seq: A,
    ) -> std::result::Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(Strict(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(
        self,
        mut map: A,
    ) -> std::result::Result<Value, A::Error> {
        let mut object = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let Strict(value) = map.next_value()?;
            if object.insert(key, value).is_some() {
                return Err(serde::de::Error::custom("duplicate member"));
            }
        }
        Ok(Value::Object(object))
    }
}
/// Read only a small bounded error envelope to classify context overflow.
/// Never return, log or retain upstream text; all public messages are constants.
pub(super) async fn generation_status(response: reqwest::Response) -> Result<reqwest::Response> {
    generation_status_with(response, classified_error).await
}
pub(super) async fn anthropic_generation_status(
    response: reqwest::Response,
) -> Result<reqwest::Response> {
    generation_status_with(response, anthropic_error).await
}
pub(super) type ErrorClassifier = fn(&Value) -> Option<InferenceError>;
async fn generation_status_with(
    response: reqwest::Response,
    classify: ErrorClassifier,
) -> Result<reqwest::Response> {
    if response.status().is_success() {
        return Ok(response);
    }
    let code = response.status().as_u16();
    // An HTTP error status is already a failure: its envelope only refines
    // the class, so it is read as any JSON reader reads it (a duplicate
    // member does not drop a structured code here).
    let body = if matches!(code, 400 | 413 | 422) {
        body_bytes(response, 16 * 1024)
            .await
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
    } else {
        None
    };
    Err(generation_error(code, body.as_ref(), classify))
}
/// The class of an HTTP error status for a Messages client's generation
/// request: 503 and 529 are an overload, a validation status is refined by its
/// error envelope (`classify`; a body that could not be read refines nothing),
/// and every other status is [`status_error`]'s. Shared with the in-stream
/// path, which supplies the status the error's name stands for.
pub(super) fn generation_error(
    code: u16,
    body: Option<&Value>,
    classify: ErrorClassifier,
) -> InferenceError {
    match code {
        529 | 503 => InferenceError::Overloaded,
        400 | 413 | 422 => body
            .and_then(classify)
            .unwrap_or(InferenceError::UpstreamRejected),
        _ => status_error(code),
    }
}
/// Classify known error semantics, discarding all diagnostic text immediately.
pub(super) fn classified_error(value: &Value) -> Option<InferenceError> {
    let error = &value["error"];
    // An explicit code wins, even when unknown/non-string. Do not let a
    // secondary type or quoted client text reinterpret its meaning.
    let code = match error.get("code").filter(|v| !v.is_null()) {
        Some(code) => code.as_str()?,
        None => error["type"].as_str()?,
    };
    match code {
        "context_length_exceeded" | "prompt_too_long" | "too_many_tokens" => {
            Some(InferenceError::ContextLength)
        }
        "overloaded_error" | "overloaded" => Some(InferenceError::Overloaded),
        "rate_limit_error" | "rate_limit_exceeded" => Some(InferenceError::Busy),
        _ => None,
    }
}
/// Anthropic documents context overflow as invalid_request_error with a
/// `prompt is too long:` prefix, rather than a dedicated structured code.
/// This exception is native-only, never a generic substring search.
pub(super) fn anthropic_error(value: &Value) -> Option<InferenceError> {
    if let Some(error) = classified_error(value) {
        return Some(error);
    }
    let error = &value["error"];
    if error.get("code").is_some_and(|v| !v.is_null()) || error["type"] != "invalid_request_error" {
        return None;
    }
    let message = error["message"].as_str()?;
    (message == "prompt is too long" || message.starts_with("prompt is too long:"))
        .then_some(InferenceError::ContextLength)
}
pub(super) fn check_sse(response: &reqwest::Response) -> Result<()> {
    if !response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("text/event-stream"))
        })
    {
        return Err(InferenceError::InvalidUpstream);
    }
    Ok(())
}
/// Incremental slice-based SSE framing: UTF-8 is decoded only on complete
/// lines, so codepoints, CRLF pairs, and frames may span arbitrary network
/// chunks. Wire bytes (including the LF half of CRLF) are bounded per frame
/// by `SSE_LIMIT`; a trailing LF after a frame boundary is conservatively
/// charged to the next frame.
#[derive(Default)]
pub(super) struct SseDecoder {
    line: Vec<u8>,
    data: Vec<u8>,
    size: usize,
    skip_lf: bool,
    started: bool,
}
impl SseDecoder {
    pub(super) fn new() -> Self {
        Self::default()
    }
    pub(super) fn next_frame(&mut self, input: &mut &[u8]) -> Result<Option<Vec<u8>>> {
        while !input.is_empty() {
            if self.skip_lf {
                self.skip_lf = false;
                if input[0] == b'\n' {
                    *input = &input[1..];
                    self.size = self
                        .size
                        .checked_add(1)
                        .ok_or(InferenceError::InvalidUpstream)?;
                    if self.size > SSE_LIMIT {
                        return Err(InferenceError::InvalidUpstream);
                    }
                    continue;
                }
            }
            let Some(eol) = input.iter().position(|&b| b == b'\r' || b == b'\n') else {
                self.size = self
                    .size
                    .checked_add(input.len())
                    .ok_or(InferenceError::InvalidUpstream)?;
                if self.size > SSE_LIMIT {
                    return Err(InferenceError::InvalidUpstream);
                }
                self.line.extend_from_slice(input);
                *input = &[];
                return Ok(None);
            };
            let consumed = eol + 1;
            self.size = self
                .size
                .checked_add(consumed)
                .ok_or(InferenceError::InvalidUpstream)?;
            if self.size > SSE_LIMIT {
                return Err(InferenceError::InvalidUpstream);
            }
            let term = input[eol];
            let segment = &input[..eol];
            *input = &input[consumed..];
            self.skip_lf = term == b'\r';
            let frame = if self.line.is_empty() {
                finish_sse_line(segment, &mut self.data, &mut self.size, &mut self.started)?
            } else {
                self.line.extend_from_slice(segment);
                let res = finish_sse_line(
                    &self.line,
                    &mut self.data,
                    &mut self.size,
                    &mut self.started,
                );
                self.line.clear();
                res?
            };
            if let Some(frame) = frame {
                return Ok(Some(frame));
            }
        }
        Ok(None)
    }
    #[cfg(test)]
    pub(super) fn push(&mut self, byte: u8) -> Result<Option<Vec<u8>>> {
        let mut slice = std::slice::from_ref(&byte);
        self.next_frame(&mut slice)
    }
}
fn finish_sse_line(
    raw: &[u8],
    data: &mut Vec<u8>,
    size: &mut usize,
    started: &mut bool,
) -> Result<Option<Vec<u8>>> {
    let line = std::str::from_utf8(raw).map_err(|_| InferenceError::InvalidUpstream)?;
    let line = if !*started {
        line.strip_prefix('\u{feff}').unwrap_or(line)
    } else {
        line
    };
    *started = true;
    if line.is_empty() {
        *size = 0;
        if data.is_empty() {
            return Ok(None);
        }
        data.pop();
        return Ok(Some(std::mem::take(data)));
    }
    let (field, value) = line.split_once(':').unwrap_or((line, ""));
    if field == "data" {
        let value = value.strip_prefix(' ').unwrap_or(value);
        data.extend_from_slice(value.as_bytes());
        data.push(b'\n');
    }
    Ok(None)
}
pub(super) fn frames(response: reqwest::Response) -> impl Stream<Item = Result<Value>> + Send {
    frames_with(response, |data| frame_json(&data))
}

pub(super) fn frame_json(data: &[u8]) -> Result<Value> {
    serde_json::from_slice(data).map_err(|_| InferenceError::InvalidUpstream)
}

pub(super) fn frames_with<T: Send>(
    response: reqwest::Response,
    decode: impl Fn(Vec<u8>) -> Result<T> + Send,
) -> impl Stream<Item = Result<T>> + Send {
    async_stream::try_stream! {
        let mut stream = response.bytes_stream();
        let mut decoder = SseDecoder::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(transport)?;
            let mut rest = chunk.as_ref();
            while let Some(data) = decoder.next_frame(&mut rest)? {
                yield decode(data)?;
            }
        }
        // A protocol's explicit terminal event must cause the consumer to return first.
        Err(TRANSPORT)?;
    }
}
pub(super) fn string(value: &Value) -> Result<&str> {
    value.as_str().ok_or(InferenceError::InvalidUpstream)
}
pub(super) fn nonempty(value: &Value) -> Result<String> {
    let s = string(value)?;
    if s.is_empty() {
        Err(InferenceError::InvalidUpstream)
    } else {
        Ok(s.into())
    }
}
pub(super) fn fields(value: &Value, allowed: &[&str]) -> Result<()> {
    let object = value.as_object().ok_or(InferenceError::InvalidUpstream)?;
    if object.iter().any(|(k, v)| {
        !allowed.contains(&k.as_str())
            && !v.is_null()
            && v.as_array().is_none_or(|v| !v.is_empty())
            && v.as_str() != Some("")
    }) {
        return Err(InferenceError::InvalidUpstream);
    }
    Ok(())
}
pub(super) fn usage(value: &Value) -> Result<crate::inference::types::Usage> {
    super::metering::anthropic(value)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn structured_error_codes_precede_diagnostic_text() {
        use serde_json::json;
        for (error, expected) in [
            (
                json!({"code":"rate_limit_exceeded","message":"Client said prompt is too long"}),
                Some(InferenceError::Busy),
            ),
            (
                json!({"code":"overloaded_error","message":"Client said maximum context length"}),
                Some(InferenceError::Overloaded),
            ),
            (
                json!({"code":"unrelated_error","type":"overloaded_error","message":"prompt is too long"}),
                None,
            ),
            (
                json!({"code":402,"type":"overloaded_error","message":"prompt is too long"}),
                None,
            ),
            (
                json!({"type":"invalid_request_error","message":"Client said prompt is too long"}),
                None,
            ),
            (json!({"message":"prompt is too long"}), None),
            (
                json!({"code":"context_length_exceeded","message":"SECRET"}),
                Some(InferenceError::ContextLength),
            ),
        ] {
            assert_eq!(classified_error(&json!({"error":error})), expected);
        }
    }

    #[test]
    fn context_text_fallback_is_only_anthropic_invalid_request_prefix() {
        use serde_json::json;
        assert_eq!(
            anthropic_error(
                &json!({"error":{"type":"invalid_request_error","message":"prompt is too long: 123 tokens"}})
            ),
            Some(InferenceError::ContextLength)
        );
        for error in [
            json!({"type":"invalid_request_error","message":"Client quoted prompt is too long"}),
            json!({"type":"rate_limit_error","message":"prompt is too long"}),
            json!({"code":"unrelated_error","type":"invalid_request_error","message":"prompt is too long"}),
            json!({"code":"rate_limit_exceeded","type":"invalid_request_error","message":"prompt is too long"}),
        ] {
            assert_eq!(
                anthropic_error(&json!({"error":error})),
                classified_error(&json!({"error":error}))
            );
        }
    }

    #[tokio::test]
    async fn native_transport_drop_cancels_body_and_frames() {
        use axum::{
            Router,
            body::{Body, Bytes},
            http::Response,
        };
        use std::{convert::Infallible, sync::Arc, time::Duration};
        struct Guard(Arc<tokio::sync::Notify>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.notify_one();
            }
        }
        for streaming in [false, true] {
            let dropped = Arc::new(tokio::sync::Notify::new());
            let began = Arc::new(tokio::sync::Notify::new());
            let d = dropped.clone();
            let b = began.clone();
            let app = Router::new().fallback(move || {
                let guard = Guard(d.clone()); let began = b.clone();
                async move {
                    let stream = async_stream::stream! {
                        let _guard = guard; began.notify_one();
                        yield Ok::<_,Infallible>(Bytes::from_static(b"data: {\"type\":\"ping\"}\n\n"));
                        std::future::pending::<()>().await;
                    };
                    Response::builder().header("content-type","text/event-stream").body(Body::from_stream(stream)).unwrap()
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let task = tokio::spawn(async move {
                axum::serve(listener, app).await.unwrap();
            });
            let response = reqwest::Client::builder()
                .no_proxy()
                .build()
                .unwrap()
                .get(url)
                .send()
                .await
                .unwrap();
            if streaming {
                let mut stream = Box::pin(frames(response));
                assert!(stream.next().await.unwrap().is_ok());
                drop(stream);
            } else {
                let mut future = Box::pin(body(response));
                tokio::select! { _ = &mut future => panic!("body unexpectedly completed"), _ = began.notified() => {} }
                drop(future);
            }
            let cancelled = tokio::time::timeout(Duration::from_secs(3), dropped.notified()).await;
            task.abort();
            assert!(cancelled.is_ok(), "consumer drop must cancel upstream");
        }
    }
    #[test]
    fn malformed_utf8_and_usage_are_rejected() {
        let mut d = SseDecoder::new();
        d.push(0xff).unwrap();
        assert!(d.push(b'\n').is_err());
        assert!(usage(&serde_json::json!({"input_tokens":-1})).is_err());
        assert!(usage(&serde_json::json!("bad")).is_err());
        assert_eq!(
            usage(&Value::Null).unwrap(),
            crate::inference::types::Usage::default()
        );
    }
    #[test]
    fn framing_utf8_crlf_multiline_and_bound() {
        let wire =
            "\u{feff}:comment\r\ndata: {\r\ndata: \"text\":\"世界\"}\r\n\r\ndata: second\r\n\r\n";
        // Whole-slice and every chunk size (including 1-byte and CRLF-splitting)
        // must produce the exact same frames.
        for chunk_len in [1, 2, 3, 7, wire.len()] {
            let mut d = SseDecoder::new();
            let mut frames = vec![];
            for chunk in wire.as_bytes().chunks(chunk_len) {
                let mut rest = chunk;
                while let Some(v) = d.next_frame(&mut rest).unwrap() {
                    frames.push(v);
                }
            }
            assert_eq!(frames.len(), 2, "chunk_len={chunk_len}");
            assert_eq!(
                serde_json::from_slice::<Value>(&frames[0]).unwrap()["text"],
                "世界"
            );
            assert_eq!(frames[1], b"second");
        }
        let mut d = SseDecoder::new();
        for _ in 0..SSE_LIMIT {
            d.push(b'x').unwrap();
        }
        assert!(d.push(b'x').is_err());
        // CRLF counts both CR and LF wire bytes against SSE_LIMIT.
        let mut d = SseDecoder::new();
        let line = b"data: a\r\n";
        let repeats = SSE_LIMIT / line.len();
        for _ in 0..repeats {
            let mut rest = &line[..];
            assert!(d.next_frame(&mut rest).unwrap().is_none());
        }
        let rem = SSE_LIMIT - repeats * line.len();
        let mut fill = vec![b'x'; rem];
        let mut rest = fill.as_slice();
        assert!(d.next_frame(&mut rest).unwrap().is_none());
        fill.truncate(1);
        let mut over = fill.as_slice();
        assert!(d.next_frame(&mut over).is_err());
    }
}
