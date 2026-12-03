//! Request-body read deadlines (`BodyDeadline` → `408 Request Timeout`).
//!
//! Every route that reads a request body applies either the large-image limits
//! (`inference::image_buffer::BODY_IDLE`, `BODY_MIN_RATE`, `BODY_TOTAL`) or
//! one of [`ReadLimits`]'s presets (small JSON/form bodies, medium uploads,
//! streamed file uploads), so a stalled or trickled body cannot pin a
//! listener connection slot indefinitely.
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    body::{Body, Bytes},
    extract::{Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use tokio::time::{Instant, Sleep};

use crate::inference::image_buffer::{
    BODY_IDLE, BODY_RATE_ALLOWANCE, BodyDeadline, ImageInputLimits, TEXT_BODY_BYTES,
};

/// Bounds on how slowly a request body may arrive once polled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ReadLimits {
    /// Longest pause between non-empty data frames.
    pub(crate) idle: Duration,
    /// Longest total time from the first poll until the body ends.
    pub(crate) total: Duration,
    /// Minimum average byte rate from the first poll (`0` disables the rate
    /// floor, leaving `idle` and `total`).
    pub(crate) min_rate: usize,
    /// Initial byte allowance for the rate floor.
    pub(crate) rate_allowance: usize,
}

impl ReadLimits {
    /// Longest time a small (up to 2 MiB) body may take in total.
    pub(crate) const SMALL_TOTAL: Duration = Duration::from_secs(60);
    /// Slowest average rate for uploads larger than 2 MiB (64 KiB/s, ~512 kbps).
    pub(crate) const UPLOAD_MIN_RATE: usize = 64 * 1024;
    /// Initial allowance matching [`BODY_IDLE`] (10 s at [`Self::UPLOAD_MIN_RATE`]),
    /// so a brief pause before the first chunk never fails early while a
    /// trickled upload still breaches near the idle bound.
    pub(crate) const UPLOAD_RATE_ALLOWANCE: usize = Self::UPLOAD_MIN_RATE * 10;

    /// Standard bound for small JSON, form, management, and SCIM bodies
    /// (up to [`TEXT_BODY_BYTES`]).
    pub(crate) const SMALL: Self = Self {
        idle: BODY_IDLE,
        total: Self::SMALL_TOTAL,
        min_rate: 0,
        rate_allowance: 0,
    };

    /// The image-input large-body bounds (`inference::image_buffer`).
    pub(crate) fn from_image_input(limits: ImageInputLimits) -> Self {
        Self {
            idle: limits.body_idle,
            total: limits.body_total,
            min_rate: limits.body_min_rate,
            rate_allowance: BODY_RATE_ALLOWANCE,
        }
    }

    /// Bounds sized for a route with maximum body size `bytes`: [`Self::SMALL`]
    /// up to 2 MiB, or idle + rate floor + proportional total (capped at
    /// `UPLOAD_DEADLINE`) above that.
    pub(crate) fn for_body_limit(bytes: usize) -> Self {
        if bytes <= TEXT_BODY_BYTES {
            return Self::SMALL;
        }
        let max_secs = crate::filestore::upload::UPLOAD_DEADLINE.as_secs();
        let secs = u64::try_from(bytes.div_ceil(Self::UPLOAD_MIN_RATE).saturating_add(10))
            .unwrap_or(max_secs)
            .clamp(180, max_secs);
        Self {
            idle: BODY_IDLE,
            total: Duration::from_secs(secs),
            min_rate: Self::UPLOAD_MIN_RATE,
            rate_allowance: Self::UPLOAD_RATE_ALLOWANCE,
        }
    }

    /// Bounds for streamed file uploads (`POST /v1/files` and the dashboard
    /// upload, up to `GATEWAY_FILES_MAX_BYTES`, at most `UPLOAD_DEADLINE`).
    pub(crate) fn file_upload() -> Self {
        Self {
            idle: BODY_IDLE,
            total: crate::filestore::upload::UPLOAD_DEADLINE,
            min_rate: Self::UPLOAD_MIN_RATE,
            rate_allowance: Self::UPLOAD_RATE_ALLOWANCE,
        }
    }
}

struct Armed {
    started: Instant,
    received: u64,
    next: Pin<Box<Sleep>>,
    total: Pin<Box<Sleep>>,
}

/// A request body that must keep arriving once polled. Its read fails with
/// [`BodyDeadline`] (`408`) at the first of: `total` since the first poll; no
/// non-empty frame for `idle`; or (when `min_rate > 0`) the bytes received,
/// plus `rate_allowance`, falling short of `min_rate` × the time since the
/// first poll. The floor counts from the first poll, so a pause spends the
/// slack the body built up and cannot be renewed by a burst.
///
/// Timers are armed lazily on the first poll that does not immediately finish
/// the body, so unpolled bodies (GET, early auth refusals, `Expect:
/// 100-continue` before continuation, WebSocket upgrades) and single-packet
/// complete bodies allocate no timers.
pub(crate) struct ReadDeadline {
    body: Body,
    limits: ReadLimits,
    armed: Option<Armed>,
    timed_out: Option<Arc<AtomicBool>>,
}

impl ReadDeadline {
    pub(super) fn new(body: Body, limits: ImageInputLimits) -> Self {
        Self::with_limits(body, ReadLimits::from_image_input(limits))
    }

    pub(crate) fn with_limits(body: Body, limits: ReadLimits) -> Self {
        Self {
            body,
            limits,
            armed: None,
            timed_out: None,
        }
    }

    pub(crate) fn with_flag(body: Body, limits: ReadLimits, timed_out: Arc<AtomicBool>) -> Self {
        Self {
            body,
            limits,
            armed: None,
            timed_out: Some(timed_out),
        }
    }

    /// When the rate floor breaks with no further byte, if enabled.
    fn floor_at(limits: ReadLimits, started: Instant, received: u64) -> Option<Instant> {
        if limits.min_rate == 0 {
            return None;
        }
        let covered =
            received.saturating_add(limits.rate_allowance as u64) as f64 / limits.min_rate as f64;
        Some(started + Duration::from_secs_f64(covered.min(86_400.0)))
    }

    /// The next breach after a frame at `at`: the idle bound or the floor.
    fn deadline_after(limits: ReadLimits, started: Instant, received: u64, at: Instant) -> Instant {
        let idle = at + limits.idle;
        match Self::floor_at(limits, started, received) {
            Some(floor) => idle.min(floor),
            None => idle,
        }
    }

    fn arm(limits: ReadLimits, received: u64) -> Armed {
        let started = Instant::now();
        let next = Self::deadline_after(limits, started, received, started);
        Armed {
            started,
            received,
            next: Box::pin(tokio::time::sleep_until(next)),
            total: Box::pin(tokio::time::sleep_until(started + limits.total)),
        }
    }

    fn breach(&self) -> Poll<Option<Result<http_body::Frame<Bytes>, axum::BoxError>>> {
        if let Some(flag) = &self.timed_out {
            flag.store(true, Ordering::Release);
        }
        Poll::Ready(Some(Err(Box::new(BodyDeadline))))
    }
}

impl http_body::Body for ReadDeadline {
    type Data = Bytes;
    // Unwrap inner `axum::Error` to `BoxError` so `Body::new(ReadDeadline)` does
    // not double-wrap `axum::Error` and break `Bytes`/`Json` `LengthLimitError`
    // (`413`) downcasting in `axum-core`.
    type Error = axum::BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, axum::BoxError>>> {
        let this = self.get_mut();
        if this.armed.is_none() {
            match Pin::new(&mut this.body).poll_frame(cx) {
                Poll::Ready(None) => return Poll::Ready(None),
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e.into_inner()))),
                Poll::Ready(Some(Ok(frame))) => {
                    if !this.body.is_end_stream() {
                        let len = frame.data_ref().map_or(0, Bytes::len) as u64;
                        this.armed = Some(Self::arm(this.limits, len));
                    }
                    return Poll::Ready(Some(Ok(frame)));
                }
                Poll::Pending => {
                    let armed = this.armed.insert(Self::arm(this.limits, 0));
                    if armed.total.as_mut().poll(cx).is_ready()
                        || armed.next.as_mut().poll(cx).is_ready()
                    {
                        return this.breach();
                    }
                    return Poll::Pending;
                }
            }
        }
        let limits = this.limits;
        let Some(armed) = this.armed.as_mut() else {
            return Poll::Pending;
        };
        if armed.total.as_mut().poll(cx).is_ready() {
            return this.breach();
        }
        if let Poll::Ready(frame) = Pin::new(&mut this.body).poll_frame(cx) {
            let data_len = frame
                .as_ref()
                .and_then(|f| f.as_ref().ok())
                .and_then(http_body::Frame::data_ref)
                .map_or(0, Bytes::len);
            armed.received = armed.received.saturating_add(data_len as u64);
            let now = Instant::now();
            if frame.as_ref().is_some_and(Result::is_ok)
                && !this.body.is_end_stream()
                && Self::floor_at(limits, armed.started, armed.received).is_some_and(|at| at < now)
            {
                return this.breach();
            }
            if data_len > 0 {
                let next = Self::deadline_after(limits, armed.started, armed.received, now);
                armed.next.as_mut().reset(next);
            }
            return Poll::Ready(frame.map(|r| r.map_err(axum::Error::into_inner)));
        }
        if armed.next.as_mut().poll(cx).is_ready() {
            return this.breach();
        }
        Poll::Pending
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

/// The `408 Request Timeout` answer for `path`, in that API family's own
/// error envelope and with `Connection: close` so the stalled socket closes
/// and frees its connection slot immediately.
pub(crate) fn timeout_response(path: &str) -> Response {
    if super::anthropic_path(path) {
        crate::protocols::messages::large_body_refusal(crate::protocols::body_timeout())
    } else if path == "/scim" || path.starts_with("/scim/") {
        crate::scim::body_timeout()
    } else if path == "/api" || path.starts_with("/api/") {
        let mut response = (
            StatusCode::REQUEST_TIMEOUT,
            axum::Json(serde_json::json!({
                "error": {
                    "code": "408",
                    "message": "The request body did not arrive in time",
                    "reason": "request_timeout",
                }
            })),
        )
            .into_response();
        response
            .headers_mut()
            .insert(header::CONNECTION, HeaderValue::from_static("close"));
        response
    } else {
        crate::protocols::body_timeout()
    }
}

/// Middleware that wraps a request body with [`ReadDeadline`] under `limits`
/// and maps a deadline breach to `408 Request Timeout` in the route's error
/// shape, even when an inner extractor converts body errors to `400`.
pub(crate) async fn enforce(
    State(limits): State<ReadLimits>,
    request: Request,
    next: Next,
) -> Response {
    let path = request.uri().path().to_owned();
    let timed_out = Arc::new(AtomicBool::new(false));
    let (parts, body) = request.into_parts();
    let body = Body::new(ReadDeadline::with_flag(body, limits, timed_out.clone()));
    let response = next.run(Request::from_parts(parts, body)).await;
    if timed_out.load(Ordering::Acquire) && response.status() != StatusCode::REQUEST_TIMEOUT {
        return timeout_response(&path);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use tokio::sync::mpsc;

    const KIB: usize = 1024;

    /// Limits with a 64 KiB/s floor (the allowance then covers 2 s), a 10 s
    /// idle bound and a 60 s total.
    fn limits() -> ImageInputLimits {
        ImageInputLimits {
            body_idle: Duration::from_secs(10),
            body_total: Duration::from_secs(60),
            body_min_rate: 64 * KIB,
            ..ImageInputLimits::default()
        }
    }

    type Frames = mpsc::Sender<Result<http_body::Frame<Bytes>, std::io::Error>>;

    /// A body fed by the returned sender, read by a task that reports when
    /// its read ended and whether it was a deadline.
    fn reader(limits: ImageInputLimits) -> (Frames, tokio::task::JoinHandle<(Duration, bool)>) {
        let (tx, rx) = mpsc::channel(16);
        let stream = futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|frame| (frame, rx))
        });
        let body = ReadDeadline::new(Body::new(http_body_util::StreamBody::new(stream)), limits);
        let start = Instant::now();
        let task = tokio::spawn(async move {
            let mut body = body;
            loop {
                match body.frame().await {
                    None => return (start.elapsed(), false),
                    Some(Err(e)) => {
                        let deadline = crate::inference::image_buffer::is_body_deadline(&*e);
                        return (start.elapsed(), deadline);
                    }
                    Some(Ok(_)) => {}
                }
            }
        });
        (tx, task)
    }

    fn bytes(n: usize) -> Result<http_body::Frame<Bytes>, std::io::Error> {
        Ok(http_body::Frame::data(Bytes::from(vec![b' '; n])))
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_that_sends_nothing_fails_when_the_allowance_runs_out() {
        let (_tx, task) = reader(limits());
        let (at, deadline) = task.await.unwrap();
        assert!(deadline);
        // 128 KiB at 64 KiB/s: 2 s, well before the 10 s idle bound.
        assert_eq!(at, Duration::from_secs(2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_pause_spends_the_slack_and_a_burst_does_not_renew_it() {
        let (tx, task) = reader(limits());
        // 192 KiB at once: (192 + 128) KiB covers 5 s from the start.
        tx.send(bytes(192 * KIB)).await.unwrap();
        tokio::time::sleep(Duration::from_millis(4_900)).await;
        // Another 64 KiB at 4.9 s covers one more second: 6 s from the start,
        // not 4.9 s plus a fresh allowance.
        tx.send(bytes(64 * KIB)).await.unwrap();
        let (at, deadline) = task.await.unwrap();
        assert!(deadline);
        assert_eq!(at, Duration::from_secs(6));
    }

    #[tokio::test(start_paused = true)]
    async fn the_idle_bound_fires_when_the_floor_is_far_away() {
        let (tx, task) = reader(limits());
        // 1 MiB covers 18 s of the floor; the 10 s idle bound comes first.
        tx.send(bytes(1024 * KIB)).await.unwrap();
        let (at, deadline) = task.await.unwrap();
        assert!(deadline);
        assert_eq!(at, Duration::from_secs(10));
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_at_the_floor_arrives_in_full_and_the_total_still_ends_it() {
        let (tx, task) = reader(limits());
        for _ in 0..30 {
            tx.send(bytes(64 * KIB)).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        drop(tx);
        let (at, deadline) = task.await.unwrap();
        assert!(!deadline, "a body at the floor arrives");
        assert_eq!(at, Duration::from_secs(30));

        let (tx, task) = reader(ImageInputLimits {
            body_total: Duration::from_secs(5),
            ..limits()
        });
        let feed = tokio::spawn(async move {
            while tx.send(bytes(64 * KIB)).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });
        let (at, deadline) = task.await.unwrap();
        assert!(deadline);
        assert_eq!(at, Duration::from_secs(5));
        feed.abort();
    }

    fn reader_limits(limits: ReadLimits) -> (Frames, tokio::task::JoinHandle<(Duration, bool)>) {
        let (tx, rx) = mpsc::channel(16);
        let stream = futures::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|frame| (frame, rx))
        });
        let body =
            ReadDeadline::with_limits(Body::new(http_body_util::StreamBody::new(stream)), limits);
        let start = Instant::now();
        let task = tokio::spawn(async move {
            let mut body = body;
            loop {
                match body.frame().await {
                    None => return (start.elapsed(), false),
                    Some(Err(e)) => {
                        let deadline = crate::inference::image_buffer::is_body_deadline(&*e);
                        return (start.elapsed(), deadline);
                    }
                    Some(Ok(_)) => {}
                }
            }
        });
        (tx, task)
    }

    #[tokio::test(start_paused = true)]
    async fn small_limits_bound_idle_trickle_and_empty_frames() {
        // Stalled small body times out at `idle` (10 s).
        let (_tx, task) = reader_limits(ReadLimits::SMALL);
        let (at, deadline) = task.await.unwrap();
        assert!(deadline);
        assert_eq!(at, ReadLimits::SMALL.idle);

        // Empty frames do not extend the idle bound.
        let (tx, task) = reader_limits(ReadLimits::SMALL);
        let feed = tokio::spawn(async move {
            while tx.send(bytes(0)).await.is_ok() {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
        let (at, deadline) = task.await.unwrap();
        assert!(deadline);
        assert_eq!(at, ReadLimits::SMALL.idle);
        feed.abort();

        // Non-empty trickle never hits idle, but is cut at `total` (60 s).
        let (tx, task) = reader_limits(ReadLimits::SMALL);
        let feed = tokio::spawn(async move {
            while tx.send(bytes(1)).await.is_ok() {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let (at, deadline) = task.await.unwrap();
        assert!(deadline);
        assert_eq!(at, ReadLimits::SMALL.total);
        feed.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn file_upload_limits_allow_steady_upload_and_cut_stalled_or_trickled() {
        let upload = ReadLimits::file_upload();
        // Stalled upload cuts at idle (10 s).
        let (_tx, task) = reader_limits(upload);
        let (at, deadline) = task.await.unwrap();
        assert!(deadline);
        assert_eq!(at, BODY_IDLE);

        // 1-byte trickle every 2 s is cut by the rate floor near the 10 s grace.
        let (tx, task) = reader_limits(upload);
        let feed = tokio::spawn(async move {
            while tx.send(bytes(1)).await.is_ok() {
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
        let (at, deadline) = task.await.unwrap();
        assert!(deadline);
        assert!(at <= BODY_IDLE + Duration::from_millis(50), "{at:?}");
        feed.abort();

        // Steady upload at 128 KiB/s (above 64 KiB/s floor) finishes cleanly
        // even past the small-body total.
        let (tx, task) = reader_limits(upload);
        for _ in 0..90 {
            tx.send(bytes(128 * KIB)).await.unwrap();
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        drop(tx);
        let (at, deadline) = task.await.unwrap();
        assert!(!deadline);
        assert_eq!(at, Duration::from_secs(90));
    }

    #[test]
    fn for_body_limit_scales_by_size() {
        assert_eq!(
            ReadLimits::for_body_limit(TEXT_BODY_BYTES),
            ReadLimits::SMALL
        );
        let audio = ReadLimits::for_body_limit(26 * 1024 * 1024);
        assert_eq!(audio.idle, BODY_IDLE);
        assert_eq!(audio.min_rate, ReadLimits::UPLOAD_MIN_RATE);
        assert!(audio.total >= Duration::from_secs(416));
        let giant = ReadLimits::for_body_limit(usize::MAX);
        assert_eq!(giant.total, crate::filestore::upload::UPLOAD_DEADLINE);
    }

    #[tokio::test(start_paused = true)]
    async fn enforce_maps_stalled_extractors_to_408_in_each_route_shape() {
        use axum::{Json, Router, middleware, routing::post};
        use tower::ServiceExt;

        let short = ReadLimits {
            idle: Duration::from_millis(200),
            total: Duration::from_secs(2),
            min_rate: 0,
            rate_allowance: 0,
        };
        let app = Router::new()
            .route(
                "/v1/chat/completions",
                post(|_: Json<serde_json::Value>| async { StatusCode::OK }),
            )
            .route(
                "/v1/messages",
                post(|_: Json<serde_json::Value>| async { StatusCode::OK }),
            )
            .route(
                "/api/v1/workspaces/ws/keys",
                post(|_: Json<serde_json::Value>| async { StatusCode::OK }),
            )
            .route(
                "/scim/v2/Users",
                post(|_: Bytes| async { StatusCode::CREATED }),
            )
            .layer(middleware::from_fn_with_state(short, enforce));

        for (path, expected_content_type, check) in [
            (
                "/v1/chat/completions",
                "application/json",
                Box::new(|v: &serde_json::Value| {
                    v["error"]["code"] == "request_timeout"
                        && v["error"]["type"] == "invalid_request_error"
                }) as Box<dyn Fn(&serde_json::Value) -> bool>,
            ),
            (
                "/v1/messages",
                "application/json",
                Box::new(|v: &serde_json::Value| {
                    v["type"] == "error" && v["error"]["type"] == "invalid_request_error"
                }),
            ),
            (
                "/api/v1/workspaces/ws/keys",
                "application/json",
                Box::new(|v: &serde_json::Value| {
                    v["error"]["code"] == "408" && v["error"]["reason"] == "request_timeout"
                }),
            ),
            (
                "/scim/v2/Users",
                "application/scim+json",
                Box::new(|v: &serde_json::Value| v["status"] == "408"),
            ),
        ] {
            let pending =
                Body::from_stream(futures_util::stream::pending::<Result<Bytes, std::io::Error>>());
            let response = app
                .clone()
                .oneshot(
                    Request::post(path)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(pending)
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT, "{path}");
            assert_eq!(
                response.headers().get(header::CONNECTION).unwrap(),
                "close",
                "{path}"
            );
            assert_eq!(
                response.headers().get(header::CONTENT_TYPE).unwrap(),
                expected_content_type,
                "{path}"
            );
            let bytes = axum::body::to_bytes(response.into_body(), 4096)
                .await
                .unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert!(check(&value), "{path}: {value}");
        }

        // Malformed JSON (non-timeout body error) is never rewritten to 408.
        let response = app
            .oneshot(
                Request::post("/api/v1/workspaces/ws/keys")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from("{bad"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn read_deadline_preserves_length_limit_413_for_bytes_extractor() {
        use axum::extract::FromRequest;
        let inner = Body::new(http_body_util::Limited::new(Body::from(vec![b'x'; 64]), 16));
        let wrapped = Body::new(ReadDeadline::with_flag(
            inner,
            ReadLimits::SMALL,
            Arc::new(AtomicBool::new(false)),
        ));
        let req = Request::post("/v1/images/edits").body(wrapped).unwrap();
        let err = Bytes::from_request(req, &()).await.unwrap_err();
        assert_eq!(err.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }
}
