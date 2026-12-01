//! A refusal the client can read. An answer sent while the client is still
//! sending its body (an official SDK streams a multipart upload) ends with
//! the connection closed on an unread body, which an HTTP client such as
//! the Node SDK's reports as a connection error instead of the status. So
//! when the gateway answers with an error status and nobody read the body
//! to its end, this layer first reads and drops what is left of it, a
//! bounded amount for a bounded time, then answers.
//!
//! Bounds: until [`READ_BYTES`] are reached (the chunk that crosses the
//! bound is read whole, as hyper buffered it; each empty chunk counts one
//! byte, so a stream of them ends too), within [`READ_TIME`], per refused
//! request; a longer or slower body is answered with the rest unread. A
//! request makes at most one such read, after its answer was decided, and
//! holds nothing else while it runs: no permit, lock, database connection
//! or buffer beyond the chunk in hand. What is read is dropped as it
//! arrives: never kept, parsed, logged or counted as request content.
//!
//! Not read:
//! - a body that ended or failed, or that the handler still holds (a task
//!   it handed the body to keeps reading it);
//! - a `413` or `408`: the body is too large or too slow by the gateway's
//!   own decision, so reading on would not end sooner;
//! - a request with `Expect: 100-continue` whose body nobody polled: its
//!   client waits for the answer before it sends, so reading would only
//!   start the upload (once polled, the client was told to send, and it is
//!   read like any other);
//! - an HTTP/2 request: an unread stream ends with a stream reset the
//!   client reads as such, never by closing the connection;
//! - a success: the handler read what it needed.
//!
//! The read happens outside the request's span and metrics: its time is in
//! no latency histogram.
use std::{
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    body::{Body, Bytes},
    extract::Request,
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::Response,
};
use http_body::{Body as _, Frame, SizeHint};

/// How much of a refused request's unread body is read before the answer.
pub(crate) const READ_BYTES: usize = 64 * 1024;
/// How long a refused request's unread body is read before the answer.
pub(crate) const READ_TIME: Duration = Duration::from_secs(1);

/// The request body, shared between the handler and this layer: the layer
/// reads it only once the handler has dropped its handle.
struct Shared {
    body: Body,
    /// The body ended or failed: nothing more to read.
    ended: bool,
    /// Someone polled the body (for `Expect: 100-continue`, the moment the
    /// client is told to send).
    polled: bool,
}

struct Tracked(Arc<Mutex<Shared>>);

impl http_body::Body for Tracked {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let mut shared = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        shared.polled = true;
        let polled = Pin::new(&mut shared.body).poll_frame(cx);
        if matches!(polled, Poll::Ready(None | Some(Err(_)))) {
            shared.ended = true;
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        let shared = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        shared.ended || shared.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .body
            .size_hint()
    }
}

fn expects_continue(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::EXPECT)
        .iter()
        .any(|v| v.as_bytes().eq_ignore_ascii_case(b"100-continue"))
}

fn reads_on(status: StatusCode) -> bool {
    (status.is_client_error() || status.is_server_error())
        && !matches!(
            status,
            StatusCode::PAYLOAD_TOO_LARGE | StatusCode::REQUEST_TIMEOUT
        )
}

/// The layer: see the module documentation.
pub(crate) async fn read_refused_body(request: Request, next: Next) -> Response {
    if request.version() == axum::http::Version::HTTP_2 {
        return next.run(request).await;
    }
    let continues = expects_continue(request.headers());
    let (parts, body) = request.into_parts();
    let shared = Arc::new(Mutex::new(Shared {
        body,
        ended: false,
        polled: false,
    }));
    let request = Request::from_parts(parts, Body::new(Tracked(shared.clone())));
    let response = next.run(request).await;
    if reads_on(response.status())
        && let Ok(shared) = Arc::try_unwrap(shared)
    {
        let shared = shared
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let unread = !shared.ended && !shared.body.is_end_stream();
        if unread && (shared.polled || !continues) {
            drop_unread(shared.body).await;
        }
    }
    response
}

/// Reads and drops what is left of `body`, within the bounds.
async fn drop_unread(body: Body) {
    use futures_util::StreamExt;
    let _ = tokio::time::timeout(READ_TIME, async {
        let mut chunks = body.into_data_stream();
        let mut left = READ_BYTES;
        while let Some(Ok(chunk)) = chunks.next().await {
            let Some(rest) = left.checked_sub(chunk.len().max(1)) else {
                return;
            };
            left = rest;
        }
    })
    .await;
}

#[cfg(test)]
mod tests;
