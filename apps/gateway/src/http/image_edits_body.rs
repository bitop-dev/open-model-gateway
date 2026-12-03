//! `POST /v1/images/edits`, whose multipart body carries the images
//! themselves, under its own cap (`GATEWAY_MAX_BODY_BYTES_IMAGE_EDITS`) and
//! the replica's image buffer (`inference::image_buffer`), shared with the
//! image input routes, so one key's share covers both.
//!
//! The JSON form (`application/json`) goes through the image input routes'
//! own body step (`http::image_input_body`): their cap
//! (`GATEWAY_MAX_BODY_BYTES_IMAGE_INPUT`), the pre-parse bound that sets
//! aside at most 20 image data URLs of at most 5 MiB decoded each, and the
//! extensions `protocols::file_input` resolves `file_id` images with.
//!
//! For the multipart form, in order, before a byte of the body is read:
//! authentication and the client labels; a type other than
//! `multipart/form-data` or JSON is refused (400);
//! a declared length over the cap is refused for good (413, the limit
//! named), as is a length the cap allows but no buffer could hold. A body
//! up to the shared text limit, or without `Content-Length`, takes nothing
//! from the buffer and is held to the text limit as it streams (413 past
//! it). A larger one takes its declared length, rounded up to whole MiB,
//! from the buffer and the key's share, or is answered 503 with
//! `Retry-After` (`image_input_busy`) while they are spent; it is then read
//! in full under the image routes' deadlines (408) and its share is kept
//! until the response body ends or is dropped. The cap is at most one key's
//! share (`ImageEditLimits`), so every body under it can be admitted. One
//! copy of the body is held: it is read into a buffer of its declared
//! length frame by frame, and the parsed request and the upstream body are
//! slices of it.
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request, State},
    http::{StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};

use bytes::{Bytes, BytesMut};

use super::{Holding, authenticate_engine, client_labels, read_deadline};
use crate::{
    inference::{
        Engine,
        image_buffer::{Admission, ImageBuffer, LargeBody, TEXT_BODY_BYTES},
    },
    metrics::METRICS,
    store::Store,
};

pub(super) fn routes(store: &Store, engine: &Engine, buffer: ImageBuffer) -> Router<Store> {
    let cap = engine.limits().image_edits.body_bytes;
    let state = (buffer, cap, engine.limits().request_timeout);
    Router::new()
        .route(
            "/v1/images/edits",
            post(crate::protocols::image_edits::handle),
        )
        .layer(DefaultBodyLimit::max(cap))
        .route_layer(middleware::from_fn_with_state(state, image_edits_body))
        .route_layer(middleware::from_fn(client_labels))
        .route_layer(middleware::from_fn_with_state(
            store.clone(),
            authenticate_engine,
        ))
}

/// A body over the edit cap, or more than the buffer could ever hold:
/// nothing of it was read, and sending it again cannot succeed.
fn too_large(cap: usize) -> Response {
    METRICS.image_input_refused("too_large");
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        axum::Json(serde_json::json!({"error":{
            "message": format!("Request body larger than this gateway's image edit limit of {cap} bytes"),
            "type": "invalid_request_error",
            "code": "payload_too_large",
            "param": null,
        }})),
    )
        .into_response()
}

fn multipart(request: &Request) -> bool {
    request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|t| t.trim().eq_ignore_ascii_case("multipart/form-data"))
}

async fn image_edits_body(
    State((buffer, cap, request_timeout)): State<(ImageBuffer, usize, Duration)>,
    request: Request,
    next: Next,
) -> Response {
    // Authentication ran first (`routes`): the key is known.
    let Some(key) = request
        .extensions()
        .get::<crate::auth::Principal>()
        .map(|principal| principal.key_id)
    else {
        return crate::protocols::invalid_request();
    };
    // The JSON form carries its images as data URLs or file references,
    // like the image input routes: the same budget, deadlines, structure
    // bound and buffer, and the extensions `file_input` resolves with.
    if super::json_content_type(request.headers()) {
        // The edits cap holds too: a declared length over it is refused for
        // good, naming it, before a byte is read.
        let declared = request
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if declared.is_some_and(|n| n > cap as u64) {
            return too_large(cap);
        }
        return super::image_input_body(State((buffer, request_timeout)), request, next).await;
    }
    if !multipart(&request) {
        return crate::protocols::invalid_request();
    }
    let length = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.parse::<u64>().ok().and_then(|n| usize::try_from(n).ok()));
    let length = match length {
        // An unreadable length cannot be held to anything.
        Some(None) => return crate::protocols::invalid_request(),
        Some(Some(n)) if n > cap => return too_large(cap),
        Some(Some(n)) if n > TEXT_BODY_BYTES => n,
        _ => {
            let timed_out = Arc::new(AtomicBool::new(false));
            let (parts, body) = request.into_parts();
            let body = axum::body::Body::new(read_deadline::ReadDeadline::with_flag(
                axum::body::Body::new(http_body_util::Limited::new(body, TEXT_BODY_BYTES)),
                read_deadline::ReadLimits::SMALL,
                timed_out.clone(),
            ));
            let response = next.run(Request::from_parts(parts, body)).await;
            if timed_out.load(Ordering::Acquire) && response.status() != StatusCode::REQUEST_TIMEOUT
            {
                return read_deadline::timeout_response("/v1/images/edits");
            }
            return response;
        }
    };
    let permit = match buffer.reserve(length, key) {
        Admission::Large(permit) => permit,
        Admission::TooLarge => return too_large(cap),
        Admission::Busy => {
            METRICS.image_input_refused("busy");
            return crate::protocols::image_input_busy();
        }
        Admission::KeyShare => {
            METRICS.image_input_refused("key_share");
            return crate::protocols::image_input_busy();
        }
        Admission::Text => return crate::protocols::invalid_request(),
    };
    let (mut parts, body) = request.into_parts();
    parts.extensions.insert(LargeBody(permit.length));
    let limits = buffer.limits();
    // At the latest once the request can no longer be running (its body,
    // the engine's timeout and settlement), the share is back, whether or
    // not anyone still reads the response.
    permit
        .release_after(limits.body_total + request_timeout + crate::inference::SETTLEMENT_DEADLINE);
    let body = axum::body::Body::new(read_deadline::ReadDeadline::new(
        axum::body::Body::new(http_body_util::Limited::new(body, permit.length)),
        limits,
    ));
    let bytes = match read(body, permit.length).await {
        Ok(bytes) => bytes,
        Err(error) => {
            let response = crate::protocols::large_body_read_failed(&*error);
            match response.status() {
                StatusCode::REQUEST_TIMEOUT => METRICS.image_input_refused("timeout"),
                StatusCode::PAYLOAD_TOO_LARGE => METRICS.image_input_refused("too_large"),
                _ => {}
            }
            return response;
        }
    };
    next.run(Request::from_parts(parts, axum::body::Body::from(bytes)))
        .await
        .map(|body| {
            axum::body::Body::new(Holding {
                body,
                _permit: permit,
            })
        })
}

/// The whole body, into one buffer of its declared length: each frame is
/// copied in and dropped, so the body is never held twice (`length` is
/// already bounded by the cap and reserved from the buffer).
async fn read(mut body: axum::body::Body, length: usize) -> Result<Bytes, axum::BoxError> {
    let mut bytes = BytesMut::with_capacity(length);
    while let Some(frame) = http_body_util::BodyExt::frame(&mut body).await {
        if let Ok(data) = frame?.into_data() {
            bytes.extend_from_slice(&data);
        }
    }
    Ok(bytes.freeze())
}

#[cfg(all(test, feature = "integration-tests"))]
mod tests;
