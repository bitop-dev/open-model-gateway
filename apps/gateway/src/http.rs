use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, MatchedPath, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{MethodRouter, get, post},
};
use serde_json::json;
use tower_http::limit::RequestBodyLimitLayer;
use tracing::Instrument;
use uuid::Uuid;

mod image_body_scan;
mod image_edits_body;
pub(crate) mod json_body;
mod json_structure;
pub(crate) use json_structure::inner_refusal;
pub use json_structure::{BodyWeight, TextBytes};
pub(crate) mod read_deadline;
pub(crate) mod refused_body;

use crate::{
    auth::Principal,
    identity::IdentityState,
    inference::{Engine, EngineLimits, types::WorkloadKind},
    protocols::{
        audio, batches, chat_completions, embeddings, files, images, messages, realtime, rerank,
        responses, systemone, videos,
    },
    providers::ProviderRegistry,
    store::Store,
    web::WebAssets,
};

#[derive(Clone, Copy)]
pub struct RequestId(pub Uuid);

#[derive(Clone, Copy)]
enum Protocol {
    OpenAi,
    Anthropic,
}

pub fn router(store: Store) -> Router {
    router_with_web(store, None)
}

pub fn router_with_web(store: Store, web: Option<WebAssets>) -> Router {
    let engine = Engine::new(
        Arc::new(store.clone()),
        ProviderRegistry::default(),
        EngineLimits::default(),
    )
    .expect("valid default engine limits");
    router_with_engine(store, web, engine)
}

pub fn router_with_engine(store: Store, web: Option<WebAssets>, engine: Engine) -> Router {
    build_router(store, web, engine, None)
}

pub fn router_with_identity(
    store: Store,
    web: Option<WebAssets>,
    engine: Engine,
    identity: IdentityState,
) -> Router {
    build_router(store, web, engine, Some(identity))
}

fn build_router(
    store: Store,
    web: Option<WebAssets>,
    engine: Engine,
    identity: Option<IdentityState>,
) -> Router {
    let inference = inference_routes(&store);
    // One image buffer for every large-body route, so a key's share
    // covers its image input and image edit bodies together.
    let buffer = crate::inference::image_buffer::ImageBuffer::new(engine.limits().image_input);
    let image_input = image_input_routes(&store, &engine, buffer.clone());
    let image_edits = image_edits_body::routes(&store, &engine, buffer);
    let workloads = workload_routes(&store, &engine);
    let jobs = job_routes(&store);

    let ready_web = web.clone();
    let (root, uploads) = dashboard_routes(identity);
    root.route("/health/live", get(live))
        .route(
            "/health/ready",
            get(move |State(store): State<Store>| readiness(store, ready_web.clone())),
        )
        .merge(inference)
        // Public installation logo (no session; same-origin for the sign-in page).
        .merge(crate::management::public_router())
        // WebSocket upgrade: authenticates itself (Bearer header or the key
        // subprotocol) before admission; no request body.
        .route("/v1/realtime", get(realtime::handle))
        .fallback(move |request: Request| {
            let web = web.clone();
            async move {
                match web {
                    Some(web) => web.serve(request).await,
                    None => not_found(),
                }
            }
        })
        .layer(RequestBodyLimitLayer::new(2 * 1024 * 1024))
        .merge(image_input)
        .merge(image_edits)
        .merge(workloads)
        .merge(jobs)
        .merge(uploads)
        .layer(Extension(engine))
        .layer(middleware::from_fn(request_context))
        .layer(middleware::from_fn(refused_body::read_refused_body))
        .with_state(store)
}

/// The generation endpoints under the shared 2 MiB body limit, behind the
/// client labels and engine-key authentication.
fn inference_routes(store: &Store) -> Router<Store> {
    Router::new()
        .route("/v1/models", get(models))
        .route(
            "/v1/embeddings",
            json_post(
                embeddings::handle,
                crate::inference::image_buffer::TEXT_BODY_BYTES,
                false,
            ),
        )
        // Explicitly unsupported realtime companions (never minted upstream).
        .route(
            "/v1/realtime/client_secrets",
            post(realtime::unsupported_route),
        )
        .route("/v1/realtime/calls", post(realtime::unsupported_route))
        .route_layer(middleware::from_fn_with_state(
            read_deadline::ReadLimits::SMALL,
            read_deadline::enforce,
        ))
        .route_layer(middleware::from_fn(client_labels))
        .route_layer(middleware::from_fn_with_state(
            store.clone(),
            authenticate_engine,
        ))
}

/// Chat Completions, Responses and Messages (generation and counting), whose
/// inline images may take a body past
/// the shared 2 MiB limit within the replica's image input budget
/// (`inference::image_buffer`). Authentication, then the client labels, run
/// before the budget is consulted and before any body byte is read.
fn image_input_routes(
    store: &Store,
    engine: &Engine,
    buffer: crate::inference::image_buffer::ImageBuffer,
) -> Router<Store> {
    let limits = engine.limits().image_input;
    let buffer = (buffer, engine.limits().request_timeout);
    Router::new()
        .route("/v1/chat/completions", post(chat_completions::handle))
        .route("/v1/responses", post(responses::handle))
        .route("/v1/messages", post(messages::handle))
        .route("/v1/messages/count_tokens", post(messages::count_tokens))
        .layer(DefaultBodyLimit::max(limits.body_bytes))
        .route_layer(middleware::from_fn_with_state(buffer, image_input_body))
        .route_layer(middleware::from_fn(client_labels))
        .route_layer(middleware::from_fn_with_state(
            store.clone(),
            authenticate_engine,
        ))
}

/// Holds a request's body to what the image input budget allows
/// (`inference::image_buffer`): the shared text limit, or its declared
/// length with its share of the budget, kept until the response body ends.
async fn image_input_body(
    State((buffer, request_timeout)): State<(
        crate::inference::image_buffer::ImageBuffer,
        Duration,
    )>,
    request: Request,
    next: Next,
) -> Response {
    use crate::inference::image_buffer::{Admission, LargeBody, TEXT_BODY_BYTES};
    use crate::metrics::METRICS;
    // The Messages routes answer in Anthropic's error shape.
    let anthropic = anthropic_path(request.uri().path());
    let shaped = |response: Response| {
        if anthropic {
            crate::protocols::messages::large_body_refusal(response)
        } else {
            response
        }
    };
    let length = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let (mut parts, body) = request.into_parts();
    // Files a request references take their share of the same buffer
    // (`protocols::file_input`).
    parts.extensions.insert(buffer.clone());
    // Authentication ran first (`image_input_routes`): the key is known.
    let Some(key) = parts
        .extensions
        .get::<crate::auth::Principal>()
        .map(|principal| principal.key_id)
    else {
        return shaped(crate::protocols::invalid_request());
    };
    match buffer.admit(length, key) {
        Admission::Text => admit_text_image_body(parts, body, next).await,
        Admission::TooLarge => {
            METRICS.image_input_refused("too_large");
            shaped(crate::protocols::image_input_too_large())
        }
        Admission::Busy => {
            METRICS.image_input_refused("busy");
            shaped(crate::protocols::image_input_busy())
        }
        Admission::KeyShare => {
            METRICS.image_input_refused("key_share");
            shaped(crate::protocols::image_input_busy())
        }
        // Refused as the handler's JSON extractor would refuse it, before a
        // body that could never be parsed is read and holds its share.
        Admission::Large(_) if !json_content_type(&parts.headers) => {
            shaped(crate::protocols::invalid_request())
        }
        Admission::Large(permit) => {
            parts.extensions.insert(LargeBody(permit.length));
            let limits = buffer.limits();
            // At the latest once the request can no longer be running (its
            // body, the engine's timeout and settlement), the share is back,
            // whether or not anyone still reads the response.
            permit.release_after(
                limits.body_total + request_timeout + crate::inference::SETTLEMENT_DEADLINE,
            );
            // The body is read in full under its deadlines, and what parsing
            // could turn into structure is measured before any parser runs
            // (`image_body_scan`): only image data may take it past the text
            // limit. The handler then parses these same bytes, uncopied.
            let body = axum::body::Body::new(read_deadline::ReadDeadline::new(
                axum::body::Body::new(http_body_util::Limited::new(body, permit.length)),
                limits,
            ));
            let bytes = match http_body_util::BodyExt::collect(body).await {
                Ok(collected) => collected.to_bytes(),
                Err(error) => {
                    let response = crate::protocols::large_body_read_failed(&error);
                    match response.status() {
                        StatusCode::REQUEST_TIMEOUT => METRICS.image_input_refused("timeout"),
                        StatusCode::PAYLOAD_TOO_LARGE => METRICS.image_input_refused("too_large"),
                        _ => {}
                    }
                    return shaped(response);
                }
            };
            // One pass: the bytes outside its image data, and the structure
            // it may parse into (`json_structure`).
            let scan = if anthropic {
                image_body_scan::messages_body(&bytes)
            } else {
                image_body_scan::chat_body(&bytes)
            };
            if scan.outside > TEXT_BODY_BYTES {
                METRICS.image_input_refused("too_large");
                return shaped(crate::protocols::payload_too_large());
            }
            if let Some(response) = json_structure::refusal(parts.uri.path(), scan.structure) {
                return response;
            }
            json_structure::record(&mut parts, scan.structure, scan.outside);
            let body = axum::body::Body::from(bytes);
            next.run(Request::from_parts(parts, body))
                .await
                .map(|body| {
                    axum::body::Body::new(Holding {
                        body,
                        _permit: permit,
                    })
                })
        }
    }
}

/// Reads and measures an `Admission::Text` image-input request body under the
/// shared text size and small-body read deadlines.
async fn admit_text_image_body(
    parts: axum::http::request::Parts,
    body: axum::body::Body,
    next: Next,
) -> Response {
    use crate::inference::image_buffer::TEXT_BODY_BYTES;
    // These routes parse only JSON, and their extractor (`http::json_body`)
    // refuses any other type unread: such a body goes to it unmeasured.
    if !json_content_type(&parts.headers) {
        return next.run(Request::from_parts(parts, body)).await;
    }
    let body = axum::body::Body::new(read_deadline::ReadDeadline::with_limits(
        axum::body::Body::new(http_body_util::Limited::new(body, TEXT_BODY_BYTES)),
        read_deadline::ReadLimits::SMALL,
    ));
    match json_structure::measured(parts, body, TEXT_BODY_BYTES).await {
        json_structure::Measured::Run(request) => next.run(request).await,
        json_structure::Measured::Refused(response) => response,
    }
}

/// Whether `Content-Type` is JSON exactly as Axum 0.8's `Json` extractor
/// decides it (`axum::json::json_content_type`, not exported): a parsed
/// `application/json`, or an `application/*` type with a `json` suffix.
pub(crate) fn json_content_type(headers: &HeaderMap) -> bool {
    let Some(mime) = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<mime::Mime>().ok())
    else {
        return false;
    };
    mime.type_() == "application"
        && (mime.subtype() == "json" || mime.suffix().is_some_and(|name| name == "json"))
}

/// A response body that keeps its request's share of the image input budget
/// until it ends or is dropped.
pub(crate) struct Holding {
    pub(crate) body: axum::body::Body,
    pub(crate) _permit: crate::inference::image_buffer::BufferPermit,
}
impl http_body::Body for Holding {
    type Data = axum::body::Bytes;
    type Error = axum::Error;
    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::pin::Pin::new(&mut self.get_mut().body).poll_frame(cx)
    }
    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

/// A POST route whose handler reads a JSON body, measured first
/// (`json_structure::bound`, given the route's byte limit and whether the
/// handler reads a body of any type as JSON). The measure wraps the handler
/// alone: never a method's 405 fallback, and always after the router's
/// authentication, so no body is read for a request that is not let in or
/// that no handler reads.
fn json_post<H, T>(handler: H, limit: usize, any_type: bool) -> MethodRouter<Store>
where
    H: axum::handler::Handler<T, Store>,
    T: 'static,
{
    post(axum::handler::Handler::layer(
        handler,
        middleware::from_fn_with_state((limit, any_type), json_structure::bound),
    ))
}

/// The non-generation workloads, each with its own configured body cap.
fn workload_routes(store: &Store, engine: &Engine) -> Router<Store> {
    // Non-generation workloads carry their own configured body caps instead
    // of the shared 2 MiB limit (transcriptions also cap the file part).
    let limits = engine.limits().workloads;
    let bytes = |kind: WorkloadKind| limits.body_bytes(kind).expect("workload body cap");
    let capped = |kind: WorkloadKind, route: MethodRouter<Store>| -> MethodRouter<Store> {
        let bytes = bytes(kind);
        route
            .layer::<_, std::convert::Infallible>(DefaultBodyLimit::max(bytes))
            .layer(RequestBodyLimitLayer::new(bytes))
            .layer(middleware::from_fn_with_state(
                read_deadline::ReadLimits::for_body_limit(bytes),
                read_deadline::enforce,
            ))
    };
    Router::new()
        .route(
            "/v1/images/generations",
            capped(
                WorkloadKind::Images,
                json_post(images::handle, bytes(WorkloadKind::Images), false),
            ),
        )
        .route(
            "/v1/rerank",
            capped(
                WorkloadKind::Rerank,
                json_post(rerank::handle, bytes(WorkloadKind::Rerank), false),
            ),
        )
        .route(
            "/v1/systemone",
            capped(
                WorkloadKind::Systemone,
                json_post(systemone::handle, bytes(WorkloadKind::Systemone), false),
            ),
        )
        .route(
            "/v1/audio/transcriptions",
            capped(
                WorkloadKind::AudioTranscriptions,
                post(audio::transcriptions),
            ),
        )
        .route(
            "/v1/audio/speech",
            capped(
                WorkloadKind::AudioSpeech,
                json_post(audio::speech, bytes(WorkloadKind::AudioSpeech), false),
            ),
        )
        .route_layer(middleware::from_fn(client_labels))
        .route_layer(middleware::from_fn_with_state(
            store.clone(),
            authenticate_engine,
        ))
}

/// The async-job endpoints (videos, files, batches), each with its own cap,
/// behind the client labels and gateway-key authentication.
fn job_routes(store: &Store) -> Router<Store> {
    // Async jobs (`crate::jobs`): video create and the streamed batch-file
    // upload have their own caps; everything else keeps 2 MiB.
    let job_limits = crate::jobs::limits();
    let cap = |bytes: usize,
               limits: read_deadline::ReadLimits,
               route: MethodRouter<Store>|
     -> MethodRouter<Store> {
        route
            .layer::<_, std::convert::Infallible>(DefaultBodyLimit::max(bytes))
            .layer(RequestBodyLimitLayer::new(bytes))
            .layer(middleware::from_fn_with_state(
                limits,
                read_deadline::enforce,
            ))
    };
    let file_bytes = crate::filestore::upload::limits().body_bytes();
    let small = 2 * 1024 * 1024;
    Router::new()
        .route(
            "/v1/videos",
            cap(
                job_limits.video_body_bytes,
                read_deadline::ReadLimits::for_body_limit(job_limits.video_body_bytes),
                // The video handler reads a loosely typed body as JSON (its
                // media type before any `;`): measured whatever its type.
                json_post(videos::create, job_limits.video_body_bytes, true).get(videos::list),
            ),
        )
        .route(
            "/v1/videos/{id}",
            cap(
                small,
                read_deadline::ReadLimits::SMALL,
                get(videos::retrieve).delete(videos::delete),
            ),
        )
        .route(
            "/v1/videos/{id}/content",
            cap(
                small,
                read_deadline::ReadLimits::SMALL,
                get(videos::content),
            ),
        )
        // Gateway-owned Files API on the encrypted file store (docs/files-api.md).
        .route(
            "/v1/files",
            cap(
                file_bytes,
                read_deadline::ReadLimits::file_upload(),
                post(files::upload).get(files::list),
            ),
        )
        .route(
            "/v1/files/{id}",
            cap(
                small,
                read_deadline::ReadLimits::SMALL,
                get(files::retrieve).delete(files::delete),
            ),
        )
        .route(
            "/v1/files/{id}/content",
            cap(small, read_deadline::ReadLimits::SMALL, get(files::content)),
        )
        .route(
            "/v1/batches",
            cap(
                small,
                read_deadline::ReadLimits::SMALL,
                json_post(batches::create, small, false).get(batches::list),
            ),
        )
        .route(
            "/v1/batches/{id}",
            cap(
                small,
                read_deadline::ReadLimits::SMALL,
                get(batches::retrieve),
            ),
        )
        .route(
            "/v1/batches/{id}/cancel",
            cap(
                small,
                read_deadline::ReadLimits::SMALL,
                post(batches::cancel),
            ),
        )
        .route_layer(middleware::from_fn(client_labels))
        .route_layer(middleware::from_fn_with_state(store.clone(), authenticate))
}

/// The identity and management routers (present only with an identity
/// configuration) and the dashboard upload router, in that order.
fn dashboard_routes(identity: Option<IdentityState>) -> (Router<Store>, Router<Store>) {
    let mut root = Router::new();
    // Dashboard file uploads carry their own cap (GATEWAY_FILES_MAX_BYTES).
    let mut uploads = Router::new();
    if let Some(identity) = identity {
        uploads = crate::management::upload_router(identity.clone());
        root = root
            .merge(crate::identity::router(identity.clone()))
            .merge(crate::management::router(identity));
    }
    (root, uploads)
}

/// Response extension: keep the handler's own `Cache-Control` (public,
/// non-personal content only, such as the installation logo).
#[derive(Clone, Copy, Debug)]
pub(crate) struct PublicCache;

/// The Anthropic-protocol routes: Anthropic error shapes and the `x-api-key`
/// credential form. Exact paths; a query (`?beta=true`) is not part of them.
fn anthropic_path(path: &str) -> bool {
    matches!(path, "/v1/messages" | "/v1/messages/count_tokens")
}

async fn request_context(mut request: Request, next: Next) -> Response {
    let messages = anthropic_path(request.uri().path());
    // Generate our own ID; do not reflect arbitrary client-supplied values into logs.
    // UUIDv7: time-ordered ids append to the partitioned history indexes.
    let id = Uuid::now_v7();
    request.extensions_mut().insert(RequestId(id));
    let request_id = id.to_string();
    let span = tracing::info_span!("http.request", request_id, method = %request.method());
    // Route templates only (never raw paths); unrouted/SPA requests share one label.
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", |path| path.as_str())
        .to_owned();
    let method = request.method().clone();
    async {
        let started = Instant::now();
        let mut response = next.run(request).await;
        if messages
            && matches!(
                response.status(),
                StatusCode::PAYLOAD_TOO_LARGE | StatusCode::METHOD_NOT_ALLOWED
            )
        {
            let allow = response.headers().get(header::ALLOW).cloned();
            response = crate::protocols::messages::http_error(response.status());
            if let Some(allow) = allow {
                response.headers_mut().insert(header::ALLOW, allow);
            }
        }
        crate::metrics::METRICS.observe_http(
            &method,
            &route,
            response.status().as_u16(),
            started.elapsed(),
        );
        response.headers_mut().insert(
            "x-request-id",
            HeaderValue::from_str(&request_id).expect("UUID is a valid header value"),
        );
        // Everything is uncacheable unless a handler marked it public (the logo).
        if response.extensions().get::<PublicCache>().is_none() {
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
        security_headers(&mut response);
        tracing::info!(
            status = response.status().as_u16(),
            header_latency_ms = started.elapsed().as_millis(),
            "response headers ready"
        );
        response
    }
    .instrument(span)
    .await
}

/// The SPA's policy: its own scripts, styles, fonts and API only (Vite emits
/// no inline script; `color-mode.js` is a file). Images may also be `data:` or
/// `blob:` (downloads, previews).
pub(crate) const SPA_CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
/// Everything else (JSON, files, the event stream): nothing may load from it.
pub(crate) const API_CSP: &str = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";

/// #142: no framing (clickjacking), no MIME sniffing, no referrers, and a
/// Content-Security-Policy on every response. A handler's own values win
/// (the installation logo sets a stricter sandboxed policy).
fn security_headers(response: &mut Response) {
    let html = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/html"));
    let headers = response.headers_mut();
    for (name, value) in [
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            header::CONTENT_SECURITY_POLICY,
            if html { SPA_CSP } else { API_CSP },
        ),
    ] {
        headers
            .entry(name)
            .or_insert(HeaderValue::from_static(value));
    }
}

fn credential(headers: &HeaderMap, protocol: Protocol) -> Option<&str> {
    let authorization_count = headers.get_all(header::AUTHORIZATION).iter().count();
    let api_key_count = headers.get_all("x-api-key").iter().count();
    if authorization_count > 1
        || api_key_count > 1
        || (authorization_count > 0 && api_key_count > 0)
    {
        return None;
    }
    if let Some(value) = headers.get(header::AUTHORIZATION) {
        let (scheme, token) = value.to_str().ok()?.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("bearer")
            || token.is_empty()
            || token.bytes().any(|b| b.is_ascii_whitespace())
        {
            return None;
        }
        return Some(token);
    }
    if matches!(protocol, Protocol::Anthropic) {
        return headers.get("x-api-key")?.to_str().ok();
    }
    None
}

/// Optional client labels (`X-Session-Id`, `X-Title`) for Logs, visible to
/// admission through a task-local scope. Never authorization input.
async fn client_labels(request: Request, next: Next) -> Response {
    crate::inference::client::ClientMetadata::from_headers(request.headers())
        .scope(next.run(request))
        .await
}

/// Live key authentication: jobs, files and every other route that returns
/// workspace data or starts work outside the inference engine.
async fn authenticate(State(store): State<Store>, request: Request, next: Next) -> Response {
    authenticate_with(store, request, next, false).await
}

/// Key authentication of inference-engine routes through the per-replica key
/// cache (`Store::authenticate_inference`); the engine's admission re-checks
/// authorization live before any upstream work.
async fn authenticate_engine(State(store): State<Store>, request: Request, next: Next) -> Response {
    authenticate_with(store, request, next, true).await
}

async fn authenticate_with(
    store: Store,
    mut request: Request,
    next: Next,
    cached: bool,
) -> Response {
    let protocol = if anthropic_path(request.uri().path()) {
        Protocol::Anthropic
    } else {
        Protocol::OpenAi
    };
    let Some(token) = credential(request.headers(), protocol) else {
        return unauthorized(protocol);
    };
    let authenticated = if cached {
        store.authenticate_inference(token).await
    } else {
        store.authenticate(token).await
    };
    match authenticated {
        Ok(Some(principal)) => {
            request.extensions_mut().insert(principal);
            next.run(request).await
        }
        Ok(None) => unauthorized(protocol),
        Err(_) => {
            tracing::error!("authentication database lookup failed");
            api_error(
                protocol,
                StatusCode::SERVICE_UNAVAILABLE,
                "api_error",
                "Authentication service unavailable",
            )
        }
    }
}

fn unauthorized(protocol: Protocol) -> Response {
    let mut response = api_error(
        protocol,
        StatusCode::UNAUTHORIZED,
        "authentication_error",
        "Invalid or missing API key",
    );
    response
        .headers_mut()
        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

async fn models(
    State(store): State<Store>,
    Extension(principal): Extension<Principal>,
) -> Response {
    match store.key_models(&principal).await {
        Ok(Some(models)) => Json(json!({"object": "list", "data": models})).into_response(),
        // The key is no longer valid (a stale key-cache hit): exactly the
        // authentication layer's refusal.
        Ok(None) => unauthorized(Protocol::OpenAi),
        Err(_) => {
            tracing::error!("model catalog database lookup failed");
            api_error(
                Protocol::OpenAi,
                StatusCode::SERVICE_UNAVAILABLE,
                "api_error",
                "Model catalog unavailable",
            )
        }
    }
}

/// Ready only when the database answers, the schema lineage exactly matches
/// this binary, and (if configured) the served web build is still intact.
/// Check names and ok/fail only; never error details.
async fn readiness(store: Store, web: Option<WebAssets>) -> Response {
    let checks = tokio::time::timeout(Duration::from_secs(2), store.readiness())
        .await
        .unwrap_or_default();
    let web_ok = web.as_ref().is_none_or(WebAssets::is_intact);
    let ready = checks.database && checks.schema && web_ok;
    let word = |ok: bool| if ok { "ok" } else { "fail" };
    let body = json!({
        "status": if ready { "ready" } else { "not_ready" },
        "checks": {
            "database": word(checks.database),
            "schema": if checks.database { word(checks.schema) } else { "unknown" },
            "web": if web.is_some() { word(web_ok) } else { "disabled" },
            // Always "ok" (#203): a refused approval stops startup, so a
            // replica that answers has loaded only permitted approvals. Kept
            // so monitors and dashboards that read the field keep working.
            "local_upstream_approvals": "ok",
        },
    });
    let status = if ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(body)).into_response()
}

/// `GET /health/live`: the process answers. No database or other check, so
/// it fails only when the process can no longer serve at all. Also served on
/// the metrics listener, whose own small cap the public traffic never fills
/// (`crate::connections`), so liveness stays answerable while the public
/// listener is at its cap.
pub async fn live() -> Json<serde_json::Value> {
    Json(json!({"status": "ok"}))
}

pub(crate) fn not_found() -> Response {
    api_error(
        Protocol::OpenAi,
        StatusCode::NOT_FOUND,
        "not_found_error",
        "Route not found",
    )
}

fn api_error(protocol: Protocol, status: StatusCode, kind: &str, message: &str) -> Response {
    let body = match protocol {
        Protocol::OpenAi => {
            json!({"error": {"message": message, "type": kind, "param": null, "code": kind}})
        }
        Protocol::Anthropic => {
            json!({"type": "error", "error": {"type": kind, "message": message}})
        }
    };
    (status, Json(body)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, to_bytes};
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt;

    #[tokio::test]
    async fn a_large_body_content_type_is_judged_as_axum_json_judges_it() {
        use axum::extract::FromRequest;
        for value in [
            "application/json",
            "application/json; charset=utf-8",
            "APPLICATION/JSON",
            "application/vnd.api+json",
            "application/json+xml",
            "application/jsonx",
            "application/json ; charset=utf-8",
            "application/json;;",
            "application/json; charset",
            "application/json; =x",
            "application/a+json; x",
            "application/+json",
            "application/a@+json",
            "text/json",
            "text/plain",
            "",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_str(value).unwrap());
            let request = Request::builder()
                .header(header::CONTENT_TYPE, value)
                .body(Body::from("{}"))
                .unwrap();
            let axum_accepts = axum::Json::<serde_json::Value>::from_request(request, &())
                .await
                .is_ok();
            assert_eq!(json_content_type(&headers), axum_accepts, "{value:?}");
        }
        assert!(!json_content_type(&HeaderMap::new()));
    }

    fn app() -> Router {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .unwrap();
        router(Store::new(pool))
    }

    #[tokio::test]
    async fn messages_outer_rejections_keep_anthropic_shapes_with_beta_query() {
        // main authenticates before method dispatch. A credential-free GET
        // must retain its 401, including when a query is present. A body over
        // 2 MiB is judged after authentication, as on every image input
        // route (no length check before the key), so without one it is 401;
        // with a key, a body past the image input cap is Anthropic's 413.
        for (uri, method, bytes, status, kind) in [
            ("/v1/messages", "GET", 0, 401, "authentication_error"),
            (
                "/v1/messages?beta=true",
                "GET",
                0,
                401,
                "authentication_error",
            ),
            (
                "/v1/messages?beta=true",
                "POST",
                2 * 1024 * 1024 + 1,
                401,
                "authentication_error",
            ),
        ] {
            let response = app()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header("content-length", bytes)
                        .body(Body::from(vec![b'x'; bytes]))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), status);
            if status == 401 {
                assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
            }
            let bytes = to_bytes(response.into_body(), 2048).await.unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(value["type"], "error");
            assert_eq!(value["error"]["type"], kind);
            assert!(value["error"]["message"].as_str().unwrap().len() <= 1024);
        }
    }

    #[tokio::test]
    async fn messages_reachable_method_rejection_is_anthropic_shaped() {
        // Exercise the post-authentication method router in isolation. The
        // public router above must still authenticate before reaching it.
        let app = Router::new()
            .route("/v1/messages", post(|| async { StatusCode::OK }))
            .layer(middleware::from_fn(request_context));
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/v1/messages?beta=true")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(response.headers()[header::ALLOW], "POST");
        let bytes = to_bytes(response.into_body(), 2048).await.unwrap();
        let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(value["type"], "error");
        assert_eq!(value["error"]["type"], "invalid_request_error");
    }

    #[tokio::test]
    async fn liveness_does_not_need_database_and_overrides_request_id() {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/health/live")
                    .header("x-request-id", "untrusted")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(Uuid::parse_str(response.headers()["x-request-id"].to_str().unwrap()).is_ok());
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }

    #[tokio::test]
    async fn all_inference_routes_require_authentication() {
        for (path, method) in [
            ("/v1/models", "GET"),
            ("/v1/chat/completions", "POST"),
            ("/v1/responses", "POST"),
            ("/v1/messages", "POST"),
            ("/v1/embeddings", "POST"),
            ("/v1/rerank", "POST"),
            ("/v1/systemone", "POST"),
            ("/v1/images/generations", "POST"),
            ("/v1/audio/transcriptions", "POST"),
            ("/v1/audio/speech", "POST"),
            // Async jobs: every route, including reads, is key-authenticated.
            ("/v1/videos", "POST"),
            ("/v1/videos", "GET"),
            ("/v1/videos/video_00000000000000000000000000000000", "GET"),
            (
                "/v1/videos/video_00000000000000000000000000000000",
                "DELETE",
            ),
            (
                "/v1/videos/video_00000000000000000000000000000000/content",
                "GET",
            ),
            ("/v1/files", "POST"),
            ("/v1/files", "GET"),
            ("/v1/files/file-00000000000000000000000000000000", "GET"),
            ("/v1/files/file-00000000000000000000000000000000", "DELETE"),
            (
                "/v1/files/file-00000000000000000000000000000000/content",
                "GET",
            ),
            ("/v1/batches", "POST"),
            ("/v1/batches", "GET"),
            ("/v1/batches/batch_00000000000000000000000000000000", "GET"),
            (
                "/v1/batches/batch_00000000000000000000000000000000/cancel",
                "POST",
            ),
        ] {
            let response = app()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .method(method)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
            let body: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap())
                    .unwrap();
            assert_eq!(body["error"]["type"], "authentication_error");
            if path == "/v1/messages" {
                assert_eq!(body["type"], "error");
            }
        }
    }

    /// #497: with no pooled connection in time, key authentication answers
    /// exactly as before (503 api_error) and is counted once with its cause.
    #[tokio::test]
    async fn a_key_lookup_without_a_connection_is_recorded_and_answers_as_before() {
        use crate::db::{
            accounting_failure::tests::labels,
            diagnostics::{self, Handle},
        };
        let pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(200))
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .unwrap();
        let app = router(Store::new(pool));
        let token = crate::auth::NewApiKey::generate().unwrap().token;
        // A cached engine route and a live route.
        for path in ["/v1/models", "/v1/files"] {
            let handle = Handle::new();
            let request = Request::builder()
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap();
            let response = diagnostics::scope(handle.clone(), app.clone().oneshot(request))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
            let body: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap())
                    .unwrap();
            assert_eq!(
                body,
                json!({"error": {"message": "Authentication service unavailable", "type": "api_error", "param": null, "code": "api_error"}})
            );
            assert_eq!(
                labels(&handle.signals()),
                [("key_authentication", "pool_timeout")],
                "{path}"
            );
        }
    }

    #[tokio::test]
    async fn readiness_is_structured_and_fails_closed_without_database() {
        let pool = PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(200))
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .unwrap();
        let response = router(Store::new(pool))
            .oneshot(
                Request::builder()
                    .uri("/health/ready")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body: serde_json::Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(
            body,
            json!({"status":"not_ready","checks":{"database":"fail","schema":"unknown","web":"disabled","local_upstream_approvals":"ok"}})
        );
    }

    #[tokio::test]
    async fn requests_are_counted_by_route_template_not_raw_path() {
        let before = crate::metrics::METRICS.render(None).await;
        assert!(!before.contains("/not-a-route-for-metrics"));
        app()
            .oneshot(
                Request::builder()
                    .uri("/not-a-route-for-metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        app()
            .oneshot(
                Request::builder()
                    .uri("/health/live")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let after = crate::metrics::METRICS.render(None).await;
        assert!(!after.contains("/not-a-route-for-metrics"));
        assert!(after.contains(r#"route="unmatched",status="404""#));
        assert!(after.contains(r#"route="/health/live",status="200""#));
    }

    #[tokio::test]
    async fn unknown_route_is_not_a_fake_success() {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri("/not-a-route")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn audio_routes_reject_bad_credentials_before_parsing() {
        // Every workload kind now has a served route; audio is key-authenticated
        // before any multipart/JSON parsing.
        for path in ["/v1/audio/transcriptions", "/v1/audio/speech"] {
            let response = app()
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(path)
                        .header(header::AUTHORIZATION, "Bearer synthetic")
                        .header(header::CONTENT_TYPE, "multipart/form-data")
                        .body(Body::from("not a form"))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
        }
    }

    #[test]
    fn header_schemes_are_strict_and_ambiguous_credentials_are_rejected() {
        let mut headers = HeaderMap::new();
        headers.insert("x-api-key", HeaderValue::from_static("abc"));
        assert_eq!(credential(&headers, Protocol::Anthropic), Some("abc"));
        assert_eq!(credential(&headers, Protocol::OpenAi), None);
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer def"),
        );
        assert_eq!(credential(&headers, Protocol::Anthropic), None);
        headers.remove("x-api-key");
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("bEaReR def"),
        );
        assert_eq!(credential(&headers, Protocol::OpenAi), Some("def"));
        headers.append(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer other"),
        );
        assert_eq!(credential(&headers, Protocol::OpenAi), None);
    }
}
