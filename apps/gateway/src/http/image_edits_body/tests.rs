//! `POST /v1/images/edits` through the real router, engine and OpenAI
//! adapter on PostgreSQL (#50): refusals before admission and before any
//! byte goes upstream, the image buffer share decided from headers and held
//! to the end of the response, settlement from reported usage, a route that
//! cannot edit never chosen, and the request's images, prompt and filenames
//! in no table, log line, metric or error body.
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use axum::{
    Router,
    body::{Body, Bytes},
    http::{Request, StatusCode, header},
    response::IntoResponse,
};
use futures_util::StreamExt as _;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

use crate::{
    governance::tests::db::{Fixture, fixture},
    inference::{
        Engine, EngineLimits,
        admission_validation_tests::{Server, add_deployment, issue_key, serve},
        image_buffer::{ImageInputLimits, MIB},
        image_edits::ImageEditLimits,
        images::fixtures::PNG_1X1,
    },
    metrics::METRICS,
    providers::{
        ProviderRegistry,
        openai::OpenAiAdapter,
        secrets::{Secret, SecretResolver},
    },
};

struct Resolves;
impl SecretResolver for Resolves {
    fn resolve(&self, _: &str) -> Result<Secret, crate::inference::error::InferenceError> {
        Secret::new("test-provider-key".into())
    }
}

#[derive(Default)]
struct Upstream {
    /// `(path, body)` of each upstream request.
    requests: Mutex<Vec<(String, Bytes)>>,
    hold: std::sync::atomic::AtomicBool,
    dropped: tokio::sync::Notify,
}

struct DropSignal(Arc<Upstream>);
impl Drop for DropSignal {
    fn drop(&mut self) {
        self.0.dropped.notify_one();
    }
}

fn upstream(state: Arc<Upstream>) -> Router {
    Router::new()
        .fallback(move |uri: axum::http::Uri, body: Bytes| {
            let state = state.clone();
            async move {
                state
                    .requests
                    .lock()
                    .unwrap()
                    .push((uri.path().to_owned(), body));
                if state.hold.load(Ordering::SeqCst) {
                    let signal = DropSignal(state.clone());
                    let stream = async_stream::stream! {
                        let _signal = signal;
                        yield Ok::<_, std::convert::Infallible>(Bytes::from_static(b"{"));
                        std::future::pending::<()>().await;
                    };
                    return Body::from_stream(stream).into_response();
                }
                axum::Json(json!({
                    "created": 1, "output_format": "png", "size": "1024x1024",
                    "data": [{"b64_json": PNG_1X1}],
                    "usage": {"input_tokens": 300,
                              "input_tokens_details": {"image_tokens": 291, "text_tokens": 9},
                              "output_tokens": 600, "total_tokens": 900}
                }))
                .into_response()
            }
        })
        .layer(axum::extract::DefaultBodyLimit::disable())
}

struct World {
    f: Fixture,
    token: String,
    router: Router,
    upstream: Arc<Upstream>,
    _servers: Vec<Server>,
    _counters: tokio::sync::MutexGuard<'static, ()>,
}

/// A world whose routes are OpenAI `upstream_models` in order, all priced.
async fn world(pool: PgPool, input: ImageInputLimits, cap: usize, models: &[&str]) -> World {
    let counters = crate::inference::image_buffer::ROUTER_TESTS.lock().await;
    let mut f = fixture(pool).await;
    let token = issue_key(&mut f).await;
    sqlx::query("UPDATE models SET supported_protocols=ARRAY['images']")
        .execute(&f.store.pool)
        .await
        .unwrap();
    sqlx::query("UPDATE deployments SET enabled=false WHERE model_id=$1")
        .bind(f.model)
        .execute(&f.store.pool)
        .await
        .unwrap();
    for (order, model) in models.iter().enumerate() {
        add_deployment(
            &f,
            "openai",
            "env:OMG_EDIT_TEST_KEY",
            None,
            model,
            order as i64,
        )
        .await;
    }
    let state = Arc::new(Upstream::default());
    let (base, mock) = serve(upstream(state.clone())).await;
    let mut registry = ProviderRegistry::default();
    registry
        .register(Arc::new(OpenAiAdapter::for_test(
            Arc::new(Resolves),
            format!("{base}/v1"),
        )))
        .unwrap();
    let engine = Engine::new(
        Arc::new(f.store.clone()),
        registry,
        EngineLimits {
            image_input: input,
            image_edits: ImageEditLimits { body_bytes: cap },
            ..EngineLimits::default()
        },
    )
    .unwrap();
    let router = crate::http::router_with_engine(f.store.clone(), None, engine);
    World {
        f,
        token,
        router,
        upstream: state,
        _servers: vec![mock],
        _counters: counters,
    }
}

async fn default_world(pool: PgPool) -> World {
    world(
        pool,
        ImageInputLimits::default(),
        ImageEditLimits::default().body_bytes,
        &["gpt-image-1.5"],
    )
    .await
}

const BOUNDARY: &str = "edit-test-boundary";

/// A form with `fields`, then `images` as `image[]` parts named
/// `filename`.
fn form(fields: &[(&str, &str)], images: &[&[u8]], filename: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, value) in fields {
        out.extend_from_slice(
            format!(
                "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            )
            .as_bytes(),
        );
    }
    for image in images {
        out.extend_from_slice(
            format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"image[]\"; filename=\"{filename}\"\r\nContent-Type: image/png\r\n\r\n")
                .as_bytes(),
        );
        out.extend_from_slice(image);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
    out
}

/// A PNG of `len` bytes: a real 1×1 header, then filler spelling `marker`.
fn png(len: usize, marker: &str) -> Vec<u8> {
    let mut bytes = crate::inference::images::decode_base64(PNG_1X1).unwrap();
    while bytes.len() < len {
        bytes.extend_from_slice(marker.as_bytes());
    }
    bytes.truncate(len.max(67));
    bytes
}

fn edit(prompt: &str, images: &[&[u8]]) -> Vec<u8> {
    form(
        &[("model", "company/smart"), ("prompt", prompt)],
        images,
        "photo.png",
    )
}

/// A body stream that counts the bytes the server pulls from it.
fn counted(bytes: Vec<u8>, pulled: Arc<AtomicUsize>) -> Body {
    let chunks: Vec<Bytes> = bytes
        .chunks(64 * 1024)
        .map(Bytes::copy_from_slice)
        .collect();
    Body::from_stream(futures_util::stream::iter(chunks.into_iter().map(
        move |chunk| {
            pulled.fetch_add(chunk.len(), Ordering::SeqCst);
            Ok::<_, std::convert::Infallible>(chunk)
        },
    )))
}

fn post(
    token: Option<&str>,
    content_type: &str,
    length: Option<usize>,
) -> axum::http::request::Builder {
    let mut request = Request::post("/v1/images/edits").header(header::CONTENT_TYPE, content_type);
    if let Some(length) = length {
        request = request.header(header::CONTENT_LENGTH, length);
    }
    if let Some(token) = token {
        request = request.header(header::AUTHORIZATION, format!("Bearer {token}"));
    }
    request
}

fn multipart() -> String {
    format!("multipart/form-data; boundary={BOUNDARY}")
}

async fn send_as(
    w: &World,
    token: Option<&str>,
    content_type: &str,
    body: Vec<u8>,
) -> (StatusCode, Option<String>, Value, usize) {
    let pulled = Arc::new(AtomicUsize::new(0));
    let response = w
        .router
        .clone()
        .oneshot(
            post(token, content_type, Some(body.len()))
                .body(counted(body, pulled.clone()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let retry = response
        .headers()
        .get(header::RETRY_AFTER)
        .map(|v| v.to_str().unwrap().to_owned());
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        retry,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        pulled.load(Ordering::SeqCst),
    )
}

async fn send(w: &World, body: Vec<u8>) -> (StatusCode, Option<String>, Value, usize) {
    send_as(w, Some(&w.token), &multipart(), body).await
}

async fn executions(w: &World) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM inference_executions")
        .fetch_one(&w.f.store.pool)
        .await
        .unwrap()
}

fn in_use() -> i64 {
    METRICS.image_input_buffer().0.get()
}

fn sent(w: &World) -> usize {
    w.upstream.requests.lock().unwrap().len()
}

#[dbtest::test]
async fn an_edit_is_sent_settled_and_leaves_no_trace_of_its_content(pool: PgPool) {
    let capture = crate::log_capture_test::Capture::start();
    let w = default_world(pool).await;
    let (image_canary, prompt_canary, name_canary) = (
        format!("img{}", Uuid::new_v4().simple()),
        format!("prompt{}", Uuid::new_v4().simple()),
        format!("name{}", Uuid::new_v4().simple()),
    );
    // A large body (past the text limit) and a small one.
    for len in [3 * MIB, 4096] {
        let image = png(len, &image_canary);
        let body = form(
            &[
                ("model", "company/smart"),
                ("prompt", &format!("add a hat {prompt_canary}")),
            ],
            &[&image],
            &format!("{name_canary}.png"),
        );
        let (status, _, value, _) = send(&w, body).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        assert_eq!(value["data"][0]["b64_json"], PNG_1X1);
        assert_eq!(
            value["usage"],
            json!({"input_tokens":300,"output_tokens":600,"total_tokens":900})
        );
        // Upstream: the gateway's own form with the image unchanged and no
        // client filename.
        let (path, upstream) = w.upstream.requests.lock().unwrap().last().unwrap().clone();
        assert_eq!(path, "/v1/images/edits");
        let text = String::from_utf8_lossy(&upstream);
        assert!(text.contains("filename=\"image-1.png\""));
        assert!(!text.contains(&name_canary));
        assert!(upstream.windows(image.len()).any(|w| w == image.as_slice()));
        assert_eq!(in_use(), 0, "the share is back once the response ended");
    }
    // Settled from the reported usage at the price's rates (1 USD per
    // million tokens each way): 300 input (image tokens included) + 600.
    let rows: Vec<(String, String, i64, Option<i64>)> = sqlx::query_as(
        "SELECT e.workload_kind,r.state,r.held_microusd,r.actual_microusd FROM inference_executions e JOIN governance_reservations r ON r.execution_id=e.id ORDER BY e.started_at",
    )
    .fetch_all(&w.f.store.pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2);
    for (kind, state, held, actual) in rows {
        assert_eq!(
            (kind.as_str(), state.as_str(), actual),
            ("images", "settled", Some(900))
        );
        assert!(held >= 900, "the hold covered the charge");
    }
    // Neither the image, the prompt nor the filename is in any table, the
    // metrics or the log.
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename",
    )
    .fetch_all(&w.f.store.pool)
    .await
    .unwrap();
    for table in tables {
        let rows: String = sqlx::query_scalar(&format!(
            "SELECT coalesce(jsonb_agg(to_jsonb(t)),'[]'::jsonb)::text FROM public.\"{table}\" t"
        ))
        .fetch_one(&w.f.store.pool)
        .await
        .unwrap();
        for canary in [&image_canary, &prompt_canary, &name_canary] {
            assert!(!rows.contains(canary.as_str()), "found in table {table}");
        }
    }
    let metrics = METRICS.render(None).await;
    for (name, text) in [("metrics", metrics), ("log", capture.text())] {
        for canary in [&image_canary, &prompt_canary, &name_canary] {
            assert!(!text.contains(canary.as_str()), "found in the {name}");
        }
    }
}

#[dbtest::test]
async fn every_refusal_answers_before_admission_and_sends_nothing(pool: PgPool) {
    let w = default_world(pool).await;
    let image = png(4096, "r");
    let named = |value: &Value| value["error"]["message"].as_str().map(str::to_owned);
    // Options outside the subset, by name; a remote-hosting response format.
    for (field, value) in [
        ("background", "transparent"),
        ("input_fidelity", "high"),
        ("output_format", "webp"),
        ("stream", "true"),
        ("user", "u"),
    ] {
        let body = form(
            &[("model", "company/smart"), ("prompt", "p"), (field, value)],
            &[&image],
            "a.png",
        );
        let (status, _, value, _) = send(&w, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {value}");
        assert_eq!(named(&value).as_deref(), Some(field));
    }
    let body = form(
        &[
            ("model", "company/smart"),
            ("prompt", "p"),
            ("response_format", "url"),
        ],
        &[&image],
        "a.png",
    );
    let (status, _, value, _) = send(&w, body).await;
    assert_eq!(
        (status, value["error"]["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("unsupported_capability"))
    );
    // A declared type that is not the bytes', a GIF, no image at all.
    let mut gif = form(&[("model", "company/smart"), ("prompt", "p")], &[], "");
    let tail = format!("--{BOUNDARY}--\r\n");
    gif.truncate(gif.len() - tail.len());
    gif.extend_from_slice(
        format!("--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"image\"; filename=\"a.gif\"\r\nContent-Type: image/gif\r\n\r\nGIF89a\x01\0\x01\0\r\n{tail}").as_bytes(),
    );
    for body in [gif, edit("p", &[])] {
        let (status, _, value, _) = send(&w, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        assert_eq!(named(&value).as_deref(), Some("image"));
    }
    // Not multipart: refused before a byte is read.
    let (status, _, _, pulled) =
        send_as(&w, Some(&w.token), "application/json", vec![b'{'; 3 * MIB]).await;
    assert_eq!((status, pulled), (StatusCode::BAD_REQUEST, 0));
    // No key, or a management token: refused before a byte is read.
    let (status, _, _, pulled) = send_as(&w, None, &multipart(), edit("p", &[&image])).await;
    assert_eq!((status, pulled), (StatusCode::UNAUTHORIZED, 0));
    let (status, _, _, pulled) = send_as(
        &w,
        Some("omg_admin_notakey"),
        &multipart(),
        edit("p", &[&image]),
    )
    .await;
    assert_eq!((status, pulled), (StatusCode::UNAUTHORIZED, 0));
    assert_eq!(executions(&w).await, 0, "nothing was admitted");
    assert_eq!(sent(&w), 0, "nothing was sent");
    assert_eq!(in_use(), 0);
}

#[dbtest::test]
async fn a_route_that_cannot_edit_is_refused_and_never_chosen(pool: PgPool) {
    // Only a non-GPT-image route: unsupported, before admission.
    let w = world(
        pool.clone(),
        ImageInputLimits::default(),
        ImageEditLimits::default().body_bytes,
        &["dall-e-3"],
    )
    .await;
    let (status, _, value, _) = send(&w, edit("p", &[&png(4096, "u")])).await;
    assert_eq!(
        (status, value["error"]["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("unsupported_capability"))
    );
    assert_eq!((executions(&w).await, sent(&w)), (0, 0));
    // An unsupported size makes the only route unable to serve it.
    sqlx::query("UPDATE deployments SET upstream_model='gpt-image-1.5' WHERE enabled")
        .execute(&w.f.store.pool)
        .await
        .unwrap();
    let body = form(
        &[
            ("model", "company/smart"),
            ("prompt", "p"),
            ("size", "512x512"),
        ],
        &[&png(4096, "u")],
        "a.png",
    );
    let (status, _, value, _) = send(&w, body).await;
    assert_eq!(
        (status, value["error"]["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("unsupported_capability"))
    );
    assert_eq!((executions(&w).await, sent(&w)), (0, 0));
    drop(w);
}

#[dbtest::test]
async fn failover_skips_a_route_that_cannot_edit(pool: PgPool) {
    let w = world(
        pool,
        ImageInputLimits::default(),
        ImageEditLimits::default().body_bytes,
        &["dall-e-3", "gpt-image-1.5"],
    )
    .await;
    let (status, _, value, _) = send(&w, edit("p", &[&png(4096, "f")])).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let upstream: Vec<String> = sqlx::query_scalar(
        "SELECT d.upstream_model FROM inference_executions e JOIN deployments d ON d.id=e.deployment_id",
    )
    .fetch_all(&w.f.store.pool)
    .await
    .unwrap();
    assert_eq!(
        upstream,
        ["gpt-image-1.5"],
        "one attempt, on the edit route"
    );
    assert_eq!(sent(&w), 1);
}

#[dbtest::test]
async fn the_cap_and_the_buffer_refuse_from_headers_and_give_the_share_back(pool: PgPool) {
    // An 8 MiB buffer: a key's share is 4 MiB, the edit cap 4 MiB.
    let input = ImageInputLimits {
        body_bytes: 4 * MIB,
        buffer_bytes: 8 * MIB,
        body_idle: std::time::Duration::from_secs(2),
        body_total: std::time::Duration::from_secs(10),
        ..ImageInputLimits::default()
    };
    let w = world(pool, input, 4 * MIB, &["gpt-image-1.5"]).await;
    let count = |reason| METRICS.image_input_refusal_count(reason);
    // Over the cap: a permanent 413 naming the limit, nothing read.
    let before = count("too_large");
    let (status, retry, value, pulled) = send(&w, edit("p", &[&png(4 * MIB + 1, "c")])).await;
    assert_eq!(
        (status, retry, pulled),
        (StatusCode::PAYLOAD_TOO_LARGE, None, 0)
    );
    assert!(
        value["error"]["message"]
            .as_str()
            .unwrap()
            .contains(&(4 * MIB).to_string()),
        "{value}"
    );
    assert_eq!(count("too_large"), before + 1);
    // Without a declared length the text limit holds as it streams.
    let body = edit("p", &[&png(3 * MIB, "s")]);
    let response = w
        .router
        .clone()
        .oneshot(
            post(Some(&w.token), &multipart(), None)
                .body(counted(body, Arc::new(AtomicUsize::new(0))))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    drop(response);
    // A stalled 3 MiB body holds 3 of the key's 4 MiB until its idle bound.
    let body = edit("p", &[&png(3 * MIB - 4096, "h")]);
    let first = Bytes::copy_from_slice(&body[..body.len() / 2]);
    let stalled = Body::from_stream(
        futures_util::stream::once(async move { Ok::<_, std::convert::Infallible>(first) })
            .chain(futures_util::stream::pending()),
    );
    let held = tokio::spawn(
        w.router.clone().oneshot(
            post(Some(&w.token), &multipart(), Some(body.len()))
                .body(stalled)
                .unwrap(),
        ),
    );
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(in_use(), 3 * MIB as i64);
    // The same key, another large body: its share is spent, 503, unread.
    let key_share = count("key_share");
    let (status, retry, _, pulled) = send(&w, body.clone()).await;
    assert_eq!(
        (status, retry.as_deref(), pulled),
        (StatusCode::SERVICE_UNAVAILABLE, Some("1"), 0)
    );
    assert_eq!(count("key_share"), key_share + 1);
    // The stalled body reaches its idle bound: 408, share back.
    let response = tokio::time::timeout(std::time::Duration::from_secs(8), held)
        .await
        .expect("the idle bound ends it")
        .unwrap()
        .unwrap();
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    drop(response);
    assert_eq!(in_use(), 0, "the share is back after the 408");
    // A client that goes away mid-upload: 400, share back.
    let broken = Body::from_stream(futures_util::stream::iter([
        Ok::<_, std::io::Error>(Bytes::copy_from_slice(&body[..body.len() / 2])),
        Err(std::io::Error::other("connection reset")),
    ]));
    let response = w
        .router
        .clone()
        .oneshot(
            post(Some(&w.token), &multipart(), Some(body.len()))
                .body(broken)
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    drop(response);
    assert_eq!(in_use(), 0, "the share is back after a failed read");
    assert_eq!((executions(&w).await, sent(&w)), (0, 0));
    // A refusal after the body was read (an option outside the subset)
    // gives its share back too.
    let large = form(
        &[
            ("model", "company/smart"),
            ("prompt", "p"),
            ("background", "auto"),
        ],
        &[&png(3 * MIB, "b")],
        "a.png",
    );
    let (status, _, _, _) = send(&w, large).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(in_use(), 0, "the share is back after the 400");
    // And a body that fits is admitted.
    let (status, _, value, _) = send(&w, body).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(in_use(), 0);
}

#[dbtest::test]
async fn a_client_that_goes_away_cancels_the_upstream_call(pool: PgPool) {
    let w = default_world(pool).await;
    w.upstream.hold.store(true, Ordering::SeqCst);
    let call = w.router.clone().oneshot(
        post(Some(&w.token), &multipart(), None)
            .body(Body::from(edit("p", &[&png(4096, "d")])))
            .unwrap(),
    );
    let _ = tokio::time::timeout(std::time::Duration::from_millis(500), call).await;
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        w.upstream.dropped.notified(),
    )
    .await
    .expect("dropping the request drops the upstream connection");
    assert_eq!(sent(&w), 1);
    // The attempt keeps its hold (no usage was reported).
    let held: Vec<(String, i64)> =
        sqlx::query_as("SELECT state, held_microusd FROM governance_reservations")
            .fetch_all(&w.f.store.pool)
            .await
            .unwrap();
    assert_eq!(held.len(), 1);
    assert_ne!(held[0].0, "settled", "unknown usage is not settled");
    assert!(held[0].1 > 0);
    assert_eq!(in_use(), 0);
}

/// The official OpenAI client's `images.edit`, single and array forms, and
/// its view of the refusals (`tests/image-edit-sdk-contracts.mjs`).
#[dbtest::test]
async fn the_official_sdk_edits_through_the_gateway(pool: PgPool) {
    let w = default_world(pool).await;
    let (base, _gateway) = serve(w.router.clone()).await;
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        tokio::process::Command::new("node")
            .arg(
                std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../tests/image-edit-sdk-contracts.mjs"),
            )
            .env("SDK_TEST_BASE_URL", &base)
            .env("SDK_TEST_API_KEY", &w.token)
            .env("SDK_TEST_PNG_BASE64", PNG_1X1)
            .env(
                "SDK_TEST_MASK_BASE64",
                crate::inference::images::fixtures::encode_base64(
                    &crate::inference::image_edits::fixtures::mask_png(),
                ),
            )
            .kill_on_drop(true)
            .output(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    // Two edits sent (the refusals sent nothing); the second carried both
    // images and the mask under the gateway's own names.
    let requests = w.upstream.requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 2);
    let second = String::from_utf8_lossy(&requests[1].1).into_owned();
    for name in ["image-1.png", "image-2.png", "mask.png"] {
        assert!(second.contains(&format!("filename=\"{name}\"")), "{name}");
    }
    assert_eq!(executions(&w).await, 2);
    assert_eq!(in_use(), 0);
}
