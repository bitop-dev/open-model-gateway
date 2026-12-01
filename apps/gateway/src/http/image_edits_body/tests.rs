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
    /// Answer without `input_tokens_details` (image tokens unknown).
    no_details: std::sync::atomic::AtomicBool,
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
                let mut usage = json!({"input_tokens": 300,
                          "input_tokens_details": {"image_tokens": 291, "text_tokens": 9},
                          "output_tokens": 600, "total_tokens": 900});
                if state.no_details.load(Ordering::SeqCst) {
                    usage
                        .as_object_mut()
                        .unwrap()
                        .remove("input_tokens_details");
                }
                axum::Json(json!({
                    "created": 1, "output_format": "png", "size": "1024x1024",
                    "data": [{"b64_json": PNG_1X1}],
                    "usage": usage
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
    world_priced(pool, input, cap, models, Some(true)).await
}

/// [`world`] whose routes also get a v3 price ([`image_price`]) with or
/// without the image line, or (`None`) keep only their v1 price.
async fn world_priced(
    pool: PgPool,
    input: ImageInputLimits,
    cap: usize,
    models: &[&str],
    v3: Option<bool>,
) -> World {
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
        let deployment = add_deployment(
            &f,
            "openai",
            "env:OMG_EDIT_TEST_KEY",
            None,
            model,
            order as i64,
        )
        .await;
        if let Some(image_line) = v3 {
            image_price(&f, deployment, image_line).await;
        }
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

/// A v3 images price, published after the route's v1 price (so it is the
/// latest): $1/M text input, $2/M image input (with `image_line`), $1/M
/// output, free images and requests, cache categories not applicable;
/// input and output limits 1000 tokens.
async fn image_price(f: &Fixture, deployment: Uuid, image_line: bool) {
    let mut lines = vec![
        json!({"meter":"input_tokens","microusd_per_batch":"1000000","batch":1000000,"unit_label":"/M tokens","sku_label":"Text input"}),
        json!({"meter":"output_tokens","microusd_per_batch":"1000000","batch":1000000,"unit_label":"/M tokens","sku_label":"Output"}),
        json!({"meter":"cache_read_tokens","not_applicable":true}),
        json!({"meter":"cache_write_tokens","not_applicable":true}),
        json!({"meter":"cache_write_5m_tokens","not_applicable":true}),
        json!({"meter":"cache_write_1h_tokens","not_applicable":true}),
        json!({"meter":"output_images","microusd_per_batch":"0","batch":1,"unit_label":"/image","sku_label":"Image"}),
        json!({"meter":"requests","microusd_per_batch":"0","batch":1,"unit_label":"/request","sku_label":"Request"}),
    ];
    if image_line {
        lines.push(json!({"meter":"input_image_tokens","microusd_per_batch":"2000000","batch":1000000,"unit_label":"/M tokens","sku_label":"Image input"}));
    }
    // Later than every earlier price of the route, so it is the latest.
    sqlx::query("INSERT INTO deployment_prices(id,deployment_id,input_token_limit,output_token_limit,pricing_version,price_lines,max_units,created_at) SELECT $1,$2,1000,1000,3,$3,'{}',greatest(clock_timestamp(),max(created_at)+interval '1 second') FROM deployment_prices WHERE deployment_id=$2")
        .bind(Uuid::new_v4())
        .bind(deployment)
        .bind(json!(lines))
        .execute(&f.store.pool)
        .await
        .unwrap();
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

/// What a refusal decided before the body is read may still pull: the
/// HTTP layer reads and drops up to its bound before answering
/// (`http::refused_body`), here the bound and the 64 KiB chunk that
/// crosses it. Nothing of it is parsed, buffered or admitted.
const DROPPED: usize = crate::http::refused_body::READ_BYTES + 64 * 1024;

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
    // Settled from the reported usage at the price's rates: 9 text tokens
    // at $1/M, 291 image tokens at $2/M, 600 output at $1/M. The hold is
    // both input rates on the 1000-token input limit plus the output limit.
    type Row = (
        String,
        String,
        i64,
        Option<i64>,
        bool,
        Option<i64>,
        Option<Value>,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT e.workload_kind,r.state,r.held_microusd,r.actual_microusd,r.image_edit,r.input_image_tokens,r.cost_components FROM inference_executions e JOIN governance_reservations r ON r.execution_id=e.id ORDER BY e.started_at",
    )
    .fetch_all(&w.f.store.pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 2);
    for (kind, state, held, actual, edit, image, components) in rows {
        assert_eq!(
            (kind.as_str(), state.as_str(), actual, edit, image),
            ("images", "settled", Some(9 + 582 + 600), true, Some(291))
        );
        let components = components.unwrap();
        assert_eq!(components["input_image_tokens_microusd"], "582");
        assert_eq!(components["uncached_input_microusd"], "9");
        assert_eq!(
            held,
            1000 + 2000 + 1000,
            "the hold covers an all-image input"
        );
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
async fn user_is_a_label_and_the_omissions_are_never_forwarded(pool: PgPool) {
    let w = default_world(pool).await;
    let label = format!("label{}", Uuid::new_v4().simple());
    let image = png(4096, "u");
    let body = form(
        &[
            ("model", "company/smart"),
            ("prompt", "p"),
            ("user", &label),
            ("partial_images", "0"),
            ("stream", "false"),
        ],
        &[&image],
        "a.png",
    );
    let (status, _, value, _) = send(&w, body).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    // The provider gets the gateway's own form: no label, no omitted option.
    let (path, upstream) = w.upstream.requests.lock().unwrap().last().unwrap().clone();
    assert!(
        !path.contains(&label),
        "the label reached the provider's path"
    );
    let text = String::from_utf8_lossy(&upstream);
    for absent in [
        label.as_str(),
        "name=\"user\"",
        "partial_images",
        "name=\"stream\"",
    ] {
        assert!(!text.contains(absent), "{absent} reached the provider");
    }
    // The label is the request's Logs session.
    let session: Option<String> =
        sqlx::query_scalar("SELECT client_session_id FROM inference_executions")
            .fetch_one(&w.f.store.pool)
            .await
            .unwrap();
    assert_eq!(session.as_deref(), Some(label.as_str()));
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
        ("partial_images", "1"),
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
    // Neither multipart nor JSON: refused before a byte is read, then at
    // most the layer's bound read and dropped.
    let (status, _, _, pulled) =
        send_as(&w, Some(&w.token), "text/plain", vec![b'{'; 3 * MIB]).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(pulled <= DROPPED, "{pulled}");
    // A large JSON body that is not image data is refused by the pre-parse
    // bound (413), before any parser runs.
    let (status, _, _, _) =
        send_as(&w, Some(&w.token), "application/json", vec![b'{'; 3 * MIB]).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    // No key, or a management token: refused before a byte is read, then
    // at most the layer's bound read and dropped.
    let (status, _, _, pulled) = send_as(&w, None, &multipart(), edit("p", &[&image])).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(pulled <= DROPPED, "{pulled}");
    let (status, _, _, pulled) = send_as(
        &w,
        Some("omg_admin_notakey"),
        &multipart(),
        edit("p", &[&image]),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(pulled <= DROPPED, "{pulled}");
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
    // The same key, another large body: its share is spent, 503, nothing
    // buffered (at most the layer's bound read and dropped).
    let key_share = count("key_share");
    let (status, retry, _, pulled) = send(&w, body.clone()).await;
    assert_eq!(
        (status, retry.as_deref()),
        (StatusCode::SERVICE_UNAVAILABLE, Some("1"))
    );
    assert!(pulled <= DROPPED, "{pulled}");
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

/// A route whose latest price does not rate image input tokens (its price
/// written before the meter, then a new one without the line) still serves
/// image generation exactly as before, and refuses an edit by name before
/// admission; once a price with the line is the latest, the edit is taken.
#[dbtest::test]
async fn an_old_price_serves_generation_and_refuses_edits_by_name(pool: PgPool) {
    let w = world_priced(
        pool,
        ImageInputLimits::default(),
        ImageEditLimits::default().body_bytes,
        &["gpt-image-1.5"],
        None,
    )
    .await;
    let deployment: Uuid = sqlx::query_scalar(
        "SELECT id FROM deployments WHERE enabled AND upstream_model='gpt-image-1.5'",
    )
    .fetch_one(&w.f.store.pool)
    .await
    .unwrap();
    let generate = |w: &World| {
        let request = Request::post("/v1/images/generations")
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::AUTHORIZATION, format!("Bearer {}", w.token))
            .body(Body::from(
                json!({"model":"company/smart","prompt":"a red dot"}).to_string(),
            ))
            .unwrap();
        w.router.clone().oneshot(request)
    };
    let latest = |w: &World| {
        let pool = w.f.store.pool.clone();
        async move {
            sqlx::query_as::<_, (bool, Option<i64>, String, i64, Option<i64>)>(
                "SELECT r.image_edit,r.input_image_tokens,r.state,r.held_microusd,r.actual_microusd FROM governance_reservations r JOIN inference_executions e ON e.id=r.execution_id ORDER BY e.started_at DESC LIMIT 1",
            )
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    for step in 0..2 {
        if step == 1 {
            // A newer v3 price without the line.
            image_price(&w.f, deployment, false).await;
        }
        let before = (executions(&w).await, sent(&w));
        let (status, _, value, _) = send(&w, edit("p", &[&png(4096, "o")])).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        assert_eq!(value["error"]["code"], "image_edit_not_priced");
        assert!(
            value["error"]["message"]
                .as_str()
                .unwrap()
                .contains("input_image_tokens"),
            "names the remedy: {value}"
        );
        assert_eq!(
            (executions(&w).await, sent(&w)),
            before,
            "nothing admitted or sent"
        );
        // Generation on the same route: admitted and settled as before the
        // meter, with no image edit recorded.
        assert_eq!(generate(&w).await.unwrap().status(), StatusCode::OK);
        let (edit, image, state, held, actual) = latest(&w).await;
        assert_eq!((edit, image, state.as_str()), (false, None, "settled"));
        // 300 + 600 tokens at $1/M on a hold of the 1000 + 1000 token
        // limits, on the v1 price as before and on the v3 price, every input
        // token at the text rate.
        assert_eq!((held, actual), (2000, Some(900)), "step {step}");
    }
    // With a newer price that rates them, the edit is taken.
    image_price(&w.f, deployment, true).await;
    let (status, _, value, _) = send(&w, edit("p", &[&png(4096, "o")])).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let (edit, image, state, _, actual) = latest(&w).await;
    assert_eq!(
        (edit, image, state.as_str(), actual),
        (true, Some(291), "settled", Some(9 + 582 + 600))
    );
}

#[dbtest::test]
async fn an_edit_with_an_unknown_image_count_keeps_its_hold(pool: PgPool) {
    let w = default_world(pool).await;
    w.upstream.no_details.store(true, Ordering::SeqCst);
    let (status, _, value, _) = send(&w, edit("p", &[&png(4096, "k")])).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let (state, held, actual, image): (String, i64, Option<i64>, Option<i64>) = sqlx::query_as(
        "SELECT state,held_microusd,actual_microusd,input_image_tokens FROM governance_reservations",
    )
    .fetch_one(&w.f.store.pool)
    .await
    .unwrap();
    assert_eq!(
        (state.as_str(), held, actual, image),
        ("unknown", 4000, None, None),
        "an edit whose image tokens are unknown is never valued as all text"
    );
}

/// A world with a file store, user files on.
async fn files_world(pool: PgPool) -> World {
    let mut w = default_world(pool).await;
    sqlx::query(
        "UPDATE installation_settings SET file_batch_enabled=true,file_user_files_enabled=true",
    )
    .execute(&w.f.store.pool)
    .await
    .unwrap();
    w.router = w
        .router
        .clone()
        .layer(axum::Extension(crate::filestore::FileStoreRuntime::memory()));
    w
}

async fn upload(w: &World, filename: &str, data: &[u8]) -> String {
    let mut body = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\nuser_data\r\n--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    )
    .into_bytes();
    body.extend_from_slice(data);
    body.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    let response = w
        .router
        .clone()
        .oneshot(
            Request::post("/v1/files")
                .header(header::CONTENT_TYPE, multipart())
                .header(header::AUTHORIZATION, format!("Bearer {}", w.token))
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    serde_json::from_slice::<Value>(&bytes).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn data_url(bytes: &[u8]) -> String {
    format!(
        "data:image/png;base64,{}",
        crate::inference::images::fixtures::encode_base64(bytes)
    )
}

async fn send_json(w: &World, body: Value) -> (StatusCode, Option<String>, Value, usize) {
    send_as(
        w,
        Some(&w.token),
        "application/json",
        serde_json::to_vec(&body).unwrap(),
    )
    .await
}

/// The JSON form with an inline image and a stored one: both reach the
/// upstream form unchanged, the file read under the image buffer and the
/// key's share, which come back with the response.
#[dbtest::test]
async fn the_json_form_takes_inline_and_stored_images(pool: PgPool) {
    let w = files_world(pool).await;
    let (inline, stored) = (png(2048, "inline"), png(3000, "stored"));
    let name = format!("secret-{}.png", Uuid::new_v4().simple());
    let id = upload(&w, &name, &stored).await;
    let (status, _, value, _) = send_json(
        &w,
        json!({"model":"company/smart","prompt":"add a hat",
            "images":[{"image_url":data_url(&inline)},{"file_id":id}]}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["data"][0]["b64_json"], PNG_1X1);
    let (path, upstream) = w.upstream.requests.lock().unwrap().last().unwrap().clone();
    assert_eq!(path, "/v1/images/edits");
    for image in [&inline, &stored] {
        assert!(upstream.windows(image.len()).any(|w| w == image.as_slice()));
    }
    let text = String::from_utf8_lossy(&upstream);
    assert!(text.contains("filename=\"image-2.png\""));
    assert!(!text.contains(&name) && !text.contains(&id));
    assert_eq!(executions(&w).await, 1);
    assert_eq!(in_use(), 0, "the files' share is back");
}

/// A stored file the edit may not take is refused naming the field, before
/// admission and before anything is sent: one the key may not have, text,
/// a PDF. Nothing of the id or the name is in the refusal.
#[dbtest::test]
async fn a_file_an_edit_cannot_take_is_refused_before_admission(pool: PgPool) {
    let w = files_world(pool).await;
    let text = upload(&w, "notes.txt", b"plain words, not an image").await;
    let pdf = upload(
        &w,
        "doc.pdf",
        b"%PDF-1.7\n1 0 obj<</Type/Catalog>>endobj\ntrailer<</Root 1 0 R>>\n%%EOF\n",
    )
    .await;
    let missing = "file-00000000000000000000000000000000".to_owned();
    for (id, field) in [
        (missing.clone(), "images"),
        (text.clone(), "images"),
        (pdf.clone(), "images"),
    ] {
        let (status, _, value, _) = send_json(
            &w,
            json!({"model":"company/smart","prompt":"p","images":[{"file_id":id}]}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        let message = value["error"]["message"].as_str().unwrap();
        assert!(message.starts_with(&format!("{field}:")), "{value}");
        assert!(!value.to_string().contains(&id), "{value}");
    }
    // As the mask, the field named is `mask`.
    let image = upload(&w, "a.png", &png(2048, "m")).await;
    let (status, _, value, _) = send_json(
        &w,
        json!({"model":"company/smart","prompt":"p","images":[{"file_id":image}],"mask":{"file_id":text}}),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert!(
        value["error"]["message"]
            .as_str()
            .unwrap()
            .starts_with("mask:"),
        "{value}"
    );
    // A request refused on its fields reads no file at all.
    let (status, _, value, _) = send_json(
        &w,
        json!({"model":"company/smart","prompt":" ","images":[{"file_id":missing}]}),
    )
    .await;
    assert_eq!(
        (status, value["error"]["message"].as_str()),
        (StatusCode::BAD_REQUEST, Some("prompt"))
    );
    assert_eq!((executions(&w).await, sent(&w)), (0, 0));
    assert_eq!(in_use(), 0);
}

/// The JSON form is held to the edits cap too, refused from its length
/// before a byte is read, naming the limit.
#[dbtest::test]
async fn the_json_form_is_held_to_the_edits_cap(pool: PgPool) {
    let w = world(
        pool,
        ImageInputLimits::default(),
        2 * MIB + MIB / 2,
        &["gpt-image-1.5"],
    )
    .await;
    let body = json!({"model":"company/smart","prompt":"p",
        "images":[{"image_url":data_url(&png(2 * MIB, "j"))}]});
    let (status, retry, value, pulled) = send_json(&w, body).await;
    assert_eq!(
        (status, retry, pulled),
        (StatusCode::PAYLOAD_TOO_LARGE, None, 0)
    );
    assert!(
        value["error"]["message"]
            .as_str()
            .unwrap()
            .contains(&(2 * MIB + MIB / 2).to_string()),
        "{value}"
    );
    assert_eq!((executions(&w).await, sent(&w), in_use()), (0, 0, 0));
}

/// A JSON edit over axum's default body limit (2 MiB) is served: the
/// route's own limit applies to the extractor, not the default. An inline
/// image that makes the body about 3 MiB, alone and beside a stored one,
/// reaches the upstream form.
#[dbtest::test]
async fn a_json_edit_over_two_mib_is_served(pool: PgPool) {
    let w = files_world(pool).await;
    let large = png(2 * MIB + MIB / 4, "large");
    let stored = png(3000, "beside");
    let id = upload(&w, "beside.png", &stored).await;
    for (images, expected) in [
        (json!([{"image_url":data_url(&large)}]), vec![&large]),
        (
            json!([{"image_url":data_url(&large)},{"file_id":id}]),
            vec![&large, &stored],
        ),
    ] {
        let body = json!({"model":"company/smart","prompt":"add a hat","images":images});
        assert!(serde_json::to_vec(&body).unwrap().len() > 3 * MIB - MIB / 8);
        let (status, _, value, _) = send_json(&w, body).await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let (_, upstream) = w.upstream.requests.lock().unwrap().last().unwrap().clone();
        for image in expected {
            assert!(upstream.windows(image.len()).any(|w| w == image.as_slice()));
        }
    }
    assert_eq!(executions(&w).await, 2);
    assert_eq!(in_use(), 0);
}
