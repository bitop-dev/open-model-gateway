//! Images referenced by `file_id` in Chat Completions and Responses (#51)
//! through the real router, engine and OpenAI adapter on PostgreSQL, with an
//! encrypted in-memory file store: the file reaches the upstream as the
//! inline image would; the Files API's visibility in both modes; every way a
//! key may not have a file is one refusal; purpose, size, type, count and
//! inline data refused by name; a file hidden while it is read; per-key
//! reads and the buffer bounding reads before admission, with nothing held
//! after a refusal; and a file's bytes in no table, metric, log or answer.
use std::sync::Arc;

use axum::{
    Extension,
    body::Body,
    http::{Request, StatusCode, header},
};
use base64::Engine as _;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

use super::image_input_http_tests::{
    World, allow_images, assert_nowhere, executions, in_use, png_url, world,
};
use crate::{
    filestore::{ByteStream, FileStore, FileStoreError, FileStoreRuntime, files::public_id},
    inference::image_buffer::{ImageInputLimits, MIB},
    visibility::test_support::{CALLERS, Owner, Who, expected, team},
};

const BOUNDARY: &str = "fileInputBoundary9";

/// The PNG bytes of [`png_url`].
fn png(decoded: usize, marker: &str) -> Vec<u8> {
    let url = png_url(decoded, marker);
    base64::engine::general_purpose::STANDARD
        .decode(url.split_once(',').unwrap().1)
        .unwrap()
}

fn form(purpose: &str, data: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\n{purpose}\r\n--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"picture.png\"\r\nContent-Type: application/octet-stream\r\n\r\n"
    )
    .into_bytes();
    out.extend_from_slice(data);
    out.extend_from_slice(format!("\r\n--{BOUNDARY}--\r\n").as_bytes());
    out
}

/// A world whose router has a file store, with user and batch files on and
/// image input allowed on its route.
async fn files_world(pool: PgPool, limits: ImageInputLimits) -> World {
    files_world_on(pool, limits, FileStoreRuntime::memory()).await
}

async fn files_world_on(pool: PgPool, limits: ImageInputLimits, rt: FileStoreRuntime) -> World {
    let mut w = world(pool, limits, true).await;
    allow_images(&w, true).await;
    sqlx::query(
        "UPDATE installation_settings SET file_batch_enabled=true,file_user_files_enabled=true",
    )
    .execute(&w.f.store.pool)
    .await
    .unwrap();
    w.router = w.router.clone().layer(Extension(rt));
    w
}

async fn call(
    w: &World,
    bearer: &str,
    method: &str,
    path: &str,
    body: Body,
    form: bool,
) -> (StatusCode, Option<String>, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header(header::AUTHORIZATION, bearer);
    request = request.header(
        header::CONTENT_TYPE,
        if form {
            format!("multipart/form-data; boundary={BOUNDARY}")
        } else {
            "application/json".to_owned()
        },
    );
    let response = w
        .router
        .clone()
        .oneshot(request.body(body).unwrap())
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
    )
}

async fn upload(w: &World, bearer: &str, purpose: &str, data: &[u8]) -> String {
    let (status, _, file) = call(
        w,
        bearer,
        "POST",
        "/v1/files",
        Body::from(form(purpose, data)),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{file}");
    file["id"].as_str().unwrap().to_owned()
}

fn chat_file(id: &str) -> Value {
    json!({"model":"company/smart","max_tokens":16,"messages":[{"role":"user","content":[
        {"type":"text","text":"what is this?"},
        {"type":"file","file":{"file_id":id}}]}]})
}

async fn chat(w: &World, bearer: &str, body: &Value) -> (StatusCode, Option<String>, Value) {
    call(
        w,
        bearer,
        "POST",
        "/v1/chat/completions",
        Body::from(serde_json::to_vec(body).unwrap()),
        false,
    )
    .await
}

fn bearer(w: &World) -> String {
    format!("Bearer {}", w.token)
}

#[dbtest::test]
async fn a_referenced_image_reaches_the_upstream_as_an_inline_image_does(pool: PgPool) {
    let w = files_world(pool, ImageInputLimits::default()).await;
    let me = bearer(&w);
    let bytes = png(4096, "picture");
    let id = upload(&w, &me, "vision", &bytes).await;
    let url = format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(&bytes)
    );
    let (status, _, value) = chat(&w, &me, &chat_file(&id)).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let responses = json!({"model":"company/smart","input":[{"role":"user","content":[
        {"type":"input_text","text":"what is this?"},
        {"type":"input_image","file_id":id,"detail":"low"},
        {"type":"input_file","file_id":id}]}]});
    let (status, _, value) = call(
        &w,
        &me,
        "POST",
        "/v1/responses",
        Body::from(responses.to_string()),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let bodies = w.upstream.bodies.lock().unwrap().clone();
    assert_eq!(bodies.len(), 2);
    let parts = &bodies[0]["messages"][0]["content"];
    assert_eq!(
        parts[1],
        json!({"type":"image_url","image_url":{"url":url}})
    );
    let input = &bodies[1]["input"][0]["content"];
    assert_eq!(
        input[1],
        json!({"type":"input_image","image_url":url,"detail":"low"})
    );
    assert_eq!(input[2], json!({"type":"input_image","image_url":url}));
    // The gateway's id never reaches a provider.
    for body in &bodies {
        assert!(!body.to_string().contains(&id), "{body}");
    }
}

#[dbtest::test]
async fn every_way_a_key_may_not_have_a_file_is_one_refusal(pool: PgPool) {
    let w = files_world(pool, ImageInputLimits::default()).await;
    let team = team(&w.f).await;
    let image = png(512, "matrix");
    let mut files = Vec::new();
    for owner in [Owner::Member, Owner::Service] {
        files.push((
            owner,
            upload(&w, &team.owner(owner).bearer, "user_data", &image).await,
        ));
    }
    // The answer every refusal below must equal, from an id that never existed.
    let (status, _, refusal) = chat(
        &w,
        &team.get(Who::Owner).bearer,
        &chat_file(&public_id(Uuid::new_v4())),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        refusal,
        json!({"error":{"message":"messages.content.file.file_id: No such file, or this API key may not read it","type":"invalid_request_error","code":"file_not_found","param":null}})
    );
    let mut served = 0;
    for mode in ["member", "workspace"] {
        team.mode(&w.f, mode).await;
        for (owner, id) in &files {
            for who in CALLERS {
                let (status, _, value) = chat(&w, &team.get(who).bearer, &chat_file(id)).await;
                if expected(mode, *owner, who) {
                    assert_eq!(status, StatusCode::OK, "{mode} {owner:?} {who:?} {value}");
                    served += 1;
                } else {
                    assert_eq!(
                        (status, &value),
                        (StatusCode::BAD_REQUEST, &refusal),
                        "{mode} {owner:?} {who:?}"
                    );
                }
            }
        }
    }
    // A malformed id, another workspace's file, a deleted and an expired one.
    let personal = upload(&w, &bearer(&w), "user_data", &image).await;
    let deleted = upload(&w, &team.get(Who::Owner).bearer, "user_data", &image).await;
    let (status, _, _) = call(
        &w,
        &team.get(Who::Owner).bearer,
        "DELETE",
        &format!("/v1/files/{deleted}"),
        Body::empty(),
        false,
    )
    .await;
    assert!(status.is_success(), "{status}");
    let expired = upload(&w, &team.get(Who::Owner).bearer, "user_data", &image).await;
    sqlx::query("UPDATE stored_files SET expires_at=now()-interval '1 second' WHERE id=$1")
        .bind(crate::filestore::files::parse_public_id(&expired).unwrap())
        .execute(&w.f.store.pool)
        .await
        .unwrap();
    for id in ["file-xyz", "not-a-file", &personal, &deleted, &expired] {
        let (status, _, value) = chat(&w, &team.get(Who::Owner).bearer, &chat_file(id)).await;
        assert_eq!(
            (status, &value),
            (StatusCode::BAD_REQUEST, &refusal),
            "{id}"
        );
    }
    // Only what was served reached the provider or the accounting.
    assert_eq!(w.upstream.bodies.lock().unwrap().len(), served);
    assert_eq!(executions(&w).await, served as i64);
}

#[dbtest::test]
async fn purpose_size_type_count_and_inline_data_are_refused_by_name(pool: PgPool) {
    let w = files_world(pool, ImageInputLimits::default()).await;
    let me = bearer(&w);
    let batch = upload(&w, &me, "batch", b"{\"custom_id\":\"a\"}\n").await;
    let text = upload(&w, &me, "user_data", b"binary\0data, not text or an image").await;
    let big = upload(&w, &me, "user_data", &png(5 * MIB + 1, "big")).await;
    let image = upload(&w, &me, "vision", &png(256, "ok")).await;
    let code = |v: &Value| {
        let field = v["error"]["message"]
            .as_str()
            .unwrap()
            .split_once(':')
            .unwrap()
            .0
            .to_owned();
        (v["error"]["code"].clone(), json!(field))
    };
    for (id, status, expected) in [
        (
            &batch,
            StatusCode::BAD_REQUEST,
            "file_purpose_not_supported",
        ),
        (&text, StatusCode::BAD_REQUEST, "unsupported_file_type"),
        (&big, StatusCode::PAYLOAD_TOO_LARGE, "file_too_large"),
    ] {
        let (got, _, value) = chat(&w, &me, &chat_file(id)).await;
        assert_eq!(
            (got, code(&value)),
            (
                status,
                (json!(expected), json!("messages.content.file.file_id"))
            ),
            "{value}"
        );
    }
    let too_many: Vec<Value> = (0..=crate::protocols::file_input::MAX_FILES)
        .map(|_| json!({"type":"file","file":{"file_id":image}}))
        .collect();
    let body = json!({"model":"company/smart","messages":[{"role":"user","content":too_many}]});
    let (status, _, value) = chat(&w, &me, &body).await;
    assert_eq!(
        (status, value["error"]["message"].as_str()),
        (
            StatusCode::BAD_REQUEST,
            Some("messages.content.file.file_id")
        )
    );
    // Inline data, a file outside a user message, and Responses' URL and data.
    for (path, body, field) in [
        (
            "/v1/chat/completions",
            json!({"model":"company/smart","messages":[{"role":"user","content":[{"type":"file","file":{"file_data":"data:application/pdf;base64,JVBERi0=","filename":"a.pdf"}}]}]}),
            "messages.content.file.file_data",
        ),
        (
            "/v1/chat/completions",
            json!({"model":"company/smart","messages":[{"role":"system","content":[{"type":"file","file":{"file_id":image}}]}]}),
            "messages.content.file.file_id",
        ),
        (
            "/v1/responses",
            json!({"model":"company/smart","input":[{"role":"user","content":[{"type":"input_file","file_url":"https://example.invalid/a.pdf"}]}]}),
            "input.content.file_url",
        ),
        (
            "/v1/responses",
            json!({"model":"company/smart","input":[{"role":"user","content":[{"type":"input_file","file_data":"JVBERi0=","filename":"a.pdf"}]}]}),
            "input.content.file_data",
        ),
    ] {
        let (status, _, value) =
            call(&w, &me, "POST", path, Body::from(body.to_string()), false).await;
        assert_eq!(
            (status, value["error"]["message"].as_str()),
            (StatusCode::BAD_REQUEST, Some(field)),
            "{path} {value}"
        );
    }
    assert!(w.upstream.bodies.lock().unwrap().is_empty());
    assert_eq!(executions(&w).await, 0);
}

#[test]
fn a_batch_line_does_not_resolve_a_reference_and_refuses_it_by_name() {
    use crate::inference::error::InferenceError;
    let chat =
        super::chat_completions::batch_request(chat_file("file-00000000000000000000000000000000"));
    assert_eq!(
        chat.err(),
        Some(InferenceError::InvalidField(
            "messages.content.file.file_id"
        ))
    );
    for part in [
        json!({"type":"input_file","file_id":"file-0"}),
        json!({"type":"input_image","file_id":"file-0"}),
    ] {
        let line = json!({"model":"m","input":[{"role":"user","content":[part]}]});
        assert_eq!(
            super::responses::batch_request(line).err(),
            Some(InferenceError::InvalidField("input.content.file_id"))
        );
    }
}

/// What [`Wrapped`] does to a file's read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Expires the file while it is read.
    Hide,
    /// Serves half of the file's bytes.
    Truncate,
    /// Counts reads only.
    Count,
}

/// The in-memory store with a hook on each read.
struct Wrapped {
    inner: Arc<dyn FileStore>,
    pool: PgPool,
    mode: Mode,
    reads: Arc<std::sync::atomic::AtomicUsize>,
}
#[async_trait::async_trait]
impl FileStore for Wrapped {
    async fn put(
        &self,
        key: &crate::filestore::ObjectKey,
        body: ByteStream,
        meta: crate::filestore::PutMeta,
    ) -> Result<crate::filestore::StoredObject, FileStoreError> {
        self.inner.put(key, body, meta).await
    }
    async fn get(&self, key: &crate::filestore::ObjectKey) -> Result<ByteStream, FileStoreError> {
        use futures_util::StreamExt as _;
        self.reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.mode == Mode::Hide {
            sqlx::query(
                "UPDATE stored_files SET expires_at=now()-interval '1 second' WHERE object_key=$1",
            )
            .bind(key.to_string())
            .execute(&self.pool)
            .await
            .unwrap();
        }
        let stream = self.inner.get(key).await?;
        if self.mode != Mode::Truncate {
            return Ok(stream);
        }
        let mut whole = Vec::new();
        let mut stream = stream;
        while let Some(chunk) = stream.next().await {
            whole.extend_from_slice(&chunk?);
        }
        whole.truncate(whole.len() / 2);
        Ok(futures_util::stream::iter([Ok(bytes::Bytes::from(whole))]).boxed())
    }
    async fn delete(&self, key: &crate::filestore::ObjectKey) -> Result<(), FileStoreError> {
        self.inner.delete(key).await
    }
    async fn head(
        &self,
        key: &crate::filestore::ObjectKey,
    ) -> Result<Option<crate::filestore::ObjectInfo>, FileStoreError> {
        self.inner.head(key).await
    }
    async fn health(&self) -> Result<crate::filestore::StoreHealth, FileStoreError> {
        self.inner.health().await
    }
    async fn rekey(
        &self,
        key: &crate::filestore::ObjectKey,
        to: &str,
    ) -> Result<crate::filestore::Rekeyed, FileStoreError> {
        self.inner.rekey(key, to).await
    }
}

/// A files world whose store is [`Wrapped`] in `mode`, and its read count.
async fn wrapped_world(
    pool: PgPool,
    mode: Mode,
) -> (World, Arc<std::sync::atomic::AtomicUsize>, FileStoreRuntime) {
    let reads = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let rt = FileStoreRuntime::from_store(
        Arc::new(Wrapped {
            inner: crate::filestore::memory_store(),
            pool: pool.clone(),
            mode,
            reads: reads.clone(),
        }),
        crate::filestore::BackendKind::Memory,
        vec!["memory".into()],
    );
    (
        files_world_on(pool, ImageInputLimits::default(), rt.clone()).await,
        reads,
        rt,
    )
}

#[dbtest::test]
async fn a_file_hidden_while_it_is_read_is_not_found(pool: PgPool) {
    let (w, _, _) = wrapped_world(pool, Mode::Hide).await;
    let me = bearer(&w);
    let id = upload(&w, &me, "vision", &png(256, "hidden")).await;
    let (status, _, value) = chat(&w, &me, &chat_file(&id)).await;
    assert_eq!(
        (status, value["error"]["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("file_not_found")),
        "{value}"
    );
    assert!(w.upstream.bodies.lock().unwrap().is_empty());
}

#[dbtest::test]
async fn a_request_refused_after_its_files_were_read_holds_nothing(pool: PgPool) {
    let w = files_world(pool, ImageInputLimits::default()).await;
    let me = bearer(&w);
    let id = upload(&w, &me, "vision", &png(MIB, "held")).await;
    let before = in_use();
    let mut body = chat_file(&id);
    body["model"] = json!("company/unknown");
    let (status, _, value) = chat(&w, &me, &body).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{value}");
    assert_eq!(in_use(), before, "the buffer share is back");
    let held: i64 = sqlx::query_scalar("SELECT count(*) FROM governance_reservations")
        .fetch_one(&w.f.store.pool)
        .await
        .unwrap();
    assert_eq!((held, executions(&w).await), (0, 0));
    // Served, the share is back once the response has ended.
    let (status, _, _) = chat(&w, &me, &chat_file(&id)).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(in_use(), before);
}

#[dbtest::test]
async fn reads_are_bounded_per_key_and_by_the_buffer_before_anything_is_read(pool: PgPool) {
    let limits = ImageInputLimits {
        body_bytes: 4 * MIB,
        buffer_bytes: 4 * MIB,
        file_reads_per_key_per_minute: 3,
        // Pin the UTC-minute window so the two rate-limit requests cannot straddle a minute rollover.
        pinned_epoch_secs: Some(1_796_312_120),
        ..ImageInputLimits::default()
    };
    let w = files_world(pool, limits).await;
    let me = bearer(&w);
    // Its stored bytes and their base64 (about 4.7 MiB) can never fit the
    // key's 4 MiB share: refused for good, before any read, and not charged.
    let big = upload(&w, &me, "vision", &png(2 * MIB, "big")).await;
    let (status, retry, value) = chat(&w, &me, &chat_file(&big)).await;
    assert_eq!(
        (status, retry, value["error"]["code"].as_str()),
        (StatusCode::PAYLOAD_TOO_LARGE, None, Some("file_too_large")),
        "{value}"
    );
    let small = upload(&w, &me, "vision", &png(256, "small")).await;
    let refs = |n: usize| {
        let parts: Vec<Value> = (0..n)
            .map(|_| json!({"type":"file","file":{"file_id":small}}))
            .collect();
        json!({"model":"company/smart","messages":[{"role":"user","content":parts}]})
    };
    // Three reads fit the minute's limit; one more does not.
    let (status, _, value) = chat(&w, &me, &refs(3)).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let (status, retry, value) = chat(&w, &me, &refs(1)).await;
    assert_eq!(
        (status, value["error"]["code"].as_str()),
        (
            StatusCode::TOO_MANY_REQUESTS,
            Some("file_reads_rate_limited")
        ),
        "{value}"
    );
    let seconds: u32 = retry.unwrap().parse().unwrap();
    assert!((1..=60).contains(&seconds));
    // More references than the minute's limit can never be read: refused
    // for good, by name, and nothing is charged.
    let (status, _, value) = chat(&w, &me, &refs(4)).await;
    assert_eq!(
        (status, value["error"]["message"].as_str()),
        (
            StatusCode::BAD_REQUEST,
            Some("messages.content.file.file_id")
        ),
        "{value}"
    );
    assert_eq!(w.upstream.bodies.lock().unwrap().len(), 1);
}

#[dbtest::test]
async fn a_referenced_image_reaches_no_log_table_metric_or_answer(pool: PgPool) {
    let capture = crate::log_capture_test::Capture::start();
    let w = files_world(pool, ImageInputLimits::default()).await;
    let me = bearer(&w);
    let canary = "QwFileCanaryQ";
    let bytes = png(4096, canary);
    let data = base64::engine::general_purpose::STANDARD.encode(&bytes);
    let id = upload(&w, &me, "vision", &bytes).await;
    let text = upload(&w, &me, "user_data", format!("{canary} as text").as_bytes()).await;
    let mut answers = String::new();
    for body in [chat_file(&id), chat_file(&text)] {
        let (_, _, value) = chat(&w, &me, &body).await;
        answers.push_str(&value.to_string());
    }
    let mut stream = chat_file(&id);
    stream["stream"] = json!(true);
    let (status, _, _) = chat(&w, &me, &stream).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !answers.contains(&data[40..80]) && !answers.contains("FileCanary"),
        "{answers}"
    );
    assert!(
        w.upstream.bodies.lock().unwrap()[0]
            .to_string()
            .contains(&data)
    );
    assert_nowhere(&w, &data, &capture).await;
    assert!(!capture.text().contains("FileCanary"));
}

#[dbtest::test]
async fn a_short_read_is_refused_and_nothing_is_sent(pool: PgPool) {
    let (w, reads, _) = wrapped_world(pool, Mode::Truncate).await;
    let me = bearer(&w);
    let id = upload(&w, &me, "vision", &png(64 * 1024, "short")).await;
    let (status, _, value) = chat(&w, &me, &chat_file(&id)).await;
    assert_eq!(
        (status, value["error"]["code"].as_str()),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Some("file_store_unavailable")
        ),
        "{value}"
    );
    assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(w.upstream.bodies.lock().unwrap().is_empty());
    assert_eq!(executions(&w).await, 0);
}

#[dbtest::test]
async fn a_revoked_key_reads_no_file_even_while_its_cache_entry_lives(pool: PgPool) {
    let (w, reads, rt) = wrapped_world(pool, Mode::Count).await;
    let me = bearer(&w);
    let id = upload(&w, &me, "vision", &png(256, "revoked")).await;
    sqlx::query("UPDATE api_keys SET revoked_at=now() WHERE id=$1")
        .bind(w.f.principal.key_id)
        .execute(&w.f.store.pool)
        .await
        .unwrap();
    // The principal a cached authentication would still hand the handler.
    let files = crate::filestore::FileStorage::new(w.f.store.clone(), rt);
    let buffer = crate::inference::image_buffer::ImageBuffer::new(ImageInputLimits::default());
    let reference = crate::protocols::file_input::Reference {
        id,
        field: "messages.content.file.file_id",
        images_only: false,
    };
    let refused = crate::protocols::file_input::resolve(
        &w.f.store,
        &files,
        &buffer,
        &w.f.principal,
        std::slice::from_ref(&reference),
        (0, 0),
    )
    .await
    .err();
    assert_eq!(
        refused,
        Some(crate::protocols::file_input::Refusal::Unauthenticated)
    );
    assert_eq!(
        reads.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no file read"
    );
}

#[dbtest::test]
async fn a_large_body_and_its_references_that_can_never_fit_are_refused_for_good(pool: PgPool) {
    let w = files_world(pool, ImageInputLimits::default()).await;
    let me = bearer(&w);
    let id = upload(&w, &me, "vision", &png(5 * MIB, "together")).await;
    // Two inline 5 MiB images (about 14 MiB of body) and one 5 MiB file
    // (about 12 MiB) pass the key's 24 MiB share however long it waits.
    let inline = png_url(5 * MIB, "inline");
    let body = json!({"model":"company/smart","max_tokens":16,"messages":[{"role":"user","content":[
        {"type":"image_url","image_url":{"url":inline}},
        {"type":"image_url","image_url":{"url":inline}},
        {"type":"file","file":{"file_id":id}}]}]});
    let (status, retry, value, _) = super::image_input_http_tests::send(
        &w,
        "/v1/chat/completions",
        Some(&w.token),
        serde_json::to_vec(&body).unwrap(),
        true,
    )
    .await;
    assert_eq!(
        (status, retry, value["error"]["code"].as_str()),
        (StatusCode::PAYLOAD_TOO_LARGE, None, Some("file_too_large")),
        "{value}"
    );
    assert!(w.upstream.bodies.lock().unwrap().is_empty());
}

/// A blocking secrets rule as this workspace kind's default.
async fn blocking_secrets_rule(w: &World) {
    secrets_rule(w, "deny").await;
}

/// A blocking secrets rule as this workspace kind's default, with
/// `uninspectable` as given.
async fn secrets_rule(w: &World, uninspectable: &str) {
    secrets_rule_acting(w, "block", uninspectable).await;
}

/// A secrets rule as this workspace kind's default, with its input
/// `action` and `uninspectable` as given.
async fn secrets_rule_acting(w: &World, action: &str, uninspectable: &str) {
    // The set and its rule in one transaction, as the guard requires.
    let mut tx = w.f.store.pool.begin().await.unwrap();
    let set = Uuid::now_v7();
    sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,kind,local_only,updated_by) VALUES($1,'type_default','personal',false,$2)")
        .bind(set).bind(w.f.owner).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable,patterns,kinds) VALUES($1,$2,0,'Rule','secrets','pattern','{secret}',$4,'user_text','off',$5,'{generation,embeddings}',$3,'{}','{}')")
        .bind(Uuid::now_v7()).bind(set).bind(uninspectable).bind(action)
        .bind(if action == "block" { "fail_closed" } else { "fail_open" })
        .execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
}

/// A gateway key's shape (never a real key), as the secrets detector finds it.
fn secret() -> String {
    let hex: String = "0123456789abcdef".chars().cycle().take(96).collect();
    format!("{}_{}.{}", "omg", &hex[..32], &hex[32..])
}

#[dbtest::test]
async fn a_referenced_text_file_reaches_the_upstream_as_its_text(pool: PgPool) {
    let w = files_world(pool, ImageInputLimits::default()).await;
    let me = bearer(&w);
    let text = "Quarterly notes: line one.\nLine two, in UTF-8: \u{00e9}t\u{00e9}.";
    let id = upload(&w, &me, "user_data", text.as_bytes()).await;
    let (status, _, value) = chat(&w, &me, &chat_file(&id)).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let responses = json!({"model":"company/smart","input":[{"role":"user","content":[
        {"type":"input_text","text":"summarize: "},
        {"type":"input_file","file_id":id}]}]});
    let (status, _, value) = call(
        &w,
        &me,
        "POST",
        "/v1/responses",
        Body::from(responses.to_string()),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let bodies = w.upstream.bodies.lock().unwrap().clone();
    // Chat joins adjacent text parts into one text, as it does for inline parts.
    assert_eq!(
        bodies[0]["messages"][0]["content"],
        json!(format!("what is this?{text}"))
    );
    assert_eq!(
        bodies[1]["input"][0]["content"],
        json!(format!("summarize: {text}"))
    );
    for body in &bodies {
        let wire = body.to_string();
        assert!(
            !wire.contains(&id) && !wire.contains("picture.png"),
            "{wire}"
        );
    }
}

#[dbtest::test]
async fn text_that_is_not_utf8_too_long_or_in_an_image_slot_is_refused_by_name(pool: PgPool) {
    let w = files_world(pool, ImageInputLimits::default()).await;
    let me = bearer(&w);
    let latin1 = upload(&w, &me, "user_data", b"caf\xe9 au lait").await;
    let long = upload(&w, &me, "user_data", "x".repeat(2 * MIB + 1).as_bytes()).await;
    let half = upload(&w, &me, "user_data", "y".repeat(MIB + MIB / 2).as_bytes()).await;
    let code = |v: &Value| v["error"]["code"].as_str().unwrap_or_default().to_owned();
    let (status, _, value) = chat(&w, &me, &chat_file(&latin1)).await;
    assert_eq!(
        (status, code(&value)),
        (StatusCode::BAD_REQUEST, "unsupported_file_type".into()),
        "{value}"
    );
    let (status, _, value) = chat(&w, &me, &chat_file(&long)).await;
    assert_eq!(
        (status, code(&value)),
        (StatusCode::PAYLOAD_TOO_LARGE, "file_too_large".into()),
        "{value}"
    );
    // Two files of 1.5 MiB pass the 2 MiB of text a request holds.
    let two = json!({"model":"company/smart","messages":[{"role":"user","content":[
        {"type":"file","file":{"file_id":half}},{"type":"file","file":{"file_id":half}}]}]});
    let (status, _, value) = chat(&w, &me, &two).await;
    assert_eq!(
        (status, code(&value)),
        (StatusCode::PAYLOAD_TOO_LARGE, "file_too_large".into()),
        "{value}"
    );
    // A Responses input_image takes only an image.
    let image_slot = json!({"model":"company/smart","input":[{"role":"user","content":[{"type":"input_image","file_id":half}]}]});
    let (status, _, value) = call(
        &w,
        &me,
        "POST",
        "/v1/responses",
        Body::from(image_slot.to_string()),
        false,
    )
    .await;
    assert_eq!(
        (status, code(&value)),
        (StatusCode::BAD_REQUEST, "unsupported_file_type".into()),
        "{value}"
    );
    assert!(w.upstream.bodies.lock().unwrap().is_empty());
    assert_eq!(executions(&w).await, 0);
}

#[dbtest::test]
async fn a_secret_in_a_referenced_text_file_is_blocked_as_inline_text_is(pool: PgPool) {
    let w = files_world(pool, ImageInputLimits::default()).await;
    let me = bearer(&w);
    blocking_secrets_rule(&w).await;
    let id = upload(
        &w,
        &me,
        "user_data",
        format!("deploy with {}", secret()).as_bytes(),
    )
    .await;
    for (path, body) in [
        ("/v1/chat/completions", chat_file(&id)),
        (
            "/v1/responses",
            json!({"model":"company/smart","input":[{"role":"user","content":[{"type":"input_file","file_id":id}]}]}),
        ),
    ] {
        let (status, _, value) =
            call(&w, &me, "POST", path, Body::from(body.to_string()), false).await;
        assert_eq!(
            (status, value["error"]["code"].as_str()),
            (StatusCode::BAD_REQUEST, Some("guardrail_input_blocked")),
            "{path} {value}"
        );
        assert!(!value.to_string().contains(&secret()), "never echoed");
    }
    assert!(w.upstream.bodies.lock().unwrap().is_empty());
    assert_eq!(executions(&w).await, 0);
}

#[dbtest::test]
async fn a_referenced_text_file_reaches_no_log_table_metric_or_answer(pool: PgPool) {
    let capture = crate::log_capture_test::Capture::start();
    let w = files_world(pool, ImageInputLimits::default()).await;
    let me = bearer(&w);
    // The canary fills the window `assert_nowhere` looks for (40..80).
    let text = format!(
        "{}QwTextCanaryQ{}",
        "a".repeat(40),
        "QwTextCanaryQ".repeat(6)
    );
    let id = upload(&w, &me, "user_data", text.as_bytes()).await;
    let big = upload(
        &w,
        &me,
        "user_data",
        format!("QwTextCanaryQ{}", "b".repeat(2 * MIB)).as_bytes(),
    )
    .await;
    let mut answers = String::new();
    for stream in [false, true] {
        let mut body = chat_file(&id);
        body["stream"] = json!(stream);
        let (status, _, value) = chat(&w, &me, &body).await;
        assert_eq!(status, StatusCode::OK);
        answers.push_str(&value.to_string());
    }
    let responses = json!({"model":"company/smart","input":[{"role":"user","content":[{"type":"input_file","file_id":id}]}]});
    let (status, _, value) = call(
        &w,
        &me,
        "POST",
        "/v1/responses",
        Body::from(responses.to_string()),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    answers.push_str(&value.to_string());
    // Refused (over 2 MiB, and text in an image slot): the answers say nothing of it.
    let (status, _, value) = chat(&w, &me, &chat_file(&big)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    answers.push_str(&value.to_string());
    let image_slot = json!({"model":"company/smart","input":[{"role":"user","content":[{"type":"input_image","file_id":id}]}]});
    let (status, _, value) = call(
        &w,
        &me,
        "POST",
        "/v1/responses",
        Body::from(image_slot.to_string()),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    answers.push_str(&value.to_string());
    assert!(!answers.contains("TextCanary"), "{answers}");
    assert!(
        w.upstream.bodies.lock().unwrap()[0]
            .to_string()
            .contains("TextCanary")
    );
    assert_nowhere(&w, &text, &capture).await;
}

#[dbtest::test]
async fn referenced_text_counts_with_the_request_own_text_and_at_its_escaped_length(pool: PgPool) {
    let w = files_world(pool, ImageInputLimits::default()).await;
    let me = bearer(&w);
    let code = |v: &Value| v["error"]["code"].as_str().unwrap_or_default().to_owned();
    // 1.5 MiB of inline text and a 0.6 MiB file pass 2 MiB together.
    let file = upload(&w, &me, "user_data", "f".repeat(600 * 1024).as_bytes()).await;
    let body = json!({"model":"company/smart","messages":[{"role":"user","content":[
        {"type":"text","text":"t".repeat(MIB + MIB / 2)},{"type":"file","file":{"file_id":file}}]}]});
    let (status, _, value) = chat(&w, &me, &body).await;
    assert_eq!(
        (status, code(&value)),
        (StatusCode::PAYLOAD_TOO_LARGE, "file_too_large".into()),
        "{value}"
    );
    // 512 KiB of control characters is 3 MiB once escaped upstream.
    let controls = upload(&w, &me, "user_data", &vec![1u8; 512 * 1024]).await;
    let (status, _, value) = chat(&w, &me, &chat_file(&controls)).await;
    assert_eq!(
        (status, code(&value)),
        (StatusCode::PAYLOAD_TOO_LARGE, "file_too_large".into()),
        "{value}"
    );
    assert!(w.upstream.bodies.lock().unwrap().is_empty());
}

#[dbtest::test]
async fn a_large_body_cannot_carry_text_past_the_limit_beside_a_referenced_text_file(pool: PgPool) {
    let w = files_world(pool, ImageInputLimits::default()).await;
    let me = bearer(&w);
    let file = upload(&w, &me, "user_data", "z".repeat(2 * MIB - 1024).as_bytes()).await;
    // A text part that looks like image data to the pre-parse scan, a real
    // image so the body may be large, and the text file.
    let fake = format!("data:image/png;base64,{}", "A".repeat(2 * MIB - 200 * 1024));
    let body = json!({"model":"company/smart","max_tokens":16,"messages":[{"role":"user","content":[
        {"type":"text","text":fake},
        {"type":"image_url","image_url":{"url":png_url(300 * 1024, "real")}},
        {"type":"file","file":{"file_id":file}}]}]});
    let (status, _, value, _) = super::image_input_http_tests::send(
        &w,
        "/v1/chat/completions",
        Some(&w.token),
        serde_json::to_vec(&body).unwrap(),
        true,
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{value}");
    assert!(w.upstream.bodies.lock().unwrap().is_empty());
}

#[dbtest::test]
async fn a_request_without_its_text_measure_takes_no_referenced_text(pool: PgPool) {
    let (w, _, rt) = wrapped_world(pool, Mode::Count).await;
    let me = bearer(&w);
    let id = upload(&w, &me, "user_data", b"hi").await;
    let files = crate::filestore::FileStorage::new(w.f.store.clone(), rt);
    let buffer = crate::inference::image_buffer::ImageBuffer::new(ImageInputLimits::default());
    let reference = crate::protocols::file_input::Reference {
        id,
        field: "messages.content.file.file_id",
        images_only: false,
    };
    // `Context` defaults a missing measure to the whole text limit.
    let refused = crate::protocols::file_input::resolve(
        &w.f.store,
        &files,
        &buffer,
        &w.f.principal,
        std::slice::from_ref(&reference),
        (0, crate::protocols::file_input::TEXT_BYTES - 1),
    )
    .await
    .err();
    assert_eq!(
        refused,
        Some(crate::protocols::file_input::Refusal::TextTooLarge(
            "messages.content.file.file_id"
        ))
    );
}

#[test]
fn text_is_counted_as_it_is_written_in_json() {
    use crate::protocols::file_input::escaped_len;
    assert_eq!(escaped_len("abc"), 3);
    assert_eq!(escaped_len("\"\\\n\t\r"), 10);
    assert_eq!(escaped_len("\u{1}\u{1f}"), 12);
    assert_eq!(escaped_len("é€😀"), 2 + 3 + 4);
    for text in ["abc", "\"q\"", "line\nbreak", "\u{1}\u{7f}é€😀\\"] {
        assert_eq!(
            escaped_len(text) + 2,
            serde_json::to_string(text).unwrap().len(),
            "{text:?}"
        );
    }
}

#[dbtest::test]
async fn a_request_costs_three_queries_however_many_references_it_holds(pool: PgPool) {
    let (w, _, rt) = wrapped_world(pool, Mode::Count).await;
    let me = bearer(&w);
    let id = upload(&w, &me, "vision", &png(256, "count")).await;
    let files = crate::filestore::FileStorage::new(w.f.store.clone(), rt);
    let buffer = crate::inference::image_buffer::ImageBuffer::new(ImageInputLimits::default());
    let references = |id: &str| -> Vec<crate::protocols::file_input::Reference> {
        (0..crate::protocols::file_input::MAX_FILES)
            .map(|_| crate::protocols::file_input::Reference {
                id: id.to_owned(),
                field: "messages.content.file.file_id",
                images_only: false,
            })
            .collect()
    };
    let count = async |refs: Vec<crate::protocols::file_input::Reference>| {
        crate::protocols::file_input::QUERIES
            .scope(std::cell::Cell::new(0), async {
                let outcome = crate::protocols::file_input::resolve(
                    &w.f.store,
                    &files,
                    &buffer,
                    &w.f.principal,
                    &refs,
                    (0, 0),
                )
                .await
                .map(|_| ());
                (
                    outcome,
                    crate::protocols::file_input::QUERIES.with(std::cell::Cell::get),
                )
            })
            .await
    };
    // The live key, one lookup and one re-check after the reads.
    assert_eq!(count(references(&id)).await, (Ok(()), 3));
    // Missing and malformed ids: the live key and one lookup.
    let missing = public_id(Uuid::new_v4());
    let (outcome, queries) = count(references(&missing)).await;
    assert!(matches!(
        outcome,
        Err(crate::protocols::file_input::Refusal::NotFound(_))
    ));
    assert_eq!(queries, 2);
    let (_, queries) = count(references("file-xyz")).await;
    assert_eq!(queries, 2);
}

#[dbtest::test]
async fn lookups_are_bounded_per_key_the_same_for_files_that_exist_and_that_do_not(pool: PgPool) {
    let limits = ImageInputLimits {
        file_reads_per_key_per_minute: 5,
        // Pin the UTC-minute window so the lookup-budget requests cannot straddle a minute rollover.
        pinned_epoch_secs: Some(1_796_312_120),
        ..ImageInputLimits::default()
    };
    let mut w = files_world(pool, limits).await;
    let first = bearer(&w);
    let id = upload(&w, &first, "vision", &png(256, "bound")).await;
    let second = format!(
        "Bearer {}",
        crate::inference::admission_validation_tests::issue_key(&mut w.f).await
    );
    let refs = |id: &str, n: usize| {
        let parts: Vec<Value> = (0..n)
            .map(|_| json!({"type":"file","file":{"file_id":id}}))
            .collect();
        json!({"model":"company/smart","messages":[{"role":"user","content":parts}]})
    };
    let missing = public_id(Uuid::new_v4());
    // Each key spends the minute's 20 lookups: one on a file that exists
    // (refused for more files than its 5 reads), one on ids that name none.
    let (status, _, _) = chat(&w, &first, &refs(&id, 20)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _, _) = chat(&w, &second, &refs(&missing, 20)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Then each is refused the same way, before any query.
    let (a, a_retry, a_body) = chat(&w, &first, &refs(&id, 1)).await;
    let (b, b_retry, b_body) = chat(&w, &second, &refs(&missing, 1)).await;
    assert_eq!(
        (a, &a_body),
        (StatusCode::TOO_MANY_REQUESTS, &b_body),
        "{a_body} {b_body}"
    );
    assert_eq!(b, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(a_body["error"]["code"], "file_reads_rate_limited");
    assert!(a_retry.is_some() && b_retry.is_some());
    assert!(w.upstream.bodies.lock().unwrap().is_empty());
}

/// A redact rule for email addresses as this workspace kind's default.
async fn redacting_email_rule(w: &World) {
    let mut tx = w.f.store.pool.begin().await.unwrap();
    let set = Uuid::now_v7();
    sqlx::query("INSERT INTO guardrail_rule_sets(id,layer,kind,local_only,updated_by) VALUES($1,'type_default','personal',false,$2)")
        .bind(set).bind(w.f.owner).execute(&mut *tx).await.unwrap();
    sqlx::query("INSERT INTO guardrail_rules(id,rule_set_id,position,name,protection,detector_kind,categories,input_action,redact_scope,output_mode,on_error,workloads,uninspectable,patterns,kinds) VALUES($1,$2,0,'Rule','personal_data','pattern','{personal_data}','redact','user_text','off','fail_open','{generation}','deny','{}','{email}')")
        .bind(Uuid::now_v7()).bind(set).execute(&mut *tx).await.unwrap();
    tx.commit().await.unwrap();
}

#[dbtest::test]
async fn a_redact_rule_replaces_a_value_in_a_referenced_text_file_as_in_inline_text(pool: PgPool) {
    let w = files_world(pool, ImageInputLimits::default()).await;
    let me = bearer(&w);
    redacting_email_rule(&w).await;
    let id = upload(&w, &me, "user_data", b"write to alice@acme-corp.io today").await;
    let (status, _, value) = chat(&w, &me, &chat_file(&id)).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let responses = json!({"model":"company/smart","input":[{"role":"user","content":[
        {"type":"input_text","text":"summarize: "},
        {"type":"input_file","file_id":id}]}]});
    let (status, _, value) = call(
        &w,
        &me,
        "POST",
        "/v1/responses",
        Body::from(responses.to_string()),
        false,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let bodies = w.upstream.bodies.lock().unwrap().clone();
    assert_eq!(bodies.len(), 2);
    assert_eq!(
        bodies[0]["messages"][0]["content"],
        json!("what is this?write to [REDACTED:EMAIL_1] today")
    );
    assert_eq!(
        bodies[1]["input"][0]["content"],
        json!("summarize: write to [REDACTED:EMAIL_1] today")
    );
    for body in &bodies {
        assert!(!body.to_string().contains("alice@"), "{body}");
    }
}

/// A PDF of `bytes` bytes (its header, then filler that spells `marker`).
fn pdf(bytes: usize, marker: &str) -> Vec<u8> {
    const EOF: &[u8] = b"\n%%EOF\n";
    let mut out = b"%PDF-1.7\n".to_vec();
    while out.len() + EOF.len() < bytes {
        out.extend_from_slice(marker.as_bytes());
    }
    out.truncate(bytes.saturating_sub(EOF.len()).max(9));
    out.extend_from_slice(EOF);
    out
}

/// A complete one-page PDF, as a writer would produce it.
const MINIMAL_PDF: &[u8] = b"%PDF-1.4\n1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\nxref\n0 4\n0000000000 65535 f \n0000000009 00000 n \n0000000052 00000 n \n0000000101 00000 n \ntrailer<</Size 4/Root 1 0 R>>\nstartxref\n167\n%%EOF\n";

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

async fn allow_documents(w: &World, allowed: bool) {
    sqlx::query("UPDATE deployments SET document_input=$2 WHERE id=$1")
        .bind(w.deployment)
        .bind(allowed)
        .execute(&w.f.store.pool)
        .await
        .unwrap();
}

/// [`files_world`] whose route is on `provider` and allows documents.
async fn documents_world(pool: PgPool, provider: &str) -> World {
    let mut w = super::image_input_http_tests::world_at(
        pool,
        ImageInputLimits::default(),
        true,
        provider,
        None,
    )
    .await;
    allow_images(&w, true).await;
    allow_documents(&w, true).await;
    sqlx::query(
        "UPDATE installation_settings SET file_batch_enabled=true,file_user_files_enabled=true",
    )
    .execute(&w.f.store.pool)
    .await
    .unwrap();
    w.router = w
        .router
        .clone()
        .layer(Extension(FileStoreRuntime::memory()));
    w
}

/// A Chat body with text, then each of `ids` as a `file` part.
fn chat_files(ids: &[&str]) -> Value {
    let mut parts = vec![json!({"type":"text","text":"what is this?"})];
    parts.extend(
        ids.iter()
            .map(|id| json!({"type":"file","file":{"file_id":id}})),
    );
    json!({"model":"company/smart","max_tokens":16,"messages":[{"role":"user","content":parts}]})
}

/// Sends a PDF referenced by `file_id` through Chat Completions (and, on
/// OpenAI, Responses) and returns the upstream bodies, checked for the
/// file's id and name.
async fn sent_document(pool: PgPool, provider: &str, bytes: &[u8]) -> Vec<Value> {
    let w = documents_world(pool, provider).await;
    let me = bearer(&w);
    let id = upload(&w, &me, "user_data", bytes).await;
    let (status, _, value) = chat(&w, &me, &chat_files(&[&id])).await;
    assert_eq!(status, StatusCode::OK, "{provider}: {value}");
    if provider == "openai" {
        let body = json!({"model":"company/smart","input":[{"role":"user","content":[
            {"type":"input_text","text":"summarize"},
            {"type":"input_file","file_id":id}]}]});
        let (status, _, value) = call(
            &w,
            &me,
            "POST",
            "/v1/responses",
            Body::from(body.to_string()),
            false,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{value}");
    }
    let bodies = w.upstream.bodies.lock().unwrap().clone();
    for body in &bodies {
        let wire = body.to_string();
        assert!(
            !wire.contains(&id) && !wire.contains("picture.png"),
            "{wire}"
        );
    }
    bodies
}

#[dbtest::test]
async fn a_referenced_pdf_reaches_openai_as_a_file_part_and_an_input_file(pool: PgPool) {
    let bytes = pdf(4096, "OpenAiDocument");
    let bodies = sent_document(pool, "openai", &bytes).await;
    let url = format!("data:application/pdf;base64,{}", b64(&bytes));
    assert_eq!(
        bodies[0]["messages"][0]["content"],
        json!([{"type":"text","text":"what is this?"},
            {"type":"file","file":{"filename":"document-1.pdf","file_data":url}}])
    );
    assert_eq!(
        bodies[1]["input"][0]["content"],
        json!([{"type":"input_text","text":"summarize"},
            {"type":"input_file","filename":"document-1.pdf","file_data":url}])
    );
}

#[dbtest::test]
async fn a_referenced_pdf_reaches_anthropic_as_a_document_block(pool: PgPool) {
    let bytes = pdf(4096, "AnthropicDocument");
    let bodies = sent_document(pool, "anthropic", &bytes).await;
    assert_eq!(
        bodies[0]["messages"][0]["content"],
        json!([{"type":"text","text":"what is this?"},
            {"type":"document","source":{"type":"base64","media_type":"application/pdf","data":b64(&bytes)}}])
    );
}

#[dbtest::test]
async fn a_referenced_pdf_reaches_bedrock_as_a_named_document_block(pool: PgPool) {
    let bytes = pdf(4096, "BedrockDocument");
    let bodies = sent_document(pool, "bedrock", &bytes).await;
    let content = &bodies[0]["messages"][0]["content"];
    assert_eq!(content[0], json!({"text":"what is this?"}), "{content}");
    assert_eq!(
        content[1],
        json!({"document":{"format":"pdf","name":"document-1","source":{"bytes":b64(&bytes)}}})
    );
}

#[dbtest::test]
async fn a_pdf_is_refused_by_name_where_it_cannot_go(pool: PgPool) {
    let w = documents_world(pool, "bedrock").await;
    let me = bearer(&w);
    let id = upload(&w, &me, "user_data", &pdf(2048, "Refused")).await;
    // Converse takes a document only beside text in its message.
    let alone = json!({"model":"company/smart","max_tokens":16,"messages":[{"role":"user","content":[
        {"type":"file","file":{"file_id":id}}]}]});
    let (status, _, value) = chat(&w, &me, &alone).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    assert!(
        value["error"]["message"]
            .as_str()
            .unwrap()
            .contains("document"),
        "{value}"
    );
    // Six documents: one more than a request may carry.
    let six: Vec<&str> = std::iter::repeat_n(id.as_str(), 6).collect();
    let (status, _, value) = chat(&w, &me, &chat_files(&six)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
    // Only an image answers a Responses `input_image`.
    let image = json!({"model":"company/smart","input":[{"role":"user","content":[
        {"type":"input_image","file_id":id}]}]});
    let (status, _, value) = call(
        &w,
        &me,
        "POST",
        "/v1/responses",
        Body::from(image.to_string()),
        false,
    )
    .await;
    assert_eq!(
        (status, value["error"]["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("unsupported_file_type")),
        "{value}"
    );
    // A route that does not allow documents is not a candidate.
    allow_documents(&w, false).await;
    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
    let (status, _, value) = chat(&w, &me, &chat_files(&[&id])).await;
    assert_eq!(status, StatusCode::NOT_IMPLEMENTED, "{value}");
    assert_eq!(value["error"]["code"], "unsupported_capability");
    assert!(w.upstream.bodies.lock().unwrap().is_empty());
    assert_eq!(executions(&w).await, 0);
}

#[dbtest::test]
async fn a_pdf_is_held_to_its_own_size_and_an_image_to_an_image_s(pool: PgPool) {
    let w = documents_world(pool, "openai").await;
    let me = bearer(&w);
    // An image over 5 MiB but within a PDF's 10 MiB: read, then refused.
    let big_image = upload(&w, &me, "vision", &png(5 * MIB + 1, "BigImage")).await;
    let (status, _, value) = chat(&w, &me, &chat_files(&[&big_image])).await;
    assert_eq!(
        (status, value["error"]["code"].as_str()),
        (StatusCode::PAYLOAD_TOO_LARGE, Some("file_too_large")),
        "{value}"
    );
    // A PDF over 10 MiB: refused before it is read.
    let big_pdf = upload(&w, &me, "user_data", &pdf(10 * MIB + 1, "BigPdf")).await;
    let (status, _, value) = chat(&w, &me, &chat_files(&[&big_pdf])).await;
    assert_eq!(
        (status, value["error"]["code"].as_str()),
        (StatusCode::PAYLOAD_TOO_LARGE, Some("file_too_large")),
        "{value}"
    );
    // A PDF of 6 MiB passes.
    let pdf6 = upload(&w, &me, "user_data", &pdf(6 * MIB, "MidPdf")).await;
    let (status, _, value) = chat(&w, &me, &chat_files(&[&pdf6])).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(w.upstream.bodies.lock().unwrap().len(), 1);
}

/// `(operation, action, refused)` of every guardrail decision, in order.
async fn decisions(w: &World) -> Vec<(String, String, bool)> {
    sqlx::query_as("SELECT operation,action,refused FROM guardrail_events ORDER BY created_at,id")
        .fetch_all(&w.f.store.pool)
        .await
        .unwrap()
}

/// Guardrails do not extract a PDF's text: a document is content a rule
/// cannot read, under the rule's `uninspectable` setting.
#[dbtest::test]
async fn a_rule_that_refuses_what_it_cannot_read_refuses_a_pdf(pool: PgPool) {
    let w = documents_world(pool, "openai").await;
    let me = bearer(&w);
    secrets_rule(&w, "deny").await;
    let id = upload(&w, &me, "user_data", &pdf(2048, "Unread")).await;
    let (status, _, value) = chat(&w, &me, &chat_files(&[&id])).await;
    assert_eq!(
        (status, value["error"]["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("guardrail_not_supported")),
        "{value}"
    );
    assert!(w.upstream.bodies.lock().unwrap().is_empty());
    assert_eq!(
        decisions(&w).await,
        [("chat_completions".into(), "skipped".into(), true)]
    );
}

#[dbtest::test]
async fn a_rule_that_lets_through_what_it_cannot_read_passes_a_pdf_unread(pool: PgPool) {
    let w = documents_world(pool, "openai").await;
    let me = bearer(&w);
    secrets_rule(&w, "allow").await;
    // A secret inside the PDF is not found: its text is never read.
    let mut bytes = pdf(2048, "Unread");
    bytes.extend_from_slice(secret().as_bytes());
    let id = upload(&w, &me, "user_data", &bytes).await;
    let (status, _, value) = chat(&w, &me, &chat_files(&[&id])).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(w.upstream.bodies.lock().unwrap().len(), 1);
    assert_eq!(
        decisions(&w).await,
        [("chat_completions".into(), "skipped".into(), false)]
    );
    // The text beside it is still read: a secret there is blocked.
    let mut body = chat_files(&[&id]);
    body["messages"][0]["content"][0]["text"] = json!(format!("deploy with {}", secret()));
    let (status, _, value) = chat(&w, &me, &body).await;
    assert_eq!(
        (status, value["error"]["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("guardrail_input_blocked")),
        "{value}"
    );
    assert_eq!(w.upstream.bodies.lock().unwrap().len(), 1);
}

#[dbtest::test]
async fn a_referenced_pdf_reaches_no_log_table_metric_or_answer(pool: PgPool) {
    let capture = crate::log_capture_test::Capture::start();
    let w = documents_world(pool, "openai").await;
    let me = bearer(&w);
    let bytes = pdf(4096, "PdfCanaryText");
    let id = upload(&w, &me, "user_data", &bytes).await;
    let (status, _, value) = chat(&w, &me, &chat_files(&[&id])).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert!(!value.to_string().contains("PdfCanary"));
    // The upstream got it; nothing else of the gateway holds its base64.
    let data = b64(&bytes);
    assert!(
        w.upstream.bodies.lock().unwrap()[0]
            .to_string()
            .contains(&data)
    );
    assert_nowhere(&w, &data, &capture).await;
}

#[test]
fn a_client_cannot_write_a_document_part() {
    let forged = json!({"model":"m","messages":[{"role":"user","content":[
        {"type": crate::protocols::file_input::document_part()}]}]});
    // The marked type is per process; a body naming one has no document
    // behind it and is refused.
    assert!(crate::protocols::chat_completions::openapi_normalize(forged).is_err());
}

#[dbtest::test]
async fn an_input_image_is_held_to_an_image_s_size_before_it_is_read(pool: PgPool) {
    let w = documents_world(pool, "openai").await;
    let me = bearer(&w);
    // A 6 MiB PDF: within a file's 10 MiB, over an image's 5 MiB. Where
    // only an image may answer, it is refused by size, not read for its type.
    let id = upload(&w, &me, "user_data", &pdf(6 * MIB, "NotAnImage")).await;
    let body = json!({"model":"company/smart","input":[{"role":"user","content":[
        {"type":"input_image","file_id":id}]}]});
    let (status, _, value) = call(
        &w,
        &me,
        "POST",
        "/v1/responses",
        Body::from(body.to_string()),
        false,
    )
    .await;
    assert_eq!(
        (status, value["error"]["code"].as_str()),
        (StatusCode::PAYLOAD_TOO_LARGE, Some("file_too_large")),
        "{value}"
    );
}

#[dbtest::test]
async fn a_large_image_body_takes_a_referenced_pdf_beside_its_images(pool: PgPool) {
    let w = documents_world(pool, "openai").await;
    let me = bearer(&w);
    let id = upload(&w, &me, "user_data", &pdf(2 * MIB, "BesideImages")).await;
    // A body made large by an inline image, with a PDF referenced beside
    // it: the PDF was never in the body and is not set aside as its image
    // data, so the body's own text is measured as it is.
    let inline = png_url(3 * MIB, "inline");
    let chat = json!({"model":"company/smart","max_tokens":16,"messages":[{"role":"user","content":[
        {"type":"text","text":"compare"},
        {"type":"image_url","image_url":{"url":inline}},
        {"type":"file","file":{"file_id":id}}]}]});
    let responses = json!({"model":"company/smart","input":[{"role":"user","content":[
        {"type":"input_text","text":"compare"},
        {"type":"input_image","image_url":inline},
        {"type":"input_file","file_id":id}]}]});
    for (path, body) in [("/v1/chat/completions", chat), ("/v1/responses", responses)] {
        let (status, _, value, _) = super::image_input_http_tests::send(
            &w,
            path,
            Some(&w.token),
            serde_json::to_vec(&body).unwrap(),
            true,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{path}: {value}");
    }
    assert_eq!(w.upstream.bodies.lock().unwrap().len(), 2);
}

#[dbtest::test]
async fn a_minimal_pdf_is_a_document(pool: PgPool) {
    let w = documents_world(pool, "openai").await;
    let me = bearer(&w);
    let id = upload(&w, &me, "user_data", MINIMAL_PDF).await;
    let (status, _, value) = chat(&w, &me, &chat_files(&[&id])).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    let bodies = w.upstream.bodies.lock().unwrap().clone();
    assert_eq!(
        bodies[0]["messages"][0]["content"][1]["file"]["file_data"],
        json!(format!("data:application/pdf;base64,{}", b64(MINIMAL_PDF)))
    );
}

/// Text that only starts like a PDF stays text: read by guardrails, sent
/// as text.
#[dbtest::test]
async fn text_that_only_starts_like_a_pdf_is_text_and_is_inspected(pool: PgPool) {
    let w = documents_world(pool, "openai").await;
    let me = bearer(&w);
    let notes = format!("%PDF- notes: deploy with {}", secret());
    let notes = upload(&w, &me, "user_data", notes.as_bytes()).await;
    // A versioned header without an end-of-file marker is not a PDF either.
    let header = upload(&w, &me, "user_data", b"%PDF-1.7 and then plain text").await;
    let (status, _, value) = chat(&w, &me, &chat_files(&[&header])).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(
        w.upstream.bodies.lock().unwrap()[0]["messages"][0]["content"],
        json!("what is this?%PDF-1.7 and then plain text")
    );
    // A Monitor rule finds the secret in it and records the finding.
    secrets_rule_acting(&w, "monitor", "deny").await;
    let (status, _, value) = chat(&w, &me, &chat_files(&[&notes])).await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(
        decisions(&w).await,
        [("chat_completions".into(), "monitored".into(), false)]
    );
}

#[dbtest::test]
async fn a_block_rule_refuses_a_secret_in_text_that_starts_like_a_pdf(pool: PgPool) {
    let w = documents_world(pool, "openai").await;
    let me = bearer(&w);
    secrets_rule_acting(&w, "block", "deny").await;
    let notes = format!("%PDF- notes: deploy with {}", secret());
    let notes = upload(&w, &me, "user_data", notes.as_bytes()).await;
    let (status, _, value) = chat(&w, &me, &chat_files(&[&notes])).await;
    assert_eq!(
        (status, value["error"]["code"].as_str()),
        (StatusCode::BAD_REQUEST, Some("guardrail_input_blocked")),
        "{value}"
    );
    assert!(w.upstream.bodies.lock().unwrap().is_empty());
}
