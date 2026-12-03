//! Real-handler fixtures of the completed inference areas: the real router,
//! authentication, catalog, routing and admission over a disposable PostgreSQL
//! database, with a deterministic provider adapter (no network, no paid
//! provider). Every exchange is captured as status, headers and raw bytes and
//! validated against the artifact BEFORE any JSON decoding; the #81 coverage
//! and HTTP boundary-vector gates then judge the executed set.
//!
//! The existing `apps/gateway/tests/*` fixtures are external crates and cannot
//! reach this test-only validator, so the adapter is a minimal copy of theirs.
use super::{
    responses::{self as r, Fixtures, capture, embedding_encoding_matches, probe},
    workload_tests::{embeddings_valid, images_valid, rerank_valid, systemone_valid},
};
use crate::{
    billing::{BillingUsage, MeterUsage},
    bootstrap::{self, DevelopmentKeys},
    config::Environment,
    http,
    inference::{Engine, EngineLimits, error::InferenceError, images::fixtures::PNG_1X1, types::*},
    providers::{ProviderAdapter, ProviderRegistry},
    store::Store,
};
use async_trait::async_trait;
use axum::{
    body::{Body, Bytes},
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use std::{collections::BTreeMap, sync::Arc};
use tower::ServiceExt;

/// Deterministic provider: shapes only, never a prompt echo.
struct Adapter {
    pool: PgPool,
}
#[async_trait]
impl ProviderAdapter for Adapter {
    fn id(&self) -> &'static str {
        "test_vendor"
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            image_input: false,
            document_input: false,
            text_chat: true,
            streaming: false,
            tools: false,
        }
    }
    fn supports_protocol(&self, protocol: ApiProtocol) -> bool {
        matches!(
            protocol,
            ApiProtocol::Embeddings
                | ApiProtocol::Rerank
                | ApiProtocol::Systemone
                | ApiProtocol::Images
                | ApiProtocol::AudioSpeech
                | ApiProtocol::AudioTranscriptions
        )
    }
    fn supports_transcription_request(&self, _: &Deployment, _: &TranscriptionRequest) -> bool {
        true
    }
    fn supports_speech_request(&self, _: &Deployment, _: &SpeechRequest) -> bool {
        true
    }
    async fn execute_audio_transcription(
        &self,
        _: &Deployment,
        request: TranscriptionRequest,
    ) -> Result<TranscriptionResponse, InferenceError> {
        let mut usage = Usage {
            meters: Some(crate::inference::audio::transcription_meters(Some(1000))),
            ..Default::default()
        };
        if request.language.as_deref() == Some("en") {
            usage.input_tokens = Some(2);
            usage.output_tokens = Some(1);
        }
        Ok(TranscriptionResponse {
            text: "fixture transcript".into(),
            usage,
        })
    }
    async fn execute_audio_speech(
        &self,
        _: &Deployment,
        request: SpeechRequest,
    ) -> Result<SpeechResponse, InferenceError> {
        Ok(SpeechResponse {
            audio: Box::pin(futures::stream::iter([Ok(Bytes::from_static(
                b"fixture audio",
            ))])),
            content_type: request.response_format.content_type(),
            usage: request.usage(),
        })
    }
    async fn execute(
        &self,
        _: &Deployment,
        _: ChatRequest,
    ) -> Result<ProviderOutput, InferenceError> {
        Err(InferenceError::Unsupported)
    }
    async fn cancel_batch(
        &self,
        _: &Deployment,
        id: &crate::jobs::types::UpstreamId,
    ) -> Result<crate::jobs::types::UpstreamBatch, InferenceError> {
        use crate::jobs::types::{BatchStatus, UpstreamBatch};
        let state = id
            .as_str()
            .split('_')
            .nth(1)
            .and_then(BatchStatus::parse)
            .ok_or(InferenceError::InvalidUpstream)?;
        // Deterministic poller race: while the native cancellation is awaiting
        // its provider, another observer commits a terminal state. The real
        // handler must reload it rather than invent a cancelling snapshot.
        sqlx::query("UPDATE async_jobs SET state=$2,completed_at=clock_timestamp(),in_progress_at=clock_timestamp(),finalizing_at=clock_timestamp() WHERE upstream_id=$1").bind(id.as_str()).bind(state.state().as_str()).execute(&self.pool).await.map_err(|_|InferenceError::Storage)?;
        Ok(UpstreamBatch {
            id: id.clone(),
            status: state,
            input_file: None,
            output_file: None,
            error_file: None,
            counts: None,
            usage: None,
            created_at: None,
            in_progress_at: None,
            finalizing_at: None,
            completed_at: None,
            failed_at: None,
            expired_at: None,
            cancelling_at: None,
            cancelled_at: None,
            expires_at: None,
            metadata: None,
        })
    }
    async fn execute_embeddings(
        &self,
        _: &Deployment,
        request: EmbeddingRequest,
    ) -> Result<EmbeddingResponse, InferenceError> {
        let dimensions = request.dimensions.unwrap_or(2) as usize;
        Ok(EmbeddingResponse {
            embeddings: (0..request.input.len())
                .map(|row| {
                    (0..dimensions)
                        .map(|i| 0.25 * (row + i + 1) as f32)
                        .collect()
                })
                .collect(),
            usage: Usage {
                input_tokens: Some(7),
                // Embeddings have no output-token workload; this zero is semantic.
                output_tokens: Some(0),
                billing: Some(BillingUsage {
                    total_input_tokens: Some(7),
                    uncached_input_tokens: Some(5),
                    cache_read_input_tokens: Some(2),
                    cache_write_input_tokens: Some(0),
                    cache_write_default_input_tokens: Some(0),
                    cache_write_5m_input_tokens: Some(0),
                    cache_write_1h_input_tokens: Some(0),
                }),
                ..Default::default()
            },
        })
    }
    async fn execute_rerank(
        &self,
        _: &Deployment,
        request: RerankRequest,
    ) -> Result<RerankResponse, InferenceError> {
        let count = request.result_limit();
        Ok(RerankResponse {
            results: (0..count)
                .map(|index| RerankResult {
                    index,
                    relevance_score: 1.0 / (index + 1) as f64,
                })
                .collect(),
            usage: Usage {
                input_tokens: Some(25),
                output_tokens: Some(0),
                billing: Some(BillingUsage {
                    total_input_tokens: Some(25),
                    uncached_input_tokens: Some(25),
                    cache_read_input_tokens: Some(0),
                    cache_write_input_tokens: Some(0),
                    cache_write_default_input_tokens: Some(0),
                    cache_write_5m_input_tokens: Some(0),
                    cache_write_1h_input_tokens: Some(0),
                }),
                meters: Some(MeterUsage {
                    output_images: Some(0),
                    input_characters: Some(0),
                    input_audio_seconds_ms: Some(0),
                    output_audio_seconds_ms: Some(0),
                    search_units: Some(1),
                    requests: Some(1),
                    output_video_seconds_ms: None,
                }),
                ..Default::default()
            },
        })
    }
    async fn execute_systemone(
        &self,
        _: &Deployment,
        request: SystemoneRequest,
    ) -> Result<SystemoneResponse, InferenceError> {
        let mut answers = BTreeMap::new();
        for (key, question) in &request.questions {
            let answer = match (question.kind, &question.criteria) {
                (QuestionKind::Noul, _) => Answer::Noul { noul: 0.9566 },
                (QuestionKind::Choice, Some(Value::Object(options))) => {
                    let share = 1.0 / options.len() as f64;
                    Answer::Choice {
                        choice: options.keys().next().unwrap().clone(),
                        probabilities: options.keys().map(|k| (k.clone(), share)).collect(),
                        confidence: Some(0.5),
                    }
                }
                (QuestionKind::Score, Some(Value::Array(levels))) => {
                    let share = 1.0 / levels.len() as f64;
                    // A real System One answer's legend values are provider JSON
                    // that parse_answers copies unvalidated: rotate every JSON kind
                    // across calls (the criterion echoed, null, a boolean, a number,
                    // an object, an array), so each is observed in a real response.
                    static CALL: std::sync::atomic::AtomicUsize =
                        std::sync::atomic::AtomicUsize::new(0);
                    let call = CALL.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    Answer::Score {
                        score: 1.0,
                        legend: levels
                            .iter()
                            .enumerate()
                            .map(|(i, v)| {
                                let value = match (i + call) % 6 {
                                    0 => v.clone(),
                                    1 => Value::Null,
                                    2 => json!(true),
                                    3 => json!(1),
                                    4 => json!({"provider":"note"}),
                                    _ => json!(["provider"]),
                                };
                                (i.to_string(), value)
                            })
                            .collect(),
                        probabilities: (0..levels.len()).map(|i| (i.to_string(), share)).collect(),
                        confidence: None,
                    }
                }
                _ => return Err(InferenceError::InvalidUpstream),
            };
            answers.insert(key.clone(), answer);
        }
        Ok(SystemoneResponse {
            answers,
            usage: Usage {
                input_tokens: Some(145),
                output_tokens: Some(0),
                ..Default::default()
            },
        })
    }
    fn supports_image_request(&self, _: &Deployment, _: &ImageRequest) -> bool {
        true
    }
    async fn execute_images(
        &self,
        _: &Deployment,
        request: ImageRequest,
    ) -> Result<ImageResponse, InferenceError> {
        Ok(ImageResponse {
            created: 1_791_432_289,
            images: (0..request.n)
                .map(|i| GeneratedImage {
                    b64_json: PNG_1X1.into(),
                    media_type: ImageMediaType::Png,
                    revised_prompt: (i == 0).then(|| "a red dot, centered".to_owned()),
                })
                .collect(),
            usage: Usage {
                input_tokens: Some(9),
                output_tokens: Some(272),
                billing: Some(BillingUsage {
                    total_input_tokens: Some(9),
                    uncached_input_tokens: Some(9),
                    cache_read_input_tokens: Some(0),
                    cache_write_input_tokens: Some(0),
                    cache_write_default_input_tokens: Some(0),
                    cache_write_5m_input_tokens: Some(0),
                    cache_write_1h_input_tokens: Some(0),
                }),
                meters: Some(MeterUsage {
                    output_images: Some(u64::from(request.n)),
                    input_characters: Some(0),
                    input_audio_seconds_ms: Some(0),
                    output_audio_seconds_ms: Some(0),
                    search_units: Some(0),
                    requests: Some(1),
                    output_video_seconds_ms: None,
                }),
                ..Default::default()
            },
        })
    }
    fn supports_image_edit(
        &self,
        _: &Deployment,
        _: &crate::inference::image_edits::ImageEditRequest,
    ) -> bool {
        true
    }
    async fn execute_image_edits(
        &self,
        target: &Deployment,
        request: crate::inference::image_edits::ImageEditRequest,
    ) -> Result<ImageResponse, InferenceError> {
        let generation = ImageRequest {
            model: request.model,
            prompt: request.prompt,
            n: request.n,
            size: None,
            quality: None,
            seed: None,
            max_response_bytes: request.max_response_bytes,
        };
        self.execute_images(target, generation).await
    }
}

/// A non-generation model serves exactly one protocol (`valid_model_protocols`),
/// so the one seeded model is switched to the workload under test.
pub(super) async fn serve(pool: &PgPool, protocol: &str) {
    sqlx::query("UPDATE models SET supported_protocols=ARRAY[$1]")
        .bind(protocol)
        .execute(pool)
        .await
        .unwrap();
}

pub(super) async fn gateway(pool: &PgPool) -> (axum::Router, DevelopmentKeys) {
    let store = Store::new(pool.clone());
    let keys = bootstrap::seed(&store, Environment::Development)
        .await
        .unwrap()
        .unwrap();
    for sql in [
        "UPDATE provider_connections SET provider='test_vendor', enabled=true",
        "UPDATE deployments SET enabled=true, upstream_model='private-upstream-id'",
    ] {
        sqlx::query(sql).execute(pool).await.unwrap();
    }
    serve(pool, "embeddings").await;
    let mut registry = ProviderRegistry::default();
    registry
        .register(Arc::new(Adapter { pool: pool.clone() }))
        .unwrap();
    let engine = Engine::new(Arc::new(store.clone()), registry, EngineLimits::default()).unwrap();
    (http::router_with_engine(store, None, engine), keys)
}

pub(super) fn request(
    method: &str,
    path: &str,
    key: Option<&str>,
    body: Option<&Value>,
) -> Request<Body> {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(key) = key {
        request = request.header("authorization", format!("Bearer {key}"));
    }
    match body {
        Some(body) => request
            .header("content-type", "application/json")
            .body(Body::from(
                crate::management::openapi::http_vectors::wire_bytes(body),
            ))
            .unwrap(),
        None => request.body(Body::empty()).unwrap(),
    }
}

/// A body over 2 MiB: declared (on a route under the shared limit the
/// body-limit layer answers, no handler runs; the image input routes read it)
/// or streamed without a length (the handler's own extractor answers).
fn oversized(path: &str, key: &str, streamed: bool) -> Request<Body> {
    let chunk = Bytes::from(vec![b'x'; 1 << 20]);
    let builder = Request::builder()
        .method("POST")
        .uri(path)
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .header("anthropic-version", "2023-06-01");
    if streamed {
        let chunks: Vec<Result<Bytes, std::io::Error>> =
            (0..3).map(|_| Ok(chunk.clone())).collect();
        builder
            .body(Body::from_stream(futures_util::stream::iter(chunks)))
            .unwrap()
    } else {
        declared(path, key, 2 * 1024 * 1024 + 1)
    }
}
/// A non-JSON body of `size` bytes with its declared length.
fn declared(path: &str, key: &str, size: usize) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .header("anthropic-version", "2023-06-01")
        .header("content-length", size)
        .body(Body::from(vec![b'x'; size]))
        .unwrap()
}

#[dbtest::test]
async fn inference_openapi_completed_area_fixtures(pool: PgPool) {
    let (app, keys) = gateway(&pool).await;
    let key = keys.personal_key.token.clone();
    let mut fixtures = Fixtures::default();

    // ---- GET /v1/models: the catalog of the key's workspace.
    let listing = capture(
        "GET",
        "/v1/models",
        app.clone()
            .oneshot(request("GET", "/v1/models", Some(&key), None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(listing.status, StatusCode::OK);
    let body: Value = serde_json::from_slice(&listing.bytes).unwrap();
    assert!(
        body["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["id"] == "company/smart")
    );
    fixtures.observe(&listing);

    // ---- Refusals every completed operation shares (captured and validated;
    // a refusal earns no coverage).
    for (method, path) in [
        ("GET", "/v1/models"),
        ("POST", "/v1/embeddings"),
        ("POST", "/v1/rerank"),
        ("POST", "/v1/images/generations"),
        ("POST", "/v1/systemone"),
        ("POST", "/v1/realtime/client_secrets"),
        ("POST", "/v1/realtime/calls"),
    ] {
        for credential in [None, Some("omg_live_not_a_real_key")] {
            let body = (method == "POST").then(|| json!({}));
            let refused = capture(
                method,
                path,
                app.clone()
                    .oneshot(request(method, path, credential, body.as_ref()))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{method} {path}");
            assert_eq!(refused.headers["www-authenticate"], "Bearer");
            fixtures.observe(&refused);
        }
    }
    // Oversized bodies, declared and streamed, on every body-bearing completed route.
    for path in [
        "/v1/embeddings",
        "/v1/rerank",
        "/v1/images/generations",
        "/v1/systemone",
        "/v1/realtime/client_secrets",
    ] {
        for streamed in [false, true] {
            let too_large = capture(
                "POST",
                path,
                app.clone()
                    .oneshot(oversized(path, &key, streamed))
                    .await
                    .unwrap(),
            )
            .await;
            // The realtime refusal ignores its body, so only a declared length trips the cap.
            let expected = if path.starts_with("/v1/realtime") && streamed {
                StatusCode::BAD_REQUEST
            } else {
                StatusCode::PAYLOAD_TOO_LARGE
            };
            assert_eq!(too_large.status, expected, "{path} streamed={streamed}");
            fixtures.observe(&too_large);
        }
    }

    // ---- The two realtime refusals: always 400 unsupported_capability.
    for path in ["/v1/realtime/client_secrets", "/v1/realtime/calls"] {
        for body in [None, Some(json!({"model":"gpt-realtime"}))] {
            let refusal = capture(
                "POST",
                path,
                app.clone()
                    .oneshot(request("POST", path, Some(&key), body.as_ref()))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(refusal.status, StatusCode::BAD_REQUEST, "{path}");
            let parsed: Value = serde_json::from_slice(&refusal.bytes).unwrap();
            assert_eq!(parsed["error"]["code"], "unsupported_capability");
            fixtures.observe(&refusal);
        }
    }

    // ---- /v1/messages: the documented transport exception, on the real stack.
    let wrong_method = app
        .clone()
        .oneshot(request("GET", "/v1/messages", Some(&key), None))
        .await
        .unwrap();
    assert_eq!(wrong_method.status(), StatusCode::METHOD_NOT_ALLOWED);
    let (parts, body) = wrong_method.into_parts();
    let bytes = axum::body::to_bytes(body, 65536).await.unwrap();
    assert_eq!(parts.headers["allow"], "POST");
    r::validate_documented(
        r::artifact(),
        "POST",
        "/v1/messages",
        parts.status,
        &parts.headers,
        &bytes,
    )
    .unwrap();
    let parsed: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(parsed["error"]["type"], "invalid_request_error");

    // ---- Body vectors: one run per wire form AND per union arm the valid
    // body does not carry. Each send validates the real response; an accepted
    // embedding is cross-checked against the encoding it asked for.
    let send = |path: &'static str| {
        let app = app.clone();
        let key = key.clone();
        async move |body: Value| {
            let response = app
                .clone()
                .oneshot(request("POST", path, Some(&key), Some(&body)))
                .await
                .unwrap();
            let captured = capture("POST", path, response).await;
            if path == "/v1/embeddings" && captured.status == StatusCode::OK {
                let reply: Value = serde_json::from_slice(&captured.bytes).unwrap();
                embedding_encoding_matches(&body, &reply)
                    .unwrap_or_else(|e| crate::management::openapi::responses::refuse(e));
            }
            probe(captured)
        }
    };

    // embeddings: float string, base64 array (object and positional forms).
    serve(&pool, "embeddings").await;
    let embeddings_array = json!({"model":"company/smart","input":["a","b"],"encoding_format":"base64","dimensions":null,"user":"client-case"});
    for valid in [
        embeddings_valid(),
        embeddings_array,
        json!(["company/smart", "hello", "float", 2, null]),
        json!(["company/smart", ["a", "b"], "base64", null, "client-case"]),
    ] {
        fixtures
            .body_vectors(
                "POST",
                "/v1/embeddings",
                valid,
                &[],
                &[],
                send("/v1/embeddings"),
            )
            .await;
    }

    // rerank.
    serve(&pool, "rerank").await;
    for valid in [
        rerank_valid(),
        json!(["company/smart", "cat", ["kitten", "airplane", "dog"], 2]),
    ] {
        fixtures
            .body_vectors("POST", "/v1/rerank", valid, &[], &[], send("/v1/rerank"))
            .await;
    }

    // Probe both numeric limits and the longest spelling: each side can have
    // five digits, and 16384 is the largest accepted dimension.
    serve(&pool, "images").await;
    let straddle = |at: &'static str| {
        [
            (at, json!("16384x16384")),
            (at, json!("163840x16384")),
            (at, json!("16385x16384")),
            (at, json!("1x1")),
            (at, json!("0x1")),
        ]
    };
    // The options outside the subset as their omission, each arm once
    // (null; `partial_images` 0, `stream` false), and `user` as a label.
    let mut omitted = images_valid();
    for field in [
        "background",
        "complexity",
        "frame_count",
        "frame_duration_ms",
        "moderation",
        "output_compression",
        "output_format",
        "partial_images",
        "safety_identifier",
        "stream",
        "style",
        "svg",
    ] {
        omitted[field] = Value::Null;
    }
    omitted["user"] = json!("client-case");
    let mut defaults = omitted.clone();
    defaults["partial_images"] = json!(0);
    defaults["stream"] = json!(false);
    for valid in [images_valid(), omitted, defaults] {
        fixtures
            .body_vectors(
                "POST",
                "/v1/images/generations",
                valid,
                &[],
                &straddle("/size"),
                send("/v1/images/generations"),
            )
            .await;
    }
    // Every position, the options outside the subset as their omission:
    // null, and `partial_images` 0 and `stream` false (positions 15, 17).
    let mut positional = json!([
        "company/smart",
        "a red dot",
        2,
        "1024x1024",
        "low",
        "b64_json",
        7,
        "client-case",
        null,
        null,
        null,
        null,
        null,
        null,
        null,
        0,
        null,
        false,
        null,
        null
    ]);
    let mut nulls = positional.clone();
    nulls[15] = Value::Null;
    nulls[17] = Value::Null;
    for valid in [positional.take(), nulls] {
        fixtures
            .body_vectors(
                "POST",
                "/v1/images/generations",
                valid,
                &[],
                &straddle("/3"),
                send("/v1/images/generations"),
            )
            .await;
    }

    // systemone: a string state and a JSON state, each in both wire forms. A
    // non-blank string has no length bounds to derive, so the fixture supplies
    // the straddling candidates (accepted `x`, refused ` `) at every string
    // location of the valid body.
    serve(&pool, "systemone").await;
    let questions = systemone_valid()["questions"].clone();
    // Two elements, so the one-element boundary differs from the valid body.
    let json_state = json!([{"type":"text","text":"hello"},{"type":"text","text":"there"}]);
    let blank = |positional: bool, string_state: bool| -> Vec<(String, Value)> {
        let q = if positional { "/2" } else { "/questions" };
        let mut at = vec![
            format!("{q}/is_q/instructions"),
            format!("{q}/is_q/criteria/true"),
            format!("{q}/is_q/criteria/false"),
            format!("{q}/lang/instructions"),
            format!("{q}/lang/criteria/en"),
            format!("{q}/lang/criteria/fr"),
            format!("{q}/lang/criteria/x"),
            format!("{q}/tone/instructions"),
            format!("{q}/tone/criteria/0"),
        ];
        if string_state {
            at.push(if positional { "/1" } else { "/state" }.to_owned());
        }
        at.into_iter()
            .flat_map(|at| [(at.clone(), json!("x")), (at, json!(" "))])
            .collect()
    };
    for (valid, positional, string_state) in [
        (systemone_valid(), false, true),
        (
            json!({"model":"company/smart","state":json_state,"questions":questions}),
            false,
            false,
        ),
        (
            json!(["company/smart", "hello there", questions]),
            true,
            true,
        ),
        (json!(["company/smart", json_state, questions]), true, false),
    ] {
        let owned = blank(positional, string_state);
        let candidates: Vec<(&str, Value)> = owned
            .iter()
            .map(|(at, v)| (at.as_str(), v.clone()))
            .collect();
        fixtures
            .body_vectors(
                "POST",
                "/v1/systemone",
                valid,
                &[],
                &candidates,
                send("/v1/systemone"),
            )
            .await;
    }

    serve(&pool, "images").await;
    // Image edits: the multipart form the SDKs send (parsing and refusals
    // are bound in `protocols::image_edits` tests and the router tests).
    // Last, since it publishes a newer price for the shared routes: an edit
    // needs a latest price that rates image input tokens.
    sqlx::query("INSERT INTO deployment_prices(id,deployment_id,input_token_limit,output_token_limit,pricing_version,price_lines,max_units,created_at) SELECT gen_random_uuid(),d.id,1000,1000,3,$1,'{}',clock_timestamp()+interval '1 hour' FROM deployments d")
        .bind(json!([
            {"meter":"input_tokens","microusd_per_batch":"1","batch":1000000,"unit_label":"/M tokens","sku_label":"Input"},
            {"meter":"output_tokens","microusd_per_batch":"1","batch":1000000,"unit_label":"/M tokens","sku_label":"Output"},
            {"meter":"input_image_tokens","microusd_per_batch":"2","batch":1000000,"unit_label":"/M tokens","sku_label":"Image input"},
            {"meter":"requests","microusd_per_batch":"0","batch":1,"unit_label":"/request","sku_label":"Request"}
        ]))
        .execute(&pool)
        .await
        .unwrap();
    let png = crate::inference::images::decode_base64(PNG_1X1).unwrap();
    for (n, image_name) in [("1", "image"), ("2", "image[]")] {
        let mut form = format!(
            "--B\r\nContent-Disposition: form-data; name=\"model\"\r\n\r\ncompany/smart\r\n--B\r\nContent-Disposition: form-data; name=\"prompt\"\r\n\r\nadd a hat\r\n--B\r\nContent-Disposition: form-data; name=\"n\"\r\n\r\n{n}\r\n--B\r\nContent-Disposition: form-data; name=\"{image_name}\"; filename=\"a.png\"\r\nContent-Type: image/png\r\n\r\n"
        )
        .into_bytes();
        form.extend_from_slice(&png);
        form.extend_from_slice(b"\r\n--B--\r\n");
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri("/v1/images/edits")
                    .header("authorization", format!("Bearer {key}"))
                    .header("content-type", "multipart/form-data; boundary=B")
                    .body(axum::body::Body::from(form))
                    .unwrap(),
            )
            .await
            .unwrap();
        let captured = capture("POST", "/v1/images/edits", response).await;
        assert_eq!(captured.status, StatusCode::OK, "image edit status");
        fixtures.observe(&captured);
    }
    // The JSON form, with an inline data URL.
    // The 1×1 PNG, padded well past its header: the harness derives longer
    // and shorter base64 from it, and every one keeps an image's header.
    let mut padded = crate::inference::images::decode_base64(PNG_1X1).unwrap();
    padded.resize(240, 0);
    let edit_url = format!(
        "data:image/png;base64,{}",
        crate::inference::images::fixtures::encode_base64(&padded)
    );
    // The options outside the subset ride along as their omission (null;
    // `partial_images` 0), and `user` as a client label.
    let body = json!({"model":"company/smart","prompt":"add a hat",
        "images":[{"image_url":edit_url}],"n":1,"size":"1024x1024","quality":"low","response_format":"b64_json","stream":false,
        "user":"client-case","partial_images":0,"background":null,"input_fidelity":null,"output_format":null,
        "output_compression":null,"moderation":null,"safety_identifier":null,"markup":null,"complexity":null,
        "frame_count":null,"frame_duration_ms":null,"svg":null});
    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/v1/images/edits")
                .header("authorization", format!("Bearer {key}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let captured = capture("POST", "/v1/images/edits", response).await;
    assert_eq!(captured.status, StatusCode::OK, "JSON image edit status");
    fixtures.observe(&captured);
    let send_edit = async |body: Value| {
        let response = app
            .clone()
            .oneshot(request("POST", "/v1/images/edits", Some(&key), Some(&body)))
            .await
            .unwrap();
        let captured = capture("POST", "/v1/images/edits", response).await;
        // A data URL the pattern takes can still be bytes that are
        // no image (lowercased base64, say), which the handler alone
        // decides: the gateway's own check says which.
        let not_an_image = body["images"]
            .as_array()
            .into_iter()
            .flatten()
            .chain(Some(&body["mask"]))
            .filter_map(|i| i["image_url"].as_str())
            .any(|url| {
                // What the schema's pattern takes: a PNG, JPEG or
                // WebP prefix over strict padded base64.
                let pattern = ["png", "jpeg", "webp"].into_iter().any(|t| {
                    url.strip_prefix(&format!("data:image/{t};base64,"))
                        .and_then(crate::inference::images::decode_base64)
                        .is_some()
                });
                pattern && crate::protocols::image_edits::json::data_url(url, "images").is_err()
            });
        // The handler's refusal names the image's field.
        let names_field = serde_json::from_slice::<Value>(&captured.bytes)
            .ok()
            .and_then(|v| v["error"]["message"].as_str().map(str::to_owned))
            .is_some_and(|m| m == "images" || m == "mask");
        if not_an_image && names_field && captured.status == StatusCode::BAD_REQUEST {
            return crate::management::openapi::http_vectors::Probe::decided(captured, true);
        }
        probe(captured)
    };
    let candidates = |at: &str, url: &str| -> Vec<(String, Value)> {
        // An image's data URL has no length bound to derive: a real image,
        // the URLs one character either side of it (the pattern takes whole
        // base64 quads), a remote URL and an empty payload.
        [
            json!(url),
            json!(url[..url.len() - 1].to_owned()),
            json!(format!("{url}A")),
            json!("https://example.invalid/a.png"),
            json!("data:image/png;base64,"),
        ]
        .into_iter()
        .map(|v| (at.to_owned(), v))
        .chain(
            ["16384x16384", "163840x16384", "16385x16384", "1x1", "0x1"]
                .into_iter()
                .map(|v| ("/size".to_owned(), json!(v))),
        )
        .collect()
    };
    let owned = candidates("/images/0/image_url", &edit_url);
    let borrowed: Vec<(&str, Value)> = owned.iter().map(|(a, v)| (a.as_str(), v.clone())).collect();
    fixtures
        .body_vectors(
            "POST",
            "/v1/images/edits",
            body.clone(),
            &[],
            &borrowed,
            &send_edit,
        )
        .await;
    // With a mask: an alpha PNG of the first image's size, and null.
    let mut mask = crate::inference::image_edits::fixtures::mask_png().to_vec();
    mask.resize(240, 0);
    let mask_url = format!(
        "data:image/png;base64,{}",
        crate::inference::images::fixtures::encode_base64(&mask)
    );
    let mut owned = candidates("/mask/image_url", &mask_url);
    owned.extend(candidates("/images/0/image_url", &edit_url));
    let with_mask: Vec<(&str, Value)> =
        owned.iter().map(|(a, v)| (a.as_str(), v.clone())).collect();
    for (mask, partial_images, candidates) in [
        (
            json!({"image_url": mask_url}),
            json!(0),
            with_mask.as_slice(),
        ),
        (Value::Null, Value::Null, borrowed.as_slice()),
    ] {
        let mut valid = body.clone();
        valid["mask"] = mask;
        valid["partial_images"] = partial_images;
        fixtures
            .body_vectors(
                "POST",
                "/v1/images/edits",
                valid,
                &[],
                candidates,
                &send_edit,
            )
            .await;
    }

    // Every operation of every completed area earned positive credit, and
    // coverage and boundary vectors hold.
    fixtures.finish(r::SIMPLE_JSON_AREAS);
}

/// Generation adapter: deterministic wire shapes and real admission-time
/// Messages policy, never credentials/network or caller content in an error.
struct GenerationAdapter;
#[async_trait]
impl ProviderAdapter for GenerationAdapter {
    fn id(&self) -> &'static str {
        "test_vendor"
    }
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            image_input: true,
            document_input: false,
            text_chat: true,
            streaming: true,
            tools: true,
        }
    }
    fn supports_protocol(&self, protocol: ApiProtocol) -> bool {
        matches!(
            protocol,
            ApiProtocol::ChatCompletions | ApiProtocol::Responses | ApiProtocol::Messages
        )
    }
    fn validate_chat_request(&self, request: &ChatRequest) -> Result<(), InferenceError> {
        let translated = request.messages.iter().any(|m| {
            m.content
                .as_ref()
                .and_then(crate::inference::types::Content::text)
                == Some("translated")
        });
        crate::providers::messages::validate(
            request,
            if translated {
                crate::providers::messages::ProviderClass::Local
            } else {
                crate::providers::messages::ProviderClass::Anthropic
            },
        )?;
        if self.supports_chat_request(request) {
            Ok(())
        } else {
            Err(InferenceError::Unsupported)
        }
    }
    /// Counts as Anthropic does for a request with an image (the provider's
    /// own counter), and declines otherwise, so the gateway estimates text:
    /// an estimate never counts a request with an image (`count::estimated`).
    fn counts_input_tokens(&self) -> bool {
        true
    }
    async fn count_input_tokens(
        &self,
        _target: &Deployment,
        request: &ChatRequest,
    ) -> Result<Option<u64>, InferenceError> {
        Ok(request.has_images().then_some(1))
    }
    async fn execute(
        &self,
        _: &Deployment,
        request: ChatRequest,
    ) -> Result<ProviderOutput, InferenceError> {
        let mode = request
            .messages
            .last()
            .and_then(|m| {
                m.content
                    .as_ref()
                    .and_then(crate::inference::types::Content::text)
            })
            .unwrap_or("tools");
        let tools = matches!(mode, "tools" | "both" | "native");
        let content = (mode != "tools").then(|| "hello".to_owned());
        let calls = if tools {
            vec![ToolCall {
                id: "call_0".into(),
                name: "ping".into(),
                arguments: if mode == "native" {
                    json!({"nested":[null,true,1,"text",{},[]]}).to_string()
                } else {
                    "{}".into()
                },
            }]
        } else {
            vec![]
        };
        let finish_reason = match mode {
            "length" => FinishReason::Length,
            "context" => FinishReason::ContextWindowExceeded,
            "filter" => FinishReason::ContentFilter,
            "refusal" => FinishReason::Refusal,
            "tools" | "both" | "native" => FinishReason::ToolCalls,
            _ => FinishReason::Stop,
        };
        let usage = if matches!(mode, "unknown" | "error") {
            Usage::default()
        } else {
            Usage {
                input_tokens: Some(12),
                output_tokens: Some(u64::from(request.max_output_tokens.unwrap_or(2).min(2))),
                billing: Some(BillingUsage {
                    total_input_tokens: Some(12),
                    uncached_input_tokens: Some(7),
                    cache_read_input_tokens: Some(2),
                    cache_write_input_tokens: Some(3),
                    cache_write_default_input_tokens: Some(0),
                    cache_write_5m_input_tokens: Some(1),
                    cache_write_1h_input_tokens: Some(2),
                }),
                ..Default::default()
            }
        };
        if !request.stream {
            let messages_content = (mode == "native" && request.messages_options.is_some()).then(|| vec![
                json!({"type":"thinking","thinking":"reasoning","signature":"opaque"}),
                json!({"type":"redacted_thinking","data":"opaque"}),
                json!({"type":"text","text":"hello"}),
                json!({"type":"tool_use","id":"call_0","name":"ping","input":{"nested":[null,true,1,"text",{},[]]}}),
            ]);
            return Ok(ProviderOutput::Complete(Box::new(ChatResponse {
                messages_content,
                reasoning: None,
                content,
                tool_calls: calls,
                finish_reason,
                usage,
            })));
        }
        let mut events = vec![];
        if mode == "native" && request.messages_options.is_some() {
            for block in [
                json!({"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":"","signature":""}}),
                json!({"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"reason"}}),
                json!({"type":"content_block_delta","index":0,"delta":{"type":"signature_delta","signature":"opaque"}}),
                json!({"type":"content_block_stop","index":0}),
                json!({"type":"content_block_start","index":1,"content_block":{"type":"text","text":""}}),
                json!({"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"hello"}}),
                json!({"type":"content_block_stop","index":1}),
                json!({"type":"content_block_start","index":2,"content_block":{"type":"redacted_thinking","data":"opaque"}}),
                json!({"type":"content_block_stop","index":2}),
                json!({"type":"content_block_start","index":3,"content_block":{"type":"tool_use","id":"call_0","name":"ping","input":{}}}),
                json!({"type":"content_block_delta","index":3,"delta":{"type":"input_json_delta","partial_json":calls[0].arguments}}),
                json!({"type":"content_block_stop","index":3}),
            ] {
                events.push(Ok(ChatEvent::MessagesBlock(block)));
            }
        }

        if let Some(text) = content {
            events.push(Ok(ChatEvent::Delta {
                text: Some(text),
                tool_calls: vec![],
            }));
        }
        if mode == "error" {
            events.push(Err(InferenceError::InvalidUpstream));
        } else {
            for (index, call) in calls.into_iter().enumerate() {
                events.push(Ok(ChatEvent::Delta {
                    text: None,
                    tool_calls: vec![ToolCallDelta {
                        index: index as u32,
                        id: Some(call.id),
                        name: Some(call.name),
                        arguments: Some(call.arguments),
                    }],
                }));
            }
            events.extend([
                Ok(ChatEvent::Finish(finish_reason)),
                Ok(ChatEvent::Usage(Box::new(usage))),
                Ok(ChatEvent::Done),
            ]);
        }
        Ok(ProviderOutput::Stream(Box::pin(
            futures_util::stream::iter(events),
        )))
    }
}

async fn generation_gateway(pool: &PgPool) -> (axum::Router, DevelopmentKeys) {
    generation_gateway_with(
        pool,
        crate::inference::image_buffer::ImageInputLimits::default(),
    )
    .await
}
/// The generation fixture gateway: its routes take inline images (the
/// adapter carries them and every deployment allows `image_input`).
async fn generation_gateway_with(
    pool: &PgPool,
    image_input: crate::inference::image_buffer::ImageInputLimits,
) -> (axum::Router, DevelopmentKeys) {
    let store = Store::new(pool.clone());
    let keys = bootstrap::seed(&store, Environment::Development)
        .await
        .unwrap()
        .unwrap();
    sqlx::query("UPDATE provider_connections SET provider='test_vendor', enabled=true")
        .execute(pool)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE deployments SET enabled=true, upstream_model='private-upstream-id', image_input=true",
    )
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE models SET supported_protocols=ARRAY['chat_completions','responses','messages']",
    )
    .execute(pool)
    .await
    .unwrap();
    let cache = json!({"read":{"status":"priced","microusd_per_million":"500000"},"write":{"status":"priced","microusd_per_million":"1000000"},"write_5m":{"status":"priced","microusd_per_million":"1250000"},"write_1h":{"status":"priced","microusd_per_million":"2000000"}});
    sqlx::query("INSERT INTO deployment_prices(id,deployment_id,input_microusd_per_million,output_microusd_per_million,input_token_limit,output_token_limit,pricing_version,cache_pricing) SELECT gen_random_uuid(),id,1000000,2000000,1048576,4294967295,2,$1 FROM deployments")
        .bind(cache).execute(pool).await.unwrap();
    let mut registry = ProviderRegistry::default();
    registry.register(Arc::new(GenerationAdapter)).unwrap();
    // The vector journeys send many token counts (provider-backed ones for a
    // body with an image), and read the referenced file many times, with one
    // key.
    let limits = EngineLimits {
        counts_per_key_per_minute: u32::MAX,
        counts_per_connection_per_minute: u32::MAX,
        image_input: crate::inference::image_buffer::ImageInputLimits {
            file_reads_per_key_per_minute: u32::MAX,
            ..image_input
        },
        ..EngineLimits::default()
    };
    let engine = Engine::new(Arc::new(store.clone()), registry, limits).unwrap();
    // User files on, in an encrypted in-memory store: the image cases
    // reference one by file_id (#51).
    sqlx::query("UPDATE installation_settings SET file_user_files_enabled=true")
        .execute(pool)
        .await
        .unwrap();
    let app = http::router_with_engine(store, None, engine)
        .layer(axum::Extension(crate::filestore::FileStoreRuntime::memory()));
    (app, keys)
}

/// A 1x1 PNG uploaded through the Files API with `key`: the stored image
/// the generation cases reference by `file_id`.
async fn fixture_file(app: &axum::Router, key: &str) -> String {
    use base64::Engine as _;
    let png = base64::engine::general_purpose::STANDARD
        .decode(PNG_1X1)
        .unwrap();
    let boundary = "fixtureFileBoundary";
    let mut form = format!("--{boundary}\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\nvision\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"pixel.png\"\r\nContent-Type: image/png\r\n\r\n").into_bytes();
    form.extend_from_slice(&png);
    form.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/files")
                .header("authorization", format!("Bearer {key}"))
                .header(
                    "content-type",
                    format!("multipart/form-data; boundary={boundary}"),
                )
                .body(Body::from(form))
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

fn generation_body(path: &str, mode: &str, stream: bool) -> Value {
    match path {
        "/v1/chat/completions" => {
            json!({"model":"company/smart","messages":[{"role":"user","content":mode}],"stream":stream})
        }
        "/v1/responses" => json!({"model":"company/smart","input":mode,"stream":stream}),
        _ => {
            json!({"model":"company/smart","max_tokens":32,"messages":[{"role":"user","content":mode}],"stream":stream})
        }
    }
}
fn generation_http(path: &str, key: &str, body: &Value) -> Request<Body> {
    let mut req = request("POST", path, Some(key), Some(body));
    req.headers_mut()
        .insert("anthropic-version", "2023-06-01".parse().unwrap());
    // A system message's beta parts (#562) need their betas.
    if beta_parts(body) {
        req.headers_mut().insert(
            "anthropic-beta",
            "mid-conversation-output-config-2026-07-01,mid-conversation-system-clear-at-2026-08-21,mid-conversation-tool-changes-2026-07-01"
                .parse()
                .unwrap(),
        );
    }
    req
}
/// Whether a Messages body holds a system message's beta part: an
/// `output_config` or `clear_at` on a message, or a tool change.
fn beta_parts(body: &Value) -> bool {
    let messages = body
        .get("messages")
        .or_else(|| body.get(1))
        .and_then(Value::as_array);
    messages.into_iter().flatten().any(|m| {
        let content = m.get("content").or_else(|| m.get(1));
        m.get("output_config").is_some_and(|v| !v.is_null())
            || m.get("clear_at").is_some_and(|v| !v.is_null())
            || content.and_then(Value::as_array).is_some_and(|blocks| {
                blocks
                    .iter()
                    .any(|b| b["type"] == "tool_addition" || b["type"] == "tool_removal")
            })
    })
}

#[dbtest::test]
async fn inference_openapi_generation_real_handler_fixtures(pool: PgPool) {
    generation_real_handler_fixtures(pool, 0)
        .await
        .finish(r::GENERATION_AREAS);
}
#[dbtest::test]
async fn inference_openapi_generation_real_handler_fixtures_shard_2(pool: PgPool) {
    generation_real_handler_fixtures(pool, 1)
        .await
        .finish(r::GENERATION_AREAS);
}
#[dbtest::test]
async fn inference_openapi_generation_real_handler_fixtures_shard_3(pool: PgPool) {
    generation_real_handler_fixtures(pool, 2)
        .await
        .finish(r::GENERATION_AREAS);
}
/// The generation journey as shard `shard` of [`GENERATION_SHARDS`] parallel
/// runs (see `PositiveFixtures::sharded`).
const GENERATION_SHARDS: usize = 3;
async fn generation_real_handler_fixtures(pool: PgPool, shard: usize) -> Fixtures {
    let (app, keys) = generation_gateway(&pool).await;
    let key = keys.personal_key.token;
    let file = fixture_file(&app, &key).await;
    let mut fixtures = Fixtures::sharded(shard, GENERATION_SHARDS);
    for path in ["/v1/chat/completions", "/v1/responses", "/v1/messages"] {
        let mut event_kinds = std::collections::BTreeSet::new();
        for stream in [false, true] {
            for mode in [
                "text", "tools", "both", "unknown", "length", "context", "filter", "refusal",
                "native", "error",
            ] {
                if mode == "error" && !stream {
                    continue;
                }
                let body = generation_body(path, mode, stream);
                super::generation::validate_request(r::artifact(), path, &body)
                    .expect("valid generation fixture request");
                let captured = generation_capture(
                    path,
                    &body,
                    app.clone()
                        .oneshot(generation_http(path, &key, &body))
                        .await
                        .unwrap(),
                )
                .await;
                let expected_status = if path == "/v1/messages" && mode == "filter" && !stream {
                    StatusCode::NOT_IMPLEMENTED
                } else {
                    StatusCode::OK
                };
                assert_eq!(
                    captured.status, expected_status,
                    "generation fixture status"
                );
                if stream {
                    let outcome = super::generation::validate_sse(
                        r::artifact(),
                        path,
                        &captured.bytes,
                        false,
                    )
                    .expect("generation stream contract");
                    if path == "/v1/chat/completions" {
                        event_kinds.insert(if mode == "error" {
                            "error".to_owned()
                        } else {
                            "message".to_owned()
                        });
                    } else {
                        for line in std::str::from_utf8(&captured.bytes)
                            .expect("validated SSE UTF-8")
                            .lines()
                        {
                            if let Some(kind) = line.strip_prefix("event: ") {
                                event_kinds.insert(kind.to_owned());
                            }
                        }
                    }
                    let expected =
                        if mode == "error" || (path == "/v1/messages" && mode == "filter") {
                            super::sse::Outcome::Errored
                        } else if path == "/v1/responses"
                            && matches!(mode, "length" | "context" | "filter" | "refusal")
                        {
                            super::sse::Outcome::Incomplete
                        } else {
                            super::sse::Outcome::Completed
                        };
                    assert_eq!(outcome, expected, "generation terminal kind");
                }
                fixtures.observe(&captured);
            }
        }
        let declared = r::artifact()["paths"][path]["post"]["responses"]["200"]["content"]["text/event-stream"]["x-omg-sse"]["events"].as_object().unwrap().keys().cloned().collect();
        assert_eq!(event_kinds, declared, "SSE event fixture inventory differs");
        let body = generation_body(path, "text", false);
        let send = async |body: Value| {
            let response = app
                .clone()
                .oneshot(generation_http(path, &key, &body))
                .await
                .unwrap();
            probe(generation_capture(path, &body, response).await)
        };
        fixtures
            .body_vectors("POST", path, body, &[], &[], send)
            .await;
        for valid in generation_full_requests(path, &file) {
            super::generation::validate_request(r::artifact(), path, &valid)
                .expect("full generation request fixture");
            let send = async |body: Value| {
                let response = app
                    .clone()
                    .oneshot(generation_http(path, &key, &body))
                    .await
                    .unwrap();
                probe(generation_capture(path, &body, response).await)
            };
            let owned = image_url_candidates(&valid);
            let candidates: Vec<(&str, Value)> = owned
                .iter()
                .map(|(at, value)| (at.as_str(), value.clone()))
                .collect();
            fixtures
                .body_vectors("POST", path, valid, &[], &candidates, send)
                .await;
        }
    }
    count_tokens_fixtures(&app, &key, &mut fixtures).await;
    fixtures
}

/// `POST /v1/messages/count_tokens` (#72) on the fixture route, which has no
/// native counter: every accepted body is an estimate, and nothing executes.
const COUNT_FIELDS: [(&str, usize); 9] = [
    ("model", 0),
    ("messages", 1),
    ("system", 2),
    ("tools", 9),
    ("tool_choice", 10),
    ("thinking", 12),
    ("output_config", 13),
    ("cache_control", 15),
    ("speed", 20),
];
/// A count body with the count fields of a Messages fixture (object or the
/// positional form, whose Messages positions are the second tuple field).
fn count_body(messages: &Value) -> Value {
    match messages {
        Value::Array(items) => Value::Array(
            COUNT_FIELDS
                .iter()
                .map(|(_, index)| items[*index].clone())
                .collect(),
        ),
        Value::Object(fields) => Value::Object(
            COUNT_FIELDS
                .iter()
                .filter_map(|(name, _)| fields.get(*name).map(|v| ((*name).to_owned(), v.clone())))
                .collect(),
        ),
        _ => unreachable!("fixture bodies are objects or arrays"),
    }
}
async fn count_tokens_fixtures(app: &axum::Router, key: &str, fixtures: &mut Fixtures) {
    let path = "/v1/messages/count_tokens";
    let mut bodies =
        vec![json!({"model":"company/smart","messages":[{"role":"user","content":"text"}]})];
    bodies.extend(
        generation_full_requests("/v1/messages", "")
            .iter()
            .map(count_body),
    );
    for body in bodies {
        super::generation::validate_request(r::artifact(), path, &body)
            .expect("valid count fixture request");
        let captured = capture(
            "POST",
            path,
            app.clone()
                .oneshot(generation_http(path, key, &body))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(captured.status, StatusCode::OK, "count fixture status");
        // A body with an image is counted by the provider; text alone is
        // the gateway's estimate.
        let image = body.to_string().contains(r#""type":"image""#);
        assert_eq!(
            captured.headers["x-omg-token-count"],
            if image {
                "provider"
            } else {
                "estimate; method=utf8-bytes-div-4"
            }
        );
        fixtures.observe(&captured);
        let send = async |body: Value| {
            let response = app
                .clone()
                .oneshot(generation_http(path, key, &body))
                .await
                .unwrap();
            probe(capture("POST", path, response).await)
        };
        fixtures
            .body_vectors("POST", path, body, &[], &[], send)
            .await;
    }
}

#[dbtest::test]
async fn inference_openapi_generation_refusals_and_beta_headers(pool: PgPool) {
    // Its large bodies to the image input routes move the buffer metrics.
    let _counters = crate::inference::image_buffer::ROUTER_TESTS.lock().await;
    let (app, keys) = generation_gateway(&pool).await;
    let key = keys.personal_key.token;
    for (path, body, status) in [
        (
            "/v1/chat/completions",
            json!({"model":"company/smart","messages":[{"role":"user","content":"hi"}],"max_tokens":1,"max_completion_tokens":2}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/v1/responses",
            json!({"model":"company/smart","input":"hi","store":true}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/v1/responses",
            json!({"model":"company/smart","input":"hi","previous_response_id":"resp_previous"}),
            StatusCode::BAD_REQUEST,
        ),
        (
            "/v1/messages",
            json!({"model":"company/smart","max_tokens":32,"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"call_0","content":"translated","is_error":null}]}]}),
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let response = app
            .clone()
            .oneshot(generation_http(path, &key, &body))
            .await
            .unwrap();
        let captured = capture("POST", path, response).await;
        assert_eq!(captured.status, status, "generation refusal status");
    }
    for path in ["/v1/chat/completions", "/v1/responses", "/v1/messages"] {
        let mut body = generation_body(path, "text", false);
        body["invented"] = json!(true);
        let captured = capture(
            "POST",
            path,
            app.clone()
                .oneshot(generation_http(path, &key, &body))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            captured.status,
            StatusCode::BAD_REQUEST,
            "unknown generation field status"
        );
        let body = generation_body(path, "text", false);
        let captured = capture(
            "POST",
            path,
            app.clone()
                .oneshot(generation_http(path, "not-an-inference-key", &body))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            captured.status,
            StatusCode::UNAUTHORIZED,
            "generation authentication status"
        );
        // The image input routes read a declared body up to their image
        // input cap and refuse it before any parse when more than 2 MiB of it
        // is not image data (this one has none), and refuse one past the cap
        // before reading it, as every other route does past 2 MiB.
        let mut cases = vec![(oversized(path, &key, false), StatusCode::PAYLOAD_TOO_LARGE)];
        if super::generation::IMAGE_INPUT_PATHS.contains(&path) {
            let cap = crate::inference::image_buffer::ImageInputLimits::default().body_bytes;
            cases = vec![
                (oversized(path, &key, false), StatusCode::PAYLOAD_TOO_LARGE),
                (declared(path, &key, cap + 1), StatusCode::PAYLOAD_TOO_LARGE),
            ];
        }
        for (mut req, status) in cases {
            req.headers_mut()
                .insert("anthropic-version", "2023-06-01".parse().unwrap());
            let captured = capture("POST", path, app.clone().oneshot(req).await.unwrap()).await;
            assert_eq!(
                captured.status, status,
                "generation declared body cap status"
            );
        }
    }
    for (path, body) in super::generation_tests::integer_float_cases() {
        let captured = capture(
            "POST",
            path,
            app.clone()
                .oneshot(generation_http(path, &key, &body))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            captured.status,
            StatusCode::BAD_REQUEST,
            "floating-point integer wire kind status"
        );
    }
    let before: i64 = sqlx::query_scalar("SELECT count(*) FROM inference_executions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(before, 0, "refused generation requests must not execute");
    let body = generation_body("/v1/messages", "text", false);
    for (beta, status) in [
        (
            "future-custom-beta,extended-cache-ttl-2025-04-11",
            StatusCode::OK,
        ),
        ("CoNtExT-1m-2025-08-07", StatusCode::BAD_REQUEST),
        ("files-api-2025-04-14", StatusCode::BAD_REQUEST),
        ("one,,two", StatusCode::BAD_REQUEST),
    ] {
        let mut req = generation_http("/v1/messages", &key, &body);
        req.headers_mut()
            .insert("anthropic-beta", beta.parse().unwrap());
        let header_verdict = super::generation::validate_request_headers(
            r::artifact(),
            "/v1/messages",
            req.headers(),
        );
        assert_eq!(
            header_verdict.is_ok(),
            status == StatusCode::OK,
            "Messages beta request contract verdict"
        );
        let captured = capture(
            "POST",
            "/v1/messages",
            app.clone().oneshot(req).await.unwrap(),
        )
        .await;
        assert_eq!(captured.status, status, "Messages beta header status");
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM inference_executions")
            .fetch_one(&pool)
            .await
            .unwrap(),
        1,
        "only accepted beta request executes"
    );
    assert_eq!(
        crate::providers::messages::DENIED_BETA_PREFIXES,
        r::artifact()["paths"]["/v1/messages"]["post"]["parameters"][1]["x-omg-denied-prefixes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect::<Vec<_>>()
            .as_slice(),
        "Messages beta denylist drift"
    );
}

#[dbtest::test]
async fn inference_openapi_generation_large_message_boundaries(pool: PgPool) {
    let (app, keys) = generation_gateway(&pool).await;
    for path in ["/v1/chat/completions", "/v1/responses", "/v1/messages"] {
        for (count, status) in [(4096, StatusCode::OK), (4097, StatusCode::BAD_REQUEST)] {
            let messages = vec![json!({"role":"user","content":"x"}); count];
            let mut body = generation_body(path, "text", false);
            body[if path == "/v1/responses" {
                "input"
            } else {
                "messages"
            }] = json!(messages);
            for body in [body.clone(), generation_positional(path, &body)] {
                let captured = capture(
                    "POST",
                    path,
                    app.clone()
                        .oneshot(generation_http(path, &keys.personal_key.token, &body))
                        .await
                        .unwrap(),
                )
                .await;
                assert_eq!(
                    captured.status, status,
                    "generation message-count boundary status"
                );
            }
        }
    }
}

/// Boundary candidates at every image data URL of `body`: the URL pattern has
/// no length bound to derive (an image's bound is its decoded size, straddled
/// in `inference_openapi_generation_image_input_transport`), so each location
/// gets a valid image and the URLs one character either side of it, which
/// the pattern refuses (base64 in whole quads), plus a remote URL and an
/// empty payload.
fn image_url_candidates(body: &Value) -> Vec<(String, Value)> {
    fn walk(value: &Value, at: String, out: &mut Vec<(String, Value)>) {
        match value {
            Value::String(text) if text.starts_with("data:image/") => {
                let valid = png_data_url(64);
                for candidate in [
                    valid.clone(),
                    valid[..valid.len() - 1].to_owned(),
                    format!("{valid}A"),
                    "https://example.invalid/cat.png".to_owned(),
                    "data:image/png;base64,".to_owned(),
                ] {
                    out.push((at.clone(), json!(candidate)));
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    walk(item, format!("{at}/{index}"), out);
                }
            }
            Value::Object(fields) => {
                for (name, item) in fields {
                    let name = name.replace('~', "~0").replace('/', "~1");
                    walk(item, format!("{at}/{name}"), out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(body, String::new(), &mut out);
    out
}

/// A PNG data URL of `decoded` bytes: the signature, then zeros (the gateway
/// checks the signature, not the picture).
fn png_data_url(decoded: usize) -> String {
    use base64::Engine as _;
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.resize(decoded, 0);
    format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    )
}
/// A user message with an image and `text`, then the adapter's mode text.
fn generation_image_body(path: &str, url: &str, text: &str) -> Value {
    if path == "/v1/messages" {
        let (head, data) = url.split_once(',').unwrap();
        let media = head.trim_start_matches("data:").trim_end_matches(";base64");
        json!({"model":"company/smart","max_tokens":32,"messages":[
            {"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":media,"data":data}},{"type":"text","text":text}]}]})
    } else if path == "/v1/chat/completions" {
        json!({"model":"company/smart","messages":[
            {"role":"user","content":[{"type":"image_url","image_url":{"url":url}},{"type":"text","text":text}]},
            {"role":"user","content":"text"}]})
    } else {
        json!({"model":"company/smart","input":[
            {"role":"user","content":[{"type":"input_image","image_url":url},{"type":"input_text","text":text}]},
            {"role":"user","content":"text"}]})
    }
}
/// `body` with its declared length, as a client that knows it sends it.
fn with_length(path: &str, key: &str, body: Body, length: usize) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(path)
        .header("authorization", format!("Bearer {key}"))
        .header("content-type", "application/json")
        .header("anthropic-version", "2023-06-01")
        .header("content-length", length)
        .body(body)
        .unwrap()
}

/// The large-body transport of the image input routes on the real stack:
/// every refusal (413, 408, 503 with Retry-After, 501 without an image
/// route) and an admitted large image body, each validated against the
/// artifact by `capture`.
#[dbtest::test]
async fn inference_openapi_generation_image_input_transport(pool: PgPool) {
    use crate::inference::image_buffer::{ImageInputLimits, MIB};
    let _counters = crate::inference::image_buffer::ROUTER_TESTS.lock().await;
    use futures_util::StreamExt as _;
    let (app, keys) = generation_gateway_with(
        &pool,
        ImageInputLimits {
            body_bytes: 16 * MIB,
            buffer_bytes: 8 * MIB,
            body_idle: std::time::Duration::from_millis(300),
            body_total: std::time::Duration::from_secs(5),
            body_min_rate: crate::inference::image_buffer::BODY_MIN_RATE,
            ..ImageInputLimits::default()
        },
    )
    .await;
    let key = keys.personal_key.token;
    let large_url = png_data_url(2 * MIB + MIB / 4);
    // The OpenAI-shaped code, or for Messages the Anthropic error type that
    // stands for it (Anthropic's shape carries no gateway code).
    let code = |captured: &crate::management::openapi::responses::Captured| {
        let error = serde_json::from_slice::<Value>(&captured.bytes).unwrap()["error"].clone();
        if captured.template.as_deref() != Some("/v1/messages") {
            return error["code"].clone();
        }
        let openai = match error["type"].as_str() {
            Some("request_too_large") => "payload_too_large",
            Some("overloaded_error") => "image_input_busy",
            Some("invalid_request_error") if captured.status == StatusCode::REQUEST_TIMEOUT => {
                "request_timeout"
            }
            Some("invalid_request_error") if captured.status == StatusCode::NOT_IMPLEMENTED => {
                "unsupported_capability"
            }
            other => return json!(other),
        };
        json!(openai)
    };
    // Generation and its count share the routes; the journey is generation.
    for path in super::generation::IMAGE_INPUT_PATHS
        .iter()
        .filter(|p| **p != "/v1/messages/count_tokens")
    {
        let path: &str = path;
        let send = async |request: Request<Body>| {
            capture("POST", path, app.clone().oneshot(request).await.unwrap()).await
        };
        // A declared large body with an image is read in full and served.
        let body = generation_image_body(path, &large_url, "what is this?");
        let bytes = crate::management::openapi::http_vectors::wire_bytes(&body);
        assert!(bytes.len() > 2 * MIB && bytes.len() <= 4 * MIB);
        let served = generation_capture(
            path,
            &body,
            app.clone()
                .oneshot(with_length(
                    path,
                    &key,
                    Body::from(bytes.clone()),
                    bytes.len(),
                ))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(served.status, StatusCode::OK, "large image body status");
        // The decoded-size straddle of one image (`x-omg-max-decoded-bytes`).
        let max = crate::protocols::image_input::MAX_DECODED_BYTES;
        for (decoded, status) in [(max, StatusCode::OK), (max + 1, StatusCode::BAD_REQUEST)] {
            let body = generation_image_body(path, &png_data_url(decoded), "what is this?");
            assert_eq!(
                super::generation::validate_request(r::artifact(), path, &body).is_ok(),
                status == StatusCode::OK,
                "decoded-size contract verdict"
            );
            let bytes = crate::management::openapi::http_vectors::wire_bytes(&body);
            let length = bytes.len();
            let captured = generation_capture(
                path,
                &body,
                app.clone()
                    .oneshot(with_length(path, &key, Body::from(bytes), length))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(captured.status, status, "decoded-size status");
        }
        // Over the route cap or the whole buffer: refused before reading.
        for size in [17 * MIB, 9 * MIB] {
            let refused = send(declared(path, &key, size)).await;
            assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE, "{size}");
            assert_eq!(code(&refused), "payload_too_large");
        }
        // An undeclared length is held to the text limit as it streams.
        let refused = send(oversized(path, &key, true)).await;
        assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE);
        // Text past the text limit, alone or beside a small image.
        for body in [
            generation_body(path, &"x".repeat(3 * MIB), false),
            generation_image_body(path, &png_data_url(64), &"x".repeat(3 * MIB)),
        ] {
            assert!(
                super::generation::validate_request(r::artifact(), path, &body).is_err(),
                "contract accepted text past the text limit"
            );
            let bytes = crate::management::openapi::http_vectors::wire_bytes(&body);
            let length = bytes.len();
            let refused = send(with_length(path, &key, Body::from(bytes), length)).await;
            assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE);
            assert_eq!(code(&refused), "payload_too_large");
        }
        // A stalled large body holds the buffer until its idle deadline: a
        // second large body finds it full (503), the stalled one ends 408.
        let pulled = Arc::new(tokio::sync::Notify::new());
        let signal = pulled.clone();
        let first = Bytes::copy_from_slice(&bytes[..bytes.len() / 2]);
        let stalled = Body::from_stream(
            futures_util::stream::once(async move {
                signal.notify_one();
                Ok::<_, std::convert::Infallible>(first)
            })
            .chain(futures_util::stream::pending()),
        );
        let pending =
            tokio::spawn(
                app.clone()
                    .oneshot(with_length(path, &key, stalled, bytes.len())),
            );
        pulled.notified().await;
        let busy = send(declared(path, &key, 5 * MIB)).await;
        assert_eq!(busy.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(busy.headers["retry-after"], "1");
        assert_eq!(code(&busy), "image_input_busy");
        let timed_out = capture("POST", path, pending.await.unwrap().unwrap()).await;
        assert_eq!(timed_out.status, StatusCode::REQUEST_TIMEOUT);
        assert_eq!(code(&timed_out), "request_timeout");
        // No route allows images: refused before admission.
        sqlx::query("UPDATE deployments SET image_input=false")
            .execute(&pool)
            .await
            .unwrap();
        let body = generation_image_body(path, &png_data_url(64), "what is this?");
        let refused = send(generation_http(path, &key, &body)).await;
        assert_eq!(refused.status, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(code(&refused), "unsupported_capability");
        sqlx::query("UPDATE deployments SET image_input=true")
            .execute(&pool)
            .await
            .unwrap();
    }
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM inference_executions")
            .fetch_one(&pool)
            .await
            .unwrap(),
        6,
        "only the admitted large image bodies execute"
    );
}

fn generation_positional(path: &str, body: &Value) -> Value {
    let fields: &[&str] = match path {
        "/v1/chat/completions" => &[
            "model",
            "messages",
            "stream",
            "stream_options",
            "temperature",
            "max_completion_tokens",
            "max_tokens",
            "n",
            "tools",
            "tool_choice",
            "user",
            "metadata",
            "audio",
            "frequency_penalty",
            "logit_bias",
            "logprobs",
            "modalities",
            "moderation",
            "parallel_tool_calls",
            "prediction",
            "presence_penalty",
            "prompt_cache_key",
            "prompt_cache_retention",
            "reasoning_effort",
            "response_format",
            "safety_identifier",
            "seed",
            "service_tier",
            "stop",
            "store",
            "top_logprobs",
            "top_p",
            "verbosity",
        ],
        "/v1/responses" => &[
            "model",
            "input",
            "instructions",
            "stream",
            "store",
            "max_output_tokens",
            "temperature",
            "tools",
            "tool_choice",
            "text",
            "user",
            "metadata",
            "background",
            "context_management",
            "conversation",
            "include",
            "max_tool_calls",
            "moderation",
            "parallel_tool_calls",
            "previous_response_id",
            "prompt",
            "prompt_cache_key",
            "prompt_cache_retention",
            "reasoning",
            "safety_identifier",
            "service_tier",
            "stream_options",
            "top_logprobs",
            "top_p",
            "truncation",
        ],
        _ => &[
            "model",
            "messages",
            "system",
            "max_tokens",
            "stream",
            "temperature",
            "top_p",
            "top_k",
            "stop_sequences",
            "tools",
            "tool_choice",
            "metadata",
            "thinking",
            "output_config",
            "context_management",
            "cache_control",
            "container",
            "diagnostics",
            "inference_geo",
            "service_tier",
            "speed",
        ],
    };
    let length = fields.len();
    Value::Array(
        fields[..length]
            .iter()
            .map(|key| {
                body.get(key)
                    .cloned()
                    .unwrap_or_else(|| match (path, *key) {
                        (_, "tools") => json!([]),
                        (_, "stream" | "store") => json!(false),
                        // The two options taken only as their default, never null.
                        ("/v1/chat/completions", "parallel_tool_calls") => json!(true),
                        ("/v1/chat/completions", "response_format") => json!({"type":"text"}),
                        _ => Value::Null,
                    })
            })
            .collect(),
    )
}

fn generation_full_requests(path: &str, file: &str) -> Vec<Value> {
    let parameters = json!({"type":"object","properties":{"value":{"type":"string"}}});
    let cache = json!({"type":"ephemeral","ttl":"5m"});
    let image = json!({"type":"image","source":{"type":"base64","media_type":"image/png","data":PNG_1X1},"cache_control":cache});
    let mut full = match path {
        "/v1/chat/completions" => json!({"model":"company/smart","messages":[
            {"role":"system","content":"instructions"},{"role":"developer","content":"instructions"},
            {"role":"user","content":"text"},
            {"role":"assistant","content":null,"tool_calls":[{"id":"call_0","type":"function","function":{"name":"ping","arguments":"{}"}}],"refusal":null,"audio":null,"function_call":null},
            {"role":"tool","content":"result","tool_call_id":"call_0"},
            {"role":"assistant","content":"both","tool_calls":[]}],
            "stream":true,"stream_options":{"include_usage":true},"temperature":1,"max_completion_tokens":32,"max_tokens":32,"n":1,
            "tools":[{"type":"function","function":{"name":"ping","description":"Ping","parameters":parameters,"strict":false}}],
            "tool_choice":{"type":"function","function":{"name":"ping"}},"user":"client-case","metadata":{"session_id":"fixture"},
            // Documented options taken as their omission (#562): each default.
            "logit_bias":{},"logprobs":false,"modalities":["text"],"parallel_tool_calls":true,
            "response_format":{"type":"text"},"service_tier":"auto","store":false}),
        "/v1/responses" => json!({"model":"company/smart","input":[
            {"type":"message","role":"assistant","content":[{"type":"output_text","text":"earlier","annotations":[]}],"id":"msg_prior","status":"completed","phase":null},
            {"type":"function_call","call_id":"call_0","name":"ping","arguments":"{}","id":"fc_prior","status":"completed"},
            {"type":"function_call_output","call_id":"call_0","output":"result","id":null,"status":null,"caller":null,"name":null,"namespace":null},
            {"type":"function_call","call_id":"call_1","name":"ping","arguments":"{}","id":"fc_prior_1","status":"completed"},
            {"type":"function_call_output","call_id":"call_1","output":"result","id":"result_1","status":"completed"},
            {"type":"message","role":"user","content":[{"type":"input_text","text":"earlier"}],"id":"msg_user","status":"completed"},
            {"type":"message","role":"user","content":"both","id":"msg_last","status":"completed"}],
            "instructions":"instructions","stream":true,"store":false,"max_output_tokens":32,"temperature":1,
            "tools":[{"type":"function","name":"ping","description":"Ping","parameters":parameters,"strict":false}],
            "tool_choice":{"type":"function","name":"ping"},"text":{"format":{"type":"text"},"verbosity":null},"user":"client-case","metadata":{"session_id":"fixture"},
            // Documented options taken as their omission (#562): each default.
            "background":false,"include":[],"parallel_tool_calls":true,"service_tier":"auto"}),
        _ => json!({"model":"company/smart","messages":[
            {"role":"user","content":"earlier"}, {"role":"assistant","content":"earlier"},
            {"role":"assistant","content":[{"type":"thinking","thinking":"reasoning","signature":"opaque"},{"type":"redacted_thinking","data":"opaque"},
                {"type":"text","text":"earlier","cache_control":cache},{"type":"tool_use","id":"call_0","name":"ping","input":{"nested":[null,true,1,"text",{},[]]},"cache_control":{"type":"ephemeral","ttl":"1h"}},
                {"type":"tool_use","id":"call_1","name":"ping","input":{},"cache_control":cache},image]},
            {"role":"user","content":[image,{"type":"tool_result","tool_use_id":"call_0","content":[{"type":"text","text":"result"},image],"is_error":false,"cache_control":cache},{"type":"tool_result","tool_use_id":"call_1","content":"result","is_error":true,"cache_control":cache},{"type":"text","text":"native","cache_control":cache}]},
            {"role":"system","content":[{"type":"text","text":"mid-conversation","cache_control":cache}]}],
            "system":[{"type":"text","text":"instructions","cache_control":{"type":"ephemeral","ttl":"1h"}}],
            "max_tokens":2048,"stream":true,"temperature":0.5,"top_p":0.5,"top_k":5,"stop_sequences":["END"],
            "tools":[{"type":"custom","name":"ping","description":"Ping","input_schema":parameters,"defer_loading":false,"cache_control":cache}],
            "tool_choice":{"type":"tool","name":"ping"},"metadata":{"user_id":"client-case"},
            "thinking":{"type":"enabled","budget_tokens":1024,"display":"summarized"},
            "output_config":{"effort":"medium","task_budget":{"type":"tokens","total":64000,"remaining":32000}},
            "context_management":{"edits":[{"type":"clear_tool_uses_20250919","trigger":{"type":"input_tokens","value":0},"keep":{"type":"tool_uses","value":3},"clear_at_least":{"type":"thinking_turns","value":1},"clear_tool_inputs":true,"exclude_tools":["ping"]},{"type":"clear_thinking_20251015","keep":"all"}]}}),
    };
    // Probe the token aliases independently as well as their equality rule.
    if path == "/v1/chat/completions" {
        full.as_object_mut().unwrap().remove("max_tokens");
    }
    let mut basic = generation_body(path, "text", false);
    basic["tools"] = match path {
        "/v1/chat/completions" => json!([{"type":"function","function":{"name":"ping"}}]),
        "/v1/responses" => json!([{"type":"function","name":"ping","parameters":{}}]),
        _ => json!([{"name":"ping","input_schema":{}}]),
    };
    let mut cases = vec![generation_positional(path, &basic)];
    if path == "/v1/chat/completions" {
        // Cross product of outer call/message and nested function serde forms;
        // all-tuple and all-object bodies alone do not reach mixed branches.
        let calls = json!([
            {"id":"call_0","type":"function","function":{"name":"ping","arguments":"{}"}},
            {"id":"call_1","type":"function","function":["ping","{}"]},
            ["call_2","function",{"name":"ping","arguments":"{}"}],
            ["call_3","function",["ping","{}"]]
        ]);
        for nested in [false, true] {
            let mut mixed = if nested {
                generation_nested_positional(path, full.clone())
            } else {
                full.clone()
            };
            if nested {
                mixed["messages"][3][2] = calls.clone();
            } else {
                mixed["messages"][3]["tool_calls"] = calls.clone();
            }
            let messages = mixed["messages"].as_array_mut().unwrap();
            messages.splice(
                5..5,
                (1..4).map(|i| {
                    let id = format!("call_{i}");
                    if nested {
                        json!(["tool", "result", [], id])
                    } else {
                        json!({"role":"tool","content":"result","tool_call_id":id})
                    }
                }),
            );
            mixed["tool_choice"] = if nested {
                json!(["function",{"name":"ping"}])
            } else {
                json!({"type":"function","function":["ping"]})
            };
            cases.push(mixed.clone());
            cases.push(generation_positional(path, &mixed));
        }
        let mut equal = full.clone();
        equal["max_tokens"] = json!(32);
        cases.push(equal); // Equal aliases are supported, not just unequal refusals.
    }
    if path == "/v1/messages" {
        // A mid-conversation system message's other forms: string content,
        // and the positional pair with either content.
        let blocks = json!([{"type":"text","text":"mid","cache_control":cache}]);
        for messages in [
            json!([{"role":"user","content":"text"},{"role":"system","content":"mid"},{"role":"assistant","content":"ok"}]),
            json!([["user", "text"], ["system", "mid"]]),
            json!([["user", "text"], ["system", blocks]]),
        ] {
            cases.push(json!({"model":"company/smart","max_tokens":32,"messages":messages}));
        }
        // Its beta parts (#562), sent with their betas (`generation_http`):
        // an effort first, tool changes naming a declared tool, `clear_at`'s
        // values, and the nulls that are their omission, in both forms.
        let tools = json!([{"name":"ping","input_schema":{"type":"object"}}]);
        let change = |kind| json!({"type":kind,"tool":{"type":"tool_reference","name":"ping"}});
        for messages in [
            json!([{"role":"system","content":[],"output_config":{"effort":"low"}},{"role":"user","content":"text"}]),
            json!([{"role":"user","content":"text"},{"role":"system","content":[{"type":"text","text":"mid"},change("tool_addition")],"output_config":null,"clear_at":null},{"role":"assistant","content":"ok"}]),
            json!([{"role":"user","content":"text"},{"role":"system","content":"mid","clear_at":"next_user_message"}]),
            json!([{"role":"user","content":"text"},{"role":"system","content":"mid","clear_at":"never"}]),
            json!([["user", "text"], ["system", [change("tool_removal")]]]),
        ] {
            cases.push(
                json!({"model":"company/smart","max_tokens":32,"tools":tools,"messages":messages}),
            );
        }
    }
    let mut variants = vec![full.clone()];
    let mut nulls = full.clone();
    let optional: &[&str] = match path {
        "/v1/chat/completions" => &[
            "stream",
            "stream_options",
            "temperature",
            "max_completion_tokens",
            "max_tokens",
            "n",
            "tool_choice",
            "user",
            "metadata",
            "audio",
            "frequency_penalty",
            "logit_bias",
            "logprobs",
            "modalities",
            "moderation",
            "prediction",
            "presence_penalty",
            "prompt_cache_key",
            "prompt_cache_retention",
            "reasoning_effort",
            "safety_identifier",
            "seed",
            "service_tier",
            "stop",
            "store",
            "top_logprobs",
            "top_p",
            "verbosity",
        ],
        "/v1/responses" => &[
            "instructions",
            "stream",
            "store",
            "max_output_tokens",
            "temperature",
            "tool_choice",
            "text",
            "user",
            "metadata",
            "background",
            "context_management",
            "conversation",
            "include",
            "max_tool_calls",
            "moderation",
            "parallel_tool_calls",
            "previous_response_id",
            "prompt",
            "prompt_cache_key",
            "prompt_cache_retention",
            "reasoning",
            "safety_identifier",
            "service_tier",
            "stream_options",
            "top_logprobs",
            "top_p",
            "truncation",
        ],
        _ => &[
            "system",
            "temperature",
            "top_p",
            "top_k",
            "stop_sequences",
            "tool_choice",
            "metadata",
            "thinking",
            "output_config",
            "context_management",
            // Documented options taken only as their omission (#562).
            "cache_control",
            "container",
            "diagnostics",
            "inference_geo",
            "service_tier",
            "speed",
        ],
    };
    for key in optional {
        nulls[*key] = Value::Null;
    }
    cases.push(nulls.clone());
    cases.push(generation_positional(path, &nulls));
    let mut child_nulls = full.clone();
    match path {
        "/v1/chat/completions" => {
            child_nulls["tools"][0]["function"]["description"] = Value::Null;
            child_nulls["tools"][0]["function"]["strict"] = Value::Null;
            child_nulls["messages"][3]["tool_call_id"] = Value::Null;
            let mut legacy = full.clone();
            legacy
                .as_object_mut()
                .unwrap()
                .remove("max_completion_tokens");
            legacy["max_tokens"] = json!(32);
            variants.push(legacy);
        }
        "/v1/responses" => {
            child_nulls["tools"][0]["description"] = Value::Null;
            child_nulls["tools"][0]["strict"] = Value::Null;
            // Null parameters are the no-parameter function; a null format
            // is no format (#562).
            child_nulls["tools"][0]["parameters"] = Value::Null;
            child_nulls["text"]["format"] = Value::Null;
        }
        _ => {
            child_nulls["metadata"]["user_id"] = Value::Null;
            variants.extend(messages_nullable_variants(&full));
        }
    }
    variants.push(child_nulls);
    let mut automatic = full.clone();
    automatic["tool_choice"] = if path == "/v1/messages" {
        json!({"type":"auto"})
    } else {
        json!("auto")
    };
    if path == "/v1/messages" {
        automatic["system"] = json!("instructions");
        automatic["thinking"] = json!({"type":"adaptive","display":"omitted"});
        // Anthropic's defaults, each its omission (#562).
        automatic["service_tier"] = json!("auto");
        automatic["speed"] = json!("standard");
        // Automatic prompt caching: a top-level cache hint (#562).
        automatic["cache_control"] = json!({"type":"ephemeral","ttl":"1h"});
    }
    cases.push(automatic.clone());
    cases.push(generation_positional(path, &automatic));
    if path == "/v1/messages" {
        // Thinking turned off the `between_tools` way (#562).
        let mut off = automatic.clone();
        off["thinking"] = json!({"type":"between_tools"});
        cases.push(generation_positional(path, &off));
        cases.push(off);
    }
    for variant in variants {
        cases.push(variant.clone());
        cases.push(generation_positional(path, &variant));
        let nested = generation_nested_positional(path, variant);
        cases.push(nested.clone());
        cases.push(generation_positional(path, &nested));
    }
    if let Some(parts) = generation_image_request(path, &full, file) {
        let nested = generation_nested_positional(path, parts.clone());
        cases.push(generation_positional(path, &parts));
        cases.push(generation_positional(path, &nested));
        cases.push(parts);
        cases.push(nested);
    }
    cases
}

/// The Messages fixture with every documented nullable field the grammar
/// takes as its omission set to null (#562): each block's `cache_control`, a
/// text block's `citations`, an image's `transformations`, `toolset_name` on
/// tool calls and results, a tool's `type` and `eager_input_streaming`,
/// `output_config.effort`; and, once per arm, `thinking.display: null` and
/// `tool_choice.disable_parallel_tool_use: false` (`none` without it).
fn messages_nullable_variants(full: &Value) -> Vec<Value> {
    fn nulls(value: &mut Value) {
        match value {
            Value::Object(fields) => {
                if fields.contains_key("cache_control") {
                    fields.insert("cache_control".into(), Value::Null);
                }
                match fields.get("type").and_then(Value::as_str) {
                    Some("text") if fields.contains_key("text") => {
                        fields.insert("citations".into(), Value::Null);
                    }
                    Some("image") => {
                        fields.insert("transformations".into(), Value::Null);
                    }
                    Some("tool_use" | "tool_result") => {
                        fields.insert("toolset_name".into(), Value::Null);
                    }
                    _ => {}
                }
                fields.values_mut().for_each(nulls);
            }
            Value::Array(items) => items.iter_mut().for_each(nulls),
            _ => {}
        }
    }
    let mut base = full.clone();
    for field in ["messages", "system"] {
        nulls(&mut base[field]);
    }
    if !base["system"].is_array() {
        base["system"] =
            json!([{"type":"text","text":"instructions","cache_control":null,"citations":null}]);
    }
    for tool in base["tools"].as_array_mut().unwrap() {
        tool["cache_control"] = Value::Null;
        tool["type"] = Value::Null;
        tool["eager_input_streaming"] = Value::Null;
    }
    base["output_config"] = json!({"effort": null});
    let name = full["tools"][0]["name"].clone();
    [
        (
            json!({"type":"adaptive","display":null}),
            json!({"type":"auto","disable_parallel_tool_use":false}),
        ),
        (
            json!({"type":"enabled","budget_tokens":1024,"display":null}),
            json!({"type":"tool","name":name,"disable_parallel_tool_use":false}),
        ),
        // `none` takes no parallel-tool flag.
        (json!({"type":"disabled"}), json!({"type":"none"})),
    ]
    .into_iter()
    .map(|(thinking, choice)| {
        let mut variant = base.clone();
        variant["thinking"] = thinking;
        variant["tool_choice"] = choice;
        variant
    })
    .collect()
}

/// `full` with content parts, inline images (#24) and the stored image
/// `file` referenced by id (#51): every part form on every role that takes
/// parts, images on a user message only. The last message keeps the
/// adapter's mode text.
fn generation_image_request(path: &str, full: &Value, file: &str) -> Option<Value> {
    let url = format!("data:image/png;base64,{PNG_1X1}");
    let mut parts = full.clone();
    match path {
        "/v1/chat/completions" => {
            let messages = &mut parts["messages"];
            messages[0]["content"] = json!([{"type":"text","text":"instructions"}]);
            messages[1]["content"] = json!([
                ["text", "instruc", null, null, null],
                {"type":"text","text":"tions","image_url":null,"file":null,"input_audio":null}
            ]);
            messages[2]["content"] = json!([
                {"type":"text","text":"what is"},
                {"type":"image_url","image_url":{"url":url,"detail":"low"},"text":null,"file":null,"input_audio":null},
                ["image_url", null, [url, null], null, null],
                {"type":"image_url","image_url":[url, "high"]},
                {"type":"image_url","image_url":{"url":url,"detail":null}},
                {"type":"file","file":{"file_id":file,"file_data":null,"filename":null},"text":null,"image_url":null,"input_audio":null},
                {"type":"file","file":{"file_id":file}},
                ["file", null, null, [file, null, null], null],
                ["text", "this?", null, null, null]
            ]);
            messages[2]["tool_calls"] = json!([]);
            messages[2]["tool_call_id"] = Value::Null;
            messages[4]["content"] = json!([{"type":"text","text":"result"}]);
            messages[5]["content"] =
                json!([{"type":"text","text":"bo"},{"type":"text","text":"th"}]);
        }
        "/v1/responses" => {
            let input = parts["input"].as_array_mut().unwrap();
            input[5]["content"] = json!([
                {"type":"input_text","text":"what is"},
                {"type":"input_image","image_url":url,"detail":"high"},
                {"type":"input_image","image_url":url,"detail":null},
                {"type":"input_image","image_url":url},
                {"type":"input_image","file_id":file,"detail":"low"},
                {"type":"input_file","file_id":file}
            ]);
            input.insert(
                0,
                json!({"type":"message","role":"developer","content":[{"type":"input_text","text":"instructions"}]}),
            );
        }
        _ => return None,
    }
    Some(parts)
}

fn generation_nested_positional(path: &str, mut full: Value) -> Value {
    match path {
        "/v1/chat/completions" => {
            for message in full["messages"].as_array_mut().unwrap() {
                let role = message["role"].clone();
                let calls = message["tool_calls"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|c| {
                        json!([
                            c["id"],
                            c["type"],
                            [c["function"]["name"], c["function"]["arguments"]]
                        ])
                    })
                    .collect::<Vec<_>>();
                let mut positional = vec![
                    role.clone(),
                    message["content"].clone(),
                    json!(calls),
                    message["tool_call_id"].clone(),
                ];
                if role == "assistant" {
                    // `refusal`, `audio` and `function_call`: null only.
                    positional.extend([Value::Null, Value::Null, Value::Null]);
                }
                *message = json!(positional);
            }
            full["stream_options"] = json!([true]);
            let f = &full["tools"][0]["function"];
            full["tools"] = json!([[
                "function",
                [f["name"], f["description"], f["parameters"], f["strict"]]
            ]]);
            full["tool_choice"] = json!(["function", ["ping"]]);
        }
        "/v1/responses" => {
            let f = &full["tools"][0];
            full["tools"] = json!([[
                f["type"],
                f["name"],
                f["description"],
                f["parameters"],
                f["strict"]
            ]]);
            let format = &full["text"]["format"];
            full["text"] = json!([
                if format.is_null() {
                    Value::Null
                } else {
                    json!([format["type"]])
                },
                full["text"]["verbosity"]
            ]);
        }
        _ => {
            for message in full["messages"].as_array_mut().unwrap() {
                *message = json!([message["role"], message["content"]]);
            }
            full["metadata"] = json!([full["metadata"]["user_id"]]);
        }
    }
    full
}

async fn generation_capture(
    path: &str,
    request: &Value,
    response: axum::response::Response,
) -> crate::management::openapi::responses::Captured {
    let captured = capture("POST", path, response).await;
    if captured.status == StatusCode::OK {
        super::generation::validate_request(r::artifact(), path, request)
            .expect("accepted generation request contract");
        let is_sse = captured
            .headers
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| {
                v.split(';')
                    .next()
                    .unwrap()
                    .trim()
                    .eq_ignore_ascii_case("text/event-stream")
            });
        let stream_index = match path {
            "/v1/chat/completions" => 2,
            "/v1/responses" => 3,
            _ => 4,
        };
        let requested_stream = request
            .get("stream")
            .or_else(|| request.get(stream_index))
            .and_then(Value::as_bool)
            .unwrap_or(false);
        assert_eq!(
            is_sse, requested_stream,
            "generation request/response wire mode"
        );
        if is_sse {
            let options = request.get("stream_options").or_else(|| request.get(3));
            let include_usage = options
                .and_then(|v| v.get("include_usage").or_else(|| v.get(0)))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let outcome = super::generation::validate_sse(
                r::artifact(),
                path,
                &captured.bytes,
                include_usage,
            )
            .expect("request-aware generation SSE contract");
            assert!(
                outcome.positive(),
                "request-aware generation stream truncated"
            );
        }
    }
    captured
}

#[dbtest::test]
async fn inference_openapi_generation_distinct_tool_boundaries(pool: PgPool) {
    let (app, keys) = generation_gateway(&pool).await;
    for path in ["/v1/chat/completions", "/v1/responses", "/v1/messages"] {
        for (count, status) in [(128, StatusCode::OK), (129, StatusCode::BAD_REQUEST)] {
            let mut body = generation_body(path, "text", false);
            body["tools"] = Value::Array(
                (0..count)
                    .map(|i| {
                        let name = format!("tool_{i}");
                        match path {
                            "/v1/chat/completions" => {
                                json!({"type":"function","function":{"name":name}})
                            }
                            "/v1/responses" => {
                                json!({"type":"function","name":name,"parameters":{}})
                            }
                            _ => json!({"name":name,"input_schema":{}}),
                        }
                    })
                    .collect(),
            );
            let captured = generation_capture(
                path,
                &body,
                app.clone()
                    .oneshot(generation_http(path, &keys.personal_key.token, &body))
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(
                captured.status, status,
                "distinct tool-count boundary status"
            );
        }
    }
}

#[dbtest::test]
async fn inference_openapi_generation_native_image_count_boundary(pool: PgPool) {
    let (app, keys) = generation_gateway(&pool).await;
    for (count, status) in [(20, StatusCode::OK), (21, StatusCode::BAD_REQUEST)] {
        let body = json!({"model":"company/smart","max_tokens":32,"messages":[{"role":"user","content":vec![json!({"type":"image","source":{"type":"base64","media_type":"image/png","data":PNG_1X1}});count]}]});
        let captured = generation_capture(
            "/v1/messages",
            &body,
            app.clone()
                .oneshot(generation_http(
                    "/v1/messages",
                    &keys.personal_key.token,
                    &body,
                ))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(
            captured.status, status,
            "aggregate native image count status"
        );
    }
    assert_eq!(
        r::artifact()["paths"]["/v1/messages"]["post"]["x-omg-limits"]["images"]["maximum"],
        json!(20),
        "image-count contract drift"
    );
}
