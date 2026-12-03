use super::*;
use crate::config::{Environment, TraceConfig};
use serde_json::{Value, json};
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

fn config(values: &[(&str, &str)]) -> anyhow::Result<TraceConfig> {
    TraceConfig::from_lookup(
        |key| {
            values
                .iter()
                .find(|(k, _)| *k == key)
                .map(|(_, v)| (*v).into())
        },
        Environment::Development,
    )
}

#[test]
fn configuration_refuses_invalid_values_without_echoing_them() {
    assert!(config(&[]).unwrap().endpoint.is_none());
    assert_eq!(config(&[]).unwrap().sample_ratio, 0.01);
    assert!(
        config(&[("OTEL_EXPORTER_OTLP_ENDPOINT", "bad")])
            .unwrap()
            .endpoint
            .is_none()
    );
    for ratio in ["NaN", "inf", "-0.1", "1.1", "secret-ratio"] {
        let error = config(&[("GATEWAY_TRACES_SAMPLE_RATIO", ratio)])
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains(ratio));
    }
    for url in [
        "https://user:secret@example.com/v1/traces",
        "https://example.com/v1/traces?secret",
        "https://example.com/v1/traces#secret",
        "http://example.com/v1/traces",
        "https://169.254.169.254/v1/traces",
        "https://[fd00:ec2::254]/v1/traces",
        "https://10.1.1.1/v1/traces",
        "https://example.com/v1/logs",
        "not-a-url",
    ] {
        let error = config(&[("GATEWAY_TRACES_OTLP_URL", url)])
            .err()
            .unwrap()
            .to_string();
        assert!(!error.contains(url));
    }
    for header in [
        "Content-Type=secret",
        "Host=secret",
        "X=secret\r\nX:y",
        "bad-secret",
        "X=",
    ] {
        let error = config(&[
            ("GATEWAY_TRACES_OTLP_URL", "https://example.com/v1/traces"),
            ("GATEWAY_TRACES_OTLP_HEADERS_ENV", "TRACE_SECRET"),
            ("TRACE_SECRET", header),
        ])
        .err()
        .unwrap()
        .to_string();
        assert!(!error.contains("secret"));
    }
    assert!(config(&[("GATEWAY_TRACES_OTLP_HEADERS_ENV", "TRACE_SECRET")]).is_err());
    for reference in [
        "GATEWAY_SECRET_ENV_ALLOWLIST",
        "GATEWAY_SMTP_SECRET_ENV_ALLOWLIST",
        "GATEWAY_AUDIT_OTLP_HEADERS_ENV",
        "GATEWAY_AUDIT_WEBHOOK_SECRET_ENV",
    ] {
        assert!(
            config(&[
                ("GATEWAY_TRACES_OTLP_URL", "https://example.com/v1/traces"),
                ("GATEWAY_TRACES_OTLP_HEADERS_ENV", "TRACE_SECRET"),
                ("TRACE_SECRET", "Authorization=Bearer secret"),
                (reference, "TRACE_SECRET")
            ])
            .is_err()
        );
    }
    let large = format!("X={}", "x".repeat(4096));
    assert!(
        config(&[
            ("GATEWAY_TRACES_OTLP_URL", "https://example.com/v1/traces"),
            ("GATEWAY_TRACES_OTLP_HEADERS_ENV", "TRACE_SECRET"),
            ("TRACE_SECRET", &large)
        ])
        .is_err()
    );
    let many = (0..17)
        .map(|i| format!("X-{i}=x"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(
        config(&[
            ("GATEWAY_TRACES_OTLP_URL", "https://example.com/v1/traces"),
            ("GATEWAY_TRACES_OTLP_HEADERS_ENV", "TRACE_SECRET"),
            ("TRACE_SECRET", &many)
        ])
        .is_err()
    );
}

#[test]
fn alias_budget_is_process_wide() {
    let (a, _) = Recorder::channel(1.0);
    let (b, _) = Recorder::channel(1.0);
    assert!(Arc::ptr_eq(&a.aliases, &b.aliases));
}

#[test]
fn sampling_and_trace_ids_are_deterministic() {
    let id = Uuid::from_u128(42);
    assert_eq!(trace_id(id), trace_id(id));
    assert_ne!(trace_id(id), trace_id(Uuid::from_u128(43)));
    assert_ne!(trace_id(id), [0; 16]);
    assert_ne!(trace_id(id), *id.as_bytes());
    assert_eq!(
        hex::encode(trace_id(id)),
        "6c77e4c0e472d7dff3c61cccbe5e19b6"
    );
    let sampled = (1..=10000)
        .filter(|n| root_sampled(Uuid::from_u128(*n), 0.01))
        .count();
    assert!((60..=140).contains(&sampled), "{sampled}");
    for n in 1..100 {
        let id = Uuid::from_u128(n);
        assert!(!root_sampled(id, 0.0));
        assert!(root_sampled(id, 1.0));
        assert_eq!(root_sampled(id, 0.3), root_sampled(id, 0.3));
    }
}

fn span() -> Span {
    Span::new(
        SpanName::InferenceRequest,
        trace_id(Uuid::from_u128(42)),
        None,
        1_700_000_000_000_000_001,
        1_700_000_000_000_000_002,
    )
    .unwrap()
}

#[test]
fn typed_attributes_and_limits_never_export_arbitrary_fields() {
    let mut span = span();
    span.attribute(Attribute::Operation(Operation::Chat));
    span.attribute(Attribute::InputTokens(42));
    span.attribute(Attribute::Streamed(true));
    let body = serde_json::to_value(&span).unwrap();
    assert_eq!(body["name"], "inference.request");
    assert_eq!(
        body["attributes"][1],
        json!({"key":"gen_ai.usage.input_tokens","value":{"intValue":"42"}})
    );
    let aliases = AliasRegistry::default();
    assert_eq!(aliases.admission_validated("a").as_str(), "a");
    assert_eq!(
        aliases.admission_validated(&"x".repeat(97)).as_str(),
        "other"
    );
    for n in 0..200 {
        aliases.admission_validated(&format!("model-{n}"));
    }
    assert_eq!(aliases.admission_validated("new-value").as_str(), "other");
    for _ in 0..25 {
        span.attribute(Attribute::InputTokens(i64::MAX as u64));
    }
    assert!(span.attributes.len() <= 24);
    assert!(serde_json::to_vec(&span).unwrap().len() <= 1024);
    let text = serde_json::to_string(&span).unwrap();
    for forbidden in [
        "prompt",
        "response",
        "workspace",
        "user",
        "secret",
        "hostname",
        "exception",
    ] {
        assert!(!text.contains(forbidden));
    }
}

#[tokio::test]
async fn contexts_queue_and_span_budgets_are_nonblocking_and_count_drops() {
    let (recorder, mut rx) = Recorder::channel(1.0);
    let contexts = (0..256)
        .map(|_| recorder.begin(Uuid::new_v4()).unwrap())
        .collect::<Vec<_>>();
    assert!(recorder.begin(Uuid::new_v4()).is_none());
    assert_eq!(recorder.counts.dropped(DropReason::Contexts), 1);
    drop(contexts);
    let mut context = recorder.begin(Uuid::new_v4()).unwrap();
    for _ in 0..65 {
        context.record(span());
    }
    // One slot is reserved for the root. Of 65 child records, the
    // 63-child cap drops two.
    assert_eq!(recorder.counts.dropped(DropReason::RequestLimit), 2);
    // Unknown or failed eligibility never exports buffered observations.
    drop(context);
    assert!(rx.try_recv().is_err());
    for _ in 0..32 {
        let mut context = recorder.begin(Uuid::new_v4()).unwrap();
        for _ in 0..(MAX_REQUEST - 1) {
            context.record(span());
        }
        // The one slot reserved for the root fills this context to
        // exactly MAX_REQUEST spans, so 32 of them still fill the
        // queue to exactly its 2048 capacity below.
        context.record_root(span());
        export_shared(context);
    }
    assert_eq!(rx.len(), 2048);
    let started = Instant::now();
    let mut context = recorder.begin(Uuid::new_v4()).unwrap();
    context.record(span());
    export_shared(context);
    assert!(started.elapsed() < Duration::from_millis(100));
    assert_eq!(recorder.counts.dropped(DropReason::QueueFull), 1);
    rx.close();
}

/// The terminal root span still fits when failover and retries have
/// filled the child budget. The root is recorded last, and its reserved
/// slot keeps the complete trace within the 64-span per-request limit.
#[tokio::test]
async fn the_root_span_survives_the_per_request_budget_even_once_children_fill_it() {
    let (recorder, mut rx) = Recorder::channel(1.0);
    let mut context = recorder.begin(Uuid::new_v4()).unwrap();
    for _ in 0..(MAX_REQUEST + 10) {
        context.record(span());
    }
    let expected_drops = (MAX_REQUEST + 10) - (MAX_REQUEST - 1);
    assert_eq!(
        recorder.counts.dropped(DropReason::RequestLimit),
        expected_drops as u64
    );
    context.record_root(span());
    export_shared(context);
    let mut exported = 0usize;
    while rx.try_recv().is_ok() {
        exported += 1;
    }
    assert!(
        exported <= MAX_REQUEST,
        "children plus the root must never exceed the documented 64 spans/request bound: exported {exported}"
    );
    assert_eq!(
        exported, MAX_REQUEST,
        "the root span must still export once children already filled their own budget"
    );
    rx.close();
}

/// A second root record counts as a request-limit drop and leaves the
/// buffer length unchanged. This tests the buffer invariant even if a
/// caller bypasses `RequestTelemetry::finish`'s duplicate-call guard.
#[tokio::test]
async fn a_repeated_record_root_call_is_counted_instead_of_growing_the_span_buffer() {
    let (recorder, mut rx) = Recorder::channel(1.0);
    let mut context = recorder.begin(Uuid::new_v4()).unwrap();
    context.record_root(span());
    context.record_root(span());
    context.record_root(span());
    assert_eq!(recorder.counts.dropped(DropReason::RequestLimit), 2);
    export_shared(context);
    let mut exported = 0usize;
    while rx.try_recv().is_ok() {
        exported += 1;
    }
    assert_eq!(
        exported, 1,
        "only the first record_root call's span must ever export"
    );
    rx.close();
}

async fn collector(
    reply: &'static str,
    delay: Duration,
) -> (String, Arc<Mutex<Vec<Value>>>, tokio::task::JoinHandle<()>) {
    use axum::{Json, Router, extract::State, routing::post};
    type Seen = Arc<Mutex<Vec<Value>>>;
    let seen: Seen = Arc::default();
    let app = Router::new()
        .route(
            "/v1/traces",
            post(
                move |State(seen): State<Seen>, Json(body): Json<Value>| async move {
                    seen.lock().unwrap().push(body);
                    tokio::time::sleep(delay).await;
                    ([("content-type", "application/json")], reply)
                },
            ),
        )
        .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/traces", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (url, seen, task)
}

fn runtime(url: &str) -> Runtime {
    Runtime::start(
        config(&[
            ("GATEWAY_TRACES_OTLP_URL", url),
            ("GATEWAY_TRACES_SAMPLE_RATIO", "1"),
        ])
        .unwrap(),
    )
    .unwrap()
}

fn export_shared(context: Context) {
    let admission = SharedAdmission {
        request: context.request,
        alias: "public-model".to_owned(),
    };
    context.export(admission);
}

/// Exports exactly `n` spans (`n <= MAX_REQUEST`). Recording the last span
/// as the root allows the fixture to use the entire per-request budget.
fn emit(recorder: &Recorder, n: usize) {
    let mut context = recorder.begin(Uuid::new_v4()).unwrap();
    for _ in 0..n.saturating_sub(1) {
        context.record(span());
    }
    if n > 0 {
        context.record_root(span());
    }
    export_shared(context);
}

#[tokio::test]
async fn mock_collector_receives_exact_otlp_shape_and_partial_rejections() {
    let (url, seen, task) = collector(
        r#"{"partialSuccess":{"rejectedSpans":"1","errorMessage":"SECRET must not be logged"}}"#,
        Duration::ZERO,
    )
    .await;
    let runtime = runtime(&url);
    let recorder = runtime.recorder();
    emit(&recorder, 2);
    runtime.shutdown().await;
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let body = &seen[0];
    assert!(serde_json::to_vec(body).unwrap().len() <= 64 * 1024);
    assert_eq!(
        body["resourceSpans"][0]["resource"]["attributes"],
        json!([
            {"key":"service.name","value":{"stringValue":"open-model-gateway"}},
            {"key":"service.version","value":{"stringValue":env!("CARGO_PKG_VERSION")}},
            {"key":"deployment.environment.name","value":{"stringValue":"development"}}
        ])
    );
    let spans = body["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .unwrap();
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0]["traceId"].as_str().unwrap().len(), 32);
    assert_eq!(spans[0]["spanId"].as_str().unwrap().len(), 16);
    assert!(hex::decode(spans[0]["traceId"].as_str().unwrap()).is_ok());
    assert_eq!(spans[0]["startTimeUnixNano"], "1700000000000000001");
    assert_eq!(spans[0]["endTimeUnixNano"], "1700000000000000002");
    assert_eq!(recorder.counts.rejected(), 1);
    assert_eq!(recorder.counts.deliveries(Delivery::Accepted), 1);
    task.abort();
}

#[test]
fn full_allowlist_obeys_wire_budget_and_invalid_values_are_dropped() {
    let aliases = AliasRegistry::default();
    let mut span = span();
    // Escaping expands even an admission-validated 96-character alias.
    let attributes = [
        Attribute::Model(aliases.admission_validated(&"\\\"".repeat(96))),
        Attribute::Operation(Operation::Messages),
        Attribute::Provider(Provider::Anthropic),
        Attribute::InputTokens(i64::MAX as u64),
        Attribute::OutputTokens(i64::MAX as u64),
        Attribute::Streamed(true),
        Attribute::Attempt(3),
        Attribute::Route(Route::Messages),
        Attribute::Outcome(Outcome::Cancelled),
        Attribute::Error(ErrorKind::Timeout),
        Attribute::FirstContent(Duration::from_nanos(i64::MAX as u64)),
        Attribute::Generation(Duration::from_nanos(i64::MAX as u64)),
        Attribute::RequestId(Uuid::from_u128(42)),
        Attribute::AttemptId(Uuid::from_u128(43)),
    ];
    let mut refused = 0;
    for attribute in attributes {
        if !span.attribute(attribute) {
            refused += 1;
        }
    }
    assert!(refused > 0, "exercise the actual serialized size limit");
    assert!(serde_json::to_vec(&span).unwrap().len() <= MAX_SPAN);
    assert!(!span.attribute(Attribute::InputTokens(u64::MAX)));
    assert!(!span.attribute(Attribute::Attempt(4)));
    assert!(!span.attribute(Attribute::Generation(Duration::MAX)));
    assert!(Span::new(SpanName::Routing, [0; 16], None, 1, 2).is_none());
    assert!(Span::new(SpanName::Routing, [1; 16], Some([0; 8]), 1, 2).is_none());
    assert!(Span::new(SpanName::Routing, [1; 16], None, 2, 1).is_none());
}

async fn exchange(url: &str) -> Result<u64, Delivery> {
    let config = config(&[("GATEWAY_TRACES_OTLP_URL", url)]).unwrap();
    let (url, client) = config.endpoint.unwrap();
    let exporter = Exporter {
        url,
        client,
        headers: config.headers,
        environment: config.environment,
    };
    let raw = RawValue::from_string(serde_json::to_string(&span()).unwrap()).unwrap();
    let body = exporter.body(&[raw]);
    exporter.send(body, 1).await
}

#[tokio::test]
async fn acknowledgement_is_bounded_and_rejections_are_clamped_without_retry() {
    for (reply, expected) in [
        ("", Ok(0)),
        ("{}", Ok(0)),
        (r#"{"partialSuccess":{"rejectedSpans":1}}"#, Ok(1)),
        (
            r#"{"partialSuccess":{"rejectedSpans":"999","errorMessage":"SECRET"}}"#,
            Ok(1),
        ),
        (
            r#"{"partialSuccess":{"rejectedSpans":-1}}"#,
            Err(Delivery::Acknowledgement),
        ),
        ("not-json", Err(Delivery::Acknowledgement)),
        ("[]", Err(Delivery::Acknowledgement)),
        (r#"{"partialSuccess":"x"}"#, Err(Delivery::Acknowledgement)),
        (
            r#"{"partialSuccess":{"rejectedSpans":1.5}}"#,
            Err(Delivery::Acknowledgement),
        ),
        (
            r#"{"partialSuccess":{"rejectedSpans":"18446744073709551616"}}"#,
            Err(Delivery::Acknowledgement),
        ),
    ] {
        let (url, seen, task) = collector(reply, Duration::ZERO).await;
        assert_eq!(exchange(&url).await, expected);
        assert_eq!(seen.lock().unwrap().len(), 1);
        task.abort();
    }
    let oversized = Box::leak(
        format!(
            "{{\"partialSuccess\":{{\"rejectedSpans\":\"1\"}},\"padding\":\"{}\"}}",
            "x".repeat(MAX_BODY)
        )
        .into_boxed_str(),
    );
    let (url, seen, task) = collector(oversized, Duration::ZERO).await;
    assert_eq!(exchange(&url).await, Err(Delivery::Acknowledgement));
    assert_eq!(seen.lock().unwrap().len(), 1);
    task.abort();
}

#[tokio::test]
async fn exporter_refuses_redirects_and_rejects_untrusted_tls() {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    let (target, seen, target_task) = collector("{}", Duration::ZERO).await;
    let redirect = axum::Router::new().route(
        "/v1/traces",
        axum::routing::post(move || async move {
            (
                axum::http::StatusCode::TEMPORARY_REDIRECT,
                [("location", target)],
            )
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/traces", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        axum::serve(listener, redirect).await.unwrap();
    });
    assert_eq!(exchange(&url).await, Err(Delivery::HttpStatus));
    assert!(seen.lock().unwrap().is_empty());
    task.abort();
    target_task.abort();

    let cert =
        CertificateDer::from_pem_slice(crate::audit_export::pki::SERVER_CERT.as_bytes()).unwrap();
    let key =
        PrivateKeyDer::from_pem_slice(crate::audit_export::pki::SERVER_KEY.as_bytes()).unwrap();
    let tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}/v1/traces", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        assert!(
            acceptor.accept(socket).await.is_err(),
            "public roots must reject the test CA"
        );
    });
    assert_eq!(exchange(&url).await, Err(Delivery::Transport));
    task.await.unwrap();
}

#[tokio::test]
async fn batch_size_and_periodic_flush_preserve_wire_bounds() {
    let (url, seen, task) = collector("{}", Duration::ZERO).await;
    let runtime = runtime(&url);
    let recorder = runtime.recorder();
    emit(&recorder, 64);
    emit(&recorder, 64);
    emit(&recorder, 2);
    // The normal path flushes after one second, even while senders live.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(seen.lock().unwrap().len(), 1);
    runtime.shutdown().await;
    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    let mut total = 0;
    for batch in seen.iter() {
        let spans = batch["resourceSpans"][0]["scopeSpans"][0]["spans"]
            .as_array()
            .unwrap();
        assert!(spans.len() <= 64);
        assert!(serde_json::to_vec(batch).unwrap().len() <= MAX_BODY);
        total += spans.len();
    }
    assert_eq!(total, 130);
    assert!(recorder.begin(Uuid::new_v4()).is_none());
    task.abort();
}

#[tokio::test]
async fn the_alias_attribute_comes_only_from_the_admission() {
    let (recorder, _receiver) = Recorder::channel(1.0);
    let request = Uuid::from_u128(43);
    let context = recorder.begin(request).unwrap();
    let admission = SharedAdmission {
        request,
        alias: "admitted-model".to_owned(),
    };
    // The only way to obtain a PublicAlias for a request: no string argument.
    let alias = context.admitted_alias(&admission).unwrap();
    assert!(matches!(alias.as_str(), "admitted-model" | "other"));
    drop(context);
}

#[tokio::test]
async fn eligibility_is_bound_to_the_same_server_request() {
    let (recorder, mut receiver) = Recorder::channel(1.0);
    let request = Uuid::from_u128(41);
    let admission = SharedAdmission {
        request: Uuid::from_u128(42),
        alias: "public-model".to_owned(),
    };
    let mut context = recorder.begin(request).unwrap();
    context.record(span());
    assert!(context.admitted_alias(&admission).is_none());
    context.export(admission);
    assert!(receiver.try_recv().is_err());
    assert_eq!(recorder.counts.dropped(DropReason::Ineligible), 1);
}

#[tokio::test]
async fn slow_acknowledgement_and_production_dns_refusal_use_real_transport() {
    // Emits a real Telemetry egress refusal log (#352): exclude capturing tests.
    let _lock = crate::log_capture_test::exclusive();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0; 8192];
        assert!(socket.read(&mut request).await.unwrap() > 0);
        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 64\r\n\r\n{",
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
    });
    let started = Instant::now();
    assert_eq!(
        exchange(&format!("http://{address}/v1/traces")).await,
        Err(Delivery::Timeout)
    );
    assert!(started.elapsed() < Duration::from_millis(2700));
    task.abort();
    // A live target distinguishes policy refusal from connection-refused.
    // A resolver bypass would queue a TCP connection on this listener.
    let dns_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dns_port = dns_listener.local_addr().unwrap().port();
    let config = TraceConfig::from_lookup(
        |key| (key == TraceConfig::URL).then(|| format!("https://localhost:{dns_port}/v1/traces")),
        Environment::Production,
    )
    .unwrap();
    let (url, client) = config.endpoint.unwrap();
    // DNS is intentionally deferred at startup; resolution must refuse all
    // localhost answers in production, before reaching even a TLS server.
    let exporter = Exporter {
        url,
        client,
        headers: config.headers,
        environment: config.environment,
    };
    assert_eq!(
        exporter.send(exporter.body(&[]), 0).await,
        Err(Delivery::Transport)
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(100), dns_listener.accept())
            .await
            .is_err(),
        "production telemetry connected to a refused loopback DNS answer"
    );
}

#[tokio::test]
async fn trace_metrics_expose_only_fixed_labels() {
    let text = crate::metrics::METRICS.render(None).await;
    for reason in DropReason::ALL {
        assert!(text.contains(&format!(
            "gateway_trace_dropped_spans_total{{reason=\"{}\"}}",
            reason.as_str()
        )));
    }
    for outcome in Delivery::ALL {
        assert!(text.contains(&format!(
            "gateway_trace_deliveries_total{{outcome=\"{}\"}}",
            outcome.as_str()
        )));
    }
    assert!(text.contains("gateway_trace_rejected_spans_total"));
}

#[tokio::test]
async fn slow_then_fast_collector_cannot_catch_up_with_burst_batches() {
    use axum::{Json, Router, extract::State, routing::post};
    type Starts = Arc<(Mutex<Vec<Instant>>, tokio::sync::Notify)>;
    async fn wait_for(starts: &Starts, count: usize) {
        tokio::time::timeout(Duration::from_secs(6), async {
            loop {
                let notified = starts.1.notified();
                if starts.0.lock().unwrap().len() >= count {
                    break;
                }
                notified.await;
            }
        })
        .await
        .unwrap();
    }
    for drain in [false, true] {
        let starts: Starts = Arc::default();
        let app = Router::new()
            .route(
                "/v1/traces",
                post(
                    |State(starts): State<Starts>, Json(_): Json<Value>| async move {
                        let first = {
                            let mut times = starts.0.lock().unwrap();
                            times.push(Instant::now());
                            times.len() == 1
                        };
                        starts.1.notify_one();
                        if first {
                            tokio::time::sleep(Duration::from_millis(1500)).await;
                        }
                        Json(json!({}))
                    },
                ),
            )
            .with_state(starts.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1/traces", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let runtime = runtime(&url);
        let recorder = runtime.recorder();
        for _ in 0..3 {
            emit(&recorder, 64);
        }
        wait_for(&starts, if drain { 1 } else { 3 }).await;
        runtime.shutdown().await;
        let times = starts.0.lock().unwrap();
        assert_eq!(times.len(), 3);
        for pair in times.windows(2) {
            assert!(
                pair[1].duration_since(pair[0]) >= Duration::from_millis(900),
                "catch-up burst (drain={drain}): {:?}",
                pair[1].duration_since(pair[0])
            );
        }
        task.abort();
    }
}

#[tokio::test]
async fn shutdown_preserves_batch_cadence_and_counts_unflushed_spans() {
    let (url, seen, task) = collector("{}", Duration::ZERO).await;
    let runtime = runtime(&url);
    let recorder = runtime.recorder();
    for _ in 0..32 {
        emit(&recorder, 64);
    }
    runtime.shutdown().await;
    let requests = seen.lock().unwrap().len();
    assert!(
        (1..=3).contains(&requests),
        "shutdown sent {requests} batches in three seconds"
    );
    assert!(recorder.counts.dropped(DropReason::Shutdown) >= 2048 - 3 * 64);
    task.abort();
}

#[tokio::test]
async fn slow_collector_and_shutdown_are_bounded_and_never_block_recording() {
    let (url, _, task) = collector("{}", Duration::from_secs(30)).await;
    let runtime = runtime(&url);
    let recorder = runtime.recorder();
    let started = Instant::now();
    for _ in 0..100 {
        emit(&recorder, 64);
    }
    assert!(started.elapsed() < Duration::from_secs(1));
    // Let the first scheduled exchange start before testing drain timeout.
    tokio::time::sleep(Duration::from_millis(1200)).await;
    let started = Instant::now();
    runtime.shutdown().await;
    assert!(started.elapsed() < Duration::from_millis(3700));
    assert!(recorder.counts.deliveries(Delivery::Timeout) > 0);
    assert!(recorder.counts.dropped(DropReason::Shutdown) > 0);
    task.abort();
}

#[tokio::test]
async fn down_collector_is_not_retried_and_https_never_falls_back_to_plaintext() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/v1/traces", listener.local_addr().unwrap());
    drop(listener);
    let runtime = self::runtime(&url);
    let recorder = runtime.recorder();
    emit(&recorder, 1);
    runtime.shutdown().await;
    assert_eq!(recorder.counts.deliveries(Delivery::Transport), 1);
    let (url, seen, task) = collector("{}", Duration::ZERO).await;
    let runtime = self::runtime(&url.replacen("http:", "https:", 1));
    let recorder = runtime.recorder();
    emit(&recorder, 1);
    runtime.shutdown().await;
    assert_eq!(recorder.counts.deliveries(Delivery::Transport), 1);
    assert!(seen.lock().unwrap().is_empty());
    task.abort();
}

// These source checks supplement the type-level constraint.
// `SharedAdmission::new` is private to this module, and `mark_shared`
// requires a `governance::SharedEligibilityCommitted` token. Only the
// private governance proof module can construct that token.
#[test]
fn shared_admission_has_one_production_call_site() {
    // Built from parts so this assertion's own source line is never a
    // match for its own needle.
    let needle = format!("{}{}", "SharedAdmission::", "new(");
    let sites = grep_sources(&needle);
    assert_eq!(sites.len(), 1, "SharedAdmission::new call sites: {sites:?}");
    assert!(sites[0].0.ends_with("telemetry.rs"), "{sites:?}");
    assert!(
        sites[0].1.contains("fn set_shared_eligibility"),
        "{sites:?}"
    );
}

#[test]
fn mark_shared_has_one_production_call_site() {
    // The bridge back into governance's admission commit path: the only
    // place allowed to tell telemetry a shared-workspace admission
    // committed. `mark_shared_for_tests` (a different identifier) is
    // deliberately excluded by this exact needle.
    let needle = format!("{}{}", "telemetry::mark_", "shared(");
    let sites = grep_sources(&needle);
    assert_eq!(sites.len(), 1, "mark_shared call sites: {sites:?}");
    assert!(sites[0].0.ends_with("governance.rs"), "{sites:?}");
}

/// `(file path, enclosing function name)` of every source line containing
/// `needle`, restricted to the function whose body the line falls in
/// (a coarse `fn ` scan, good enough to name the enclosing production
/// function for this file's own architecture tests).
fn grep_sources(needle: &str) -> Vec<(String, String)> {
    let root = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src"));
    let mut found = Vec::new();
    visit(root, needle, &mut found);
    return found;

    fn visit(dir: &std::path::Path, needle: &str, found: &mut Vec<(String, String)>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                visit(&path, needle, found);
                continue;
            }
            let is_test_file = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with("tests.rs"));
            if !is_test_file
                && path.extension().is_some_and(|e| e == "rs")
                && let Ok(text) = std::fs::read_to_string(&path)
            {
                let mut enclosing = String::new();
                for line in text.lines() {
                    if let Some(rest) = line.trim_start().strip_prefix("fn ").or_else(|| {
                        line.trim_start()
                            .strip_prefix("pub fn ")
                            .or_else(|| line.trim_start().strip_prefix("pub(crate) fn "))
                    }) {
                        enclosing = format!("fn {}", rest.split(['(', '<']).next().unwrap_or(rest));
                    }
                    if line.contains(needle) {
                        found.push((path.to_string_lossy().into_owned(), enclosing.clone()));
                    }
                }
            }
        }
    }
}

#[test]
fn record_background_still_emits_the_two_allowed_maintenance_spans() {
    let (recorder, mut rx) = Recorder::channel(1.0);
    recorder.record_background(BackgroundSpan::RatePrune, 1, 2);
    recorder.record_background(BackgroundSpan::LockWaitPrune, 1, 2);
    let mut names = Vec::new();
    while let Ok(raw) = rx.try_recv() {
        let span: Value = serde_json::from_str(raw.get()).unwrap();
        names.push(span["name"].as_str().unwrap().to_owned());
    }
    names.sort();
    assert_eq!(names, ["lock_wait_prune", "rate_prune"]);
}

/// A malformed span with an end before its start increments the
/// `Invalid` drop count when a recorder is present.
#[test]
fn record_background_counts_an_unbuildable_span_instead_of_silently_dropping_it() {
    let (recorder, mut rx) = Recorder::channel(1.0);
    recorder.record_background(BackgroundSpan::RatePrune, 2, 1); // end < start
    assert!(rx.try_recv().is_err(), "no span should have been sent");
    assert_eq!(recorder.counts.dropped(DropReason::Invalid), 1);
}

#[test]
fn reserved_spans_require_a_nonzero_id_and_reject_the_same_invalid_shapes_as_new() {
    let trace = trace_id(Uuid::from_u128(42));
    let id = reserve_span_id().unwrap();
    assert_ne!(id, [0; 8]);
    assert!(Span::reserved(SpanName::Admission, trace, id, None, 1, 2).is_some());
    assert!(Span::reserved(SpanName::Admission, [0; 16], id, None, 1, 2).is_none());
    assert!(Span::reserved(SpanName::Admission, trace, [0; 8], None, 1, 2).is_none());
    assert!(Span::reserved(SpanName::Admission, trace, id, Some([0; 8]), 1, 2).is_none());
    assert!(Span::reserved(SpanName::Admission, trace, id, None, 2, 1).is_none());
}

#[tokio::test]
async fn phase_buffer_collects_real_boundaries_and_eligibility_only_inside_with_phases() {
    let trace = trace_id(Uuid::from_u128(7));
    let parent = reserve_span_id().unwrap();
    let start = now_unix_nanos();
    let buffer = Arc::new(Mutex::new(PhaseBuffer::new(trace, parent, start)));
    // Outside with_phases, marks are a no-op: no ambient buffer.
    mark_phase(SpanName::AdmissionQueue);
    mark_shared_for_tests(Uuid::from_u128(7), "m");
    with_phases(buffer.clone(), async {
        mark_phase(SpanName::AdmissionQueue);
        mark_phase(SpanName::AdmissionConnect);
        mark_shared_for_tests(Uuid::from_u128(7), "public-model");
    })
    .await;
    let Ok(mutex) = Arc::try_unwrap(buffer) else {
        panic!("buffer still shared")
    };
    let (spans, eligibility) = mutex.into_inner().expect("buffer not poisoned").take();
    assert_eq!(spans.len(), 2);
    for span in &spans {
        let body = serde_json::to_value(span).unwrap();
        assert_eq!(body["parentSpanId"], hex::encode(parent));
    }
    let eligibility = eligibility.unwrap();
    assert_eq!(eligibility.request, Uuid::from_u128(7));
    assert_eq!(eligibility.alias, "public-model");
}
