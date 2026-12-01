use super::*;
use axum::{Router, middleware, routing::post};
use std::net::SocketAddr;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};

/// Serves `app` on a loopback port.
async fn serve(app: Router) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    addr
}

/// Handlers that answer without reading the body, behind the layer.
async fn layered() -> SocketAddr {
    let app = Router::new()
        .route("/refuse", post(|| async { StatusCode::UNAUTHORIZED }))
        .route(
            "/unavailable",
            post(|| async { StatusCode::SERVICE_UNAVAILABLE }),
        )
        .route("/accept", post(|| async { StatusCode::OK }))
        .route(
            "/too-large",
            post(|| async { StatusCode::PAYLOAD_TOO_LARGE }),
        )
        .route("/too-slow", post(|| async { StatusCode::REQUEST_TIMEOUT }))
        .route(
            "/read-then-refuse",
            post(|body: Body| async move {
                // Polls the body (for `Expect: 100-continue`, the moment
                // the client is told to send), then refuses.
                use futures_util::StreamExt;
                let _ = body.into_data_stream().next().await;
                StatusCode::BAD_REQUEST
            }),
        )
        .route(
            "/hand-off",
            post(|body: Body| async move {
                // A task the body was handed to keeps it.
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(3)).await;
                    drop(body);
                });
                StatusCode::BAD_REQUEST
            }),
        )
        .layer(middleware::from_fn(read_refused_body));
    serve(app).await
}

fn head(path: &str, len: usize, extra: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nhost: gateway\r\nauthorization: Bearer wrong\r\ncontent-type: multipart/form-data; boundary=b\r\ncontent-length: {len}\r\n{extra}\r\n"
    )
}

/// One whole response: its head, then `content-length` bytes.
async fn response(stream: &mut TcpStream) -> String {
    let complete = |bytes: &[u8]| {
        let text = String::from_utf8_lossy(bytes);
        text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
            head.lines()
                .find_map(|l| {
                    l.to_ascii_lowercase()
                        .strip_prefix("content-length: ")
                        .map(str::to_owned)
                })
                .and_then(|n| n.trim().parse::<usize>().ok())
                .is_some_and(|n| body.len() >= n)
        })
    };
    let (mut whole, mut chunk) = (Vec::new(), [0u8; 4096]);
    while !complete(&whole) {
        let n = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk))
            .await
            .expect("an answer")
            .expect("no reset");
        assert!(n > 0, "closed mid-response");
        whole.extend_from_slice(&chunk[..n]);
    }
    String::from_utf8_lossy(&whole).into_owned()
}

/// Whether an answer arrives within `wait`, while the client sends nothing.
async fn answered_within(stream: &mut TcpStream, wait: Duration) -> bool {
    let mut byte = [0u8; 1];
    tokio::time::timeout(wait, stream.peek(&mut byte))
        .await
        .is_ok()
}

/// A refusal comes after the body: a client that sends its body after a
/// pause (as a streamed SDK form may) reads the refusal, and the connection
/// stays open for its next request. Answering first would close it on an
/// unread body, which an HTTP client can report as a connection error.
#[tokio::test]
async fn a_refusal_is_answered_after_the_body() {
    let addr = layered().await;
    for (path, status) in [("/refuse", "401"), ("/unavailable", "503")] {
        let mut client = TcpStream::connect(addr).await.unwrap();
        let body = vec![b'v'; 4096];
        client
            .write_all(head(path, body.len(), "").as_bytes())
            .await
            .unwrap();
        client.write_all(&body[..1024]).await.unwrap();
        assert!(
            !answered_within(&mut client, Duration::from_millis(200)).await,
            "{path}: answered before the body was read"
        );
        client.write_all(&body[1024..]).await.unwrap();
        for round in 0..2 {
            let text = response(&mut client).await;
            assert!(
                text.starts_with(&format!("HTTP/1.1 {status}")),
                "{path} {round}: {text}"
            );
            if round == 0 {
                // The same connection takes the next request.
                client
                    .write_all(head(path, 2, "").as_bytes())
                    .await
                    .unwrap();
                client.write_all(b"v=").await.unwrap();
            }
        }
    }
}

/// A client told to send (`Expect: 100-continue`, then the handler polled
/// the body) is read like any other before the refusal.
#[tokio::test]
async fn a_client_told_to_send_is_read_before_the_refusal() {
    let mut client = TcpStream::connect(layered().await).await.unwrap();
    let body = vec![b'v'; 4096];
    client
        .write_all(head("/read-then-refuse", body.len(), "expect: 100-continue\r\n").as_bytes())
        .await
        .unwrap();
    let mut interim = Vec::new();
    let mut byte = [0u8; 1];
    while !interim.ends_with(b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut byte))
            .await
            .expect("100 Continue")
            .unwrap();
        assert_eq!(n, 1);
        interim.push(byte[0]);
    }
    assert!(interim.starts_with(b"HTTP/1.1 100"), "{interim:?}");
    client.write_all(&body[..1024]).await.unwrap();
    assert!(
        !answered_within(&mut client, Duration::from_millis(200)).await,
        "answered before the body was read"
    );
    client.write_all(&body[1024..]).await.unwrap();
    let text = response(&mut client).await;
    assert!(text.starts_with("HTTP/1.1 400"), "{text}");
}

/// The read is bounded: a body that stops arriving is answered once
/// `READ_TIME` has passed, and one past `READ_BYTES` as soon as that much is
/// read, without waiting for the rest or the time.
#[tokio::test]
async fn a_refusal_reads_at_most_its_bounds() {
    let addr = layered().await;
    let mut stalled = TcpStream::connect(addr).await.unwrap();
    stalled
        .write_all(head("/refuse", 4096, "").as_bytes())
        .await
        .unwrap();
    stalled.write_all(&[b'v'; 1024]).await.unwrap();
    let started = std::time::Instant::now();
    let text = response(&mut stalled).await;
    let waited = started.elapsed();
    assert!(text.starts_with("HTTP/1.1 401"), "{text}");
    assert!(
        waited >= READ_TIME - Duration::from_millis(100) && waited < Duration::from_secs(4),
        "{waited:?}"
    );

    // Just past the byte bound, then nothing more (of a longer declared
    // body): answered once the bound is read, long before the time bound.
    // Without the byte bound this waits out `READ_TIME`.
    let mut past = TcpStream::connect(addr).await.unwrap();
    past.write_all(head("/refuse", 4 * READ_BYTES, "").as_bytes())
        .await
        .unwrap();
    past.write_all(&vec![b'v'; READ_BYTES + 4096])
        .await
        .unwrap();
    let started = std::time::Instant::now();
    let mut whole = Vec::new();
    let mut chunk = [0u8; 4096];
    while !whole.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), past.read(&mut chunk))
            .await
            .expect("an answer")
            .expect("no reset");
        assert!(n > 0, "closed before the answer");
        whole.extend_from_slice(&chunk[..n]);
    }
    let waited = started.elapsed();
    assert!(whole.starts_with(b"HTTP/1.1 401"));
    assert!(waited < READ_TIME / 2, "{waited:?}");
}

/// Empty chunks use up the byte bound too, so an endless stream of them
/// ends; a body that ended is never polled again.
#[tokio::test]
async fn empty_chunks_count_and_an_ended_body_is_not_polled() {
    use futures_util::StreamExt;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tower::ServiceExt;
    let pulled = Arc::new(AtomicUsize::new(0));
    let counter = pulled.clone();
    let empty = futures_util::stream::iter(std::iter::repeat_n(Bytes::new(), 4 * READ_BYTES))
        .map(Ok::<_, std::io::Error>)
        .inspect(move |_| {
            counter.fetch_add(1, Ordering::SeqCst);
        });
    drop_unread(Body::from_stream(empty)).await;
    assert_eq!(pulled.load(Ordering::SeqCst), READ_BYTES + 1);

    // A body read to its end by the handler, which then refuses: the
    // layer must not poll it again (this one panics if it is).
    let app = Router::new()
        .route(
            "/read-all",
            post(|body: Body| async move {
                let _ = axum::body::to_bytes(body, usize::MAX).await;
                StatusCode::BAD_REQUEST
            }),
        )
        .layer(middleware::from_fn(read_refused_body));
    let mut polls = 0;
    let ended = futures_util::stream::poll_fn(move |_| {
        polls += 1;
        assert!(polls <= 2, "polled after its end");
        Poll::Ready((polls == 1).then(|| Ok::<_, std::io::Error>(Bytes::from_static(b"v"))))
    });
    let request = axum::http::Request::post("/read-all")
        .body(Body::from_stream(ended))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    // A body that failed is not polled again either (this one panics if
    // it is).
    let mut polls = 0;
    let failed = futures_util::stream::poll_fn(move |_| {
        polls += 1;
        assert!(polls <= 1, "polled after it failed");
        Poll::Ready(Some(Err::<Bytes, _>(std::io::Error::other("reset"))))
    });
    let request = axum::http::Request::post("/read-all")
        .body(Body::from_stream(failed))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

/// An HTTP/2 request is answered at once: hyper ends an unread stream with
/// a stream reset, never by closing the connection. (The gateway serves
/// HTTP/1 today; the rule holds if HTTP/2 is turned on.)
#[tokio::test]
async fn an_http2_request_is_answered_at_once() {
    use tower::ServiceExt;
    let app = Router::new()
        .route("/refuse", post(|| async { StatusCode::UNAUTHORIZED }))
        .layer(middleware::from_fn(read_refused_body));
    for (version, waits) in [
        (axum::http::Version::HTTP_2, false),
        (axum::http::Version::HTTP_11, true),
    ] {
        // A body that never arrives: a read would wait out `READ_TIME`.
        let request = axum::http::Request::post("/refuse")
            .version(version)
            .body(Body::from_stream(futures_util::stream::pending::<
                Result<Bytes, std::io::Error>,
            >()))
            .unwrap();
        let started = std::time::Instant::now();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            started.elapsed() >= READ_TIME - Duration::from_millis(100),
            waits,
            "{version:?}"
        );
    }
}

/// What the layer leaves alone is answered at once, body unread: a
/// success, a 413, a 408, a body a task still holds, and a request whose
/// client waits for the answer before sending (`Expect: 100-continue`,
/// body never polled).
#[tokio::test]
async fn what_it_leaves_alone_is_answered_at_once() {
    let addr = layered().await;
    for (path, extra, status) in [
        ("/accept", "", "200"),
        ("/too-large", "", "413"),
        ("/too-slow", "", "408"),
        ("/hand-off", "", "400"),
        ("/refuse", "expect: 100-continue\r\n", "401"),
    ] {
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(head(path, 4096, extra).as_bytes())
            .await
            .unwrap();
        if extra.is_empty() {
            client.write_all(&[b'v'; 1024]).await.unwrap();
        }
        assert!(
            answered_within(&mut client, Duration::from_millis(500)).await,
            "{path}: no answer while the body is unread"
        );
        // The final answer, not an interim `100 Continue` that would start
        // the upload.
        let mut first = [0u8; 12];
        client.peek(&mut first).await.unwrap();
        assert_ne!(&first, b"HTTP/1.1 100", "{path}: told the client to send");
        let text = response(&mut client).await;
        assert!(
            text.starts_with(&format!("HTTP/1.1 {status}")),
            "{path}: {text}"
        );
    }
}

/// Through the gateway's own router: the refusals decided before any body
/// is read (a wrong key on an upload, an upload refused before its file, an
/// unsupported realtime route, an unknown path, a wrong method) all come
/// after the body.
#[dbtest::test]
async fn the_gateway_answers_its_early_refusals_after_the_body(pool: sqlx::PgPool) {
    let store = crate::store::Store::new(pool);
    let keys = crate::bootstrap::seed(&store, crate::config::Environment::Development)
        .await
        .unwrap()
        .unwrap();
    let addr = serve(
        crate::http::router(store)
            .layer(axum::Extension(crate::filestore::FileStoreRuntime::memory())),
    )
    .await;
    let key = format!("authorization: Bearer {}\r\n", keys.personal_key.token);
    // A form whose purpose, before the file, is refused: the file is unread.
    let mut fine_tune = b"--b\r\nContent-Disposition: form-data; name=\"purpose\"\r\n\r\nfine-tune\r\n--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.jsonl\"\r\n\r\n".to_vec();
    fine_tune.resize(4096 - 8, b'{');
    fine_tune.extend_from_slice(b"\r\n--b--\r\n");
    let filler = vec![b'v'; 4096];
    for (method, path, auth, body, status) in [
        ("POST", "/v1/files", "", &filler, "401"),
        ("POST", "/v1/files", key.as_str(), &fine_tune, "400"),
        ("POST", "/v1/images/edits", "", &filler, "401"),
        ("POST", "/v1/audio/transcriptions", "", &filler, "401"),
        ("POST", "/v1/realtime/calls", key.as_str(), &filler, "400"),
        ("POST", "/v1/unknown", key.as_str(), &filler, "404"),
        ("PUT", "/v1/files", key.as_str(), &filler, "405"),
    ] {
        let mut client = TcpStream::connect(addr).await.unwrap();
        // `head` sends a wrong key; the others send the seeded one.
        let request = if auth.is_empty() {
            head(path, body.len(), "")
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nhost: gateway\r\n{auth}content-type: multipart/form-data; boundary=b\r\ncontent-length: {}\r\n\r\n",
                body.len()
            )
        };
        client.write_all(request.as_bytes()).await.unwrap();
        client.write_all(&body[..1024]).await.unwrap();
        assert!(
            !answered_within(&mut client, Duration::from_millis(200)).await,
            "{method} {path}: answered before the body was read"
        );
        client.write_all(&body[1024..]).await.unwrap();
        let text = response(&mut client).await;
        assert!(
            text.starts_with(&format!("HTTP/1.1 {status}")),
            "{method} {path}: {text}"
        );
    }
}
