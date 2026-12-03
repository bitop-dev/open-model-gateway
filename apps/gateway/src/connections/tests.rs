use super::*;
use axum::{
    extract::ws::WebSocketUpgrade,
    routing::{get, post},
};
use futures_util::{SinkExt, StreamExt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Short bounds, so the tests run in seconds.
const BOUNDS: Bounds = Bounds {
    header_read: Duration::from_millis(400),
    idle: Duration::from_millis(900),
    write_stall: Duration::from_millis(600),
    max_connections: 2,
};
/// Longer than every bound.
const LONG: Duration = Duration::from_millis(2000);
/// Slack for a timer that fires on time, on a loaded machine.
const SLACK: Duration = Duration::from_millis(700);

/// A router with a short answer, a stream and a slow upload longer than
/// every bound, and a WebSocket echo, behind `bounds`.
async fn server(bounds: Bounds) -> SocketAddr {
    let app = Router::new()
        .route("/ok", get(|| async { "ok" }))
        // Far more than the socket buffers hold: a peer that reads nothing
        // stalls its write.
        .route("/large", get(|| async { vec![b'x'; 16 << 20] }))
        .route(
            "/peer",
            get(|ConnectInfo(peer): ConnectInfo<SocketAddr>| async move { peer.to_string() }),
        )
        .route(
            "/stream",
            get(|| async {
                // A chunk every 300 ms for `LONG`: no gap reaches the idle
                // bound, and the whole stream outlasts every bound.
                let chunks = futures_util::stream::unfold(0u32, |n| async move {
                    if n * 300 >= LONG.as_millis() as u32 {
                        return None;
                    }
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    Some((
                        Ok::<_, std::io::Error>(Bytes::from_static(b"data: x\n\n")),
                        n + 1,
                    ))
                });
                Body::from_stream(chunks)
            }),
        )
        .route(
            "/upload",
            post(|body: Body| async move {
                let bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                bytes.len().to_string()
            }),
        )
        .route(
            "/ws",
            get(|ws: WebSocketUpgrade| async move {
                ws.on_upgrade(|mut socket| async move {
                    while let Some(Ok(message)) = socket.recv().await {
                        if socket.send(message).await.is_err() {
                            break;
                        }
                    }
                })
            }),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(BoundedListener::new(listener, bounds, "main"), service(app))
            .await
            .unwrap();
    });
    addr
}

/// One whole response on `stream`: its head and `content-length` body (or,
/// chunked, everything to the terminating chunk).
async fn response(stream: &mut TcpStream) -> String {
    let mut buffer = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let text = String::from_utf8_lossy(&buffer).to_ascii_lowercase();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .map(|n| n.trim().parse::<usize>().unwrap());
                let done = match length {
                    Some(length) => body.len() >= length,
                    None => body.ends_with("0\r\n\r\n"),
                };
                if done {
                    return text;
                }
            }
            let mut chunk = [0; 4096];
            let n = stream.read(&mut chunk).await.expect("no reset");
            assert!(n > 0, "closed mid-response: {buffer:?}");
            buffer.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .expect("an answer")
}

async fn get_on(stream: &mut TcpStream, path: &str) -> String {
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nhost: gateway\r\n\r\n").as_bytes())
        .await
        .unwrap();
    response(stream).await
}

/// How long until the server closes `stream`, as long as it sends nothing.
async fn closed_after(stream: &mut TcpStream) -> Duration {
    let started = std::time::Instant::now();
    let mut byte = [0; 1];
    let read = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut byte))
        .await
        .expect("the connection closes");
    assert!(matches!(read, Ok(0) | Err(_)), "data instead of a close");
    started.elapsed()
}

fn around(waited: Duration, bound: Duration) -> bool {
    waited + Duration::from_millis(100) >= bound && waited < bound + SLACK
}

#[test]
fn settings_have_safe_defaults_and_refuse_bad_values() {
    let none = |_: &str| None;
    assert_eq!(
        Bounds::from_lookup(none).unwrap(),
        Bounds {
            header_read: Duration::from_secs(30),
            idle: Duration::from_secs(120),
            write_stall: Duration::from_secs(60),
            max_connections: 512,
        }
    );
    for (name, bad) in [
        ("GATEWAY_HEADER_READ_TIMEOUT_SECONDS", "0"),
        ("GATEWAY_HEADER_READ_TIMEOUT_SECONDS", "301"),
        ("GATEWAY_HEADER_READ_TIMEOUT_SECONDS", "1.5"),
        ("GATEWAY_IDLE_TIMEOUT_SECONDS", "0"),
        ("GATEWAY_IDLE_TIMEOUT_SECONDS", "3601"),
        ("GATEWAY_WRITE_STALL_TIMEOUT_SECONDS", "0"),
        ("GATEWAY_WRITE_STALL_TIMEOUT_SECONDS", "3601"),
        ("GATEWAY_MAX_CONNECTIONS", "0"),
        ("GATEWAY_MAX_CONNECTIONS", "1000001"),
        ("GATEWAY_MAX_CONNECTIONS", "many"),
    ] {
        let error = Bounds::from_lookup(|n| (n == name).then(|| bad.to_owned()))
            .unwrap_err()
            .to_string();
        assert!(error.contains(name), "{name}={bad}: {error}");
    }
    let set = Bounds::from_lookup(|n| {
        Some(
            match n {
                "GATEWAY_HEADER_READ_TIMEOUT_SECONDS" => "5",
                "GATEWAY_IDLE_TIMEOUT_SECONDS" => "600",
                "GATEWAY_WRITE_STALL_TIMEOUT_SECONDS" => "300",
                _ => "4096",
            }
            .to_owned(),
        )
    })
    .unwrap();
    assert_eq!(
        (
            set.header_read.as_secs(),
            set.idle.as_secs(),
            set.write_stall.as_secs(),
            set.max_connections
        ),
        (5, 600, 300, 4096)
    );
}

#[test]
fn the_cap_must_be_above_the_concurrency_limit() {
    let cap = |max_connections| Bounds {
        max_connections,
        ..BOUNDS
    };
    assert!(cap(129).fits(128).is_ok());
    assert!(cap(512).fits(128).is_ok());
    for (max_connections, concurrency) in [(128, 128), (64, 128), (1, 1)] {
        let error = cap(max_connections)
            .fits(concurrency)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("GATEWAY_MAX_CONNECTIONS")
                && error.contains("GATEWAY_MAX_CONCURRENT_REQUESTS")
                && error.contains(&format!("({max_connections})"))
                && error.contains(&format!("({concurrency})")),
            "{error}"
        );
    }
}

#[test]
fn the_refusal_states_its_length() {
    let text = std::str::from_utf8(REFUSED).unwrap();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let length: usize = head
        .lines()
        .find_map(|l| l.strip_prefix("content-length: "))
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(length, body.len());
    serde_json::from_str::<serde_json::Value>(body).unwrap();
}

/// A request head that does not arrive in time closes the connection: no
/// byte at all, part of a request line, part of a head.
#[tokio::test]
async fn a_head_is_bounded_from_the_accept() {
    let addr = server(BOUNDS).await;
    for partial in [&b""[..], b"GET /o", b"GET /ok HTTP/1.1\r\nhost: g\r\n"] {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(partial).await.unwrap();
        let waited = closed_after(&mut stream).await;
        assert!(
            around(waited, BOUNDS.header_read),
            "{partial:?}: {waited:?}"
        );
    }
}

/// Between requests the idle bound applies, not the shorter head bound; a
/// later request's head is bounded from its first byte.
#[tokio::test]
async fn idle_is_bounded_between_requests_and_a_later_head_from_its_first_byte() {
    let addr = server(BOUNDS).await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    assert!(get_on(&mut stream, "/ok").await.starts_with("http/1.1 200"));
    // Idle longer than the head bound, but within the idle bound: served.
    tokio::time::sleep(BOUNDS.header_read + Duration::from_millis(200)).await;
    assert!(get_on(&mut stream, "/ok").await.starts_with("http/1.1 200"));
    // Then idle: closed at the idle bound.
    let waited = closed_after(&mut stream).await;
    assert!(around(waited, BOUNDS.idle), "{waited:?}");
    // A later request that starts and stalls: closed at the head bound from
    // its first byte.
    let mut stream = TcpStream::connect(addr).await.unwrap();
    assert!(get_on(&mut stream, "/ok").await.starts_with("http/1.1 200"));
    tokio::time::sleep(Duration::from_millis(200)).await;
    stream.write_all(b"GET /o").await.unwrap();
    let waited = closed_after(&mut stream).await;
    assert!(around(waited, BOUNDS.header_read), "{waited:?}");
}

/// Past the cap a connection is answered 503 and closed; the open ones are
/// still served, and once one closes a new one is served again.
#[tokio::test]
async fn past_the_cap_a_connection_is_refused_and_counted() {
    let addr = server(BOUNDS).await;
    let before = crate::metrics::METRICS.connection_refused_count("main");
    let mut held = Vec::new();
    for _ in 0..BOUNDS.max_connections {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        assert!(get_on(&mut stream, "/ok").await.starts_with("http/1.1 200"));
        held.push(stream);
    }
    let mut over = TcpStream::connect(addr).await.unwrap();
    over.write_all(b"GET /ok HTTP/1.1\r\nhost: g\r\n\r\n")
        .await
        .unwrap();
    let mut refused = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), over.read_to_end(&mut refused)).await;
    let refused = String::from_utf8_lossy(&refused).to_ascii_lowercase();
    assert!(refused.starts_with("http/1.1 503"), "{refused}");
    assert!(refused.contains("retry-after: 1"), "{refused}");
    assert!(refused.contains("too_many_connections"), "{refused}");
    assert!(crate::metrics::METRICS.connection_refused_count("main") > before);
    for stream in &mut held {
        assert!(get_on(stream, "/ok").await.starts_with("http/1.1 200"));
    }
    drop(held.pop());
    let served = async {
        loop {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            if get_on(&mut stream, "/ok").await.starts_with("http/1.1 200") {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), served)
        .await
        .expect("a new connection is served once a slot frees");
}

/// What runs longer than every bound is not cut: a stream, a slow upload,
/// and a WebSocket after its upgrade, idle past the idle bound. The peer
/// address reaches handlers as before.
#[tokio::test]
async fn long_requests_and_upgrades_are_not_cut() {
    // Room for the three connections this test keeps open.
    let addr = server(Bounds {
        max_connections: 8,
        ..BOUNDS
    })
    .await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let text = get_on(&mut stream, "/peer").await;
    assert!(
        text.ends_with(&stream.local_addr().unwrap().to_string()),
        "{text}"
    );

    let started = std::time::Instant::now();
    let text = get_on(&mut stream, "/stream").await;
    assert!(text.starts_with("http/1.1 200"), "{text}");
    assert!(started.elapsed() >= LONG - Duration::from_millis(400));
    assert!(text.matches("data: x").count() >= 6, "{text}");

    // An upload whose body arrives over `LONG`, in pauses longer than the
    // head bound.
    let mut upload = TcpStream::connect(addr).await.unwrap();
    upload
        .write_all(b"POST /upload HTTP/1.1\r\nhost: g\r\ncontent-length: 4\r\n\r\n")
        .await
        .unwrap();
    for byte in b"abcd" {
        tokio::time::sleep(LONG / 4).await;
        upload.write_all(&[*byte]).await.unwrap();
    }
    let text = response(&mut upload).await;
    assert!(
        text.starts_with("http/1.1 200") && text.ends_with("\r\n\r\n4"),
        "{text}"
    );

    // A WebSocket, idle past the idle bound, then used.
    let socket = TcpStream::connect(addr).await.unwrap();
    let (mut ws, _) = tokio_tungstenite::client_async(format!("ws://{addr}/ws"), socket)
        .await
        .unwrap();
    tokio::time::sleep(BOUNDS.idle + Duration::from_millis(500)).await;
    ws.send(tokio_tungstenite::tungstenite::Message::text("still here"))
        .await
        .unwrap();
    let echoed = tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .expect("an echo")
        .unwrap()
        .unwrap();
    assert_eq!(echoed.into_text().unwrap().as_str(), "still here");
}

/// A peer that reads nothing loses its connection at the write stall bound,
/// and its slot under the cap with it.
#[tokio::test]
async fn a_peer_that_reads_nothing_is_closed_at_the_write_stall() {
    let addr = server(Bounds {
        max_connections: 1,
        ..BOUNDS
    })
    .await;
    let mut silent = TcpStream::connect(addr).await.unwrap();
    silent
        .write_all(b"GET /large HTTP/1.1\r\nhost: g\r\n\r\n")
        .await
        .unwrap();
    // While it holds the only slot, another connection is refused.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut other = TcpStream::connect(addr).await.unwrap();
    assert!(get_on(&mut other, "/ok").await.starts_with("http/1.1 503"));
    // Past the stall bound the slot is free again.
    tokio::time::sleep(BOUNDS.write_stall + SLACK).await;
    let mut fresh = TcpStream::connect(addr).await.unwrap();
    assert!(get_on(&mut fresh, "/ok").await.starts_with("http/1.1 200"));
    drop(silent);
}

/// HTTP/1 only: a connection that opens with the HTTP/2 preface is closed
/// before any HTTP/2 frame is sent.
#[tokio::test]
async fn an_http2_connection_is_closed() {
    let addr = server(BOUNDS).await;
    let mut stream = TcpStream::connect(addr).await.unwrap();
    // The preface, then an empty SETTINGS frame.
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00")
        .await
        .unwrap();
    let mut answer = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut answer))
        .await
        .expect("closed at once");
    assert!(read.is_ok() || answer.is_empty(), "{read:?}");
    assert!(answer.is_empty(), "an HTTP/2 answer: {answer:?}");
}

/// A partial second request head that arrived in the same TCP read as the
/// first request (after a bodyless request, a fixed-length body, or a
/// chunked body) is bounded by `header_read`, not the much longer `idle`
/// timeout.
#[tokio::test]
async fn prebuffered_partial_next_head_uses_header_read_not_idle() {
    let bounds = Bounds {
        header_read: Duration::from_millis(400),
        idle: Duration::from_millis(2500),
        ..BOUNDS
    };
    let addr = server(bounds).await;
    for (label, wire) in [
        (
            "bodyless",
            &b"GET /ok HTTP/1.1\r\nhost: g\r\n\r\nGET /o"[..],
        ),
        (
            "content-length",
            b"POST /upload HTTP/1.1\r\nhost: g\r\ncontent-length: 4\r\n\r\nabcdGET /o",
        ),
        (
            "chunked",
            b"POST /upload HTTP/1.1\r\nhost: g\r\ntransfer-encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\n\r\nGET /o",
        ),
    ] {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(wire).await.unwrap();
        let text = response(&mut stream).await;
        assert!(text.starts_with("http/1.1 200"), "{label}: {text}");
        let waited = closed_after(&mut stream).await;
        assert!(
            around(waited, bounds.header_read) && waited < bounds.idle - Duration::from_millis(500),
            "{label}: closed after {waited:?} (expected ~{:?}, not idle {:?})",
            bounds.header_read,
            bounds.idle
        );
    }

    // Two complete pipelined requests followed by a partial third head:
    // both complete requests are served, then the partial third head closes
    // at `header_read`.
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"GET /ok HTTP/1.1\r\nhost: g\r\n\r\nGET /ok HTTP/1.1\r\nhost: g\r\n\r\nGET /o")
        .await
        .unwrap();
    let mut both = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), async {
        while String::from_utf8_lossy(&both)
            .to_ascii_lowercase()
            .matches("http/1.1 200")
            .count()
            < 2
            || !both.ends_with(b"ok")
        {
            let mut chunk = [0; 4096];
            let n = stream.read(&mut chunk).await.expect("no reset");
            assert!(n > 0, "closed before both responses: {both:?}");
            both.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .expect("both pipelined responses");
    let waited = closed_after(&mut stream).await;
    assert!(
        around(waited, bounds.header_read) && waited < bounds.idle - Duration::from_millis(500),
        "pipelined third head: closed after {waited:?}"
    );

    // A normal keep-alive connection after a POST body with no trailing
    // bytes still gets the full `idle` bound, not `header_read`.
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"POST /upload HTTP/1.1\r\nhost: g\r\ncontent-length: 4\r\n\r\nabcd")
        .await
        .unwrap();
    assert!(response(&mut stream).await.starts_with("http/1.1 200"));
    tokio::time::sleep(bounds.header_read + Duration::from_millis(300)).await;
    assert!(get_on(&mut stream, "/ok").await.starts_with("http/1.1 200"));

    // Bare-LF request head, comma-separated identical Content-Length, and
    // OWS/zero-padded Content-Length (>128 bytes) followed by a partial
    // pipelined Request 2 head must all close at `header_read`, never `idle`.
    let long_padded_cl = format!(
        "GET /ok HTTP/1.1\r\nhost: g\r\ncontent-length: {pad}0\r\n\r\nGET /o",
        pad = " ".repeat(140)
    );
    let long_zero_cl = format!(
        "GET /ok HTTP/1.1\r\nhost: g\r\ncontent-length: {zeros}0\r\n\r\nGET /o",
        zeros = "0".repeat(140)
    );
    for (label, wire) in [
        ("bare-LF", b"GET /ok HTTP/1.1\nhost: g\n\nGET /o".as_slice()),
        (
            "duplicate identical CL",
            b"GET /ok HTTP/1.1\r\nhost: g\r\ncontent-length: 0\r\ncontent-length: 0\r\n\r\nGET /o"
                .as_slice(),
        ),
        ("OWS-padded CL", long_padded_cl.as_bytes()),
        ("zero-padded CL", long_zero_cl.as_bytes()),
    ] {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(wire).await.unwrap();
        assert!(
            response(&mut stream).await.starts_with("http/1.1 200"),
            "{label}: first request succeeds"
        );
        let waited = closed_after(&mut stream).await;
        assert!(
            around(waited, bounds.header_read) && waited < bounds.idle - Duration::from_millis(500),
            "{label}: closed after {waited:?}"
        );
    }
}
