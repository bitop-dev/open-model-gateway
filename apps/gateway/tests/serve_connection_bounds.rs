//! The bounds a real `serve` process puts on its connections (#947): a
//! connection that has not delivered a complete request head within
//! `GATEWAY_HEADER_READ_TIMEOUT_SECONDS` is closed, one idle between
//! requests for `GATEWAY_IDLE_TIMEOUT_SECONDS` is closed, and past
//! `GATEWAY_MAX_CONNECTIONS` open connections a new one is answered `503`
//! and closed, while the ones already open keep being served.
#![cfg(all(feature = "integration-tests", unix))]
#![allow(clippy::disallowed_methods)]
use sqlx::{ConnectOptions, PgPool};
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    process::Child,
    sync::mpsc,
};

/// The bounds the tests configure.
const HEADER: Duration = Duration::from_secs(2);
const IDLE: Duration = Duration::from_secs(4);
const CAP: usize = 3;
/// Slack for a timer that fires on time, on a loaded machine.
const SLACK: Duration = Duration::from_millis(1500);

/// A loopback address with a port free at the time of asking.
fn free_port() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

struct Serve {
    _child: Child,
    lines: mpsc::UnboundedReceiver<String>,
    address: String,
    metrics: String,
}

impl Serve {
    async fn start(pool: &PgPool) -> Self {
        let database = pool.connect_options().to_url_lossy().to_string();
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_open-model-gateway"))
            .arg("serve")
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("DATABASE_URL", database)
            .env("GATEWAY_ENV_FILE", "/dev/null")
            .env("GATEWAY_ENV", "development")
            .env("GATEWAY_LISTEN", "127.0.0.1:0")
            .env("HTTP_PROXY", "http://127.0.0.1:9")
            .env("HTTPS_PROXY", "http://127.0.0.1:9")
            .env("ALL_PROXY", "http://127.0.0.1:9")
            .env(
                "GATEWAY_HEADER_READ_TIMEOUT_SECONDS",
                HEADER.as_secs().to_string(),
            )
            .env("GATEWAY_IDLE_TIMEOUT_SECONDS", IDLE.as_secs().to_string())
            .env("GATEWAY_MAX_CONNECTIONS", CAP.to_string())
            // The cap must stay above the concurrency limit.
            .env("GATEWAY_MAX_CONCURRENT_REQUESTS", (CAP - 1).to_string())
            // A port of its own: `serve` refuses the same port as
            // GATEWAY_LISTEN, which `0` would be.
            .env("GATEWAY_METRICS_ADDR", free_port())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (sender, lines) = mpsc::unbounded_channel();
        let mut stderr = BufReader::new(child.stderr.take().unwrap()).lines();
        tokio::spawn(async move {
            while let Ok(Some(line)) = stderr.next_line().await {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let mut serve = Self {
            _child: child,
            lines,
            address: String::new(),
            metrics: String::new(),
        };
        let address = |line: &str| {
            line.split('"')
                .skip_while(|word| *word != "address")
                .nth(2)
                .unwrap_or_else(|| panic!("no address in {line}"))
                .to_owned()
        };
        serve.address = address(&serve.line("gateway listening").await);
        serve.metrics = address(&serve.line("metrics listening").await);
        serve
    }

    async fn line(&mut self, needle: &str) -> String {
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                match self.lines.recv().await {
                    Some(line) if line.contains(needle) => return line,
                    Some(_) => {}
                    None => panic!("serve exited before logging {needle:?}"),
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("serve did not log {needle:?}"))
    }

    async fn connect(&self) -> TcpStream {
        TcpStream::connect(&self.address).await.unwrap()
    }
}

/// One `GET /health/live`: its status line.
async fn live(stream: &mut TcpStream) -> String {
    stream
        .write_all(b"GET /health/live HTTP/1.1\r\nHost: gateway\r\n\r\n")
        .await
        .unwrap();
    response(stream).await
}

/// One whole response's status line (head and `content-length` body read).
async fn response(stream: &mut TcpStream) -> String {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut buffer = Vec::new();
        loop {
            if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&buffer[..end]).to_ascii_lowercase();
                let length: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .map_or(0, |n| n.trim().parse().unwrap());
                if buffer.len() >= end + 4 + length {
                    return head.lines().next().unwrap().to_owned();
                }
            }
            let mut chunk = [0; 4096];
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(n > 0, "closed mid-response: {buffer:?}");
            buffer.extend_from_slice(&chunk[..n]);
        }
    })
    .await
    .expect("an answer")
}

/// How long until the server closes `stream` (end of file or a reset), as
/// long as it sends nothing first.
async fn closed_after(stream: &mut TcpStream) -> Duration {
    let started = tokio::time::Instant::now();
    let mut byte = [0; 1];
    let read = tokio::time::timeout(Duration::from_secs(30), stream.read(&mut byte))
        .await
        .expect("the connection closes");
    assert!(matches!(read, Ok(0) | Err(_)), "data instead of a close");
    started.elapsed()
}

#[sqlx::test(migrations = "./enterprise_migrations")]
async fn a_request_head_that_does_not_arrive_in_time_is_closed(pool: PgPool) {
    let serve = Serve::start(&pool).await;
    // Nothing at all, then part of a request line, then part of a head.
    for partial in [
        &b""[..],
        b"GET /health/li",
        b"GET /health/live HTTP/1.1\r\nHost: g\r\n",
    ] {
        let mut stream = serve.connect().await;
        stream.write_all(partial).await.unwrap();
        let waited = closed_after(&mut stream).await;
        assert!(
            waited >= HEADER - Duration::from_millis(200) && waited < HEADER + SLACK,
            "{partial:?}: closed after {waited:?}"
        );
    }
}

#[sqlx::test(migrations = "./enterprise_migrations")]
async fn an_idle_keep_alive_connection_is_closed_after_the_idle_timeout(pool: PgPool) {
    let serve = Serve::start(&pool).await;
    let mut stream = serve.connect().await;
    assert_eq!(live(&mut stream).await, "http/1.1 200 ok");
    // Idle between requests is bounded by the idle timeout, not the
    // (shorter) header timeout: it is still served after the latter.
    tokio::time::sleep(HEADER + Duration::from_millis(500)).await;
    assert_eq!(live(&mut stream).await, "http/1.1 200 ok");
    let waited = closed_after(&mut stream).await;
    assert!(
        waited >= IDLE - Duration::from_millis(200) && waited < IDLE + SLACK,
        "closed after {waited:?}"
    );
}

#[sqlx::test(migrations = "./enterprise_migrations")]
async fn past_the_cap_a_connection_is_refused_and_the_others_are_served(pool: PgPool) {
    let serve = Serve::start(&pool).await;
    let mut held = Vec::new();
    for _ in 0..CAP {
        let mut stream = serve.connect().await;
        assert_eq!(live(&mut stream).await, "http/1.1 200 ok");
        held.push(stream);
    }
    // One more: answered at once, 503, and closed.
    let mut over = serve.connect().await;
    over.write_all(b"GET /health/live HTTP/1.1\r\nHost: gateway\r\n\r\n")
        .await
        .unwrap();
    let mut refused = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), over.read_to_end(&mut refused))
        .await
        .expect("an answer")
        .ok();
    let refused = String::from_utf8_lossy(&refused).to_ascii_lowercase();
    assert!(refused.starts_with("http/1.1 503"), "{refused}");
    assert!(refused.contains("retry-after: 1"), "{refused}");
    // The connections already open are still served.
    for stream in &mut held {
        assert_eq!(live(stream).await, "http/1.1 200 ok");
    }
    // Once one closes, a new connection is served.
    drop(held.pop());
    let mut fresh = None;
    for _ in 0..50 {
        let mut stream = serve.connect().await;
        stream
            .write_all(b"GET /health/live HTTP/1.1\r\nHost: gateway\r\n\r\n")
            .await
            .unwrap();
        let status = response(&mut stream).await;
        if status == "http/1.1 200 ok" {
            fresh = Some(status);
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(fresh.as_deref(), Some("http/1.1 200 ok"));
}

/// At the public listener's cap, liveness is still answered on the metrics
/// listener (where the chart asks it), while the public listener answers
/// `503`: a full pod leaves rotation by readiness and is not restarted.
#[sqlx::test(migrations = "./enterprise_migrations")]
async fn at_the_cap_liveness_is_still_answered_on_the_metrics_listener(pool: PgPool) {
    let serve = Serve::start(&pool).await;
    let mut held = Vec::new();
    for _ in 0..CAP {
        let mut stream = serve.connect().await;
        assert_eq!(live(&mut stream).await, "http/1.1 200 ok");
        held.push(stream);
    }
    let mut public = serve.connect().await;
    assert_eq!(live(&mut public).await, "http/1.1 503 service unavailable");
    let mut operations = TcpStream::connect(&serve.metrics).await.unwrap();
    assert_eq!(live(&mut operations).await, "http/1.1 200 ok");
}

/// A partial second request head pipelined in the same TCP write as the
/// first request is bounded by `HEADER`, not `IDLE`.
#[sqlx::test(migrations = "./enterprise_migrations")]
async fn pipelined_partial_second_head_closes_at_header_timeout(pool: PgPool) {
    let serve = Serve::start(&pool).await;
    let mut stream = serve.connect().await;
    stream
        .write_all(b"GET /health/live HTTP/1.1\r\nHost: gateway\r\n\r\nGET /health/li")
        .await
        .unwrap();
    assert_eq!(response(&mut stream).await, "http/1.1 200 ok");
    let waited = closed_after(&mut stream).await;
    assert!(
        waited >= HEADER - Duration::from_millis(200) && waited < IDLE - Duration::from_millis(400),
        "closed after {waited:?} (expected ~{HEADER:?}, below idle {IDLE:?})"
    );
}

/// Authenticated slow-body requests (text inference and multipart file
/// uploads) cannot pin the listener's connection slots forever: each times
/// out with `408` and closes so readiness recovers.
#[sqlx::test(migrations = "./enterprise_migrations")]
async fn stalled_authenticated_bodies_time_out_and_free_connection_slots(pool: PgPool) {
    let store = open_model_gateway::store::Store::new(pool.clone());
    let keys = open_model_gateway::bootstrap::seed(
        &store,
        open_model_gateway::config::Environment::Development,
    )
    .await
    .unwrap()
    .unwrap();
    let token = keys.personal_key.token;
    let serve = Serve::start(&pool).await;
    let mut held = Vec::new();
    for i in 0..CAP {
        let mut stream = serve.connect().await;
        let wire = if i == 0 {
            format!(
                "POST /v1/files HTTP/1.1\r\n\
                 Host: gateway\r\n\
                 Authorization: Bearer {token}\r\n\
                 Content-Type: multipart/form-data; boundary=b\r\n\
                 Content-Length: 100\r\n\r\n\
                 --b\r\n"
            )
        } else {
            format!(
                "POST /v1/chat/completions HTTP/1.1\r\n\
                 Host: gateway\r\n\
                 Authorization: Bearer {token}\r\n\
                 Content-Type: application/json\r\n\
                 Content-Length: 10\r\n\r\n"
            )
        };
        stream.write_all(wire.as_bytes()).await.unwrap();
        held.push(stream);
    }
    // Wait briefly so all CAP slots are occupied, then confirm /health/ready
    // is refused 503 at the connection cap.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let mut probe = serve.connect().await;
    probe
        .write_all(b"GET /health/ready HTTP/1.1\r\nHost: gateway\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(
        response(&mut probe).await,
        "http/1.1 503 service unavailable"
    );
    // Every stalled body must receive 408 Request Timeout and close cleanly.
    for (i, mut stream) in held.into_iter().enumerate() {
        let status = response(&mut stream).await;
        assert_eq!(status, "http/1.1 408 request timeout", "slot {i}");
        let mut rest = Vec::new();
        let closed = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut rest))
            .await
            .expect("connection closes after 408");
        assert!(closed.is_ok() || rest.is_empty(), "slot {i}: {closed:?}");
    }
    // All slots are free: /health/ready returns 200 OK again.
    let mut ready = serve.connect().await;
    ready
        .write_all(b"GET /health/ready HTTP/1.1\r\nHost: gateway\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(response(&mut ready).await, "http/1.1 200 ok");
}
