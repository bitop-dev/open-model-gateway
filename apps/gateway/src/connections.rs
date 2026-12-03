//! Bounds on the server's own connections (#947). Without them a peer could
//! hold a connection forever by trickling a request head, staying idle
//! between requests, or not reading its response, and enough such
//! connections would spend the process's file descriptors, after which it
//! accepts nothing, health checks included.
//!
//! - **Request head** ([`Bounds::header_read`]): a connection must deliver a
//!   complete request head within this time, counted from its accept, and
//!   for each later request from that request's first byte. Otherwise it is
//!   closed.
//! - **Idle** ([`Bounds::idle`]): a connection with no request in flight is
//!   closed after this time without a byte. It runs only between requests:
//!   from the end of a response's body until the next request's first byte.
//! - **Write stall** ([`Bounds::write_stall`]): a connection whose writes
//!   make no progress for this long (its peer reads nothing) is closed. A
//!   stream that sends a comment every 15 s never stalls this long.
//! - **Open connections** ([`Bounds::max_connections`]): past the cap a new
//!   connection is answered `503` (`Retry-After: 1`, `Connection: close`) and
//!   closed, its request read and dropped, never served. The connections
//!   already open keep being served. A health check over the cap gets that
//!   `503` too.
//! - **HTTP/1 only:** a connection that opens with the HTTP/2 preface is
//!   closed (no HTTP/1 request starts with it).
//!
//! Neither the head nor the idle timer runs while a request is in flight
//! (from its complete head until its response body ends: a stream or a slow
//! upload stays open as long as it makes progress), nor after a protocol
//! switch (a WebSocket). A read timer that fires ends the connection as if
//! its peer had closed it; a write stall fails the write.
//!
//! [`BoundedListener`] enforces the cap and hands `axum::serve` connections
//! that keep the timers ([`Bounded`]). [`service`] marks requests in flight
//! ([`track`]) and gives handlers the peer address as
//! `ConnectInfo<SocketAddr>`.
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{ConnectInfo, Request, connect_info::Connected},
    http::StatusCode,
    middleware::Next,
    response::Response,
    serve::{IncomingStream, Listener},
};
use http_body::{Frame, SizeHint};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, Sleep},
};

/// The bounds on one listener's connections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    /// `GATEWAY_HEADER_READ_TIMEOUT_SECONDS` (default 30, 1-300).
    pub header_read: Duration,
    /// `GATEWAY_IDLE_TIMEOUT_SECONDS` (default 120, 1-3600). Longer than a
    /// proxy's idle keep-alive (Traefik's backend default is 90 s, nginx's
    /// upstream 60 s), so the proxy, which knows when it will reuse a
    /// connection, closes it first: a server that closes an idle connection
    /// first can meet the proxy's next request on the wire.
    pub idle: Duration,
    /// `GATEWAY_WRITE_STALL_TIMEOUT_SECONDS` (default 60, 1-3600): how long
    /// a write may wait on a peer that reads nothing. Longer than any gap a
    /// live stream leaves (SSE sends a comment every 15 s).
    pub write_stall: Duration,
    /// `GATEWAY_MAX_CONNECTIONS` (default 512, 1-1000000). Well under the
    /// common soft file-descriptor limit (1024), which the process also
    /// spends on the database, providers and files.
    pub max_connections: usize,
}

/// The metrics listener's cap: a scraper or two, never the public traffic.
pub const METRICS_MAX_CONNECTIONS: usize = 32;

impl Bounds {
    pub fn from_env() -> anyhow::Result<Self> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// The bounds from `lookup`; an unparsable or out-of-range value fails.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> anyhow::Result<Self> {
        let number = |name: &str, default: u64, range: std::ops::RangeInclusive<u64>| {
            let value = lookup(name).unwrap_or_else(|| default.to_string());
            value
                .trim()
                .parse::<u64>()
                .ok()
                .filter(|n| range.contains(n))
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "{name} must be an integer from {} to {}",
                        range.start(),
                        range.end()
                    )
                })
        };
        Ok(Self {
            header_read: Duration::from_secs(number(
                "GATEWAY_HEADER_READ_TIMEOUT_SECONDS",
                30,
                1..=300,
            )?),
            idle: Duration::from_secs(number("GATEWAY_IDLE_TIMEOUT_SECONDS", 120, 1..=3600)?),
            write_stall: Duration::from_secs(number(
                "GATEWAY_WRITE_STALL_TIMEOUT_SECONDS",
                60,
                1..=3600,
            )?),
            max_connections: usize::try_from(number(
                "GATEWAY_MAX_CONNECTIONS",
                512,
                1..=1_000_000,
            )?)?,
        })
    }
}

impl Bounds {
    /// The bounds from the environment, checked against the per-replica
    /// inference concurrency limit ([`Bounds::fits`]).
    pub fn checked(max_concurrent_requests: usize) -> anyhow::Result<Self> {
        let bounds = Self::from_env()?;
        bounds.fits(max_concurrent_requests)?;
        Ok(bounds)
    }

    /// Fails unless the connection cap is above the per-replica inference
    /// concurrency limit: the cap counts idle connections as well as requests
    /// in flight, so at or below that limit new connections would be refused
    /// `503` at the cap before the gateway's own `429` for concurrency.
    pub fn fits(&self, max_concurrent_requests: usize) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.max_connections > max_concurrent_requests,
            "GATEWAY_MAX_CONNECTIONS ({}) must be greater than GATEWAY_MAX_CONCURRENT_REQUESTS ({}): the connection cap counts idle connections and requests in flight, so at or below the concurrency limit new connections are refused 503 at the cap before the gateway's own 429",
            self.max_connections,
            max_concurrent_requests
        );
        Ok(())
    }
}

/// Where a connection is between its requests.
#[derive(Clone, Copy, Debug)]
enum Phase {
    /// Waiting for a request head since this instant: from the accept, or
    /// from a later request's first byte.
    Head(Instant),
    /// No request in flight since this instant.
    Idle(Instant),
    /// This many requests in flight (one on HTTP/1, which serves them in
    /// order).
    Busy(usize),
    /// After a protocol switch: the connection is the upgraded protocol's.
    Upgraded,
}

/// HTTP/1.1 wire-framing tracker for one connection, so bytes of a next
/// request already buffered in hyper before the current response finishes
/// start the next request in [`Phase::Head`] instead of [`Phase::Idle`].
#[derive(Debug)]
struct Wire {
    state: WireState,
    /// Requests whose wire framing (head and body) has arrived in full.
    received: u64,
}

#[derive(Debug)]
enum WireState {
    Head(HeadScan),
    FixedBody(u64),
    ChunkSize {
        size: u64,
        has_digits: bool,
        in_ext: bool,
        cr: bool,
    },
    ChunkData(u64),
    ChunkDataCrlf {
        cr: bool,
    },
    Trailers {
        line_empty: bool,
        cr: bool,
    },
    /// Unrecognised framing; treated conservatively as a partial next head.
    Desync,
}

#[derive(Debug)]
struct HeadScan {
    line: [u8; 128],
    len: usize,
    overflow: bool,
    cr: bool,
    seen_request_line: bool,
    content_length: Option<u64>,
    chunked: bool,
    has_bytes: bool,
}

enum LineOutcome {
    Continue,
    Body(WireState),
    Complete,
    Desync,
}

impl HeadScan {
    fn new() -> Self {
        Self {
            line: [0; 128],
            len: 0,
            overflow: false,
            cr: false,
            seen_request_line: false,
            content_length: None,
            chunked: false,
            has_bytes: false,
        }
    }

    fn push_byte(&mut self, byte: u8) {
        if self.len < self.line.len() {
            self.line[self.len] = byte;
            self.len += 1;
        } else {
            self.overflow = true;
        }
    }

    fn finish_line(&mut self) -> LineOutcome {
        let (len, overflow) = (self.len, self.overflow);
        self.len = 0;
        self.overflow = false;
        self.cr = false;
        if !self.seen_request_line {
            if len > 0 || overflow {
                self.seen_request_line = true;
            }
            return LineOutcome::Continue;
        }
        if len == 0 && !overflow {
            if self.chunked {
                return LineOutcome::Body(WireState::ChunkSize {
                    size: 0,
                    has_digits: false,
                    in_ext: false,
                    cr: false,
                });
            }
            return match self.content_length {
                Some(n) if n > 0 => LineOutcome::Body(WireState::FixedBody(n)),
                _ => LineOutcome::Complete,
            };
        }
        let line = &self.line[..len];
        if line
            .get(..18)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"transfer-encoding:"))
        {
            self.chunked = true;
        } else if line
            .get(..15)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"content-length:"))
        {
            if overflow {
                return LineOutcome::Desync;
            }
            let Ok(value) = std::str::from_utf8(&line[15..]) else {
                return LineOutcome::Desync;
            };
            let Ok(n) = value.trim().parse::<u64>() else {
                return LineOutcome::Desync;
            };
            if self.content_length.is_some_and(|prev| prev != n) {
                return LineOutcome::Desync;
            }
            self.content_length = Some(n);
        }
        LineOutcome::Continue
    }
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

impl Wire {
    fn new() -> Self {
        Self {
            state: WireState::Head(HeadScan::new()),
            received: 0,
        }
    }

    fn at_boundary(&self) -> bool {
        matches!(self.state, WireState::Head(ref head) if !head.has_bytes)
    }

    fn advance(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            match &mut self.state {
                WireState::Desync => return,
                WireState::FixedBody(remaining) => {
                    let take = (*remaining).min(bytes.len() as u64) as usize;
                    *remaining -= take as u64;
                    bytes = &bytes[take..];
                    if *remaining == 0 {
                        self.received = self.received.saturating_add(1);
                        self.state = WireState::Head(HeadScan::new());
                    }
                }
                WireState::ChunkData(remaining) => {
                    let take = (*remaining).min(bytes.len() as u64) as usize;
                    *remaining -= take as u64;
                    bytes = &bytes[take..];
                    if *remaining == 0 {
                        self.state = WireState::ChunkDataCrlf { cr: false };
                    }
                }
                _ => {
                    let byte = bytes[0];
                    bytes = &bytes[1..];
                    self.step_byte(byte);
                }
            }
        }
    }

    fn step_byte(&mut self, byte: u8) {
        match &mut self.state {
            WireState::Head(_) => self.step_head(byte),
            WireState::ChunkSize { .. } => self.step_chunk_size(byte),
            WireState::ChunkDataCrlf { cr } => {
                if byte == b'\n' && *cr {
                    self.state = WireState::ChunkSize {
                        size: 0,
                        has_digits: false,
                        in_ext: false,
                        cr: false,
                    };
                } else if !*cr && byte == b'\r' {
                    *cr = true;
                } else {
                    self.state = WireState::Desync;
                }
            }
            WireState::Trailers { .. } => self.step_trailers(byte),
            WireState::FixedBody(_) | WireState::ChunkData(_) | WireState::Desync => {}
        }
    }

    fn step_head(&mut self, byte: u8) {
        let WireState::Head(head) = &mut self.state else {
            return;
        };
        head.has_bytes = true;
        if byte == b'\n' && head.cr {
            match head.finish_line() {
                LineOutcome::Continue => {}
                LineOutcome::Body(next) => self.state = next,
                LineOutcome::Complete => {
                    self.received = self.received.saturating_add(1);
                    self.state = WireState::Head(HeadScan::new());
                }
                LineOutcome::Desync => self.state = WireState::Desync,
            }
            return;
        }
        if head.cr {
            head.push_byte(b'\r');
            head.cr = false;
        }
        if byte == b'\r' {
            head.cr = true;
        } else {
            head.push_byte(byte);
        }
    }

    fn step_chunk_size(&mut self, byte: u8) {
        let WireState::ChunkSize {
            size,
            has_digits,
            in_ext,
            cr,
        } = &mut self.state
        else {
            return;
        };
        if byte == b'\n' && *cr {
            self.state = if !*has_digits {
                WireState::Desync
            } else if *size == 0 {
                WireState::Trailers {
                    line_empty: true,
                    cr: false,
                }
            } else {
                WireState::ChunkData(*size)
            };
        } else if *cr {
            self.state = WireState::Desync;
        } else if byte == b'\r' {
            *cr = true;
        } else if *in_ext {
        } else if matches!(byte, b';' | b' ' | b'\t') {
            *in_ext = true;
        } else if let Some(digit) = hex_digit(byte) {
            match size
                .checked_mul(16)
                .and_then(|n| n.checked_add(u64::from(digit)))
            {
                Some(next) => {
                    *size = next;
                    *has_digits = true;
                }
                None => self.state = WireState::Desync,
            }
        } else {
            self.state = WireState::Desync;
        }
    }

    fn step_trailers(&mut self, byte: u8) {
        let WireState::Trailers { line_empty, cr } = &mut self.state else {
            return;
        };
        if byte == b'\n' && *cr {
            if *line_empty {
                self.received = self.received.saturating_add(1);
                self.state = WireState::Head(HeadScan::new());
            } else {
                *line_empty = true;
                *cr = false;
            }
        } else if *cr {
            *cr = false;
            *line_empty = false;
        } else if byte == b'\r' {
            *cr = true;
        } else {
            *line_empty = false;
        }
    }
}

#[derive(Debug)]
struct ConnState {
    phase: Phase,
    wire: Wire,
    ended: u64,
}

/// One connection's phase, shared by its I/O ([`Bounded`]) and the requests
/// on it ([`track`]).
#[derive(Debug)]
pub struct Conn {
    state: Mutex<ConnState>,
    bounds: Bounds,
}

impl Conn {
    fn new(bounds: Bounds) -> Self {
        Self {
            state: Mutex::new(ConnState {
                phase: Phase::Head(Instant::now()),
                wire: Wire::new(),
                ended: 0,
            }),
            bounds,
        }
    }

    fn with<T>(&self, f: impl FnOnce(&mut ConnState) -> T) -> T {
        f(&mut self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    /// A request head is complete: no connection-level head/idle timer runs
    /// while in flight (request bodies are bounded by `http::read_deadline`).
    fn begin(&self) {
        self.with(|state| {
            state.phase = match state.phase {
                Phase::Busy(n) => Phase::Busy(n + 1),
                Phase::Upgraded => Phase::Upgraded,
                Phase::Head(_) | Phase::Idle(_) => Phase::Busy(1),
            };
        });
    }

    /// A response ended (its body done, or the request abandoned).
    fn end(&self) {
        self.with(|state| {
            if let Phase::Busy(n) = state.phase {
                state.ended = state.ended.saturating_add(1);
                if n > 1 {
                    state.phase = Phase::Busy(n - 1);
                    return;
                }
                let now = Instant::now();
                if state.wire.received < state.ended {
                    // The request ended without its declared body arriving on
                    // the wire (early refusal or rejected Expect: 100-continue):
                    // hyper either closes the connection or begins fresh at the
                    // next request boundary.
                    state.wire = Wire::new();
                    state.wire.received = state.ended;
                    state.phase = Phase::Idle(now);
                } else if state.wire.received > state.ended || !state.wire.at_boundary() {
                    // Bytes of a later request were already buffered in hyper
                    // before this response finished; bound that head by
                    // `header_read`, not `idle`.
                    state.phase = Phase::Head(now);
                } else {
                    state.phase = Phase::Idle(now);
                }
            }
        });
    }

    fn upgrade(&self) {
        self.with(|state| state.phase = Phase::Upgraded);
    }

    /// Bytes arrived: an idle connection is now reading a request head, and
    /// the wire-framing tracker advances over the delivered bytes.
    fn read(&self, bytes: &[u8]) {
        self.with(|state| {
            if matches!(state.phase, Phase::Upgraded) {
                return;
            }
            if let Phase::Idle(_) = state.phase {
                state.phase = Phase::Head(Instant::now());
            }
            state.wire.advance(bytes);
        });
    }

    /// When the connection is closed unless something happens first.
    fn deadline(&self) -> Option<Instant> {
        self.with(|state| match state.phase {
            Phase::Head(since) => Some(since + self.bounds.header_read),
            Phase::Idle(since) => Some(since + self.bounds.idle),
            Phase::Busy(_) | Phase::Upgraded => None,
        })
    }
}

/// The HTTP/2 client preface, which opens every HTTP/2 connection.
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// A connection under the bounds: its slot under the cap, and the timers.
pub struct Bounded {
    io: TcpStream,
    conn: Arc<Conn>,
    timer: Pin<Box<Sleep>>,
    timer_at: Option<Instant>,
    expired: bool,
    /// The connection's first bytes still match the HTTP/2 preface this far.
    preface: Option<usize>,
    /// Since when a write has waited on the peer, and its timer.
    stalled_since: Option<Instant>,
    write_timer: Pin<Box<Sleep>>,
    _slot: OwnedSemaphorePermit,
}

impl Bounded {
    /// Whether the connection's read deadline has passed; arms the timer
    /// for it otherwise, so the connection is woken then.
    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        if self.expired {
            return true;
        }
        let Some(deadline) = self.conn.deadline() else {
            return false;
        };
        if self.timer_at != Some(deadline) {
            self.timer.as_mut().reset(deadline);
            self.timer_at = Some(deadline);
        }
        self.expired = self.timer.as_mut().poll(cx).is_ready();
        self.expired
    }

    /// Whether `received` completes the HTTP/2 preface at the connection's
    /// start; stops looking at the first byte that differs.
    fn opens_http2(&mut self, received: &[u8]) -> bool {
        let Some(matched) = self.preface else {
            return false;
        };
        let rest = &H2_PREFACE[matched..];
        let n = received.len().min(rest.len());
        if received[..n] != rest[..n] {
            self.preface = None;
            return false;
        }
        self.preface = Some(matched + n);
        matched + n == H2_PREFACE.len()
    }

    /// A write's outcome under the stall bound: progress clears it; waiting
    /// arms it, and waiting past it fails the write.
    fn stall<T>(
        &mut self,
        cx: &mut Context<'_>,
        polled: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if polled.is_ready() {
            self.stalled_since = None;
            return polled;
        }
        if self.stalled_since.is_none() {
            let now = Instant::now();
            self.stalled_since = Some(now);
            self.write_timer
                .as_mut()
                .reset(now + self.conn.bounds.write_stall);
        }
        if self.write_timer.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the peer read nothing within the write stall bound",
            )));
        }
        Poll::Pending
    }
}

impl AsyncRead for Bounded {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.expired {
            // Ended as if the peer had closed it.
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        match Pin::new(&mut this.io).poll_read(cx, buf) {
            Poll::Ready(Ok(())) if buf.filled().len() > before => {
                let received = &buf.filled()[before..];
                if this.opens_http2(received) {
                    // HTTP/1 only: end it before HTTP/2 sees its preface.
                    buf.set_filled(before);
                    this.expired = true;
                    return Poll::Ready(Ok(()));
                }
                this.conn.read(received);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(result) => Poll::Ready(result),
            Poll::Pending if this.expired(cx) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for Bounded {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.io).poll_write(cx, buf);
        self.stall(cx, polled)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let polled = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.stall(cx, polled)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.io).poll_flush(cx);
        self.stall(cx, polled)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let polled = Pin::new(&mut self.io).poll_shutdown(cx);
        self.stall(cx, polled)
    }
}

/// What a connection over the cap is answered, before it is closed.
const REFUSED: &[u8] = b"HTTP/1.1 503 Service Unavailable\r\n\
content-type: application/json\r\n\
retry-after: 1\r\n\
connection: close\r\n\
content-length: 175\r\n\
\r\n\
{\"error\":{\"message\":\"The gateway has as many connections open as it allows; retry after the indicated delay\",\"type\":\"server_error\",\"code\":\"too_many_connections\",\"param\":null}}";

/// A listener that keeps at most [`Bounds::max_connections`] connections
/// open and hands out [`Bounded`] connections.
pub struct BoundedListener {
    inner: TcpListener,
    bounds: Bounds,
    slots: Arc<Semaphore>,
    /// Refused connections still being answered ([`REFUSALS_ANSWERED`]).
    refusals: Arc<Semaphore>,
    /// The listener's name in `gateway_http_connections_refused_total`.
    name: &'static str,
}

impl BoundedListener {
    pub fn new(inner: TcpListener, bounds: Bounds, name: &'static str) -> Self {
        Self {
            inner,
            slots: Arc::new(Semaphore::new(bounds.max_connections)),
            refusals: Arc::new(Semaphore::new(REFUSALS_ANSWERED)),
            bounds,
            name,
        }
    }

    /// Answers a connection over the cap and closes it, without serving
    /// it. Up to [`REFUSALS_ANSWERED`] at once, for at most
    /// [`REFUSAL_TIME`] each, the answer is written, the write side shut,
    /// and what arrives of the request read and dropped until the peer
    /// closes, so the close is not a reset over unread bytes that would
    /// discard the answer. Past that, the answer is written if the socket
    /// takes it now and the connection closed at once.
    fn refuse(&self, stream: TcpStream) {
        crate::metrics::METRICS.connection_refused(self.name);
        match self.refusals.clone().try_acquire_owned() {
            Ok(answering) => {
                tokio::spawn(async move {
                    let _answering = answering;
                    let _ = tokio::time::timeout(REFUSAL_TIME, answer_refused(stream)).await;
                });
            }
            Err(_) => {
                if let Ok(mut stream) = stream.into_std() {
                    let _ = std::io::Write::write(&mut stream, REFUSED);
                }
            }
        }
    }
}

/// Refused connections answered at once, each holding its descriptor for
/// at most [`REFUSAL_TIME`].
const REFUSALS_ANSWERED: usize = 64;
const REFUSAL_TIME: Duration = Duration::from_secs(1);

async fn answer_refused(mut stream: TcpStream) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream.write_all(REFUSED).await?;
    stream.shutdown().await?;
    let (mut scratch, mut left) = ([0u8; 4096], 64 * 1024usize);
    while left > 0 {
        let n = stream.read(&mut scratch).await?;
        if n == 0 {
            break;
        }
        left = left.saturating_sub(n);
    }
    Ok(())
}

impl Listener for BoundedListener {
    type Io = Bounded;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Bounded, SocketAddr) {
        loop {
            let (io, addr) = match self.inner.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    // As `axum::serve`'s own listener: a connection that
                    // failed is skipped; anything else (out of descriptors)
                    // is logged and retried after a second.
                    if !matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionReset
                    ) {
                        tracing::error!(%error, "accept error");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                    continue;
                }
            };
            let Ok(slot) = self.slots.clone().try_acquire_owned() else {
                self.refuse(io);
                continue;
            };
            let conn = Arc::new(Conn::new(self.bounds));
            return (
                Bounded {
                    io,
                    conn,
                    timer: Box::pin(tokio::time::sleep_until(Instant::now())),
                    timer_at: None,
                    expired: false,
                    preface: Some(0),
                    stalled_since: None,
                    write_timer: Box::pin(tokio::time::sleep_until(Instant::now())),
                    _slot: slot,
                },
                addr,
            );
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
}

/// A connection's peer address and phase, for [`track`].
#[derive(Clone, Debug)]
pub struct Peer {
    pub addr: SocketAddr,
    conn: Arc<Conn>,
}

impl Connected<IncomingStream<'_, BoundedListener>> for Peer {
    fn connect_info(stream: IncomingStream<'_, BoundedListener>) -> Self {
        Self {
            addr: *stream.remote_addr(),
            conn: stream.io().conn.clone(),
        }
    }
}

/// `router` as `axum::serve` takes it from a [`BoundedListener`]: requests
/// marked in flight ([`track`]), and handlers given the peer address as
/// `ConnectInfo<SocketAddr>`.
pub fn service(
    router: Router,
) -> axum::extract::connect_info::IntoMakeServiceWithConnectInfo<Router, Peer> {
    router
        .layer(axum::middleware::from_fn(track))
        .into_make_service_with_connect_info::<Peer>()
}

/// Middleware: the request is in flight from here until its response body
/// ends (or the request is abandoned); a protocol switch hands the
/// connection to the new protocol, with no timer.
pub async fn track(mut request: Request, next: Next) -> Response {
    let Some(ConnectInfo(peer)) = request.extensions().get::<ConnectInfo<Peer>>().cloned() else {
        return next.run(request).await;
    };
    request.extensions_mut().insert(ConnectInfo(peer.addr));
    peer.conn.begin();
    let flight = InFlight(Some(peer.conn));
    let response = next.run(request).await;
    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        if let Some(conn) = &flight.0 {
            conn.upgrade();
        }
        return response;
    }
    response.map(|body| Body::new(Ending { body, flight }))
}

/// Ends a request's flight when dropped.
struct InFlight(Option<Arc<Conn>>);

impl Drop for InFlight {
    fn drop(&mut self) {
        if let Some(conn) = self.0.take() {
            conn.end();
        }
    }
}

/// A response body that ends its request's flight when it is done or
/// dropped. Everything else is the inner body's.
struct Ending {
    body: Body,
    flight: InFlight,
}

impl http_body::Body for Ending {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let polled = Pin::new(&mut self.body).poll_frame(cx);
        if matches!(polled, Poll::Ready(None))
            && let Some(conn) = self.flight.0.take()
        {
            conn.end();
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

#[cfg(test)]
mod tests;
