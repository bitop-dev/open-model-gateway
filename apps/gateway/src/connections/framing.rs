//! Allocation-free HTTP/1.1 wire-framing scanner used by [`super::Conn`] to
//! distinguish clean keep-alive boundaries (`Phase::Idle`) from pre-buffered
//! pipelined request bytes (`Phase::Head`).

/// HTTP/1.1 wire-framing tracker for one connection, so bytes of a next
/// request already buffered in hyper before the current response finishes
/// start the next request in [`super::Phase::Head`] instead of
/// [`super::Phase::Idle`].
#[derive(Debug)]
pub(super) struct Wire {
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
struct ClParse {
    first: Option<u64>,
    current: u64,
    has_digits: bool,
    after_digits: bool,
    invalid: bool,
}

impl ClParse {
    fn new() -> Self {
        Self {
            first: None,
            current: 0,
            has_digits: false,
            after_digits: false,
            invalid: false,
        }
    }

    fn push(&mut self, byte: u8) {
        if self.invalid {
            return;
        }
        match byte {
            b' ' | b'\t' => {
                if self.has_digits {
                    self.after_digits = true;
                }
            }
            b'0'..=b'9' => {
                if self.after_digits {
                    self.invalid = true;
                    return;
                }
                match self
                    .current
                    .checked_mul(10)
                    .and_then(|n| n.checked_add(u64::from(byte - b'0')))
                {
                    Some(next) => {
                        self.current = next;
                        self.has_digits = true;
                    }
                    None => self.invalid = true,
                }
            }
            b',' => {
                if !self.has_digits || self.first.is_some_and(|prev| prev != self.current) {
                    self.invalid = true;
                    return;
                }
                self.first = Some(self.current);
                self.current = 0;
                self.has_digits = false;
                self.after_digits = false;
            }
            _ => self.invalid = true,
        }
    }

    fn finish(self) -> Option<u64> {
        if self.invalid || !self.has_digits {
            return None;
        }
        if self.first.is_some_and(|prev| prev != self.current) {
            return None;
        }
        Some(self.current)
    }
}

#[derive(Debug)]
enum LineMode {
    Prefix { buf: [u8; 18], len: usize },
    ContentLength(ClParse),
    TransferEncoding,
    Ignore,
}

impl LineMode {
    fn new() -> Self {
        Self::Prefix {
            buf: [0; 18],
            len: 0,
        }
    }
}

#[derive(Debug)]
struct HeadScan {
    mode: LineMode,
    line_has_bytes: bool,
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
            mode: LineMode::new(),
            line_has_bytes: false,
            cr: false,
            seen_request_line: false,
            content_length: None,
            chunked: false,
            has_bytes: false,
        }
    }

    fn push_byte(&mut self, byte: u8) {
        self.line_has_bytes = true;
        if !self.seen_request_line {
            return;
        }
        match &mut self.mode {
            LineMode::Prefix { buf, len } => {
                buf[*len] = byte;
                *len += 1;
                if *len == 15 && buf[..15].eq_ignore_ascii_case(b"content-length:") {
                    self.mode = LineMode::ContentLength(ClParse::new());
                } else if *len == 18 && buf[..18].eq_ignore_ascii_case(b"transfer-encoding:") {
                    self.mode = LineMode::TransferEncoding;
                } else if *len == 18 {
                    self.mode = LineMode::Ignore;
                }
            }
            LineMode::ContentLength(cl) => cl.push(byte),
            LineMode::TransferEncoding | LineMode::Ignore => {}
        }
    }

    fn finish_line(&mut self) -> LineOutcome {
        let mode = std::mem::replace(&mut self.mode, LineMode::new());
        let line_has_bytes = std::mem::replace(&mut self.line_has_bytes, false);
        self.cr = false;
        if !self.seen_request_line {
            if line_has_bytes {
                self.seen_request_line = true;
            }
            return LineOutcome::Continue;
        }
        if !line_has_bytes {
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
        match mode {
            LineMode::TransferEncoding => {
                self.chunked = true;
            }
            LineMode::ContentLength(cl) => {
                let Some(n) = cl.finish() else {
                    return LineOutcome::Desync;
                };
                if self.content_length.is_some_and(|prev| prev != n) {
                    return LineOutcome::Desync;
                }
                self.content_length = Some(n);
            }
            LineMode::Prefix { .. } | LineMode::Ignore => {}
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
    pub(super) fn new() -> Self {
        Self {
            state: WireState::Head(HeadScan::new()),
            received: 0,
        }
    }

    pub(super) fn received(&self) -> u64 {
        self.received
    }

    pub(super) fn at_boundary(&self) -> bool {
        matches!(self.state, WireState::Head(ref head) if !head.has_bytes)
    }

    pub(super) fn advance(&mut self, mut bytes: &[u8]) {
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
        // httparse accepts both CRLF and bare LF in request heads; a bare CR
        // not followed by LF is invalid framing and fails closed to Desync.
        if byte == b'\n' {
            match head.finish_line() {
                LineOutcome::Continue => {}
                LineOutcome::Body(next) => self.state = next,
                LineOutcome::Complete => {
                    self.received = self.received.saturating_add(1);
                    self.state = WireState::Head(HeadScan::new());
                }
                LineOutcome::Desync => self.state = WireState::Desync,
            }
        } else if head.cr {
            self.state = WireState::Desync;
        } else if byte == b'\r' {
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
            self.state = WireState::Desync;
        } else if byte == b'\r' {
            *cr = true;
        } else {
            *line_empty = false;
        }
    }
}
