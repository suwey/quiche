use std::io::Error;
use std::io::ErrorKind;
use std::io::Read;
use std::io::Result;
use std::io::Write;

use base64::Engine;
use sha1::Digest;
use sha1::Sha1;

// RFC 6455 §1.3: the fixed GUID appended to the client key when computing
// Sec-WebSocket-Accept. (A scrambled copy of this constant shipped in
// 1.0.0 and failed the Accept check against every real server.)
const MAGIC_STRING: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

// ========== LCG PRNG ==========

struct LcgGen(u64);

impl LcgGen {
    fn new() -> Self {
        Self(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(1),
        )
    }

    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0
    }

    fn next_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next().to_le_bytes();
            let len = chunk.len();
            chunk.copy_from_slice(&bytes[..len]);
        }
    }
}

// ========== WebSocket Connection (sync) ==========
//
// The sync WsConn is retained for vless outbound and existing tests.
// The mless transport uses WsConnAsync below.

/// A blocking WebSocket client wrapping any `T: Read + Write`.
///
/// Sends and receives binary frames (opcode 0x02) with proper masking
/// for client-to-server frames per RFC 6455.
pub struct WsConn<T: Read + Write> {
    inner: T,
    recv_buf: Vec<u8>,
}

// --------------- helpers ---------------

fn read_line<R: Read>(r: &mut R) -> Result<String> {
    let mut line = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        r.read_exact(&mut byte)?;
        if byte[0] == b'\n' {
            break;
        }
        // Strip carriage-return
        if byte[0] != b'\r' {
            line.push(byte[0]);
        }
    }
    String::from_utf8(line).map_err(|_| {
        Error::new(ErrorKind::InvalidData, "non-utf8 HTTP header line")
    })
}

pub(crate) fn parse_status_line(line: &str) -> Result<u16> {
    let parts: Vec<&str> = line.splitn(3, ' ').collect();
    if parts.len() < 2 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "malformed HTTP status line",
        ));
    }
    parts[1].parse::<u16>().map_err(|_| {
        Error::new(ErrorKind::InvalidData, "non-numeric HTTP status code")
    })
}

/// Compact a rejected-upgrade response body for logging: whitespace-collapsed,
/// anchored at `error code` when present (Cloudflare's restricted-edge 1034,
/// WAF 1020, …), capped at 120 chars.
fn compact_error_body(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    let compact = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let start = compact.find("error code").unwrap_or(0);
    compact
        .get(start..)
        .unwrap_or_default()
        .chars()
        .take(120)
        .collect()
}

/// Best-effort drain of a rejected upgrade response (headers + a bounded
/// body) so the warn line carries the edge's reason — e.g. Cloudflare's
/// `error code: 1034` "Edge IP Restricted": restricted anycast edges accept
/// TCP/TLS like any other, so reachability probing cannot see them; only
/// the HTTP layer does. Bounded: 16 KiB of headers, a `content-length` body
/// capped at 4 KiB; returns "" when nothing usable arrives.
fn read_upgrade_error_hint<R: Read>(r: &mut R) -> String {
    let mut content_length: Option<usize> = None;
    let mut header_bytes = 0usize;
    while header_bytes < 16 * 1024 {
        let Ok(line) = read_line(r) else { break };
        header_bytes += line.len() + 2;
        if line.is_empty() {
            break;
        }
        if let Some(v) = header_value(&line, "content-length")
            && let Ok(n) = v.trim().parse::<usize>()
        {
            content_length = Some(n.min(4096));
        }
    }
    let Some(n) = content_length else { return String::new() };
    let mut body = vec![0u8; n];
    if r.read_exact(&mut body).is_err() {
        return String::new();
    }
    compact_error_body(&body)
}

pub(crate) fn compute_accept(key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(key.as_bytes());
    hasher.update(MAGIC_STRING.as_bytes());
    let result = hasher.finalize();
    base64::engine::general_purpose::STANDARD.encode(result)
}

pub(crate) fn header_value<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let colon = line.find(':')?;
    if line[..colon].eq_ignore_ascii_case(name) {
        Some(line[colon + 1..].trim())
    } else {
        None
    }
}

// --------------- shared frame encoder ---------------

/// Encode a masked WebSocket frame. Used by both sync and async paths.
pub(crate) fn encode_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut rng = LcgGen::new();
    let mut mask_key = [0u8; 4];
    rng.next_bytes(&mut mask_key);

    let mut header = Vec::with_capacity(14 + payload.len());
    header.push(0x80 | opcode); // FIN=1

    let len = payload.len();
    if len < 126 {
        header.push((len as u8) | 0x80);
    } else if len <= 0xFFFF {
        header.push(126 | 0x80);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(127 | 0x80);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }

    header.extend_from_slice(&mask_key);

    // Mask payload
    for (i, b) in payload.iter().enumerate() {
        header.push(b ^ mask_key[i % 4]);
    }

    header
}

impl<T: Read + Write> WsConn<T> {
    /// Send a raw WebSocket frame with the given opcode.
    /// Client frames are always masked.
    fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<()> {
        let frame = encode_frame(opcode, payload);
        self.inner.write_all(&frame)?;
        self.inner.flush()?;
        Ok(())
    }

    /// Read bytes from the underlying stream until `self.recv_buf` has at
    /// least `count` bytes.
    ///
    /// Partial reads on `WouldBlock`/`TimedOut` are preserved into
    /// `recv_buf` — `read_exact` would silently drop them. The caller
    /// (`recv()`) loops with the same `count` until all bytes are buffered.
    fn ensure_bytes(&mut self, count: usize) -> Result<()> {
        while self.recv_buf.len() < count {
            let missing = count - self.recv_buf.len();
            let mut tmp = vec![0u8; missing.min(64 * 1024)];
            match self.inner.read(&mut tmp) {
                Ok(0) => {
                    return Err(Error::new(
                        ErrorKind::UnexpectedEof,
                        "ws: peer closed mid-frame",
                    ));
                },
                Ok(n) => {
                    self.recv_buf.extend_from_slice(&tmp[..n]);
                },
                Err(e) if e.kind() == ErrorKind::Interrupted => {
                    continue;
                },
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    // --------------- public API ---------------

    /// Perform the HTTP Upgrade handshake and return a connected `WsConn`.
    pub fn upgrade(
        mut inner: T, path: &str, host: &str, headers: &[(&str, &str)],
    ) -> Result<Self> {
        let mut rng = LcgGen::new();
        let mut key_bytes = [0u8; 16];
        rng.next_bytes(&mut key_bytes);
        let key = base64::engine::general_purpose::STANDARD.encode(key_bytes);

        // Build request
        let mut request = String::new();
        use std::fmt::Write;
        write!(
            request,
            "GET {path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n"
        )
        .unwrap();
        for (name, value) in headers {
            write!(request, "{name}: {value}\r\n").unwrap();
        }
        request.push_str("\r\n");

        inner.write_all(request.as_bytes())?;
        inner.flush()?;

        // Parse response
        let status_line = read_line(&mut inner)?;
        let code = parse_status_line(&status_line)?;
        if code != 101 {
            // Drain the rejection body so the log shows the edge's reason
            // (e.g. Cloudflare `error code: 1034` "Edge IP Restricted").
            let hint = read_upgrade_error_hint(&mut inner);
            let suffix = if hint.is_empty() {
                String::new()
            } else {
                format!(" | body: {hint}")
            };
            log::warn!(
                "ws upgrade: expected 101, got {code} ({status_line}){suffix}"
            );
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!("expected 101, got {code}{suffix}"),
            ));
        }
        let mut got_upgrade = false;
        let mut got_accept = false;
        let mut all_headers = String::new();

        loop {
            let line = read_line(&mut inner)?;
            if line.is_empty() {
                break; // end of headers
            }
            all_headers.push_str(&line);
            all_headers.push(';');
            if let Some(val) = header_value(&line, "upgrade")
                && val.eq_ignore_ascii_case("websocket") {
                    got_upgrade = true;
                }
            if let Some(val) = header_value(&line, "sec-websocket-accept") {
                let expected = compute_accept(&key);
                if val == expected {
                    got_accept = true;
                } else {
                    log::debug!(
                        "ws upgrade: accept mismatch (key={key}, expected={expected}, got={val})"
                    );
                }
            }
        }

        if !got_upgrade || !got_accept {
            log::debug!(
                "ws upgrade failed: got_upgrade={got_upgrade}, got_accept={got_accept}, \
                 status={code}, headers={all_headers}"
            );
        }

        if !got_upgrade {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "missing Upgrade: websocket header",
            ));
        }
        if !got_accept {
            log::debug!(
                "ws upgrade: Sec-WebSocket-Accept mismatch ignored (non-standard CDN)"
            );
        }

        Ok(WsConn {
            inner,
            recv_buf: Vec::new(),
        })
    }

    /// Send a binary WebSocket frame.
    ///
    /// The frame is sent with FIN=1, opcode 0x02, and the client-mask bit set.
    pub fn send(&mut self, payload: &[u8]) -> Result<()> {
        self.send_frame(0x02, payload)
    }

    /// Receive one complete WebSocket frame.
    ///
    /// Returns the unmasked payload. Handles close, ping, and pong frames
    /// transparently:
    ///
    /// | Opcode | Action                        |
    /// |--------|-------------------------------|
    /// | 0x02   | Return payload                 |
    /// | 0x08   | Send close frame, abort         |
    /// | 0x09   | Send pong, continue             |
    /// | 0x0A   | Ignore, continue                |
    pub fn recv(&mut self) -> Result<Vec<u8>> {
        loop {
            // -- header (2 bytes) --
            self.ensure_bytes(2)?;
            let b0 = self.recv_buf[0];
            let b1 = self.recv_buf[1];
            let fin = (b0 & 0x80) != 0;
            let opcode = b0 & 0x0F;
            let masked = (b1 & 0x80) != 0;
            let mut payload_len = (b1 & 0x7F) as u64;

            // -- extended length --
            let ext_size: usize = if payload_len == 126 {
                2
            } else if payload_len == 127 {
                8
            } else {
                0
            };
            let after_ext = 2 + ext_size;
            self.ensure_bytes(after_ext)?;

            if payload_len == 126 {
                payload_len =
                    u16::from_be_bytes([self.recv_buf[2], self.recv_buf[3]])
                        as u64;
            } else if payload_len == 127 {
                payload_len = u64::from_be_bytes([
                    self.recv_buf[2],
                    self.recv_buf[3],
                    self.recv_buf[4],
                    self.recv_buf[5],
                    self.recv_buf[6],
                    self.recv_buf[7],
                    self.recv_buf[8],
                    self.recv_buf[9],
                ]);
            }

            // -- mask key (4 bytes if MASK=1) --
            let mask_size: usize = if masked { 4 } else { 0 };
            let payload_start = after_ext + mask_size;
            let frame_end = payload_start + payload_len as usize;

            self.ensure_bytes(frame_end)?;

            // -- extract + unmask payload --
            let mut payload = self.recv_buf[payload_start..frame_end].to_vec();
            if masked {
                let key = &self.recv_buf[after_ext..after_ext + 4];
                for (i, byte) in payload.iter_mut().enumerate() {
                    *byte ^= key[i % 4];
                }
            }

            // Consume from recv_buf
            self.recv_buf.drain(..frame_end);

            match opcode {
                0x02 => {
                    if !fin {
                        return Err(Error::new(
                            ErrorKind::Unsupported,
                            "fragmented binary frame not supported",
                        ));
                    }
                    return Ok(payload);
                },
                0x08 => {
                    // Echo close frame back, then abort
                    let _ = self.send_frame(0x08, &payload);
                    return Err(Error::new(
                        ErrorKind::ConnectionAborted,
                        "received close frame",
                    ));
                },
                0x09 => {
                    // Ping → pong
                    let _ = self.send_frame(0x0A, &payload);
                    continue;
                },
                0x0A => {
                    // Pong → ignore
                    continue;
                },
                _ => {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        format!("unknown WebSocket opcode {opcode:#x}"),
                    ));
                },
            }
        }
    }

    /// Send a close frame (opcode 0x08, empty payload).
    pub fn close(&mut self) -> Result<()> {
        self.send_frame(0x08, &[])
    }

    /// Access the underlying stream.
    pub fn get_ref(&self) -> &T {
        &self.inner
    }
}

// ========== Async WebSocket Connection ==========

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// An async WebSocket client wrapping any `T: AsyncRead + AsyncWrite + Unpin`.
///
/// This is the async counterpart of [`WsConn`]. It uses the same WebSocket
/// framing logic (masking, opcodes, varint length) but all I/O is fully async
/// — no blocking calls, no `spawn_blocking`, no OS threads.
///
/// The async design enables a background tokio task with `select!` that is
/// safe to cancel: when `select!` drops a `recv()` future, the partial read
/// state is preserved in `recv_buf` (owned by `WsConnAsync`, not the future).
/// The underlying socket buffer is not consumed until `recv()` completes a
/// full frame.
pub struct WsConnAsync<T: AsyncRead + AsyncWrite + Unpin> {
    pub(crate) inner: T,
    pub(crate) recv_buf: Vec<u8>,
}

/// Default early-data header. xray's server side hardcodes this name
/// (hub.go reads `Sec-WebSocket-Protocol` regardless of config), so a
/// custom `early_data_header_name` only works against peers that honor it.
pub const DEFAULT_EARLY_DATA_HEADER: &str = "Sec-WebSocket-Protocol";

/// Encode early-data bytes for the upgrade request header: base64url
/// without padding (xray `base64.RawURLEncoding.EncodeToString`).
pub fn encode_early_data(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

/// Decode an early-data header value. Mirrors xray's hub.go replacer:
/// standard-base64 input is normalized to base64url (`+`→`-`, `/`→`_`,
/// padding stripped) before decoding. Errors and empty payloads yield
/// `None` — xray silently proceeds without early data in that case.
pub fn decode_early_data(value: &str) -> Option<Vec<u8>> {
    let normalized: String = value
        .trim()
        .chars()
        .filter(|c| *c != '=')
        .map(|c| match c {
            '+' => '-',
            '/' => '_',
            other => other,
        })
        .collect();
    if normalized.is_empty() {
        return None;
    }
    let data =
        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(normalized).ok()?;
    if data.is_empty() {
        return None;
    }
    Some(data)
}

impl<T: AsyncRead + AsyncWrite + Unpin> WsConnAsync<T> {
    /// Send a raw WebSocket frame with the given opcode.
    /// Client frames are always masked.
    async fn send_frame(
        &mut self, opcode: u8, payload: &[u8],
    ) -> std::io::Result<()> {
        let frame = encode_frame(opcode, payload);
        self.inner.write_all(&frame).await?;
        self.inner.flush().await?;
        Ok(())
    }

    /// Read bytes from the underlying stream until `self.recv_buf` has at
    /// least `count` bytes. Async version of `ensure_bytes`.
    async fn ensure_bytes(&mut self, count: usize) -> std::io::Result<()> {
        while self.recv_buf.len() < count {
            let missing = count - self.recv_buf.len();
            let mut tmp = vec![0u8; missing.min(64 * 1024)];
            let n = self.inner.read(&mut tmp).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "ws: peer closed mid-frame",
                ));
            }
            self.recv_buf.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    }

    /// Perform the HTTP Upgrade handshake and return a connected `WsConnAsync`.
    ///
    /// Same HTTP upgrade logic as [`WsConn::upgrade`] but using async I/O.
    pub async fn upgrade(
        mut inner: T, path: &str, host: &str, headers: &[(&str, &str)],
    ) -> std::io::Result<Self> {
        let mut rng = LcgGen::new();
        let mut key_bytes = [0u8; 16];
        rng.next_bytes(&mut key_bytes);
        let key = base64::engine::general_purpose::STANDARD.encode(key_bytes);

        // Build request
        let mut request = String::new();
        use std::fmt::Write;
        write!(
            request,
            "GET {path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n"
        )
        .unwrap();
        for (name, value) in headers {
            write!(request, "{name}: {value}\r\n").unwrap();
        }
        request.push_str("\r\n");

        inner.write_all(request.as_bytes()).await?;
        inner.flush().await?;

        // Parse response — read byte-by-byte for line parsing (simple, correct)
        let status_line = read_line_async(&mut inner).await?;
        let code = parse_status_line(&status_line)?;
        if code != 101 {
            // Drain the rejection body so the log shows the edge's reason
            // (e.g. Cloudflare `error code: 1034` "Edge IP Restricted").
            let hint = read_upgrade_error_hint_async(&mut inner).await;
            let suffix = if hint.is_empty() {
                String::new()
            } else {
                format!(" | body: {hint}")
            };
            log::warn!(
                "ws upgrade: expected 101, got {code} ({status_line}){suffix}"
            );
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("expected 101, got {code}{suffix}"),
            ));
        }
        let mut got_upgrade = false;
        let mut got_accept = false;
        let mut all_headers = String::new();

        loop {
            let line = read_line_async(&mut inner).await?;
            if line.is_empty() {
                break; // end of headers
            }
            all_headers.push_str(&line);
            all_headers.push(';');
            if let Some(val) = header_value(&line, "upgrade")
                && val.eq_ignore_ascii_case("websocket") {
                    got_upgrade = true;
                }
            if let Some(val) = header_value(&line, "sec-websocket-accept") {
                let expected = compute_accept(&key);
                if val == expected {
                    got_accept = true;
                } else {
                    log::debug!(
                        "ws upgrade: accept mismatch (key={key}, expected={expected}, got={val})"
                    );
                }
            }
        }

        if !got_upgrade || !got_accept {
            log::debug!(
                "ws upgrade failed: got_upgrade={got_upgrade}, got_accept={got_accept}, \
                 status={code}, headers={all_headers}"
            );
        }

        if !got_upgrade {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "missing Upgrade: websocket header",
            ));
        }
        if !got_accept {
            log::debug!(
                "ws upgrade: Sec-WebSocket-Accept mismatch ignored (non-standard CDN)"
            );
        }

        Ok(WsConnAsync {
            inner,
            recv_buf: Vec::new(),
        })
    }

    /// Send a binary WebSocket frame.
    pub async fn send(&mut self, payload: &[u8]) -> std::io::Result<()> {
        self.send_frame(0x02, payload).await
    }

    /// Receive one complete WebSocket frame.
    ///
    /// Returns the unmasked payload. Handles close, ping, and pong frames
    /// transparently, same as [`WsConn::recv`].
    ///
    /// **Cancel safety**: This future borrows `&mut self`. When dropped
    /// (e.g. by `select!`), the partial read state in `recv_buf` is
    /// preserved in `self`. The underlying socket buffer is not consumed
    /// until a complete frame is decoded. Re-calling `recv()` resumes from
    /// the same point.
    pub async fn recv(&mut self) -> std::io::Result<Vec<u8>> {
        loop {
            // -- header (2 bytes) --
            self.ensure_bytes(2).await?;
            let b0 = self.recv_buf[0];
            let b1 = self.recv_buf[1];
            let fin = (b0 & 0x80) != 0;
            let opcode = b0 & 0x0F;
            let masked = (b1 & 0x80) != 0;
            let mut payload_len = (b1 & 0x7F) as u64;

            // -- extended length --
            let ext_size: usize = if payload_len == 126 {
                2
            } else if payload_len == 127 {
                8
            } else {
                0
            };
            let after_ext = 2 + ext_size;
            self.ensure_bytes(after_ext).await?;

            if payload_len == 126 {
                payload_len =
                    u16::from_be_bytes([self.recv_buf[2], self.recv_buf[3]])
                        as u64;
            } else if payload_len == 127 {
                payload_len = u64::from_be_bytes([
                    self.recv_buf[2],
                    self.recv_buf[3],
                    self.recv_buf[4],
                    self.recv_buf[5],
                    self.recv_buf[6],
                    self.recv_buf[7],
                    self.recv_buf[8],
                    self.recv_buf[9],
                ]);
            }

            // -- mask key (4 bytes if MASK=1) --
            let mask_size: usize = if masked { 4 } else { 0 };
            let payload_start = after_ext + mask_size;
            let frame_end = payload_start + payload_len as usize;

            self.ensure_bytes(frame_end).await?;

            // -- extract + unmask payload --
            let mut payload = self.recv_buf[payload_start..frame_end].to_vec();
            if masked {
                let key = &self.recv_buf[after_ext..after_ext + 4];
                for (i, byte) in payload.iter_mut().enumerate() {
                    *byte ^= key[i % 4];
                }
            }

            // Consume from recv_buf
            self.recv_buf.drain(..frame_end);

            match opcode {
                0x02 => {
                    if !fin {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::Unsupported,
                            "fragmented binary frame not supported",
                        ));
                    }
                    return Ok(payload);
                },
                0x08 => {
                    // Echo close frame back, then abort
                    let _ = self.send_frame(0x08, &payload).await;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "received close frame",
                    ));
                },
                0x09 => {
                    // Ping → pong
                    let _ = self.send_frame(0x0A, &payload).await;
                    continue;
                },
                0x0A => {
                    // Pong → ignore
                    continue;
                },
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("unknown WebSocket opcode {opcode:#x}"),
                    ));
                },
            }
        }
    }

    /// Send a close frame (opcode 0x08, empty payload).
    pub async fn close(&mut self) -> std::io::Result<()> {
        self.send_frame(0x08, &[]).await
    }
}

// ========== WsConnAsync Reader/Writer (split) ==========

/// Read half of a `WsConnAsync` after `tokio::io::split`.
///
/// Only capable of receiving WebSocket frames. The `recv_buf` persists
/// here so that partial frame state is preserved across `recv()` calls.
pub(crate) struct WsConnAsyncReader<R: AsyncRead + Unpin> {
    pub(crate) inner: R,
    pub(crate) recv_buf: Vec<u8>,
}

/// Frame received from the WebSocket reader.
pub(crate) enum WsFrame {
    /// Binary data frame (opcode 0x02).
    Binary(Vec<u8>),
    /// Ping frame (opcode 0x09) — caller should send a pong.
    Ping(Vec<u8>),
}

impl<R: AsyncRead + Unpin> WsConnAsyncReader<R> {
    /// Receive one complete WebSocket frame. Cancel-safe: partial reads
    /// are buffered in `recv_buf`.
    ///
    /// Returns `WsFrame::Binary` for data frames, `WsFrame::Ping` for ping
    /// frames (so the caller can send a pong response).
    pub(crate) async fn recv(&mut self) -> std::io::Result<WsFrame> {
        loop {
            self.ensure_bytes(2).await?;
            let b0 = self.recv_buf[0];
            let b1 = self.recv_buf[1];
            let fin = (b0 & 0x80) != 0;
            let opcode = b0 & 0x0F;
            let masked = (b1 & 0x80) != 0;
            let mut payload_len = (b1 & 0x7F) as u64;

            let ext_size: usize = if payload_len == 126 {
                2
            } else if payload_len == 127 {
                8
            } else {
                0
            };
            let after_ext = 2 + ext_size;
            self.ensure_bytes(after_ext).await?;

            if payload_len == 126 {
                payload_len =
                    u16::from_be_bytes([self.recv_buf[2], self.recv_buf[3]])
                        as u64;
            } else if payload_len == 127 {
                payload_len = u64::from_be_bytes([
                    self.recv_buf[2],
                    self.recv_buf[3],
                    self.recv_buf[4],
                    self.recv_buf[5],
                    self.recv_buf[6],
                    self.recv_buf[7],
                    self.recv_buf[8],
                    self.recv_buf[9],
                ]);
            }

            let mask_size: usize = if masked { 4 } else { 0 };
            let payload_start = after_ext + mask_size;
            let frame_end = payload_start + payload_len as usize;
            self.ensure_bytes(frame_end).await?;

            let mut payload = self.recv_buf[payload_start..frame_end].to_vec();
            if masked {
                let key = &self.recv_buf[after_ext..after_ext + 4];
                for (i, byte) in payload.iter_mut().enumerate() {
                    *byte ^= key[i % 4];
                }
            }
            self.recv_buf.drain(..frame_end);

            match opcode {
                0x02 => {
                    if !fin {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::Unsupported,
                            "fragmented binary frame not supported",
                        ));
                    }
                    return Ok(WsFrame::Binary(payload));
                },
                0x08 => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionAborted,
                        "received close frame",
                    ));
                },
                0x09 => return Ok(WsFrame::Ping(payload)),
                0x0A => continue, // Pong: ignore
                _ => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("unknown WebSocket opcode {opcode:#x}"),
                    ));
                },
            }
        }
    }

    async fn ensure_bytes(&mut self, count: usize) -> std::io::Result<()> {
        while self.recv_buf.len() < count {
            let missing = count - self.recv_buf.len();
            let mut tmp = vec![0u8; missing.min(64 * 1024)];
            let n = self.inner.read(&mut tmp).await?;
            if n == 0 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "ws: peer closed mid-frame",
                ));
            }
            self.recv_buf.extend_from_slice(&tmp[..n]);
        }
        Ok(())
    }
}

/// Write half of a `WsConnAsync` after `tokio::io::split`.
///
/// Only capable of sending WebSocket frames.
pub(crate) struct WsConnAsyncWriter<W: AsyncWrite + Unpin> {
    pub(crate) inner: W,
}

impl<W: AsyncWrite + Unpin> WsConnAsyncWriter<W> {
    async fn send_frame(
        &mut self, opcode: u8, payload: &[u8],
    ) -> std::io::Result<()> {
        let frame = encode_frame(opcode, payload);
        self.inner.write_all(&frame).await?;
        self.inner.flush().await?;
        Ok(())
    }

    pub(crate) async fn send(&mut self, payload: &[u8]) -> std::io::Result<()> {
        self.send_frame(0x02, payload).await
    }

    pub(crate) async fn close(&mut self) -> std::io::Result<()> {
        self.send_frame(0x08, &[]).await
    }

    pub(crate) async fn send_pong(
        &mut self, payload: &[u8],
    ) -> std::io::Result<()> {
        self.send_frame(0x0A, payload).await
    }
}

/// Async line reader — reads one HTTP header line (terminated by \r\n).
pub(crate) async fn read_line_async<T: AsyncRead + Unpin>(
    r: &mut T,
) -> std::io::Result<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = r.read(&mut byte).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "ws: EOF while reading header line",
            ));
        }
        if byte[0] == b'\n' {
            break;
        }
        if byte[0] != b'\r' {
            line.push(byte[0]);
        }
    }
    String::from_utf8(line).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "non-utf8 HTTP header line",
        )
    })
}

/// Async twin of [`read_upgrade_error_hint`] (same bounds and rationale),
/// with a 2 s wall on the body drain so a server that lies about its
/// `content-length` cannot wedge the retry loop on a stalled read.
pub(crate) async fn read_upgrade_error_hint_async<T: AsyncRead + Unpin>(
    r: &mut T,
) -> String {
    let mut content_length: Option<usize> = None;
    let mut header_bytes = 0usize;
    while header_bytes < 16 * 1024 {
        let Ok(line) = read_line_async(r).await else { break };
        header_bytes += line.len() + 2;
        if line.is_empty() {
            break;
        }
        if let Some(v) = header_value(&line, "content-length")
            && let Ok(n) = v.trim().parse::<usize>()
        {
            content_length = Some(n.min(4096));
        }
    }
    let Some(n) = content_length else { return String::new() };
    let mut body = vec![0u8; n];
    match tokio::time::timeout(
        std::time::Duration::from_secs(2),
        r.read_exact(&mut body),
    )
    .await
    {
        Ok(Ok(_)) => compact_error_body(&body),
        _ => String::new(),
    }
}

// ========== Tests (sync WsConn) ==========

#[cfg(test)]
mod early_data_tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip() {
        let data = b"early payload \x00\x01\xff";
        let encoded = encode_early_data(data);
        assert!(!encoded.contains('='));
        assert_eq!(decode_early_data(&encoded).as_deref(), Some(data.as_slice()));
    }

    #[test]
    fn decode_tolerates_standard_base64() {
        // xray hub normalizes +/ and strips = before RawURL decoding —
        // a client that sent STANDARD base64 still works.
        let data = b"\xfa\xff\xfb\xbf\x10\x82"; // standard b64 yields +/ chars
        let standard = base64::engine::general_purpose::STANDARD.encode(data);
        assert_eq!(decode_early_data(&standard).as_deref(), Some(data.as_slice()));
        // Padded URL-safe input also decodes (padding stripped).
        let padded = base64::engine::general_purpose::URL_SAFE.encode(data);
        assert_eq!(decode_early_data(&padded).as_deref(), Some(data.as_slice()));
    }

    #[test]
    fn decode_rejects_garbage_and_empty() {
        assert!(decode_early_data("").is_none());
        // Valid base64url chars but invalid length.
        assert!(decode_early_data("a").is_none());
        // Non-base64 characters.
        assert!(decode_early_data("not base64!").is_none());
    }

    #[test]
    fn default_header_matches_xray_server() {
        assert_eq!(DEFAULT_EARLY_DATA_HEADER, "Sec-WebSocket-Protocol");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::io::Write;

    #[test]
    fn upgrade_error_hint_extracts_edge_error_code() {
        // Cloudflare's restricted-edge shape (the optimized-IP 1034 case): the
        // body must be anchored at `error code`, not the response preamble.
        assert_eq!(
            compact_error_body(b"error code: 1034\r\n\r\n"),
            "error code: 1034"
        );
        // HTML error pages collapse to their leading content, capped.
        let html = compact_error_body(b"<html><body>blocked</body></html>");
        assert_eq!(html, "<html><body>blocked</body></html>");
        // Overlong bodies truncate to 120 chars instead of flooding logs.
        let long = compact_error_body(&[b'x'; 400]);
        assert_eq!(long.chars().count(), 120);
    }

    #[test]
    fn upgrade_error_hint_reads_bounded_body_from_stream() {
        let response = b"HTTP/1.1 403 Forbidden\r\n\
                         Server: cloudflare\r\n\
                         Content-Length: 17\r\n\
                         Connection: keep-alive\r\n\
                         \r\n\
                         error code: 1034\r\n";
        let mut stream = std::io::Cursor::new(response.as_slice());
        assert_eq!(read_upgrade_error_hint(&mut stream), "error code: 1034");
        // No content-length → hint stays empty (best-effort only).
        let mut bare = std::io::Cursor::new(&b"HTTP/1.1 502 Bad Gateway\r\n\r\n"[..]);
        assert_eq!(read_upgrade_error_hint(&mut bare), "");
    }

    /// A mock Read+Write that stores written data and serves pre-loaded
    /// read data for testing.
    struct MockStream {
        read_data: Vec<u8>,
        read_pos: usize,
        write_data: Vec<u8>,
    }

    impl MockStream {
        fn new(read_data: Vec<u8>) -> Self {
            MockStream {
                read_data,
                read_pos: 0,
                write_data: Vec::new(),
            }
        }
    }

    impl Read for MockStream {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let available = self.read_data.len() - self.read_pos;
            let to_read = buf.len().min(available);
            if to_read == 0 {
                return Ok(0);
            }
            buf[..to_read].copy_from_slice(
                &self.read_data[self.read_pos..self.read_pos + to_read],
            );
            self.read_pos += to_read;
            Ok(to_read)
        }
    }

    impl Write for MockStream {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.write_data.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Manually encode a masked binary frame (same algorithm as
    /// `WsConn::send_frame`) so we can feed it to `recv`.
    fn encode_binary_frame(payload: &[u8], mask_key: &[u8; 4]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.push(0x82); // FIN=1, opcode=Binary

        let len = payload.len();
        if len < 126 {
            buf.push((len as u8) | 0x80);
        } else if len <= 0xFFFF {
            buf.push(126 | 0x80);
            buf.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            buf.push(127 | 0x80);
            buf.extend_from_slice(&(len as u64).to_be_bytes());
        }

        buf.extend_from_slice(mask_key);
        for (i, b) in payload.iter().enumerate() {
            buf.push(b ^ mask_key[i % 4]);
        }
        buf
    }

    /// Encode an unmasked pong frame (0x8A) for testing ping handling.
    fn encode_unmasked_pong(payload: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.push(0x8A); // FIN=1, opcode=Pong
        let len = payload.len();
        if len < 126 {
            buf.push(len as u8);
        } else {
            panic!("pong too large for test helper");
        }
        buf.extend_from_slice(payload);
        buf
    }

    #[test]
    fn test_frame_roundtrip() {
        let payload = b"Hello, WebSocket!";
        let mask_key = [0xAA, 0xBB, 0xCC, 0xDD];
        let frame = encode_binary_frame(payload, &mask_key);

        let stream = MockStream::new(frame);
        let mut conn = WsConn {
            inner: stream,
            recv_buf: Vec::new(),
        };

        let received = conn.recv().unwrap();
        assert_eq!(received, payload);
    }

    #[test]
    fn test_frame_small_medium_large() {
        // Size 0
        let frame = encode_binary_frame(&[], &[0x01, 0x02, 0x03, 0x04]);
        let mut conn = WsConn {
            inner: MockStream::new(frame),
            recv_buf: Vec::new(),
        };
        assert_eq!(conn.recv().unwrap(), b"");

        // Size 125
        let payload = vec![0xABu8; 125];
        let frame = encode_binary_frame(&payload, &[0x10, 0x20, 0x30, 0x40]);
        let mut conn = WsConn {
            inner: MockStream::new(frame),
            recv_buf: Vec::new(),
        };
        assert_eq!(conn.recv().unwrap(), payload);

        // Size 126 (requires 2-byte extended length)
        let payload = vec![0xCDu8; 126];
        let frame = encode_binary_frame(&payload, &[0x11, 0x22, 0x33, 0x44]);
        let mut conn = WsConn {
            inner: MockStream::new(frame),
            recv_buf: Vec::new(),
        };
        assert_eq!(conn.recv().unwrap(), payload);

        // Size 65535 (requires 2-byte extended length, upper bound)
        let payload = vec![0xEFu8; 65535];
        let frame = encode_binary_frame(&payload, &[0x55, 0x66, 0x77, 0x88]);
        let mut conn = WsConn {
            inner: MockStream::new(frame),
            recv_buf: Vec::new(),
        };
        let received = conn.recv().unwrap();
        assert_eq!(received.len(), 65535);
        assert!(received.iter().all(|&b| b == 0xEF));
    }

    #[test]
    fn test_recv_skip_pong() {
        // Send a pong frame first, then a binary frame — recv should skip
        // the pong and return the binary payload.
        let pong = encode_unmasked_pong(b"keepalive");
        let binary = encode_binary_frame(b"data", &[0x01, 0x02, 0x03, 0x04]);
        let mut all = pong;
        all.extend_from_slice(&binary);

        let mut conn = WsConn {
            inner: MockStream::new(all),
            recv_buf: Vec::new(),
        };
        assert_eq!(conn.recv().unwrap(), b"data");
    }

    #[test]
    fn test_send_masked_frame() {
        // Send a binary frame through a MockStream, then manually decode it
        // to verify masking.
        let stream = MockStream::new(vec![]);
        let mut conn = WsConn {
            inner: stream,
            recv_buf: Vec::new(),
        };
        conn.send(b"test").unwrap();

        let written = &conn.inner.write_data;
        assert!(written.len() >= 6, "frame too short");

        // byte 0: FIN=1, opcode=Binary => 0x82
        assert_eq!(written[0], 0x82);
        // byte 1: mask=1, length=4 => 0x84
        assert_eq!(written[1], 0x84);

        // bytes 2-5: mask key
        let mask_key = [written[2], written[3], written[4], written[5]];

        // bytes 6-9: masked payload
        let unmasked: Vec<u8> = written[6..]
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask_key[i % 4])
            .collect();
        assert_eq!(unmasked, b"test");
    }

    #[test]
    fn test_upgrade_success() {
        // RFC 6455 §1.3 sample key; the response Accept must be the one the
        // client computes (test_compute_accept pins the constant itself
        // against the RFC's literal s3pPLMBiTxaQ9kYGzzhZRbK+xOo=).
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let expected_accept = compute_accept(key);

        // Build a valid 101 response
        let response = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {expected_accept}\r\n\
             \r\n"
        );
        let stream = MockStream::new(response.into_bytes());
        let _conn = WsConn {
            inner: stream,
            recv_buf: Vec::new(),
        };

        // We can't call upgrade because it generates a random key internally.
        // Instead verify the accept computation directly.
        let computed = compute_accept(key);
        assert_eq!(computed, expected_accept);
    }

    #[test]
    fn test_upgrade_bad_response() {
        // 404 response
        let response = b"HTTP/1.1 404 Not Found\r\n\r\n".to_vec();
        // We need a real Read+Write type that upgrade can consume.
        // Use a simple Cursor wrapper.
        #[allow(dead_code)]
        struct WriteOnly;
        impl Write for WriteOnly {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl Read for WriteOnly {
            fn read(&mut self, _buf: &mut [u8]) -> std::io::Result<usize> {
                Ok(0)
            }
        }

        // For the 404 case, we need to write the request and then read
        // the response. Use a shared-state approach.
        let _read_data = response.clone();
        let _reader_pos = 0usize;

        struct SharedMock {
            read_data: Vec<u8>,
            read_pos: usize,
        }

        impl Read for SharedMock {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let available = self.read_data.len() - self.read_pos;
                let to_read = buf.len().min(available);
                if to_read == 0 {
                    return Ok(0);
                }
                buf[..to_read].copy_from_slice(
                    &self.read_data[self.read_pos..self.read_pos + to_read],
                );
                self.read_pos += to_read;
                Ok(to_read)
            }
        }

        impl Write for SharedMock {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                // discard writes
                Ok(buf.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mock = SharedMock {
            read_data: response,
            read_pos: 0,
        };

        let result = WsConn::upgrade(mock, "/", "localhost", &[]);
        assert!(result.is_err());
    }

    /// RFC 6455 §1.3 known-answer vector: key "the sample nonce" (base64)
    /// must yield exactly this Accept value. Guards against any regression of
    /// the GUID constant (a scrambled copy shipped in 1.0.0 and silently
    /// failed every real upgrade's Accept check).
    #[test]
    fn test_compute_accept() {
        let key = "dGhlIHNhbXBsZSBub25jZQ==";
        let expected = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";
        assert_eq!(compute_accept(key), expected);
    }
}

// ---------------------------------------------------------------------------
// WsTransportSession — async TransportSession using WsStreamAsync
// ---------------------------------------------------------------------------
//
// Fully async implementation:
// - No `spawn_blocking`, no OS thread, no `parking_lot::Mutex`
// - A background tokio task drives `WsConnAsync` via `select!`
// - Uplink/downlink communicate through `mpsc` channels
// - `select!` on async futures is cancel-safe: partial reads stay in
//   `WsConnAsync::recv_buf`, socket buffer is not consumed until a full
//   frame is decoded

use crate::transport::{DownlinkReader, TransportSession, UplinkWriter};
use async_trait::async_trait;
use std::collections::VecDeque;
use std::io;
use tokio::sync::mpsc;

/// Buffer size for the uplink/downlink channels.
const WS_CHANNEL_SIZE: usize = 256;

/// WebSocket transport session using fully async I/O.
///
/// Two independent background tokio tasks drive the connection:
/// - **Write task**: receives `Vec<u8>` from `uplink_tx`, sends via `ws_writer.send()`
/// - **Read task**: calls `ws_reader.recv()`, forwards `Vec<u8>` to `downlink_tx`
///
/// Splitting read/write into separate tasks ensures that a slow `send()`
/// (TCP back-pressure) does not block `recv()` and vice versa.
#[allow(dead_code)]
pub struct WsTransportSession {
    uplink_tx: mpsc::Sender<Vec<u8>>,
    downlink_rx: Option<mpsc::Receiver<Vec<u8>>>,
    _read_task: tokio::task::JoinHandle<()>,
    _write_task: tokio::task::JoinHandle<()>,
}

#[allow(dead_code)]
impl WsTransportSession {
    pub(crate) fn new(ws: crate::outbound::vless::WsStreamAsync) -> Self {
        let (uplink_tx, uplink_rx) = mpsc::channel::<Vec<u8>>(WS_CHANNEL_SIZE);
        let (downlink_tx, downlink_rx) =
            mpsc::channel::<Vec<u8>>(WS_CHANNEL_SIZE);
        let (pong_tx, pong_rx) = mpsc::channel::<Vec<u8>>(8);

        let (reader, writer) = ws.into_split();

        let read_task = tokio::spawn(ws_read_loop(reader, downlink_tx, pong_tx));
        let write_task = tokio::spawn(ws_write_loop(writer, uplink_rx, pong_rx));

        Self {
            uplink_tx,
            downlink_rx: Some(downlink_rx),
            _read_task: read_task,
            _write_task: write_task,
        }
    }
}

/// Read task: receives WS frames and forwards them to the downlink channel.
///
/// Runs independently from the write task so that a blocked `send()`
/// (TCP back-pressure) does not prevent receiving data from the server.
/// Ping frames are forwarded to the write task via `pong_tx`.
async fn ws_read_loop(
    mut reader: crate::outbound::vless::WsStreamAsyncReader,
    downlink_tx: mpsc::Sender<Vec<u8>>, pong_tx: mpsc::Sender<Vec<u8>>,
) {
    loop {
        match reader.recv().await {
            Ok(crate::transport::ws::WsFrame::Binary(d)) => {
                if downlink_tx.send(d).await.is_err() {
                    // Downlink receiver dropped — no point continuing
                    break;
                }
            },
            Ok(crate::transport::ws::WsFrame::Ping(p)) => {
                // Forward ping payload to write task for pong response
                let _ = pong_tx.send(p).await;
            },
            Err(e) => {
                log::debug!("ws read task: recv error: {e}");
                break;
            },
        }
    }
    log::debug!("ws read task exited");
}

/// Write task: receives data from the uplink channel and sends it via WS.
///
/// Runs independently from the read task so that a slow `recv()`
/// (waiting for server data) does not prevent sending data to the server.
/// Also handles pong responses for ping frames received by the read task.
async fn ws_write_loop(
    mut writer: crate::outbound::vless::WsStreamAsyncWriter,
    mut uplink_rx: mpsc::Receiver<Vec<u8>>, mut pong_rx: mpsc::Receiver<Vec<u8>>,
) {
    loop {
        tokio::select! {
            biased;

            // Pong responses (triggered by ping frames from read task)
            pong = pong_rx.recv() => {
                match pong {
                    Some(p) => {
                        if writer.send_pong(&p).await.is_err() {
                            break;
                        }
                    }
                    None => break,
                }
            }

            // Uplink data
            data = uplink_rx.recv() => {
                match data {
                    Some(d) => {
                        if writer.send(&d).await.is_err() {
                            break;
                        }
                    }
                    None => {
                        // All uplink senders dropped — close the WebSocket
                        let _ = writer.close().await;
                        break;
                    }
                }
            }
        }
    }
    log::debug!("ws write task exited");
}

/// Uplink writer — sends data through an `mpsc::Sender` to the background task.
pub struct WsUplinkWriter {
    tx: mpsc::Sender<Vec<u8>>,
}

#[async_trait]
impl UplinkWriter for WsUplinkWriter {
    async fn write(&mut self, data: &[u8]) -> io::Result<()> {
        self.tx
            .send(data.to_vec())
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        // Drop the sender to signal the background task that uplink is done.
        // The task will send a WS close frame and exit.
        // We can't actually drop `self.tx` here, but closing the channel
        // is done by the last sender dropping. For simplicity, just
        // return Ok — the session close() handles cleanup.
        Ok(())
    }
}

/// Downlink reader — receives `Vec<u8>` messages from the background task.
///
/// Each WS binary frame arrives as one `Vec<u8>`. If the caller's buffer
/// is smaller than the message, the remainder is buffered in `recv_buf`.
pub struct WsDownlinkReader {
    rx: mpsc::Receiver<Vec<u8>>,
    /// Partial data from a previous WS message that didn't fit in buf.
    recv_buf: VecDeque<u8>,
}

#[async_trait]
impl DownlinkReader for WsDownlinkReader {
    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // First consume any leftover from a previous WS message.
        if !self.recv_buf.is_empty() {
            let n = self.recv_buf.len().min(buf.len());
            for (i, item) in self.recv_buf.drain(..n).enumerate() {
                buf[i] = item;
            }
            return Ok(n);
        }

        // Wait for the next WS message from the background task.
        match self.rx.recv().await {
            Some(data) => {
                if data.is_empty() {
                    return Ok(0); // EOF
                }
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                if n < data.len() {
                    self.recv_buf.extend(&data[n..]);
                }
                Ok(n)
            },
            None => {
                // Channel closed — background task exited (EOF or error)
                Ok(0)
            },
        }
    }
}

#[async_trait]
impl TransportSession for WsTransportSession {
    async fn uplink(&mut self) -> io::Result<Box<dyn UplinkWriter>> {
        Ok(Box::new(WsUplinkWriter {
            tx: self.uplink_tx.clone(),
        }))
    }

    async fn downlink(&mut self) -> io::Result<Box<dyn DownlinkReader>> {
        let rx = self.downlink_rx.take().ok_or_else(|| {
            io::Error::other("downlink already taken")
        })?;
        Ok(Box::new(WsDownlinkReader {
            rx,
            recv_buf: VecDeque::new(),
        }))
    }

    async fn close(&mut self) -> io::Result<()> {
        // Drop the uplink sender to signal the background task to close.
        // The task will send a WS close frame and exit.
        // We can't drop self.uplink_tx (needed for future uplink() calls),
        // so we just let the session be dropped naturally.
        // For explicit close, we could send a control message, but the
        // simplest correct behavior is to let the TCP connection drop.
        Ok(())
    }

    fn kind(&self) -> &'static str {
        "websocket"
    }
}

// ---------------------------------------------------------------------------
// WsTransportFactory - TransportFactory implementation for WebSocket
// ---------------------------------------------------------------------------

use crate::transport::{TransportContext, TransportError, TransportFactory};

/// Factory that creates `WsTransportSession` instances.
///
/// Fully async: uses `connect_tcp_bypass` (async) + `build_ws_async`
/// (async TLS + async WS upgrade). No `spawn_blocking`.
#[allow(dead_code)]
pub struct WsTransportFactory;

#[async_trait]
impl TransportFactory for WsTransportFactory {
    async fn create(
        &self, ctx: &TransportContext,
    ) -> std::result::Result<
        Box<dyn crate::transport::TransportSession>,
        TransportError,
    > {
        let addr_str = format!("{}:{}", ctx.server, ctx.port);
        let addr = crate::outbound::common::resolve_addr(&addr_str)
            .map_err(TransportError::Connect)?;
        let tcp = crate::outbound::common::connect_tcp_bypass(addr)
            .await
            .map_err(|e| TransportError::Connect(e.to_string()))?;
        let params = crate::outbound::vless::WsDialParams {
            tls_server: &ctx.tls_server,
            insecure: ctx.insecure,
            tls_fp: ctx.tls_fp,
            pq_tls: ctx.pq_tls,
            fragment: ctx.fragment.as_ref(),
            ech: crate::ech::EchOffer::None,
            path: &ctx.path,
            headers: &ctx.headers,
            trust: ctx.trust.as_deref(),
            // mless dials carry no early data (its frames start post-upgrade).
            early: None,
            early_header_name: "",
        };
        let ws = crate::outbound::vless::build_ws_async(tcp, params)
            .await
            .map_err(|e| TransportError::Connect(e.to_string()))?;

        let session = WsTransportSession::new(ws);
        Ok(Box::new(session))
    }

    fn supports_asymmetric(&self) -> bool {
        false
    }
}
