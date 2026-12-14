//! TLS Fragment — split TLS ClientHello to evade DPI SNI matching.
//!
//! Wraps the underlying TCP stream before it is handed to BoringSSL's
//! `SslStream::connect()`.  The first `write()` call (which is the TLS
//! ClientHello) is fragmented into multiple smaller writes with delays
//! between them, so the SNI string spans multiple TCP segments and
//! cannot be matched by single-packet DPI.
//!
//! Only effective on direct (unencrypted) outbound connections where the
//! raw ClientHello is visible to DPI.  Non-TLS first writes pass through
//! unchanged.

use std::io::{self, Read, Write};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use crate::obfuscation::range::{Range, SegmentRange};

const TLS_CONTENT_TYPE_HANDSHAKE: u8 = 0x16;
const TLS_HANDSHAKE_TYPE_CLIENT_HELLO: u8 = 0x01;
const TLS_SNI_EXTENSION_TYPE: u16 = 0x0000;

/// Configuration for TLS fragmentation with jitter.
///
/// Default: enhanced mode with random segment sizes and delays
/// for stronger DPI evasion. Fragment the first 1-2 TLS packets
/// into 3-8 segments with random lengths and delays.
///
/// When all fields are explicitly set to `None`, reverts to legacy
/// behavior: split at SNI label boundaries with fixed 100ms delay.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct FragmentConfig {
    /// Packet number range to fragment (e.g. `0-1` = first two packets).
    /// `None` means fragment only the first packet (legacy).
    #[serde(default)]
    pub packets: Option<Range>,

    /// Maximum number of segments to split into.
    /// `None` means use SNI label count (legacy).
    #[serde(default)]
    pub max_split: Option<Range>,

    /// Per-segment length range. If set, segments are padded/truncated
    /// to fall within these ranges. `None` means natural SNI-boundary sizes.
    #[serde(default)]
    pub lengths: Option<SegmentRange>,

    /// Per-segment delay range. `None` means legacy 100ms / ACK-wait.
    #[serde(default)]
    pub delays: Option<SegmentRange>,
}

impl Default for FragmentConfig {
    fn default() -> Self {
        Self {
            // Fragment first 1-2 packets
            packets: Some(Range::new(0, 1)),
            // Split into 3-8 segments
            max_split: Some(Range::new(3, 8)),
            // Per-segment random length: seg0=10-50B, seg1=50-200B, seg2+=100-500B
            lengths: Some(SegmentRange::from_arrays(
                vec![10, 50, 100],
                vec![50, 200, 500],
            )),
            // Per-segment random delay: seg0=0-10ms, seg1=0-50ms, seg2+=0-100ms
            delays: Some(SegmentRange::from_arrays(
                vec![0, 0, 0],
                vec![10, 50, 100],
            )),
        }
    }
}

impl FragmentConfig {
    /// Whether enhanced fragmentation is enabled (any field is set).
    pub fn is_enhanced(&self) -> bool {
        self.packets.is_some()
            || self.max_split.is_some()
            || self.lengths.is_some()
            || self.delays.is_some()
    }

    /// Whether a given packet index should be fragmented.
    pub fn should_fragment_packet(&self, pkt_idx: usize) -> bool {
        match &self.packets {
            Some(r) => {
                let lo = r.from as usize;
                let hi = r.to as usize;
                pkt_idx >= lo && pkt_idx <= hi
            },
            None => pkt_idx == 0, // legacy: first packet only
        }
    }

    /// Return the delay for a given segment index.
    ///
    /// Returns `None` if no delays configured (caller uses legacy behavior).
    pub fn delay_for_segment(&self, seg_idx: usize) -> Option<Duration> {
        self.delays.as_ref().map(|sr| {
            let ms = sr.rand_for_segment(seg_idx);
            std::time::Duration::from_millis(ms as u64)
        })
    }

    /// Return the target length for a given segment index.
    ///
    /// Returns `None` if no lengths configured.
    pub fn length_for_segment(&self, seg_idx: usize) -> Option<usize> {
        self.lengths
            .as_ref()
            .map(|sr| sr.rand_for_segment(seg_idx) as usize)
    }

    /// Return the maximum number of split segments.
    ///
    /// Returns `None` if not configured (caller uses SNI label count).
    pub fn max_splits(&self) -> Option<usize> {
        self.max_split.as_ref().map(|r| r.rand_usize())
    }
}

/// Delay used on platforms without ACK detection (ms).
const FRAGMENT_SLEEP_DELAY_MS: u64 = 100;

/// Maximum iterations when polling for ACK, each iteration sleeps 2ms.
#[cfg(target_os = "linux")]
const ACK_POLL_MAX_ITERS: u32 = 500; // ~1s cap

#[cfg(target_os = "linux")]
fn wait_for_ack(fd: std::os::fd::RawFd) {
    // On Linux, use TCP_INFO to check tcpi_unacked == 0.
    // This returns once the kernel has received an ACK for all sent data,
    // meaning the remote has received the segment.
    use std::mem::MaybeUninit;
    use std::time::Duration;

    let mut info: MaybeUninit<libc::tcp_info> = MaybeUninit::zeroed();
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;

    for _ in 0..ACK_POLL_MAX_ITERS {
        let ret = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_INFO,
                info.as_mut_ptr() as *mut _,
                &mut len,
            )
        };
        if ret == 0 {
            let info = unsafe { info.assume_init_ref() };
            if info.tcpi_unacked == 0 {
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    // Timed out waiting for ACK — proceed anyway.
    log::warn!("tls fragment: ACK wait timed out, proceeding");
}

#[cfg(all(unix, not(target_os = "linux")))]
fn wait_for_ack(_fd: std::os::fd::RawFd) {
    // Non-Linux platforms: no reliable ACK detection, use sleep fallback.
    std::thread::sleep(Duration::from_millis(FRAGMENT_SLEEP_DELAY_MS));
}

/// Offset and length of the SNI server name within a TLS ClientHello payload.
struct SniLocation {
    /// Absolute offset of the server_name string in the original payload.
    offset: usize,
    /// Length of the server_name string.
    length: usize,
}

/// Find the SNI server name location within a TLS ClientHello.
/// Returns None if this is not a TLS ClientHello with SNI.
fn find_sni_location(payload: &[u8]) -> Option<SniLocation> {
    if payload.len() < 5 || payload[0] != TLS_CONTENT_TYPE_HANDSHAKE {
        return None;
    }

    let record_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    if payload.len() < 5 + record_len {
        return None;
    }

    // Handshake header
    if payload.len() < 6 || payload[5] != TLS_HANDSHAKE_TYPE_CLIENT_HELLO {
        return None;
    }

    // Skip to: record(5) + hs_type(1) + hs_len(3) + client_version(2) + random(32) = 43
    let mut pos = 43;
    if pos >= payload.len() {
        return None;
    }

    // session_id
    let sid_len = payload[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > payload.len() {
        return None;
    }

    // cipher_suites
    let cs_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos >= payload.len() {
        return None;
    }

    // compression_methods
    let cm_len = payload[pos] as usize;
    pos += 1 + cm_len;
    if pos + 2 > payload.len() {
        return None;
    }

    // extensions total length
    let ext_total = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;

    let ext_end = (pos + ext_total).min(payload.len());

    // Walk extensions to find SNI
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len =
            u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;

        if pos + ext_len > ext_end {
            break;
        }

        if ext_type == TLS_SNI_EXTENSION_TYPE {
            // SNI extension: list_len(2) + name_type(1) + name_len(2) + name
            let data = &payload[pos..pos + ext_len];
            if data.len() < 5 {
                return None;
            }
            if data[2] != 0x00 {
                return None; // not host_name
            }
            let name_len = u16::from_be_bytes([data[3], data[4]]) as usize;
            let name_offset = pos + 5; // absolute offset in payload
            if name_offset + name_len > payload.len() {
                return None;
            }
            return Some(SniLocation {
                offset: name_offset,
                length: name_len,
            });
        }

        pos += ext_len;
    }

    None
}

/// Compute split points that break the SNI domain across TCP segments.
/// Returns a list of (start, end) byte ranges to write separately.
///
/// Strategy (mirrors sing-box):
/// 1. Cut right before SNI begins.
/// 2. Split the SNI at each "." label boundary, choosing a random split
///    point within each label (so the "." itself may end up in either
///    segment).
/// 3. Final segment is the remainder of the payload after SNI.
fn compute_split_points(
    payload: &[u8], sni: &SniLocation, config: &FragmentConfig,
) -> Vec<(usize, usize)> {
    // Enhanced mode: split by configured segment lengths
    if config.lengths.is_some() {
        return compute_split_by_length(payload, config);
    }
    // Legacy mode: split at SNI label boundaries
    let mut splits = compute_split_by_sni(payload, sni);
    // Apply max_split limit
    if let Some(max) = config.max_splits() {
        while splits.len() > max && splits.len() > 2 {
            let mut min_idx = 1;
            let mut min_len = splits[1].1 - splits[1].0;
            for (i, split) in splits.iter().enumerate().skip(1) {
                let len = split.1 - split.0;
                if len < min_len {
                    min_len = len;
                    min_idx = i;
                }
            }
            splits[min_idx - 1].1 = splits[min_idx].1;
            splits.remove(min_idx);
        }
    }
    splits
}

/// Split by configured per-segment lengths (enhanced mode).
fn compute_split_by_length(
    payload: &[u8], config: &FragmentConfig,
) -> Vec<(usize, usize)> {
    let max_splits = config.max_splits().unwrap_or(8);
    let mut splits = Vec::new();
    let mut offset = 0;
    for seg_idx in 0..max_splits {
        if offset >= payload.len() {
            break;
        }
        let target = config
            .length_for_segment(seg_idx)
            .unwrap_or(payload.len() - offset);
        let end = (offset + target).min(payload.len());
        if end > offset {
            splits.push((offset, end));
            offset = end;
        }
    }
    if offset < payload.len() {
        if let Some(last) = splits.last_mut() {
            last.1 = payload.len();
        } else {
            splits.push((0, payload.len()));
        }
    }
    splits
}

/// Split at SNI label "." boundaries (legacy mode).
fn compute_split_by_sni(
    payload: &[u8], sni: &SniLocation,
) -> Vec<(usize, usize)> {
    let sni_bytes = &payload[sni.offset..sni.offset + sni.length];
    let sni_str = match std::str::from_utf8(sni_bytes) {
        Ok(s) => s,
        Err(_) => {
            let mid = sni.offset + sni.length / 2;
            return vec![
                (0, sni.offset),
                (sni.offset, mid),
                (mid, payload.len()),
            ];
        },
    };
    let labels: Vec<&str> = sni_str.split('.').collect();
    if labels.len() < 2 {
        let mid = sni.offset + sni.length / 2;
        return vec![(0, sni.offset), (sni.offset, mid), (mid, payload.len())];
    }
    let mut points = vec![0, sni.offset];
    let mut cur = sni.offset;
    for (i, label) in labels.iter().enumerate() {
        let split_at = if label.is_empty() { 0 } else { label.len() / 2 };
        cur += split_at;
        points.push(cur);
        cur += label.len() - split_at;
        if i < labels.len() - 1 {
            cur += 1;
        }
    }
    points.push(payload.len());
    points.sort();
    points.dedup();
    let mut ranges = Vec::new();
    for i in 0..points.len() - 1 {
        if points[i] < points[i + 1] {
            ranges.push((points[i], points[i + 1]));
        }
    }
    ranges
}

/// A wrapper around `TcpStream` that fragments the first TLS ClientHello
/// write to evade DPI SNI matching.
///
/// Implements `Read + Write` so it can be passed to `SslStream::new()`.
/// After the first `write()`, all I/O passes through unchanged.
pub struct FragmentTcpStream<S> {
    inner: S,
    #[cfg(unix)]
    fd: Option<std::os::fd::RawFd>,
    config: Option<FragmentConfig>,
    first_write_done: bool,
}

#[cfg(unix)]
impl<S: std::os::fd::AsRawFd> FragmentTcpStream<S> {
    pub fn new(inner: S, config: Option<FragmentConfig>) -> Self {
        Self {
            fd: Some(inner.as_raw_fd()),
            config,
            first_write_done: false,
            inner,
        }
    }

    /// Construct with ACK detection and a `FragmentConfig` (enhanced mode).
    pub fn with_config(inner: S, config: FragmentConfig) -> Self {
        Self {
            fd: Some(inner.as_raw_fd()),
            config: Some(config),
            first_write_done: false,
            inner,
        }
    }
}

impl<S> FragmentTcpStream<S> {
    /// Construct without ACK detection (sleep fallback always).
    pub fn new_no_ack(inner: S, config: Option<FragmentConfig>) -> Self {
        Self {
            #[cfg(unix)]
            fd: None,
            config,
            first_write_done: false,
            inner,
        }
    }

    /// Construct without ACK detection, with a `FragmentConfig` (enhanced mode).
    pub fn new_no_ack_with_config(inner: S, config: FragmentConfig) -> Self {
        Self {
            #[cfg(unix)]
            fd: None,
            config: Some(config),
            first_write_done: false,
            inner,
        }
    }

    /// Get a reference to the underlying stream.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Get a mutable reference to the underlying stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: Read> Read for FragmentTcpStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl<S: Write> Write for FragmentTcpStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.first_write_done {
            self.first_write_done = true;

            if let Some(config) = &self.config
                && let Some(sni) = find_sni_location(buf) {
                    let splits = compute_split_points(buf, &sni, config);

                    log::debug!(
                        "tls fragment: splitting ClientHello ({} bytes) into {} segments, SNI at offset {} len {}",
                        buf.len(),
                        splits.len(),
                        sni.offset,
                        sni.length,
                    );

                    let mut total_written = 0;
                    for (i, (start, end)) in splits.iter().enumerate() {
                        let chunk = &buf[*start..*end];
                        if chunk.is_empty() {
                            continue;
                        }
                        self.inner.write_all(chunk)?;
                        self.inner.flush()?;
                        total_written += chunk.len();
                        if i < splits.len() - 1 {
                            #[cfg(unix)]
                            {
                                if let Some(fd) = self.fd {
                                    wait_for_ack(fd);
                                } else {
                                    // No fd available - sleep fallback.
                                    std::thread::sleep(
                                        config.delay_for_segment(i).unwrap_or(
                                            Duration::from_millis(
                                                FRAGMENT_SLEEP_DELAY_MS,
                                            ),
                                        ),
                                    );
                                }
                            }
                            #[cfg(not(unix))]
                            {
                                std::thread::sleep(
                                    config.delay_for_segment(i).unwrap_or(
                                        Duration::from_millis(
                                            FRAGMENT_SLEEP_DELAY_MS,
                                        ),
                                    ),
                                );
                            }
                        }
                    }
                    return Ok(total_written);
                }
        }

        // Not a TLS ClientHello, first write already done, or fragment
        // disabled — pass through.
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
// ---------------------------------------------------------------------------
// AsyncFragmentStream - async wrapper for tokio_boring
// ---------------------------------------------------------------------------
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

/// Async wrapper that fragments the first TLS ClientHello write.
///
/// Mirrors [`FragmentTcpStream`] but implements `AsyncRead + AsyncWrite`
/// for use with `tokio_boring::SslStream` on the async WebSocket path.
/// After the first `poll_write`, all I/O passes through unchanged.
#[derive(Debug)]
pub struct AsyncFragmentStream<S> {
    inner: S,
    config: Option<FragmentConfig>,
    first_write_done: bool,
    state: AsyncFragmentState,
}

#[derive(Debug)]
enum AsyncFragmentState {
    Idle,
    Writing {
        buf: Vec<u8>,
        chunks: Vec<(usize, usize)>,
        current: usize,
    },
    Sleeping {
        buf: Vec<u8>,
        chunks: Vec<(usize, usize)>,
        current: usize,
        sleep: Pin<Box<Sleep>>,
    },
    Done,
}

impl<S> AsyncFragmentStream<S> {
    pub fn new(inner: S, config: Option<&FragmentConfig>) -> Self {
        Self {
            inner,
            config: config.cloned(),
            first_write_done: false,
            state: AsyncFragmentState::Idle,
        }
    }

    /// Get a reference to the underlying stream.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    /// Get a mutable reference to the underlying stream.
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for AsyncFragmentStream<S> {
    fn poll_read(
        self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AsyncFragmentStream<S> {
    fn poll_write(
        self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();

        if this.first_write_done || this.config.is_none() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        let config = this.config.clone().unwrap();

        loop {
            match &mut this.state {
                AsyncFragmentState::Idle => {
                    if let Some(sni) = find_sni_location(buf) {
                        let chunks = compute_split_points(buf, &sni, &config);
                        log::debug!(
                            "tls fragment (async): splitting ClientHello ({}B) into {} segments",
                            buf.len(),
                            chunks.len(),
                        );
                        this.state = AsyncFragmentState::Writing {
                            buf: buf.to_vec(),
                            chunks,
                            current: 0,
                        };
                    } else {
                        this.first_write_done = true;
                        this.state = AsyncFragmentState::Done;
                        return Pin::new(&mut this.inner).poll_write(cx, buf);
                    }
                },
                AsyncFragmentState::Writing {
                    buf,
                    chunks,
                    current,
                } => {
                    if *current >= chunks.len() {
                        let total = buf.len();
                        this.first_write_done = true;
                        this.state = AsyncFragmentState::Done;
                        return Poll::Ready(Ok(total));
                    }
                    let (start, end) = chunks[*current];
                    let chunk = &buf[start..end];
                    if chunk.is_empty() {
                        *current += 1;
                        continue;
                    }
                    match Pin::new(&mut this.inner).poll_write(cx, chunk) {
                        Poll::Ready(Ok(n)) => {
                            if n < chunk.len() {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "fragment: partial write",
                                )));
                            }
                            match Pin::new(&mut this.inner).poll_flush(cx) {
                                Poll::Ready(Ok(())) => {},
                                Poll::Ready(Err(e)) => {
                                    return Poll::Ready(Err(e));
                                },
                                Poll::Pending => return Poll::Pending,
                            }
                            *current += 1;
                            if *current < chunks.len() {
                                let b = std::mem::take(buf);
                                let c = std::mem::take(chunks);
                                this.state = AsyncFragmentState::Sleeping {
                                    buf: b,
                                    chunks: c,
                                    current: *current,
                                    sleep: Box::pin(tokio::time::sleep(
                                        config
                                            .delay_for_segment(*current)
                                            .unwrap_or(Duration::from_millis(
                                                FRAGMENT_SLEEP_DELAY_MS,
                                            )),
                                    )),
                                };
                            }
                        },
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                },
                AsyncFragmentState::Sleeping {
                    sleep,
                    buf,
                    chunks,
                    current,
                } => match sleep.as_mut().poll(cx) {
                    Poll::Ready(()) => {
                        let b = std::mem::take(buf);
                        let c = std::mem::take(chunks);
                        this.state = AsyncFragmentState::Writing {
                            buf: b,
                            chunks: c,
                            current: *current,
                        };
                    },
                    Poll::Pending => return Poll::Pending,
                },
                AsyncFragmentState::Done => {
                    return Pin::new(&mut this.inner).poll_write(cx, buf);
                },
            }
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>, cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>, cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// Mock stream that records all writes.
    struct MockStream {
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl Read for MockStream {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Ok(0)
        }
    }

    impl Write for MockStream {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.writes.lock().unwrap().push(buf.to_vec());
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn build_client_hello_with_sni(domain: &str) -> Vec<u8> {
        let domain_bytes = domain.as_bytes();
        let sni_entry_len = 1 + 2 + domain_bytes.len();
        let sni_list_len = sni_entry_len;
        let sni_ext_data_len = 2 + sni_list_len;
        let ext_total = 4 + sni_ext_data_len;

        let mut extensions = Vec::new();
        extensions.extend_from_slice(&u16::to_be_bytes(ext_total as u16));
        extensions.extend_from_slice(&u16::to_be_bytes(0x0000));
        extensions.extend_from_slice(&u16::to_be_bytes(sni_ext_data_len as u16));
        extensions.extend_from_slice(&u16::to_be_bytes(sni_list_len as u16));
        extensions.push(0x00);
        extensions
            .extend_from_slice(&u16::to_be_bytes(domain_bytes.len() as u16));
        extensions.extend_from_slice(domain_bytes);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0u8; 32]);
        body.push(0x00);
        body.extend_from_slice(&u16::to_be_bytes(2));
        body.extend_from_slice(&[0xc0, 0x2c]);
        body.push(0x01);
        body.push(0x00);
        body.extend_from_slice(&extensions);

        let body_len = body.len();
        let mut handshake = vec![
            0x01,
            (body_len >> 16) as u8,
            (body_len >> 8) as u8,
            body_len as u8,
        ];
        handshake.extend_from_slice(&body);

        let rec_len = handshake.len();
        let mut record = Vec::new();
        record.push(0x16);
        record.push(0x03);
        record.push(0x01);
        record.extend_from_slice(&u16::to_be_bytes(rec_len as u16));
        record.extend_from_slice(&handshake);

        record
    }

    #[test]
    fn find_sni_in_client_hello() {
        let hello = build_client_hello_with_sni("proxy.example.com");
        let loc = find_sni_location(&hello).expect("should find SNI");
        let name =
            std::str::from_utf8(&hello[loc.offset..loc.offset + loc.length])
                .unwrap();
        assert_eq!(name, "proxy.example.com");
    }

    #[test]
    fn no_sni_in_non_tls() {
        assert!(
            find_sni_location(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").is_none()
        );
    }

    #[test]
    fn fragment_writes_multiple_chunks() {
        let hello = build_client_hello_with_sni("proxy.example.com");
        let writes = Arc::new(Mutex::new(Vec::new()));
        let mock = MockStream {
            writes: writes.clone(),
        };
        let mut stream =
            FragmentTcpStream::new_no_ack(mock, Some(FragmentConfig::default()));

        stream.write_all(&hello).unwrap();

        let recorded = writes.lock().unwrap();
        assert!(
            recorded.len() >= 2,
            "should write multiple chunks: got {}",
            recorded.len()
        );
        // Reassemble and verify completeness.
        let total: Vec<u8> = recorded.iter().flatten().cloned().collect();
        assert_eq!(total, hello);
    }

    #[test]
    fn passthrough_non_tls() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let mock = MockStream {
            writes: writes.clone(),
        };
        let mut stream =
            FragmentTcpStream::new_no_ack(mock, Some(FragmentConfig::default()));

        let payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        stream.write_all(payload).unwrap();

        let recorded = writes.lock().unwrap();
        assert_eq!(
            recorded.len(),
            1,
            "non-TLS should pass through as single write"
        );
        assert_eq!(recorded[0], payload);
    }

    #[test]
    fn only_first_write_fragmented() {
        let hello = build_client_hello_with_sni("proxy.example.com");
        let writes = Arc::new(Mutex::new(Vec::new()));
        let mock = MockStream {
            writes: writes.clone(),
        };
        let mut stream =
            FragmentTcpStream::new_no_ack(mock, Some(FragmentConfig::default()));

        // First write: ClientHello → fragmented.
        stream.write_all(&hello).unwrap();
        let first_count = writes.lock().unwrap().len();
        assert!(first_count >= 2);

        // Second write: random data → single write.
        stream.write_all(b"subsequent data").unwrap();
        let total = writes.lock().unwrap().len();
        assert_eq!(total, first_count + 1);
    }

    #[test]
    fn single_label_sni_splits_at_midpoint() {
        let hello = build_client_hello_with_sni("localhost");
        let loc = find_sni_location(&hello).unwrap();
        let splits =
            compute_split_points(&hello, &loc, &FragmentConfig::default());
        assert!(splits.len() >= 2);
    }
}

// ---------------------------------------------------------------------------
// ObfuscationLayer trait implementation
// ---------------------------------------------------------------------------

use crate::obfuscation::{ObfContext, ObfuscationLayer};

#[async_trait::async_trait]
impl ObfuscationLayer for FragmentConfig {
    async fn pre_send(
        &mut self, data: &[u8], _ctx: &ObfContext<'_>,
    ) -> io::Result<Vec<u8>> {
        // FragmentConfig acts at the TCP layer (TLS ClientHello fragmentation),
        // it does not modify the payload at the data layer, just passes it through
        Ok(data.to_vec())
    }

    async fn post_recv(
        &mut self, data: &[u8], _ctx: &ObfContext<'_>,
    ) -> io::Result<Vec<u8>> {
        Ok(data.to_vec())
    }

    fn name(&self) -> &'static str {
        "tls-fragment"
    }
}

// ---------------------------------------------------------------------------
// ObfuscationLayer trait tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod obfuscation_trait_tests {
    use super::*;
    use crate::obfuscation::{ObfContext, ObfuscationLayer};

    #[tokio::test]
    async fn fragment_impl_obfuscation_layer() {
        let mut frag = FragmentConfig::default();
        let ctx = ObfContext {
            request_url: None,
            is_first: true,
            seq: None,
            response_headers: None,
        };
        let data = b"test data";
        let out = frag.pre_send(data, &ctx).await.unwrap();
        assert_eq!(out, data); // FragmentConfig passes data through unchanged
    }
}
