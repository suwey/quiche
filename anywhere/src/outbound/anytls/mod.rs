// AnyTLS outbound client.
// TLS-based multiplexed proxy protocol with traffic padding.

use std::collections::HashMap;
use std::io::Write;
use std::net::Shutdown;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;
use std::time::Instant;

use async_trait::async_trait;
use tokio::sync::mpsc;

use crate::config::OutboundConfig;
use crate::inbound::Destination;
use crate::outbound::OutboundClient;
use crate::outbound::common::TlsDialParams;
use crate::outbound::common::TlsStream;
use crate::outbound::common::connect_tcp_bypass_sync;
use crate::outbound::common::create_tls_stream;
use crate::outbound::common::resolve_sni;
use crate::protocol::anytls as proto;
use crate::relay::PacketRelay;
use crate::relay::StreamRelay;
use crate::tlsfragment::FragmentConfig;

use crate::protocol::uot;
use uot::UotPacketRelay;
use uot::encode_request;
use uot::uot_magic_address_with_port as magic_address_with_port;

/// A session is dead once a HEART_REQUEST goes unanswered for this long.
/// The io loop reads with a 3 s timeout and heartbeats on every idle tick,
/// so this budget allows several missed heartbeat round-trips. Without it,
/// a black-holed TCP connection (sleep/wake, NAT expiry, silent drops)
/// keeps serving new streams until the OS retransmission timeout (minutes).
const HEART_DEAD_AFTER: Duration = Duration::from_secs(15);

/// How long a session that has not finished TCP+TLS+auth is still worth
/// handing out. `create_session_inner` connects in the background with a
/// 5 s TCP connect timeout, so an un-ready session older than this will
/// never come up.
const CONNECT_GRACE: Duration = Duration::from_secs(15);

/// Sessions that never sent packet #1 (settings + first SYN) produce no
/// heartbeat traffic, so their liveness cannot be probed. Presume them
/// stale after this long and let the pool recreate on demand.
const UNSTARTED_FRESH_WINDOW: Duration = Duration::from_secs(120);

// Re-import shared protocol primitives.
use proto::CHECK_MARK;
use proto::CMD_ALERT;
use proto::CMD_FIN;
use proto::CMD_HEART_REQUEST;
use proto::CMD_HEART_RESPONSE;
use proto::CMD_PSH;
use proto::CMD_SERVER_SETTINGS;
use proto::CMD_SETTINGS;
use proto::CMD_SYN;
use proto::CMD_SYNACK;
use proto::CMD_UPDATE_PADDING_SCHEME;
use proto::CMD_WASTE;
use proto::DEFAULT_PADDING_SCHEME;
use proto::LcgGen;
use proto::PaddingFactory;
use proto::cmd_name;
use proto::encode_frame;
use proto::encode_target;
use proto::read_frame_blocking;

/// Process-wide padding cache shared across all sessions of one client.
///
/// When the server sends `CMD_UPDATE_PADDING_SCHEME`, the new scheme is
/// stored here so that subsequent sessions can skip the update round-trip
/// and start with the correct padding immediately.
struct PaddingCache {
    /// Raw scheme text (same format as `DEFAULT_PADDING_SCHEME`).
    raw: Vec<u8>,
    /// Pre-computed MD5 hex digest of `raw`.
    md5: String,
}
impl PaddingCache {
    fn from_default() -> Self {
        Self::from_raw(DEFAULT_PADDING_SCHEME.as_bytes().to_vec())
    }

    fn from_raw(raw: Vec<u8>) -> Self {
        let md5 = Self::compute_md5(&raw);
        Self { raw, md5 }
    }

    fn compute_md5(raw: &[u8]) -> String {
        PaddingFactory::md5_hex(raw)
    }

    fn md5(&self) -> &str {
        &self.md5
    }

    fn update(&mut self, raw: Vec<u8>) {
        self.md5 = Self::compute_md5(&raw);
        self.raw = raw;
    }
}

// ========== Helpers ==========

enum ControlFrame {
    Fin(u32),
}
enum OutboundMsg {
    StreamData(u32, Vec<u8>),
    RawFrame(Vec<u8>),
    OpenStream { sid: u32, target: Vec<u8> },
}
struct IoThread {
    data_tx: mpsc::UnboundedSender<Vec<u8>>,
    /// Set to true on the first PSH for this stream. Lets the FIN handler
    /// distinguish "rejected before any data" (turn into an error) from
    /// "normal EOF after data" (return Ok(0)).
    received_any: Arc<AtomicBool>,
    /// Set when the server explicitly rejects the stream (SYNACK with
    /// payload, or FIN before any PSH). Read by `StreamHandle::read` to
    /// surface a real error instead of a silent EOF.
    error: Arc<StdMutex<Option<String>>>,
}

/// Shared mutable state between the IO thread and all streams on a session.
struct SessionInner {
    outbound_tx: mpsc::UnboundedSender<OutboundMsg>,
    control_tx: mpsc::UnboundedSender<ControlFrame>,
    streams: StdMutex<HashMap<u32, IoThread>>,
    next_sid: AtomicU32,
    active_streams: AtomicU32,
    closed: AtomicBool,
    padding: StdMutex<PaddingFactory>,
    /// Set once TCP+TLS+auth completed (the spawn_blocking task connects in
    /// the background, so a freshly created session is not usable yet).
    ready: AtomicBool,
    /// Set once packet #1 (settings + first SYN) went out — heartbeat
    /// traffic only starts after this.
    started: AtomicBool,
    /// Last time any frame was received from the server. Drives the
    /// heartbeat dead-detection in the io loop and the pool's liveness gate.
    last_server_frame: StdMutex<Option<Instant>>,
    /// Monotonic creation time; used to expire never-started sessions.
    created_at: Instant,
}

impl SessionInner {
    fn touch_server_frame(&self) {
        *self.last_server_frame.lock().unwrap() = Some(Instant::now());
    }

    /// Error out every open stream and close their channels. Called when a
    /// session dies so relays blocked in `read()` get an error immediately
    /// instead of hanging forever on a dead connection.
    fn fail_all_streams(&self, msg: &str) {
        let mut map = self.streams.lock().unwrap();
        if map.is_empty() {
            return;
        }
        let n = map.len();
        for (_, entry) in map.drain() {
            *entry.error.lock().unwrap() = Some(msg.to_string());
            // Dropping data_tx closes the channel: the stream's next
            // read() returns None and surfaces the error above.
            drop(entry.data_tx);
        }
        self.active_streams.fetch_sub(n as u32, SeqCst);
    }

    /// Mark the session dead: stop the io thread and fail every stream.
    fn mark_dead(&self, reason: &str) {
        log::debug!("{reason}");
        self.closed.store(true, SeqCst);
        self.fail_all_streams(reason);
    }

    /// Pool-side liveness gate. Returns false for sessions that are closed,
    /// still connecting past [`CONNECT_GRACE`], heartbeat-dead, or never
    /// started and older than [`UNSTARTED_FRESH_WINDOW`]. Detected-dead
    /// sessions are marked dead as a side effect so their io threads exit
    /// and their streams get errors instead of hanging.
    fn check_usable(&self, now: Instant) -> bool {
        if self.closed.load(SeqCst) {
            return false;
        }
        if !self.ready.load(SeqCst) {
            if now.duration_since(self.created_at) >= CONNECT_GRACE {
                self.mark_dead("anytls session: connect never finished");
                return false;
            }
            return true;
        }
        if self.started.load(SeqCst) {
            // Heartbeats are flowing — the server must keep answering.
            let last = *self.last_server_frame.lock().unwrap();
            match last {
                Some(t) if now.duration_since(t) < HEART_DEAD_AFTER => true,
                _ => {
                    self.mark_dead("anytls session: heartbeat timeout");
                    false
                },
            }
        } else if now.duration_since(self.created_at)
            >= UNSTARTED_FRESH_WINDOW
        {
            self.mark_dead("anytls session: stale, never started");
            false
        } else {
            true
        }
    }
}

/// A handle to one TLS connection (one session). Holds the Arc-shared inner
/// state used by the IO thread and all streams on this session.
struct SessionHandle {
    inner: Arc<SessionInner>,
}

impl SessionHandle {
    /// Open a new stream on this session. Sends SYN + PSH(target) atomically
    /// through the IO thread's outbound channel. anytls does NOT send a
    /// success-SYNACK, so we return immediately; errors surface through
    /// `StreamHandle::read` via the per-stream `error` slot.
    ///
    /// Server behavior (observed against upstream sing-box server):
    ///   - success: no SYNACK at all, just CMD_PSH with data when ready
    ///   - reject : either CMD_SYNACK with payload (error message), or CMD_FIN
    ///     before any CMD_PSH
    ///
    /// Do NOT add an `await` on a "synack arrived" notifier here — it will
    /// hang on the success path. See memory `anytls-synack-success-silent`.
    fn open_stream(&self, target: &str) -> std::io::Result<StreamHandle> {
        let sid = self.inner.next_sid.fetch_add(1, SeqCst) + 1;
        let target_enc = encode_target(target)?;

        let (data_tx, data_rx) = mpsc::unbounded_channel();
        let received_any = Arc::new(AtomicBool::new(false));
        let error: Arc<StdMutex<Option<String>>> = Arc::new(StdMutex::new(None));

        self.inner.streams.lock().unwrap().insert(
            sid,
            IoThread {
                data_tx,
                received_any: received_any.clone(),
                error: error.clone(),
            },
        );

        self.inner.active_streams.fetch_add(1, SeqCst);

        if self
            .inner
            .outbound_tx
            .send(OutboundMsg::OpenStream {
                sid,
                target: target_enc,
            })
            .is_err()
        {
            self.inner.streams.lock().unwrap().remove(&sid);
            self.inner.active_streams.fetch_sub(1, SeqCst);
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "session closed",
            ));
        }

        Ok(StreamHandle {
            sid,
            data_rx,
            pending: Vec::new(),
            outbound_tx: self.inner.outbound_tx.clone(),
            control_tx: self.inner.control_tx.clone(),
            inner: self.inner.clone(),
            error,
        })
    }
}

pub(crate) struct StreamHandle {
    sid: u32,
    data_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    outbound_tx: mpsc::UnboundedSender<OutboundMsg>,
    control_tx: mpsc::UnboundedSender<ControlFrame>,
    inner: Arc<SessionInner>,
    pending: Vec<u8>,
    error: Arc<StdMutex<Option<String>>>,
}

impl StreamHandle {
    pub(super) async fn read(
        &mut self, buf: &mut [u8],
    ) -> std::io::Result<usize> {
        if !self.pending.is_empty() {
            let n = self.pending.len().min(buf.len());
            buf[..n].copy_from_slice(&self.pending[..n]);
            self.pending.drain(..n);
            return Ok(n);
        }
        match self.data_rx.recv().await {
            Some(data) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                if n < data.len() {
                    self.pending.extend_from_slice(&data[n..]);
                }
                Ok(n)
            },
            None => {
                if let Some(msg) = self.error.lock().unwrap().take() {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        format!("anytls stream rejected: {msg}"),
                    ))
                } else {
                    Ok(0)
                }
            },
        }
    }

    pub(super) fn write(&self, buf: &[u8]) -> std::io::Result<usize> {
        self.outbound_tx
            .send(OutboundMsg::StreamData(self.sid, buf.to_vec()))
            .map_err(|_| {
                std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed")
            })?;
        Ok(buf.len())
    }

    pub(super) async fn close(&self) {
        // Remove from streams map immediately so the slot is freed even
        // if the server never sends FIN back (network drop, server bug).
        // The IoThread's data_tx sender is dropped here, which closes the
        // channel — any subsequent read() on this stream returns EOF.
        let removed = {
            let mut map = self.inner.streams.lock().unwrap();
            map.remove(&self.sid)
        };
        if removed.is_some() {
            self.inner.active_streams.fetch_sub(1, SeqCst);
        }
        let _ = self.control_tx.send(ControlFrame::Fin(self.sid));
    }
}

// ========== Session Pool ==========

/// Pool configuration sourced from [`OutboundConfig`].
#[derive(Clone, Debug)]
struct SessionPoolConfig {
    /// How often the background cleanup task runs.
    check_interval: Duration,
    /// Sessions idle longer than this are eligible for removal.
    idle_timeout: Duration,
    /// Minimum number of sessions to keep alive in the pool.
    min_idle: usize,
}

impl SessionPoolConfig {
    /// Build pool config from the outbound config, falling back to defaults:
    /// - `idle_session_check_interval`: 60 s
    /// - `idle_session_timeout`: 180 s
    /// - `min_idle_session`: 2
    fn from_outbound_config(cfg: &OutboundConfig) -> Self {
        let check_interval =
            Duration::from_secs(cfg.idle_session_check_interval.unwrap_or(60));
        let idle_timeout =
            Duration::from_secs(cfg.idle_session_timeout.unwrap_or(180));
        let min_idle = cfg.min_idle_session.unwrap_or(2);
        log::debug!(
            "anytls pool: check_interval={:?} idle_timeout={:?} min_idle={}",
            check_interval,
            idle_timeout,
            min_idle,
        );
        Self {
            check_interval,
            idle_timeout,
            min_idle,
        }
    }
}

struct SessionPoolEntry {
    handle: SessionHandle,
    idle_since: Option<std::time::Instant>,
    /// Monotonic session sequence number (per pool). The protocol prefers
    /// reusing the newest (highest-Seq) idle session.
    seq: u64,
}

struct SessionPool {
    entries: StdMutex<Vec<SessionPoolEntry>>,
    config: SessionPoolConfig,
    cleanup_abort: StdMutex<Option<tokio::task::AbortHandle>>,
    /// Source of monotonic session sequence numbers.
    next_seq: StdMutex<u64>,
}

impl SessionPool {
    fn new(config: SessionPoolConfig) -> Arc<Self> {
        Arc::new(Self {
            entries: StdMutex::new(Vec::new()),
            config,
            cleanup_abort: StdMutex::new(None),
            next_seq: StdMutex::new(0),
        })
    }

    /// Allocate the next monotonic session Seq for this pool.
    fn alloc_seq(&self) -> u64 {
        let mut g = self.next_seq.lock().unwrap();
        let s = *g;
        *g += 1;
        s
    }

    /// Get a live session from the pool, or create one via `factory`.
    /// Max concurrent streams multiplexed onto one session before we open a
    /// fresh one. Bounds head-of-line blocking without defeating reuse.
    /// NOTE: Hardcoded - not configurable via TOML.
    const MAX_STREAMS_PER_SESSION: u32 = 16;

    /// Get a live session from the pool, or create one via `factory`.
    /// Dead sessions are purged lazily. Per the protocol, we reuse the
    /// newest (highest Seq) live session for multiplexing — whether it is
    /// currently idle or already carrying streams. Only once a session hits
    /// `MAX_STREAMS_PER_SESSION` do we open a new one.
    fn acquire(
        &self, factory: impl FnOnce() -> std::io::Result<SessionHandle>,
    ) -> std::io::Result<SessionHandle> {
        let mut entries = self.entries.lock().unwrap();

        // Remove dead/stale sessions. check_usable also marks freshly
        // detected corpses (heartbeat timeout, connect never finished) so
        // their io threads exit and their streams get errors.
        let now = std::time::Instant::now();
        entries.retain(|e| e.handle.inner.check_usable(now));

        // Prefer the highest-Seq live session that still has headroom.
        let mut best: Option<usize> = None;
        for (i, entry) in entries.iter().enumerate() {
            if entry.handle.inner.active_streams.load(SeqCst)
                >= Self::MAX_STREAMS_PER_SESSION
            {
                continue;
            }
            match best {
                Some(bi) if entry.seq <= entries[bi].seq => {},
                _ => best = Some(i),
            }
        }
        if let Some(i) = best {
            entries[i].idle_since = None;
            return Ok(SessionHandle {
                inner: entries[i].handle.inner.clone(),
            });
        }

        // No live session with headroom — create a new session.
        let handle = factory()?;
        entries.push(SessionPoolEntry {
            handle: SessionHandle {
                inner: handle.inner.clone(),
            },
            idle_since: None,
            seq: self.alloc_seq(),
        });
        Ok(handle)
    }

    /// Background cleanup: evict timed-out sessions, replenish to
    /// `min_idle`, create sessions if pool is empty.
    fn cleanup(&self, factory: impl Fn() -> std::io::Result<SessionHandle>) {
        let mut entries = self.entries.lock().unwrap();

        // Sort by idle_since descending (longest-idle first).
        entries.sort_by(|a, b| match (&a.idle_since, &b.idle_since) {
            (Some(ta), Some(tb)) => tb.cmp(ta),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => std::cmp::Ordering::Equal,
        });

        let mut to_remove = Vec::new();
        let now = std::time::Instant::now();
        // Only healthy sessions count toward min_idle, so dead ones (closed,
        // heartbeat-dead, connect never finished) are evicted unconditionally
        // and the replenish below can actually replace them.
        let mut alive = 0usize;

        for (i, entry) in entries.iter().enumerate() {
            if !entry.handle.inner.check_usable(now) {
                to_remove.push(i);
                continue;
            }
            alive += 1;
            if let Some(idle) = entry.idle_since
                && now.duration_since(idle) >= self.config.idle_timeout
                    && alive > self.config.min_idle
                {
                    log::debug!(
                        "anytls pool: removing idle session ({:.0?} idle)",
                        now.duration_since(idle)
                    );
                    to_remove.push(i);
                    alive = alive.saturating_sub(1);
                }
        }

        // Remove in reverse to keep indices valid. mark_dead is a no-op for
        // already-dead sessions and closes idle-evicted ones (their io
        // threads exit within one read timeout).
        for i in to_remove.into_iter().rev() {
            let entry = entries.remove(i);
            entry.handle.inner.mark_dead("anytls pool: session evicted");
        }

        // Replenish if below min_idle (or empty).
        let target = self.config.min_idle.max(1);
        while entries.len() < target {
            match factory() {
                Ok(handle) => {
                    entries.push(SessionPoolEntry {
                        handle: SessionHandle {
                            inner: handle.inner.clone(),
                        },
                        idle_since: Some(std::time::Instant::now()),
                        seq: self.alloc_seq(),
                    });
                    log::debug!(
                        "anytls pool: replenished (now {} sessions)",
                        entries.len()
                    );
                },
                Err(e) => {
                    log::debug!("anytls pool: replenish failed: {e}");
                    break;
                },
            }
        }

        // Mark any in-use sessions that became idle.
        for entry in entries.iter_mut() {
            if entry.idle_since.is_none()
                && entry.handle.inner.active_streams.load(SeqCst) == 0
            {
                entry.idle_since = Some(std::time::Instant::now());
            }
        }
    }

    /// Spawn the periodic cleanup background task.
    fn spawn_cleanup(
        self: &Arc<Self>,
        factory: impl Fn() -> std::io::Result<SessionHandle> + Send + Sync + 'static,
    ) {
        let pool = Arc::clone(self);
        let interval = self.config.check_interval;
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                pool.cleanup(&factory);
            }
        });
        *self.cleanup_abort.lock().unwrap() = Some(handle.abort_handle());
    }

    /// Close all sessions and cancel the cleanup task.
    fn shutdown(&self) {
        let mut entries = self.entries.lock().unwrap();
        for entry in entries.drain(..) {
            entry.handle.inner.mark_dead("anytls pool shutdown");
        }
        if let Some(abort) = self.cleanup_abort.lock().unwrap().take() {
            abort.abort();
        }
    }
}

// ========== Blocking I/O ==========

fn write_padded(
    stream: &mut TlsStream, mut data: Vec<u8>,
    padding: &StdMutex<PaddingFactory>, pkt: u32,
) -> std::io::Result<()> {
    let pf = padding.lock().unwrap();
    if pkt >= pf.stop() {
        drop(pf);
        stream.write_all(&data)?;
        stream.flush()?;
        return Ok(());
    }
    let sizes = pf.generate_sizes(pkt);
    drop(pf);
    if sizes.is_empty() {
        stream.write_all(&data)?;
        stream.flush()?;
        return Ok(());
    }
    for &size in &sizes {
        let remain = data.len();
        if size == CHECK_MARK {
            if remain == 0 {
                break;
            }
            continue;
        }
        let size = size.max(0) as usize;
        if remain > size {
            let rest = data.split_off(size);
            stream.write_all(&data)?;
            data = rest;
        } else if remain > 0 {
            let pad_len = size.saturating_sub(remain).saturating_sub(7);
            if pad_len > 0 {
                let mut pad = vec![0u8; 7 + pad_len];
                pad[0] = CMD_WASTE;
                pad[5..7].copy_from_slice(&(pad_len as u16).to_be_bytes());
                data.extend_from_slice(&pad);
            }
            stream.write_all(&data)?;
            data.clear();
        } else {
            let mut pad = vec![0u8; 7 + size];
            pad[0] = CMD_WASTE;
            pad[5..7].copy_from_slice(&(size as u16).to_be_bytes());
            stream.write_all(&pad)?;
        }
    }
    if !data.is_empty() {
        stream.write_all(&data)?;
    }
    stream.flush()?;
    Ok(())
}

fn handle_blocking_frame(
    cmd: u8, sid: u32, data: Vec<u8>, inner: &SessionInner,
    padding_cache: Option<&Arc<StdMutex<PaddingCache>>>,
) {
    let outbound_tx = &inner.outbound_tx;
    match cmd {
        CMD_PSH => {
            let map = inner.streams.lock().unwrap();
            if let Some(entry) = map.get(&sid) {
                entry.received_any.store(true, SeqCst);
                let _ = entry.data_tx.send(data);
            }
        },
        CMD_SYNACK => {
            // anytls only emits SYNACK on error; success is silent (or, in
            // some server versions, an empty SYNACK we deliberately ignore).
            // Treat any non-empty payload as a server-side rejection.
            if !data.is_empty() {
                let mut map = inner.streams.lock().unwrap();
                if let Some(entry) = map.remove(&sid) {
                    *entry.error.lock().unwrap() =
                        Some(String::from_utf8_lossy(&data).to_string());
                    drop(entry.data_tx);
                    drop(map);
                    inner.active_streams.fetch_sub(1, SeqCst);
                }
            }
        },
        CMD_FIN => {
            let mut map = inner.streams.lock().unwrap();
            if let Some(entry) = map.remove(&sid) {
                if !entry.received_any.load(SeqCst) {
                    *entry.error.lock().unwrap() =
                        Some("server closed stream before any data".to_string());
                }
                drop(entry.data_tx);
                drop(map);
                // Only decrement if we actually removed an entry — the
                // client-side close() path may have already removed it and
                // decremented.
                inner.active_streams.fetch_sub(1, SeqCst);
            }
        },
        CMD_HEART_RESPONSE => {},
        CMD_HEART_REQUEST => {
            if let Ok(frame) = encode_frame(CMD_HEART_RESPONSE, 0, &[]) {
                let _ = outbound_tx.send(OutboundMsg::RawFrame(frame));
            }
        },
        CMD_UPDATE_PADDING_SCHEME => {
            log::debug!("anytls: received padding scheme update");
            match PaddingFactory::new(&data) {
                Ok(f) => {
                    *inner.padding.lock().unwrap() = f;
                    // Update client-wide cache so new sessions start with
                    // this scheme and skip the update round-trip.
                    if let Some(cache) = padding_cache {
                        cache.lock().unwrap().update(data);
                    }
                },
                Err(e) => log::warn!("anytls padding: {e}"),
            }
        },
        CMD_SERVER_SETTINGS => {
            log::debug!("anytls settings: {}", String::from_utf8_lossy(&data))
        },
        CMD_ALERT => {
            let msg = String::from_utf8_lossy(&data).to_string();
            log::warn!("anytls ALERT: {msg}");
            inner.mark_dead(&format!("server alert: {msg}"));
        },
        _ => {},
    }
}

fn run_io_loop(
    mut stream: TlsStream,
    inner: &SessionInner,
    mut control_rx: mpsc::UnboundedReceiver<ControlFrame>,
    mut outbound_rx: mpsc::UnboundedReceiver<OutboundMsg>,
    padding_cache: Arc<StdMutex<PaddingCache>>,
    // Per protocol, packet #1 must carry cmdSettings AND the first
    // stream's SYN+PSH in a single TLS write. We defer the settings frame
    // into the loop and combine it with the first OpenStream.
    mut initial_settings: Option<Vec<u8>>,
) {
    stream
        .get_mut()
        .get_mut()
        .set_read_timeout(Some(Duration::from_secs(3)))
        .ok();
    // Packet counter == number of client TLS writes. The auth write is
    // packet #0 (sent raw, no padding). The first write inside the loop
    // (settings + first SYN+PSH) is packet #1.
    let mut pkt_counter = 1u32;
    // Set when a HEART_REQUEST goes out; cleared on any frame from the
    // server. If it stays set past HEART_DEAD_AFTER the connection is
    // black-holed and the session is killed (see the WouldBlock arm).
    let mut heart_outstanding: Option<Instant> = None;
    log::debug!("io thread started");
    loop {
        if inner.closed.load(SeqCst) {
            break;
        }

        loop {
            match control_rx.try_recv() {
                Ok(ControlFrame::Fin(sid)) => {
                    if let Ok(frame) = encode_frame(CMD_FIN, sid, &[]) {
                        let pkt = pkt_counter;
                        pkt_counter += 1;
                        if write_padded(&mut stream, frame, &inner.padding, pkt)
                            .is_err()
                        {
                            // Socket is dead — stop instead of spinning on
                            // failed FIN writes until the heartbeat check.
                            break;
                        }
                    }
                },
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    inner.closed.store(true, SeqCst);
                    let _ = stream.get_mut().get_mut().shutdown(Shutdown::Both);
                    return;
                },
            }
        }
        loop {
            match outbound_rx.try_recv() {
                Ok(OutboundMsg::OpenStream { sid, target }) => {
                    log::debug!(
                        "io: send cmd=SYN+PSH sid={sid} len={}",
                        target.len()
                    );
                    if let Ok(syn) = encode_frame(CMD_SYN, sid, &[])
                        && let Ok(psh) = encode_frame(CMD_PSH, sid, &target) {
                            let mut combined =
                                Vec::with_capacity(syn.len() + psh.len());
                            // Protocol: packet #1 must carry cmdSettings AND
                            // the first stream's SYN+PSH in one TLS write.
                            if let Some(settings) = initial_settings.take() {
                                // Packet #1 is going out — heartbeat traffic
                                // (and heartbeat dead-detection) starts here.
                                inner.started.store(true, SeqCst);
                                combined.extend_from_slice(&settings);
                            }
                            combined.extend_from_slice(&syn);
                            combined.extend_from_slice(&psh);
                            let pkt = pkt_counter;
                            pkt_counter += 1;
                            if write_padded(
                                &mut stream,
                                combined,
                                &inner.padding,
                                pkt,
                            )
                            .is_err()
                            {
                                break;
                            }
                        }
                },
                Ok(OutboundMsg::StreamData(sid, data)) => {
                    if let Ok(frame) = encode_frame(CMD_PSH, sid, &data) {
                        let pkt = pkt_counter;
                        pkt_counter += 1;
                        if write_padded(&mut stream, frame, &inner.padding, pkt)
                            .is_err()
                        {
                            break;
                        }
                    }
                },
                Ok(OutboundMsg::RawFrame(frame)) => {
                    let pkt = pkt_counter;
                    pkt_counter += 1;
                    if write_padded(&mut stream, frame, &inner.padding, pkt)
                        .is_err()
                    {
                        break;
                    }
                },
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    inner.closed.store(true, SeqCst);
                    let _ = stream.get_mut().get_mut().shutdown(Shutdown::Both);
                    return;
                },
            }
        }
        match read_frame_blocking(&mut stream) {
            Ok((cmd, sid, data)) => {
                heart_outstanding = None;
                inner.touch_server_frame();
                log::debug!(
                    "io: recv cmd={} sid={sid} len={}",
                    cmd_name(cmd),
                    data.len()
                );
                // NOTE: do NOT advance pkt_counter here. The padding packet
                // index is defined as the client's TLS write count, and reads
                // are the server's packets.
                handle_blocking_frame(
                    cmd,
                    sid,
                    data,
                    inner,
                    Some(&padding_cache),
                );
            },
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                // Do NOT send a heartbeat before the mandatory settings+
                // first-SYN packet (#1) has gone out, or it would steal that
                // index and shift every subsequent padding packet — which
                // the server counts by client write number, causing a
                // frame-size desync (garbage frames, stalls).
                if initial_settings.is_some() {
                    continue;
                }
                let now = std::time::Instant::now();
                match heart_outstanding {
                    // A heartbeat is in flight and nothing came back within
                    // HEART_DEAD_AFTER — the connection is black-holed. Kill
                    // the session now instead of handing out dead streams
                    // until the TCP retransmission timeout (minutes).
                    Some(sent)
                        if now.duration_since(sent) >= HEART_DEAD_AFTER =>
                    {
                        log::debug!(
                            "anytls io: heartbeat unanswered for {HEART_DEAD_AFTER:?}, killing session"
                        );
                        break;
                    },
                    // Heartbeat already in flight — wait for it (or the
                    // deadline) instead of stacking up more.
                    Some(_) => {},
                    None => {
                        if let Ok(frame) =
                            encode_frame(CMD_HEART_REQUEST, 0, &[])
                        {
                            let pkt = pkt_counter;
                            pkt_counter += 1;
                            if write_padded(
                                &mut stream,
                                frame,
                                &inner.padding,
                                pkt,
                            )
                            .is_err()
                            {
                                break;
                            }
                            heart_outstanding = Some(now);
                        }
                    },
                }
            },
            Err(e) => {
                log::debug!("io thread err: {e}");
                break;
            },
        }
    }
    let _ = stream.get_mut().get_mut().shutdown(Shutdown::Both);
    // Wake every stream blocked on this session so their relays fail fast
    // instead of hanging forever after the connection died.
    inner.mark_dead("anytls session closed");
    log::debug!("io thread ended");
}

// ========== Client ==========

/// Everything needed to establish an anytls TLS session — built once at
/// config time and shared by the eager pre-connect, the lazy reconnects
/// and the pool cleanup tasks.
struct SessionParams {
    addr: std::net::SocketAddr,
    sni: String,
    password: String,
    fp: bool,
    insecure: bool,
    /// PQ TLS enforcement (config `pq_tls`): forwarded to every
    /// create_tls_stream dial — `true` fails the session when the
    /// handshake does not negotiate a PQ key-exchange group, `false`
    /// only warns.
    pq_tls: bool,
    fragment: Option<FragmentConfig>,
    /// ECH offer for TLS handshakes (config / grease / none, derived from
    /// `ech` + registry-resolved `ech_config`).
    ech: crate::ech::EchOffer<'static>,
    /// certificate/certificate_pin trust config (None = system-root
    /// verification; inert under insecure).
    trust: Option<Arc<crate::certpin::TrustConfig>>,
    /// Cached padding scheme shared across TCP and UDP sessions.
    padding_cache: Arc<StdMutex<PaddingCache>>,
}

pub struct AnyTlsOutboundClient {
    params: Arc<SessionParams>,
    tcp_pool: Arc<SessionPool>,
    udp_pool: Arc<SessionPool>,
}

impl AnyTlsOutboundClient {
    pub async fn from_config(
        configs: Vec<&OutboundConfig>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let config = configs.first().ok_or("no anytls outbound config")?;
        let server = config.server.as_ref().ok_or("anytls missing server")?;
        let password = config.password.clone().unwrap_or_default();
        let sni = resolve_sni(config).map_err(|e| format!("anytls: {e}"))?;
        let addr = crate::outbound::common::resolve_addr(server)
            .map_err(|e| format!("anytls: {e}"))?;
        let padding_cache = Arc::new(StdMutex::new(PaddingCache::from_default()));

        let fragment = if config.tls_fragment {
            Some(config.tls_fragment_config.clone().unwrap_or_default())
        } else {
            None
        };

        let pool_config = SessionPoolConfig::from_outbound_config(config);
        let tcp_pool = SessionPool::new(pool_config.clone());
        let udp_pool = SessionPool::new(pool_config);
        let ech = crate::ech::EchOffer::for_outbound(
            config.ech,
            config.ech_config.as_deref(),
        );
        let trust = crate::certpin::TrustConfig::from_config(
            config.certificate.as_deref(),
            config.certificate_pin.as_deref(),
        )
        .map_err(|e| format!("anytls: {e}"))?
        .map(Arc::new);
        if trust.is_some() && config.insecure {
            log::warn!(
                "anytls: certificate/certificate_pin ignored (insecure = true)"
            );
        }
        let params = Arc::new(SessionParams {
            addr,
            sni,
            password,
            fp: config.fp,
            insecure: config.insecure,
            pq_tls: config.pq_tls,
            fragment,
            ech,
            trust,
            padding_cache: padding_cache.clone(),
        });

        // Eagerly create one TLS session before TUN comes up, so the
        // initial TCP connection uses normal routing (not TUN). If this
        // fails the session will be lazily re-created on first dial().
        if let Ok(handle) = Self::create_session_inner(&params) {
            tcp_pool.entries.lock().unwrap().push(SessionPoolEntry {
                handle,
                idle_since: Some(std::time::Instant::now()),
                seq: tcp_pool.alloc_seq(),
            });
        }

        let client = Self {
            params,
            tcp_pool,
            udp_pool,
        };

        // Spawn periodic cleanup for both pools.
        client.spawn_pool_cleanup_tasks();

        Ok(client)
    }

    /// Spawn background cleanup tasks for TCP and UDP session pools.
    fn spawn_pool_cleanup_tasks(&self) {
        let params = self.params.clone();
        self.tcp_pool
            .spawn_cleanup(move || Self::create_session_inner(&params));

        let params = self.params.clone();
        self.udp_pool
            .spawn_cleanup(move || Self::create_session_inner(&params));
    }

    /// Create a new TLS session and spawn its IO thread.
    /// Does NOT open the first stream — call `session.open_stream(target)`
    fn create_session(&self) -> std::io::Result<SessionHandle> {
        Self::create_session_inner(&self.params)
    }

    /// Static version of create_session — used both by from_config (eager
    /// pre-connect) and by ensure_session (lazy reconnect).
    fn create_session_inner(
        params: &SessionParams,
    ) -> std::io::Result<SessionHandle> {
        let (control_tx, control_rx) = mpsc::unbounded_channel();
        let (outbound_tx, outbound_rx) = mpsc::unbounded_channel::<OutboundMsg>();

        // Initialize padding from the client-wide cache (avoids update
        // round-trip when reconnecting).
        let cached_raw = params.padding_cache.lock().unwrap().raw.clone();
        let initial_padding = PaddingFactory::new(&cached_raw)
            .unwrap_or_else(|_| PaddingFactory::default_factory());

        let inner = Arc::new(SessionInner {
            outbound_tx: outbound_tx.clone(),
            control_tx: control_tx.clone(),
            streams: StdMutex::new(HashMap::new()),
            next_sid: AtomicU32::new(0),
            active_streams: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            padding: StdMutex::new(initial_padding),
            ready: AtomicBool::new(false),
            started: AtomicBool::new(false),
            last_server_frame: StdMutex::new(None),
            created_at: std::time::Instant::now(),
        });

        let inner_clone = inner.clone();
        // Owned copies for the 'static blocking task: `params` does not
        // outlive this function.
        let addr = params.addr;
        let sni = params.sni.clone();
        let password = params.password.clone();
        let fp = params.fp;
        let insecure = params.insecure;
        let pq_tls = params.pq_tls;
        let frag = params.fragment.clone();
        let ech = params.ech.clone();
        let trust = params.trust.clone();
        let padding_cache = params.padding_cache.clone();

        tokio::task::spawn_blocking(move || {
            let tcp = match connect_tcp_bypass_sync(addr) {
                Ok(s) => s,
                Err(e) => {
                    log::error!("anytls tcp: {e}");
                    inner_clone.closed.store(true, SeqCst);
                    inner_clone.fail_all_streams(&format!("anytls tcp: {e}"));
                    return;
                },
            };
            let mut stream = match create_tls_stream(tcp, &TlsDialParams {
                sni: &sni,
                fp,
                insecure,
                pq_tls,
                fragment: frag.as_ref(),
                ech: &ech,
                trust: trust.as_deref(),
            }) {
                Ok(s) => s,
                Err(e) => {
                    log::error!("anytls tls: {e}");
                    inner_clone.closed.store(true, SeqCst);
                    inner_clone.fail_all_streams(&format!("anytls tls: {e}"));
                    return;
                },
            };
            log::debug!("anytls TLS OK");

            // Auth
            let pwd_hash = match proto::sha256(password.as_bytes()) {
                Ok(h) => h,
                Err(e) => {
                    log::error!("anytls hash: {e}");
                    inner_clone.closed.store(true, SeqCst);
                    inner_clone.fail_all_streams(&format!("anytls hash: {e}"));
                    return;
                },
            };
            let mut auth_padding = [0u8; 30];
            let mut rng = LcgGen::new();
            rng.fill_bytes(&mut auth_padding);
            let auth: Vec<u8> =
                [pwd_hash.as_slice(), &30u16.to_be_bytes(), &auth_padding]
                    .concat();
            if let Err(e) = stream.write_all(&auth) {
                log::error!("anytls auth: {e}");
                inner_clone.closed.store(true, SeqCst);
                inner_clone.fail_all_streams(&format!("anytls auth: {e}"));
                return;
            }
            stream.flush().ok();
            // TCP+TLS+auth done — the session may now be handed out.
            inner_clone.ready.store(true, SeqCst);

            // Build the settings frame (sent once per session). Per protocol,
            // packet #1 must carry cmdSettings AND the first stream's SYN+PSH
            // in a single TLS write, so we hand it to the IO loop to merge
            // with the first OpenStream instead of writing it separately.
            let settings_md5 = padding_cache.lock().unwrap().md5().to_string();
            let settings = format!("v=2\npadding-md5={}", settings_md5);
            let mut initial_settings: Option<Vec<u8>> = None;
            if let Ok(frame) = encode_frame(CMD_SETTINGS, 0, settings.as_bytes())
            {
                initial_settings = Some(frame);
            }
            log::debug!("anytls settings built");

            // Enter IO loop. The settings frame is sent alongside the first
            // OpenStream (packet #1). The server's reply (SERVER_SETTINGS /
            // UPDATE_PADDING_SCHEME) is handled by the loop's read path.
            run_io_loop(
                stream,
                &inner_clone,
                control_rx,
                outbound_rx,
                padding_cache,
                initial_settings,
            );
        });

        Ok(SessionHandle { inner })
    }

    /// MD5 of the padding scheme this client currently advertises. Updated
    /// process-wide whenever a server pushes `CMD_UPDATE_PADDING_SCHEME`
    /// (diagnostic/test observability only; not part of the wire protocol).
    #[doc(hidden)]
    pub fn cached_padding_md5(&self) -> String {
        self.params.padding_cache.lock().unwrap().md5().to_string()
    }
}

#[async_trait]
impl OutboundClient for AnyTlsOutboundClient {
    async fn dial(
        &self, dest: &Destination,
    ) -> Result<Box<dyn StreamRelay>, Box<dyn std::error::Error>> {
        let target = dest.to_string();
        let session = self.tcp_pool.acquire(|| self.create_session())?;
        let stream = session.open_stream(&target)?;
        Ok(Box::new(AnyTlsStreamRelay::new(stream)))
    }

    async fn dial_udp(
        &self, initial_dest: &Destination,
    ) -> Result<Box<dyn PacketRelay>, Box<dyn std::error::Error>> {
        let session = self.udp_pool.acquire(|| self.create_session())?;
        let magic = magic_address_with_port();
        let stream = session.open_stream(&magic)?;
        // Wrap in the existing StreamRelay adapter so the shared
        // UotPacketRelay can drive this anytls stream like any other.
        let mut s = AnyTlsStreamRelay::new(stream);
        let req = encode_request(false, initial_dest)?;
        s.write(&req).await?;
        Ok(Box::new(UotPacketRelay::new(s)))
    }
}

impl Drop for AnyTlsOutboundClient {
    fn drop(&mut self) {
        // Shut down session pools: close all sessions and abort cleanup
        // tasks so tokio runtime shutdown doesn't hang.
        self.tcp_pool.shutdown();
        self.udp_pool.shutdown();
    }
}

// ========== StreamRelay ==========

pub(crate) struct AnyTlsStreamRelay {
    handle: Option<StreamHandle>,
}
impl AnyTlsStreamRelay {
    fn new(handle: StreamHandle) -> Self {
        Self {
            handle: Some(handle),
        }
    }
}

#[async_trait]
impl StreamRelay for AnyTlsStreamRelay {
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.handle.as_mut() {
            Some(h) => h.read(buf).await,
            None => Ok(0),
        }
    }

    async fn write(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self.handle.as_ref() {
            Some(h) => {
                h.write(buf).map(|_| ())?;
                Ok(())
            },
            None => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "closed",
            )),
        }
    }

    async fn shutdown(&mut self) -> std::io::Result<()> {
        if let Some(h) = self.handle.take() {
            h.close().await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the channel receivers too: `open_stream` sends into them, so
    /// they must outlive the session for the duration of each test.
    #[allow(clippy::type_complexity)]
    fn test_inner(
        created_at: Instant, ready: bool, started: bool,
    ) -> (
        Arc<SessionInner>,
        mpsc::UnboundedReceiver<OutboundMsg>,
        mpsc::UnboundedReceiver<ControlFrame>,
    ) {
        let (outbound_tx, outbound_rx) = mpsc::unbounded_channel();
        let (control_tx, control_rx) = mpsc::unbounded_channel();
        let inner = Arc::new(SessionInner {
            outbound_tx,
            control_tx,
            streams: StdMutex::new(HashMap::new()),
            next_sid: AtomicU32::new(0),
            active_streams: AtomicU32::new(0),
            closed: AtomicBool::new(false),
            padding: StdMutex::new(PaddingFactory::default_factory()),
            ready: AtomicBool::new(ready),
            started: AtomicBool::new(started),
            last_server_frame: StdMutex::new(None),
            created_at,
        });
        (inner, outbound_rx, control_rx)
    }

    /// A session that died must wake every stream blocked in read() with an
    /// error instead of leaving them hanging forever.
    #[tokio::test]
    async fn fail_all_streams_errors_blocked_readers() {
        let (inner, _out_rx, _ctl_rx) =
            test_inner(Instant::now(), true, false);
        let handle = SessionHandle { inner: inner.clone() };
        let mut stream = handle.open_stream("example.com:443").unwrap();

        inner.fail_all_streams("session died");
        assert_eq!(inner.active_streams.load(SeqCst), 0);
        assert!(inner.streams.lock().unwrap().is_empty());

        let err = stream
            .read(&mut [0u8; 16])
            .await
            .expect_err("blocked reader must get an error");
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
        assert!(err.to_string().contains("session died"));
    }

    #[test]
    fn usable_gate_transitions() {
        let now = Instant::now();
        let back = |secs: u64| {
            now.checked_sub(Duration::from_secs(secs)).unwrap()
        };

        // Fresh session still connecting in the background — usable.
        let (s, _o, _c) = test_inner(now, false, false);
        assert!(s.check_usable(now));

        // Connecting but the 5 s connect timeout long past — dead.
        let (s, _o, _c) = test_inner(back(CONNECT_GRACE.as_secs() + 10), false, false);
        assert!(!s.check_usable(now));
        assert!(s.closed.load(SeqCst));

        // Ready + started + recent server frame — usable.
        let (s, _o, _c) = test_inner(back(3600), true, true);
        s.touch_server_frame();
        assert!(s.check_usable(now));

        // Ready + started but no server frame within HEART_DEAD_AFTER —
        // heartbeat dead, streams failed.
        let (s, _o, _c) = test_inner(back(3600), true, true);
        let handle = SessionHandle { inner: s.clone() };
        let _stream = handle.open_stream("example.com:443").unwrap();
        *s.last_server_frame.lock().unwrap() =
            Some(back(HEART_DEAD_AFTER.as_secs() + 1));
        assert!(!s.check_usable(now));
        assert!(s.closed.load(SeqCst));
        assert!(s.streams.lock().unwrap().is_empty());

        // Ready but never started and stale — presumed dead.
        let (s, _o, _c) =
            test_inner(back(UNSTARTED_FRESH_WINDOW.as_secs() + 10), true, false);
        assert!(!s.check_usable(now));
        assert!(s.closed.load(SeqCst));
    }
}
