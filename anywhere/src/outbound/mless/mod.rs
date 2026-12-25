// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! Mless outbound — VLESS over multiplexed WebSocket (Hermes protocol).

use std::sync::Arc;
use std::sync::Weak;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::Instant;

use async_trait::async_trait;
use tokio::sync::Notify;
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::config::OutboundConfig;
use crate::connection::ConnectionManager;
use crate::crypto::CryptoFactory;
use crate::inbound::Destination;
use crate::outbound::OutboundClient;
use crate::outbound::common::resolve_sni;
use crate::outbound::direct::DirectOutboundClient;
use crate::outbound::vless::parse_uuid;
use crate::relay::PacketRelay;
use crate::relay::StreamRelay;

use self::frame::FLAG_FIRST;
use self::multiplexer::MlessMessage;
use self::multiplexer::MlessMultiplexer;
use self::multiplexer::MuxPoolWiring;
use self::multiplexer::PoolRetireGate;
use self::multiplexer::MlessStreamHandle;
use self::vless::build_vless_header;

pub mod crypto;
pub mod frame;
pub mod multiplexer;
pub mod vless;

/// Mless outbound client.
///
/// M4: Uses pluggable `ConnectionManager` + `CryptoFactory` instead of
/// raw connection parameters. Supports both WS and XHTTP transports.
///
/// When `pool_size > 1`, multiple `MlessMultiplexer` instances are created,
/// each with its own WebSocket connection and independent crypto counters.
/// Streams are distributed round-robin across the pool, multiplying TCP
/// throughput and eliminating the single-connection bottleneck.
pub struct MlessOutboundClient {
    /// Pool of multiplexers. Each entry is `(multiplexer, consecutive_fails)`.
    /// A pool of size 1 is equivalent to the old single-multiplexer behavior.
    pool: tokio::sync::Mutex<Vec<MuxSlot>>,
    /// Round-robin index for stream distribution.
    next: AtomicUsize,
    /// Configured target pool size. The live pool may be shorter while
    /// slots that failed to connect are awaiting background refill.
    pool_size: usize,
    /// Pool-side wiring shared by every slot: stream capacity, retire gate,
    /// and the pool-wide death signal.
    wiring: MuxPoolWiring,
    uuid: [u8; 16],
    uuid_str: String,
    /// Pluggable crypto factory (shared; each slot creates its own instance).
    crypto_factory: Arc<dyn CryptoFactory>,
    /// Direct outbound used for UDP ports that mless can't tunnel (e.g. NTP).
    direct_fallback: DirectOutboundClient,
    /// Handle of the pool keepalive task, spawned by `from_config` itself
    /// and exposed via `OutboundClient::background_handles` — the registry
    /// collects it generically, so construction is self-contained on both
    /// the startup and the deferred-retry paths.
    pool_keepalive: std::sync::OnceLock<tokio::task::AbortHandle>,
}

/// One slot in the mless connection pool.
struct MuxSlot {
    mux: Arc<MlessMultiplexer>,
    consecutive_fails: AtomicU32,
    /// Per-slot connection manager: each slot reconnects independently, so a
    /// dead slot's handshake doesn't block the others.
    conn_mgr: Arc<dyn ConnectionManager>,
}

/// Longest a dial waits inside `open_stream` for the pool to yield a live
/// slot — covering both "a reconnect is in flight" and "pool at stream
/// capacity". Bounds the 2026-11-07 failure mode where leaked
/// `reconnecting` claims kept every dial spinning on the 200 ms poll with
/// no timeout, no log and no recovery until the process was restarted.
const OPEN_STREAM_MAX_WAIT: std::time::Duration =
    std::time::Duration::from_secs(30);

/// A `reconnecting` claim legitimately spans at most one 30 s backoff plus
/// one bounded connect (`TCP_CONNECT_TIMEOUT` = 5 s plus the TLS/WS
/// upgrade), so a claim older than this means the flag leaked anyway — the
/// keepalive force-releases it before the pool wedges permanently.
const RECONNECT_STUCK_AFTER: std::time::Duration =
    std::time::Duration::from_secs(120);

/// How long a written-but-unanswered dial may sit before the keepalive
/// quarantines the slot: no fresh dials are routed to it, but its tunnel is
/// not torn down yet.
///
/// Healthy tunnels answer dials in 0-3 s (2026-11-15/16 Foker logs). When a
/// tunnel's TCP path collapses under congestion (prime-time international
/// loss), its dial frames reach the edge but the worker never processes
/// them — the multiplexer shows no EOF, no decrypt error, and the
/// streak-based retire only accumulates as fast as the BROWSER gives up
/// (30 s per stream), so yesterday's melt lasted 65 s end to end.
///
/// Quarantine first, recycle only if the stall outlives
/// [`PENDING_DIAL_RECYCLE_GRACE`]: a stalled dial is not proof of death, and
/// an immediate recycle EOFs every stream still transferring on the tunnel.
/// A late answer clears the pending timestamp and lifts the quarantine, so a
/// merely slow tunnel heals without ever being torn down.
const PENDING_DIAL_STALL: std::time::Duration = std::time::Duration::from_secs(8);

/// Grace window a quarantined slot gets for its pending dial to clear before
/// the keepalive recycles it (marks it `dead`).
const PENDING_DIAL_RECYCLE_GRACE: std::time::Duration =
    std::time::Duration::from_secs(4);

/// Total unanswered-dial age at which the keepalive recycles the slot:
/// `PENDING_DIAL_STALL + PENDING_DIAL_RECYCLE_GRACE` (8 s + 4 s = 12 s).
const PENDING_DIAL_RECYCLE: std::time::Duration =
    std::time::Duration::from_secs(12);

const _: () = assert!(
    PENDING_DIAL_RECYCLE.as_secs()
        == PENDING_DIAL_STALL.as_secs() + PENDING_DIAL_RECYCLE_GRACE.as_secs(),
    "PENDING_DIAL_RECYCLE must equal PENDING_DIAL_STALL + PENDING_DIAL_RECYCLE_GRACE"
);

/// A dial pending this long makes a slot "suspect": `try_register_stream`
/// still uses it (a stalled dial is not proof of death), but only after
/// every non-suspect slot had a turn.
const PENDING_DIAL_SUSPECT: std::time::Duration =
    std::time::Duration::from_secs(4);

/// Owes the release of one `reconnecting` claim.
///
/// `claim_dead_slot` flips the slot's `reconnecting` flag with `swap(true)`,
/// and the flag used to be cleared only when `reconnect_slot` finished. But
/// `reconnect_slot` is awaited inline inside arbitrary caller tasks —
/// urltest probes wrap `dial` in a 5 s timeout, relay tasks are dropped on
/// client disconnect — so any cancellation between claim and completion
/// leaked `reconnecting == true` forever. The slot became unclaimable, and
/// once every slot had been wedged that way, dials hung with no error and
/// no log: the 2026-11-07 outage (five probe timeouts wedged all five
/// slots between 16:11 and 16:21; proxy dead until the 00:16 restart) is
/// exactly this chain. Dropping the guard — on completion, on failure, or
/// on cancellation — always releases the flag.
struct ReconnectGuard {
    mux: Arc<MlessMultiplexer>,
}

impl Drop for ReconnectGuard {
    fn drop(&mut self) {
        self.mux.reconnecting.store(false, Ordering::Release);
        *self.mux.reconnecting_since.lock() = None;
    }
}

/// Refill backoff state shared between the keepalive sweep and the spawned
/// refill task (keepalive-task local). Refill connects run off the sweep
/// loop so a slow dial cannot delay the dial-stall watchdog.
struct RefillState {
    /// Consecutive sweeps in which any missing slot failed to connect.
    fails: u32,
    /// Earliest instant the next refill attempt may start.
    next_at: Instant,
    /// A spawned refill task is currently connecting missing slots.
    in_flight: bool,
}

/// Logical 1-based pool slots in `1..=pool_size` absent from `present`.
/// Duplicates and out-of-range entries in `present` are ignored. Missing
/// slots are refilled in the background by the pool keepalive task.
fn missing_pool_slots(present: &[usize], pool_size: usize) -> Vec<usize> {
    (1..=pool_size)
        .filter(|slot| !present.contains(slot))
        .collect()
}

impl MlessOutboundClient {
    pub async fn from_config(
        configs: Vec<&OutboundConfig>,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error>> {
        let cfg = configs
            .into_iter()
            .next()
            .ok_or("mless: no config provided")?;
        let server =
            cfg.server.as_deref().ok_or("mless: missing server field")?;

        let tls_server = resolve_sni(cfg).map_err(|e| format!("mless: {e}"))?;
        let addr = crate::outbound::common::resolve_addr(server)
            .map_err(|e| format!("mless: {e}"))?;
        let uuid_str = cfg
            .password
            .as_deref()
            .ok_or("mless: missing password (uuid)")?;
        let uuid = parse_uuid(uuid_str)?;
        let uuid_str = uuid_str.to_string();

        // Determine pool size from [outbounds.xmux].pool_size (default: 10).
        let pool_size = cfg
            .xmux
            .as_ref()
            .and_then(|x| x.pool_size)
            .unwrap_or(10)
            .max(1);
        let max_streams = cfg
            .xmux
            .as_ref()
            .and_then(|x| x.max_concurrency.as_ref())
            .map(|range| range.rand_usize())
            .unwrap_or(0);

        // certificate/certificate_pin → trust config for the WS/xhttp TLS
        // dial. Inert under insecure (warned); mless has no REALITY mode,
        // so no validator conflict here.
        let trust = crate::certpin::TrustConfig::from_config(
            cfg.certificate.as_deref(),
            cfg.certificate_pin.as_deref(),
        )
        .map_err(|e| format!("mless: {e}"))?
        .map(Arc::new);
        if trust.is_some() && cfg.insecure {
            log::warn!(
                "mless: certificate/certificate_pin ignored (insecure = true)"
            );
        }

        // Build connection manager(s) from the nested [transport] config.
        //
        // Older Hermes versions split tunnels per DO, with an `_hslot=<slot>` marker in the WS path;
        // the tunnel data plane has since moved out of DO (only sub/admin KV paths enter DO),
        // the server no longer reads that parameter and the client no longer appends it.
        // XHTTP shares one manager (xmux has its own connection pool).
        let transport = cfg
            .transport
            .as_ref()
            .ok_or("mless: missing [transport] config")?;
        use crate::connection::SingleConnectionManager;
        use crate::transport::TransportContext;
        use crate::transport::ws::WsTransportFactory;
        let ws_ctx: Option<TransportContext> = match transport.type_.as_str() {
            "ws" => {
                let ws = transport
                    .ws
                    .as_ref()
                    .ok_or("mless: missing [transport.ws] config")?;
                let path = ws.path.clone().unwrap_or_else(|| "/".to_string());
                let mut headers = ws.headers.clone().unwrap_or_default();
                headers
                    .entry("Host".to_string())
                    .or_insert_with(|| tls_server.clone());
                Some(TransportContext {
                    server: addr.ip().to_string(),
                    port: addr.port(),
                    tls_server: tls_server.clone(),
                    insecure: cfg.insecure,
                    tls_fp: cfg.fp,
                    pq_tls: cfg.pq_tls,
                    path,
                    headers,
                    fragment: if cfg.tls_fragment {
                        Some(cfg.tls_fragment_config.clone().unwrap_or_default())
                    } else {
                        None
                    },
                    trust: trust.clone(),
                })
            },
            _ => None,
        };
        let shared_conn_mgr: Option<Arc<dyn ConnectionManager>> = match transport
            .type_
            .as_str()
        {
            "ws" => None,
            "xhttp" => {
                use crate::transport::xhttp::config::HttpVersionPref;
                use crate::transport::xhttp::config::XmuxConfig;
                use crate::transport::xhttp::xmux::XmuxConnectionManager;
                let xc = transport
                    .xhttp
                    .as_ref()
                    .ok_or("mless: missing [transport.xhttp] config")?;
                let mut xhttp_config = xc.clone();
                if xhttp_config.host.is_empty() {
                    xhttp_config.host = tls_server.clone();
                }
                if xhttp_config.port == 0 {
                    xhttp_config.port = addr.port();
                }
                xhttp_config.insecure = cfg.insecure;
                // Carried for the rustls-side PQ check (xhttp/h2), which
                // is wired by the xhttp/rustls PQ task — see
                // docs/pq-tls-audit.md.
                xhttp_config.pq_tls = cfg.pq_tls;
                xhttp_config.trust = trust.clone();
                // mless requires a bidirectional streaming transport (uplink
                // POST body + downlink response body). Force stream-one
                // regardless of the user's mode setting, since
                // packet-up/stream-up would break the mless frame io_loop.
                xhttp_config.mode =
                    crate::transport::xhttp::config::XhttpMode::StreamOne;
                // Hermes router intercepts UUID-like paths as logout
                // (router.ts: uuidRegex.test(access path) -> 302 redirect).
                // session_id is a UUID, so placing it in the path triggers
                // a 302. Force query placement to keep the path clean.
                xhttp_config.session_id_placement =
                    crate::transport::xhttp::config::SessionPlacement::Query;
                let xhttp_config = Arc::new(xhttp_config);
                let default_xmux = XmuxConfig::default();
                let xmux_cfg = cfg.xmux.as_ref().unwrap_or(&default_xmux);
                Some(if xhttp_config.http_version == HttpVersionPref::Http3 {
                    use crate::transport::xhttp::h3::H3ConnectionManager;
                    Arc::new(
                        H3ConnectionManager::from_config(xhttp_config, xmux_cfg)
                            .await?,
                    )
                } else {
                    Arc::new(
                        XmuxConnectionManager::from_config(
                            xhttp_config,
                            xmux_cfg,
                        )
                        .await?,
                    )
                })
            },
            other => {
                return Err(format!(
                    "mless: unsupported transport type '{other}'"
                )
                .into());
            },
        };

        let build_conn_mgr = || -> Arc<dyn ConnectionManager> {
            match &ws_ctx {
                Some(ctx) => Arc::new(SingleConnectionManager::new(
                    Box::new(WsTransportFactory),
                    ctx.clone(),
                )),
                None => shared_conn_mgr
                    .clone()
                    .expect("xhttp branch built a shared conn mgr"),
            }
        };

        // Build crypto factory
        let crypto_factory: Arc<dyn CryptoFactory> =
            Arc::new(self::crypto::AheadXorFactory);

        // One pool-wide wake-up channel: any tunnel death (transport EOF,
        // involuntary retirement) notifies the keepalive task immediately.
        let wiring = MuxPoolWiring {
            max_streams,
            capacity_notify: Arc::new(Notify::new()),
            pool_gate: PoolRetireGate::new(),
            disconnect_signal: Arc::new(Notify::new()),
        };

        // Connect all multiplexer instances in the pool concurrently.
        // Each slot does its own TCP+TLS+WS (or XHTTP stream) handshake with
        // its own independent crypto state, so there is no ordering
        // dependency between them: serializing them costs one full round trip
        // per slot (~2s each in the field) before any traffic is proxied.
        // `join_all` preserves slot order — the round-robin index `next`
        // indexes into this Vec — and keeps every slot that succeeded: one
        // unreachable slot must not discard the healthy tunnels. The keepalive
        // task refills the missing logical slots later.
        let results = futures_util::future::join_all(
            (0..pool_size).map(|i| {
                let conn_mgr = build_conn_mgr();
                let crypto_factory = crypto_factory.clone();
                let wiring = wiring.clone();
                let uuid_str = uuid_str.clone();
                let slot = i + 1;
                async move {
                    let result = MlessMultiplexer::connect_pluggable(
                        conn_mgr,
                        crypto_factory,
                        &uuid_str,
                        wiring,
                        slot,
                    )
                    .await
                    // `Box<dyn Error>` is not `Send`, and that would make this
                    // future non-Send — which only bites on Android, where the
                    // engine is spawned on a multi-thread runtime.
                    .map_err(|e| e.to_string());
                    // Completion lines may interleave now that the slots
                    // connect in parallel; the slot number is what matters.
                    if result.is_ok() && pool_size > 1 {
                        log::info!(
                            "mless: [slot {slot}] pool connected ({slot}/{pool_size})",
                        );
                    }
                    (slot, result)
                }
            }),
        )
        .await;

        let mut slots: Vec<MuxSlot> = Vec::with_capacity(pool_size);
        let mut first_err: Option<String> = None;
        for (slot, result) in results {
            match result {
                Ok(mux) => {
                    slots.push(MuxSlot {
                        mux,
                        consecutive_fails: AtomicU32::new(0),
                        conn_mgr: build_conn_mgr(),
                    });
                },
                Err(e) => {
                    log::warn!("mless: [slot {slot}] init failed: {e}");
                    if first_err.is_none() {
                        first_err = Some(e);
                    }
                },
            }
        }
        if slots.is_empty() {
            let first_err =
                first_err.unwrap_or_else(|| "unknown error".to_string());
            return Err(format!(
                "mless: all {pool_size} pool slots failed to connect (first: {first_err})"
            )
            .into());
        }
        slots.sort_by_key(|slot| slot.mux.slot);
        let live = slots.len();
        if live < pool_size {
            log::warn!("mless: pool initialized with {live}/{pool_size} slots");
        }

        let client = Arc::new(Self {
            wiring,
            pool: tokio::sync::Mutex::new(slots),
            next: AtomicUsize::new(0),
            pool_size,
            uuid,
            uuid_str,
            crypto_factory,
            direct_fallback: DirectOutboundClient::default(),
            pool_keepalive: std::sync::OnceLock::new(),
        });
        // The pool keepalive is part of construction: both the startup path
        // and the deferred-retry path get one, and the registry collects the
        // handle generically via `OutboundClient::background_handles`.
        let keepalive = Self::spawn_pool_keepalive(Arc::clone(&client));
        // Invariant: the client was built above and nothing else touches
        // the slot yet.
        client
            .pool_keepalive
            .set(keepalive.abort_handle())
            .expect("pool keepalive handle set exactly once");
        Ok(client)
    }

    async fn try_register_stream(
        &self,
    ) -> Option<(Arc<MlessMultiplexer>, u64, mpsc::UnboundedReceiver<Vec<u8>>)>
    {
        let pool = self.pool.lock().await;
        // The live pool can be shorter than `pool_size` while missing slots
        // await background refill, and is never empty once constructed.
        let start = self.next.fetch_add(1, Ordering::Relaxed) % pool.len();
        // A slot with a dial hanging longer than PENDING_DIAL_SUSPECT is
        // "suspect" — its path may be collapsing. Suspect slots are still
        // usable (a stalled dial alone is not proof of death), but only
        // after every clean slot had a turn, so a melting tunnel stops
        // attracting fresh dials while the keepalive watchdog decides.
        // Dead and quarantined slots are never used at all: quarantine is
        // the watchdog's "no fresh dials" hold while it waits for the grace
        // window.
        let suspect = |slot: &MuxSlot| {
            slot.mux
                .pending_dial_since
                .lock()
                .map(|t| t.elapsed() >= PENDING_DIAL_SUSPECT)
                .unwrap_or(false)
        };
        let unusable = |slot: &MuxSlot| {
            slot.mux.dead.load(Ordering::Relaxed)
                || slot.mux.quarantined.load(Ordering::Acquire)
        };
        for offset in 0..pool.len() {
            let slot = &pool[(start + offset) % pool.len()];
            if unusable(slot) || suspect(slot) {
                continue;
            }
            if let Some((stream_id, rx)) = slot.mux.try_register_stream() {
                return Some((slot.mux.clone(), stream_id, rx));
            }
        }
        for offset in 0..pool.len() {
            let slot = &pool[(start + offset) % pool.len()];
            if unusable(slot) {
                continue;
            }
            if let Some((stream_id, rx)) = slot.mux.try_register_stream() {
                return Some((slot.mux.clone(), stream_id, rx));
            }
        }
        None
    }

    async fn claim_dead_slot(&self) -> (Option<(usize, ReconnectGuard)>, bool) {
        let pool = self.pool.lock().await;
        let mut has_reconnecting = false;
        for (idx, slot) in pool.iter().enumerate() {
            if !slot.mux.dead.load(Ordering::Relaxed) {
                continue;
            }
            if slot.mux.reconnecting.load(Ordering::Acquire) {
                has_reconnecting = true;
                continue;
            }
            if !slot.mux.reconnecting.swap(true, Ordering::Acquire) {
                *slot.mux.reconnecting_since.lock() = Some(Instant::now());
                let guard = ReconnectGuard {
                    mux: Arc::clone(&slot.mux),
                };
                return (Some((idx, guard)), has_reconnecting);
            }
            has_reconnecting = true;
        }
        (None, has_reconnecting)
    }

    async fn reconnect_slot(&self, idx: usize) -> Option<Arc<MlessMultiplexer>> {
        let (fails, conn_mgr, claimed_mux) = {
            let pool = self.pool.lock().await;
            let slot = &pool[idx];
            (
                slot.consecutive_fails.fetch_add(1, Ordering::Relaxed),
                slot.conn_mgr.clone(),
                Arc::clone(&slot.mux),
            )
        };
        let delay_secs = (2u64).pow(fails.min(5)).min(30);
        // The logical slot comes from the claimed mux itself: the pool is
        // shorter than `pool_size` while missing slots await refill, so
        // `idx + 1` is not necessarily the logical slot number.
        let slot = claimed_mux.slot;
        log::info!(
            "{}: [slot {slot}] pool reconnecting... (attempt {}, backoff {}s)",
            self.log_tag(),
            fails + 1,
            delay_secs,
        );
        tokio::time::sleep(std::time::Duration::from_secs(delay_secs)).await;

        let result = MlessMultiplexer::connect_pluggable(
            conn_mgr,
            self.crypto_factory.clone(),
            &self.uuid_str,
            self.wiring.clone(),
            slot,
        )
        .await;

        // Extract the result before locking the pool to avoid holding
        // a non-Send `Box<dyn StdError>` across an await boundary.
        let new_mux = result.map_err(|e| e.to_string());

        let mut pool = self.pool.lock().await;
        // Install only if the slot still holds the mux this reconnect was
        // claimed against: a stale claim (force-released by the keepalive
        // stuck-claim watchdog, then re-claimed) must not clobber a newer
        // tunnel with an older one. Refill inserts can shift pool indices
        // while the reconnect dial is in flight, so locate the entry by the
        // claimed mux itself.
        let Some(entry_idx) = pool
            .iter()
            .position(|s| Arc::ptr_eq(&s.mux, &claimed_mux))
        else {
            log::debug!(
                "{}: [slot {slot}] reconnect attempt stale, slot already revived",
                self.log_tag(),
            );
            return None;
        };
        match new_mux {
            Ok(new_mux) => {
                pool[entry_idx].consecutive_fails.store(0, Ordering::Relaxed);
                pool[entry_idx].mux = new_mux.clone();
                drop(pool);
                log::info!(
                    "{}: [slot {slot}] pool reconnected",
                    self.log_tag()
                );
                Some(new_mux)
            },
            Err(e) => {
                log::warn!(
                    "{}: [slot {slot}] pool reconnect failed: {e}",
                    self.log_tag()
                );
                None
            },
        }
    }

    /// Dial-stall watchdog, run by the keepalive sweep: a slot whose oldest
    /// unanswered dial exceeds `PENDING_DIAL_STALL` is quarantined (no fresh
    /// dials, tunnel kept alive), and only a stall that persists through
    /// `PENDING_DIAL_RECYCLE_GRACE` (reaching `PENDING_DIAL_RECYCLE`) is
    /// marked dead so the claim/reconnect machinery replaces its tunnel.
    async fn recycle_dial_stalled_slots(&self) {
        let pool = self.pool.lock().await;
        for slot in pool.iter() {
            if slot.mux.dead.load(Ordering::Relaxed)
                || slot.mux.reconnecting.load(Ordering::Acquire)
            {
                continue;
            }
            let pending = *slot.mux.pending_dial_since.lock();
            let Some(since) = pending else {
                // Nothing unanswered: defensively lift any stale quarantine.
                slot.mux.clear_quarantine();
                continue;
            };
            let age = since.elapsed();
            if age >= PENDING_DIAL_RECYCLE {
                log::warn!(
                    "{}: [slot {}] dial unanswered for {:.1}s, quarantine grace expired — recycling slot",
                    self.log_tag(),
                    slot.mux.slot,
                    age.as_secs_f32(),
                );
                slot.mux.dead.store(true, Ordering::Relaxed);
                slot.mux.quarantined.store(false, Ordering::Release);
                slot.mux.disconnect_signal.notify_waiters();
            } else if age >= PENDING_DIAL_STALL
                && !slot.mux.quarantined.swap(true, Ordering::AcqRel)
            {
                log::warn!(
                    "{}: [slot {}] dial unanswered for {:.1}s — quarantining slot (no fresh dials; recycling after {:.0}s grace)",
                    self.log_tag(),
                    slot.mux.slot,
                    age.as_secs_f32(),
                    PENDING_DIAL_RECYCLE_GRACE.as_secs_f32(),
                );
            }
        }
    }

    /// Compact pool snapshot for the give-up warnings: live (non-dead),
    /// dead, reconnecting and quarantined slot counts under the pool lock.
    async fn pool_state_summary(&self) -> String {
        let pool = self.pool.lock().await;
        let (mut live, mut dead, mut reconnecting, mut quarantined) =
            (0usize, 0usize, 0usize, 0usize);
        for slot in pool.iter() {
            if slot.mux.dead.load(Ordering::Relaxed) {
                dead += 1;
            } else {
                live += 1;
            }
            if slot.mux.reconnecting.load(Ordering::Acquire) {
                reconnecting += 1;
            }
            if slot.mux.quarantined.load(Ordering::Acquire) {
                quarantined += 1;
            }
        }
        format!(
            "live={live} dead={dead} reconnecting={reconnecting} quarantined={quarantined}"
        )
    }

    /// Spawns the pool keepalive task: wakes on any tunnel-death signal and
    /// additionally sweeps every 5 s as a backstop.
    ///
    /// Without it a dead slot is only reconnected when `open_stream` finds no
    /// live slot left, and because `max_streams` defaults to unlimited a
    /// single surviving connection always has capacity — so a pool that lost
    /// 4 of 5 connections kept serving everything off the last one, head-of-
    /// line blocking every stream on one tunnel.
    ///
    /// Goes through `claim_dead_slot`, so it cannot double-reconnect a slot
    /// the dial path is already reviving, and `reconnect_slot` keeps its
    /// exponential backoff when the server itself is down.
    ///
    /// Reconnects and refills run as spawned tasks tracked by a `JoinSet`:
    /// awaiting them inline froze this loop for the whole dial timeout, which
    /// delayed the 5 s dial-stall watchdog sweep past its 12 s recycle bound
    /// (observed 29.9 s unanswered dials in the 2026-12-18 log). Dropping the
    /// keepalive task drops the `JoinSet`, aborting every in-flight task and
    /// releasing its claim guard.
    fn spawn_pool_keepalive(
        client: Arc<Self>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut tasks: JoinSet<()> = JoinSet::new();
            // Shared with spawned refill tasks: after a sweep in which any
            // missing slot failed to connect, wait
            // min(2^(fails-1) * 2s, 30s) before the next refill sweep.
            let refill_state = Arc::new(std::sync::Mutex::new(RefillState {
                fails: 0,
                next_at: Instant::now(),
                in_flight: false,
            }));
            loop {
                // Event-driven wake (transport EOF / tunnel retirement) with
                // the 5 s sweep as a backstop for any missed signal — and as
                // the poll that runs the dial-stall watchdog below.
                tokio::select! {
                    _ = tokio::time::sleep(
                        std::time::Duration::from_secs(5),
                    ) => {},
                    _ = client.wiring.disconnect_signal.notified() => {},
                }
                // Reap completed background tasks (and surface panics).
                while let Some(result) = tasks.try_join_next() {
                    if let Err(e) = result {
                        log::warn!(
                            "{}: pool background task failed: {e}",
                            client.log_tag(),
                        );
                    }
                }
                // Defense in depth: the claim guard makes a leaked
                // `reconnecting` flag unreachable, but if some future change
                // breaks that invariant the pool would wedge exactly like
                // the 2026-11-07 outage. Force-release any claim older than
                // `RECONNECT_STUCK_AFTER` instead of letting the slot stay
                // unclaimable forever.
                {
                    let pool = client.pool.lock().await;
                    for slot in pool.iter() {
                        if !slot.mux.reconnecting.load(Ordering::Acquire) {
                            continue;
                        }
                        let Some(since) = *slot.mux.reconnecting_since.lock()
                        else {
                            continue;
                        };
                        let held = since.elapsed();
                        if held < RECONNECT_STUCK_AFTER {
                            continue;
                        }
                        log::warn!(
                            "{}: [slot {}] reconnecting claim held for {held:?}, force-releasing (stuck claim?)",
                            client.log_tag(),
                            slot.mux.slot,
                        );
                        slot.mux.reconnecting.store(false, Ordering::Release);
                        *slot.mux.reconnecting_since.lock() = None;
                    }
                }
                // Dial-stall watchdog: a written dial with no response head
                // after PENDING_DIAL_STALL means the tunnel's path may have
                // collapsed (congestion melt: frames leave the client but
                // the worker never sees them — no EOF, no error, just
                // silence). The slot is quarantined first — the dial path
                // and the round-robin stop feeding it, but its in-flight
                // streams live on — and recycled only if the stall outlives
                // the grace window (PENDING_DIAL_RECYCLE). A late answer
                // lifts the quarantine instead. Idempotent with the
                // streak-based retire (`note_dial_outcome`), which may set
                // `dead` independently for the same tunnel.
                client.recycle_dial_stalled_slots().await;
                let pool_len = {
                    let pool = client.pool.lock().await;
                    pool.len()
                };
                let mut dead: Vec<(usize, ReconnectGuard)> = Vec::new();
                while dead.len() < pool_len {
                    match client.claim_dead_slot().await.0 {
                        Some(claimed) => dead.push(claimed),
                        None => break,
                    }
                }
                // Revive concurrently, at staggered times, and OFF this loop:
                // a peer that recycles tunnels kills several slots at once,
                // and awaiting the batch here froze the dial-stall watchdog
                // for the whole connect timeout. The jitter also stops the
                // replacements from sharing a birth time, which is what made
                // them all get recycled together again.
                for (idx, guard) in dead {
                    let client = Arc::clone(&client);
                    tasks.spawn(async move {
                        // The claim guard rides with this task: whether the
                        // reconnect completes, fails, or the task is aborted
                        // (the JoinSet is dropped with the keepalive), the
                        // flag is released exactly once.
                        let _guard = guard;
                        let jitter =
                            crate::obfuscation::range::rand_range(0, 4_000);
                        tokio::time::sleep(
                            std::time::Duration::from_millis(jitter as u64),
                        )
                        .await;
                        client.reconnect_slot(idx).await;
                    });
                }

                // Refill logical slots missing from the pool (failed at
                // construction or on an earlier refill attempt). Missing
                // slots are not in the pool, so this never overlaps the
                // dead-slot reconnect tasks above. The connects themselves
                // run in a spawned task so they cannot stall the sweep.
                let present: Vec<usize> = {
                    let pool = client.pool.lock().await;
                    pool.iter().map(|s| s.mux.slot).collect()
                };
                let missing = missing_pool_slots(&present, client.pool_size);
                let refill_ready = {
                    let st = refill_state.lock().unwrap();
                    !missing.is_empty()
                        && !st.in_flight
                        && Instant::now() >= st.next_at
                };
                if !refill_ready {
                    continue;
                }
                // SingleConnectionManager is stateless and the xhttp manager
                // is shared across slots, so cloning an existing slot's
                // manager is safe.
                let conn_mgr = {
                    let pool = client.pool.lock().await;
                    pool.first().map(|s| s.conn_mgr.clone())
                };
                let Some(conn_mgr) = conn_mgr else {
                    continue;
                };
                {
                    let mut st = refill_state.lock().unwrap();
                    if st.in_flight {
                        continue;
                    }
                    st.in_flight = true;
                }
                let client = Arc::clone(&client);
                let refill_state = Arc::clone(&refill_state);
                tasks.spawn(async move {
                    let results = futures_util::future::join_all(
                        missing.into_iter().map(|slot| {
                            let conn_mgr = conn_mgr.clone();
                            let client = Arc::clone(&client);
                            async move {
                                let jitter =
                                    crate::obfuscation::range::rand_range(
                                        0, 4_000,
                                    );
                                tokio::time::sleep(
                                    std::time::Duration::from_millis(
                                        jitter as u64,
                                    ),
                                )
                                .await;
                                let result =
                                    MlessMultiplexer::connect_pluggable(
                                        conn_mgr,
                                        client.crypto_factory.clone(),
                                        &client.uuid_str,
                                        client.wiring.clone(),
                                        slot,
                                    )
                                    .await
                                    // `Box<dyn Error>` is not `Send`, so
                                    // convert it inside the future as in
                                    // `from_config`.
                                    .map_err(|e| e.to_string());
                                (slot, result)
                            }
                        }),
                    )
                    .await;
                    let mut refilled: Vec<usize> = Vec::new();
                    let mut failed: u32 = 0;
                    let (live, errors) = {
                        let mut pool = client.pool.lock().await;
                        let mut errors: Vec<(usize, String)> = Vec::new();
                        for (slot, result) in results {
                            match result {
                                Ok(mux) => {
                                    // Defensive: never duplicate a slot that
                                    // appeared while the connects ran.
                                    if pool.iter().any(|s| s.mux.slot == slot) {
                                        continue;
                                    }
                                    pool.push(MuxSlot {
                                        mux,
                                        consecutive_fails: AtomicU32::new(0),
                                        conn_mgr: conn_mgr.clone(),
                                    });
                                    refilled.push(slot);
                                },
                                Err(e) => {
                                    failed = failed.saturating_add(1);
                                    errors.push((slot, e));
                                },
                            }
                        }
                        if !refilled.is_empty() {
                            pool.sort_by_key(|s| s.mux.slot);
                        }
                        (pool.len(), errors)
                    };
                    for (slot, e) in errors {
                        log::warn!(
                            "{}: [slot {slot}] refill failed: {e}",
                            client.log_tag()
                        );
                    }
                    for slot in refilled {
                        log::info!(
                            "{}: [slot {slot}] pool refilled ({live}/{})",
                            client.log_tag(),
                            client.pool_size,
                        );
                    }
                    let mut st = refill_state.lock().unwrap();
                    st.in_flight = false;
                    if failed > 0 {
                        st.fails = st.fails.saturating_add(1);
                        let backoff_secs = (1u64
                            << st.fails.saturating_sub(1).min(5))
                            * 2;
                        let backoff_secs = backoff_secs.min(30);
                        st.next_at = Instant::now()
                            + std::time::Duration::from_secs(backoff_secs);
                    } else {
                        st.fails = 0;
                        st.next_at = Instant::now();
                    }
                });
            }
        })
    }

    async fn open_stream(
        &self,
    ) -> Result<
        (Arc<MlessMultiplexer>, u64, mpsc::UnboundedReceiver<Vec<u8>>),
        Box<dyn std::error::Error>,
    > {
        // Every wait below is bounded by one shared deadline: a dial may
        // wait for a reconnect or for stream capacity, but never forever.
        let deadline = tokio::time::Instant::now() + OPEN_STREAM_MAX_WAIT;
        loop {
            if let Some(stream) = self.try_register_stream().await {
                return Ok(stream);
            }

            let (claimed, has_reconnecting) = self.claim_dead_slot().await;
            if let Some((idx, guard)) = claimed {
                let Some(mux) = self.reconnect_slot(idx).await else {
                    log::warn!("mless: dial gave up: slot reconnect failed");
                    return Err("mless: connection unavailable".into());
                };
                drop(guard);
                if let Some((stream_id, rx)) = mux.try_register_stream() {
                    return Ok((mux, stream_id, rx));
                }
                continue;
            }
            if has_reconnecting {
                if tokio::time::Instant::now() >= deadline {
                    let state = self.pool_state_summary().await;
                    log::warn!(
                        "mless: dial gave up after {OPEN_STREAM_MAX_WAIT:?}: pool reconnect still in flight ({state})"
                    );
                    return Err(
                        "mless: connection unavailable (reconnect still in progress)"
                            .into(),
                    );
                }
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                continue;
            }

            let notified = self.wiring.capacity_notify.notified();
            tokio::pin!(notified);
            if let Some(stream) = self.try_register_stream().await {
                return Ok(stream);
            }
            // Wake on: capacity freed, any tunnel death/recycle (keepalive
            // fires `disconnect_signal` when a slot is marked dead), or the
            // retry tick. The tick bounds how long a dial spins when every
            // live slot is merely quarantined (not dead): quarantine lift
            // fires `capacity_notify`, and a quarantine that expires into a
            // recycle fires `disconnect_signal`, so the tick only covers
            // missed notifications and keeps the loop re-checking.
            tokio::select! {
                _ = &mut notified => {},
                _ = self.wiring.disconnect_signal.notified() => {},
                _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => {},
                _ = tokio::time::sleep_until(deadline) => {
                    let state = self.pool_state_summary().await;
                    log::warn!(
                        "mless: dial gave up after {OPEN_STREAM_MAX_WAIT:?}: pool at stream capacity ({state})"
                    );
                    return Err(
                        "mless: connection unavailable (pool at stream capacity)"
                            .into(),
                    );
                },
            }
        }
    }

    fn log_tag(&self) -> String {
        format!(
            "mless/{:02x}{:02x}{:02x}{:02x}",
            self.uuid[0], self.uuid[1], self.uuid[2], self.uuid[3]
        )
    }
}

#[async_trait]
impl OutboundClient for MlessOutboundClient {
    fn background_abort_handles(&self) -> Vec<tokio::task::AbortHandle> {
        self.pool_keepalive.get().cloned().into_iter().collect()
    }

    async fn dial(
        &self, dest: &Destination,
    ) -> Result<Box<dyn StreamRelay>, Box<dyn std::error::Error>> {
        let (mux, stream_id, rx) = self.open_stream().await?;
        let vless_header = build_vless_header(&self.uuid, dest, false);
        log::debug!(
            "{}: [slot {}] dial tcp {dest} -> stream#{stream_id}",
            self.log_tag(),
            mux.slot
        );
        Ok(Box::new(MlessStreamRelay {
            slot: mux.slot,
            stream_id,
            rx,
            multiplexer: Arc::downgrade(&mux),
            first_write: true,
            vless_header,
            read_buf: Vec::new(),
            read_pos: 0,
            ever_received: false,
            pending_vless_response: true,
            vless_resp_prefix: Vec::new(),
        }))
    }

    async fn dial_udp(
        &self, dest: &Destination,
    ) -> Result<Box<dyn PacketRelay>, Box<dyn std::error::Error>> {
        // Port-based UDP policy. Hermes server only forwards DNS (port 53)
        // because Cloudflare Workers has no outbound UDP socket API; DNS
        // works via the TCP fallback defined in RFC 7766.
        //
        // - 53 (DNS):       go through mless → hermes → TCP-53 upstream
        // - 443 (QUIC):     reject. Browsers retry over TCP automatically;
        //                   pretending to succeed would only stall HTTP/3.
        // - 123 (NTP), 5353 (mDNS), 137-139 (NetBIOS), 67/68 (DHCP):
        //                   direct. These talk to local/time services that
        //                   don't need proxying.
        // - Anything else:  reject (consistent with prior behavior).
        match dest.port {
            53 => {
                let (mux, stream_id, rx) = self.open_stream().await?;
                let header = build_vless_header(&self.uuid, dest, true);
                log::debug!(
                    "{}: [slot {}] dial udp {dest} -> stream#{stream_id}",
                    self.log_tag(),
                    mux.slot
                );
                Ok(Box::new(MlessPacketRelay {
                    handle: MlessStreamHandle {
                        stream_id,
                        rx,
                        multiplexer: Arc::downgrade(&mux),
                    },
                    vless_header: header,
                    first_write: true,
                }))
            },
            443 => {
                // QUIC: fail fast so the browser falls back to TCP/HTTP-2.
                log::debug!(
                    "{}: rejecting udp/443 (QUIC) — browser will fall back to TCP",
                    self.log_tag(),
                );
                Err(crate::outbound::common::ERR_UDP_NOT_SUPPORTED.into())
            },
            123 | 5353 | 137 | 138 | 139 | 67 | 68 => {
                log::debug!(
                    "{}: udp/{} -> direct (local/time service)",
                    self.log_tag(),
                    dest.port,
                );
                self.direct_fallback.dial_udp(dest).await
            },
            _ => Err(crate::outbound::common::ERR_UDP_NOT_SUPPORTED.into()),
        }
    }
}
/// TCP stream relay backed by a Mless multiplexed stream.
///
/// The first `write()` sends a combined FIRST+DATA frame so the server
/// has the TLS ClientHello to forward immediately after connecting.
///
/// Reads are internally buffered so callers see a byte-stream interface
/// regardless of how data arrives in channel messages.
///
/// The server prepends a 2-byte VLESS response header `[version, addon_len]`
/// to the first data frame. We must consume and discard it before returning
/// payload bytes to the caller.
pub struct MlessStreamRelay {
    /// Pool slot of the tunnel carrying this stream, for log attribution.
    slot: usize,
    stream_id: u64,
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    multiplexer: Weak<MlessMultiplexer>,
    first_write: bool,
    vless_header: Vec<u8>,
    read_buf: Vec<u8>,
    read_pos: usize,
    ever_received: bool,
    /// Whether we still need to skip the 2-byte VLESS response header
    /// from the first received data chunk.
    pending_vless_response: bool,
    /// Partial buffer for accumulating the 2-byte VLESS response header
    /// when it arrives split across chunks.
    vless_resp_prefix: Vec<u8>,
}

#[async_trait]
impl StreamRelay for MlessStreamRelay {
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.read_pos >= self.read_buf.len() {
            // Two timeouts:
            // - First byte (`ever_received=false`): 30s. CF Worker cold
            //   start / concurrency limits can delay first response by
            //   10-40s. 30s balances patience vs. leaking stale streams.
            // - Subsequent reads (`ever_received=true`): 300s. This is an
            //   idle period in an established TLS stream (HTTP keep-alive,
            //   HTTP/2 PING gap, WebSocket idle, etc.). Hermes side has a
            //   120s session-wide idle timer that resets on any stream
            //   activity, so 300s here covers browser pool retention even
            //   for the single-stream-on-a-WS edge case.
            let read_timeout = if self.ever_received {
                std::time::Duration::from_secs(300)
            } else {
                std::time::Duration::from_secs(30)
            };
            // The VLESS 2-byte response header may arrive as its own frame
            // (or split across frames), leaving no payload. Keep reading
            // instead of reporting a false EOF.
            loop {
                match tokio::time::timeout(read_timeout, self.rx.recv()).await {
                    Ok(Some(data)) => {
                        self.ever_received = true;
                        let mut data = data;
                        // Strip the 2-byte VLESS response header
                        // [version, addon_len] from the first data chunk(s).
                        if self.pending_vless_response {
                            let needed = 2 - self.vless_resp_prefix.len();
                            if data.len() < needed {
                                // Not enough bytes yet; buffer and wait for
                                // more.
                                self.vless_resp_prefix.extend_from_slice(&data);
                                continue;
                            }
                            // Consume the remaining header bytes.
                            let header_rest = &data[..needed];
                            self.vless_resp_prefix.extend_from_slice(header_rest);
                            let header = &self.vless_resp_prefix;
                            log::debug!(
                                "mless: [slot {}] stream#{} vless response head={:02x?}",
                                self.slot,
                                self.stream_id,
                                header,
                            );
                            if header[1] != 0 {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    format!(
                                        "vless response status {}",
                                        header[1]
                                    ),
                                ));
                            }
                            data = data[needed..].to_vec();
                            self.vless_resp_prefix.clear();
                            self.pending_vless_response = false;
                        }
                        if data.is_empty() {
                            // Header-only frame — the payload comes in the
                            // next frame.
                            continue;
                        }
                        self.read_buf = data;
                        self.read_pos = 0;
                        break;
                    },
                    Ok(None) => {
                        log::debug!(
                            "mless: [slot {}] stream#{} rx channel closed (server sent CLOSE or disconnected)",
                            self.slot,
                            self.stream_id,
                        );
                        return Ok(0);
                    },
                    Err(_) => {
                        log::debug!(
                            "mless: [slot {}] stream#{} timeout ({}s), closing",
                            self.slot,
                            self.stream_id,
                            if self.ever_received { 300 } else { 30 },
                        );
                        if let Some(mux) = self.multiplexer.upgrade() {
                            mux.close_stream(self.stream_id);
                        }
                        return Ok(0);
                    },
                }
            }
        }
        let available = self.read_buf.len() - self.read_pos;
        let to_copy = buf.len().min(available);
        buf[..to_copy].copy_from_slice(
            &self.read_buf[self.read_pos..self.read_pos + to_copy],
        );
        self.read_pos += to_copy;
        if self.read_pos >= self.read_buf.len() {
            self.read_buf.clear();
            self.read_pos = 0;
        }
        Ok(to_copy)
    }

    async fn write(&mut self, buf: &[u8]) -> std::io::Result<()> {
        if let Some(mux) = self.multiplexer.upgrade() {
            if self.first_write {
                // First write: send VLESS header + data as a single FIRST frame.
                let mut combined =
                    Vec::with_capacity(self.vless_header.len() + buf.len());
                combined.extend_from_slice(&self.vless_header);
                combined.extend_from_slice(buf);
                // Send plaintext - io_loop handles encryption
                let _ = mux.ws_tx.send(MlessMessage::Data {
                    stream_id: self.stream_id,
                    flags: FLAG_FIRST,
                    payload: combined,
                });
                self.first_write = false;
            } else {
                mux.send_data(self.stream_id, buf);
            }
        }
        Ok(())
    }

    async fn shutdown(&mut self) -> std::io::Result<()> {
        if let Some(mux) = self.multiplexer.upgrade() {
            mux.close_stream(self.stream_id);
        }
        Ok(())
    }
}

impl Drop for MlessStreamRelay {
    fn drop(&mut self) {
        if let Some(mux) = self.multiplexer.upgrade() {
            mux.close_stream(self.stream_id);
        }
    }
}

/// UDP packet relay backed by a Mless multiplexed stream.
pub struct MlessPacketRelay {
    handle: MlessStreamHandle,
    vless_header: Vec<u8>,
    /// First datagram still needs the VLESS header prepended; subsequent
    /// datagrams are raw payloads sent as plain DATA frames.
    first_write: bool,
}

#[async_trait]
impl PacketRelay for MlessPacketRelay {
    async fn read_packet(
        &mut self, buf: &mut [u8],
    ) -> std::io::Result<(usize, Destination)> {
        match self.handle.rx.recv().await {
            Some(data) => {
                let len = data.len().min(buf.len());
                buf[..len].copy_from_slice(&data[..len]);
                let dest = Destination {
                    address: crate::inbound::Address::Ipv4([8, 8, 4, 4]),
                    port: 53,
                    resolved_ip: None,
                };
                Ok((len, dest))
            },
            None => Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "mless stream closed",
            )),
        }
    }

    async fn write_packet(
        &mut self, buf: &[u8], _dest: &Destination,
    ) -> std::io::Result<()> {
        if let Some(mux) = self.handle.multiplexer.upgrade() {
            if self.first_write {
                // First datagram: bundle VLESS header + payload into a single
                // FIRST frame so the server can connect to the upstream
                // immediately.
                let mut combined =
                    Vec::with_capacity(self.vless_header.len() + buf.len());
                combined.extend_from_slice(&self.vless_header);
                combined.extend_from_slice(buf);
                // Send plaintext - io_loop handles encryption
                let _ = mux.ws_tx.send(MlessMessage::Data {
                    stream_id: self.handle.stream_id,
                    flags: FLAG_FIRST,
                    payload: combined,
                });
                self.first_write = false;
            } else {
                mux.send_data(self.handle.stream_id, buf);
            }
        }
        Ok(())
    }

    async fn close(&mut self) -> std::io::Result<()> {
        self.handle.close().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use super::frame::FLAG_DATA;
    use crate::connection::ConnError;
    use crate::crypto::{CryptoLayer, NoCrypto};
    use crate::transport::TransportSession;

    /// Connection manager that never yields a session; only exists so the
    /// test client can be constructed. `reconnect_slot` would fail fast
    /// against it (acquire error), which the claim tests never reach.
    struct DeadConnMgr;

    #[async_trait]
    impl ConnectionManager for DeadConnMgr {
        async fn acquire_uplink(
            &self,
        ) -> Result<Box<dyn TransportSession>, ConnError> {
            Err(ConnError::Closed)
        }

        async fn acquire_downlink(
            &self,
        ) -> Result<Box<dyn TransportSession>, ConnError> {
            Err(ConnError::Closed)
        }

        async fn release(&self, _session: Box<dyn TransportSession>) {}

        fn is_healthy(&self) -> bool {
            false
        }

        async fn shutdown(&self) {}
    }

    struct TestCryptoFactory;

    impl CryptoFactory for TestCryptoFactory {
        fn create(&self, _secret: &str) -> Box<dyn CryptoLayer> {
            Box::new(NoCrypto)
        }

        fn name(&self) -> &'static str {
            "test"
        }
    }

    /// Connection manager whose acquire never completes quickly — stands in
    /// for a slow TLS/WS reconnect that must not block the keepalive sweep.
    struct SlowConnMgr;

    #[async_trait]
    impl ConnectionManager for SlowConnMgr {
        async fn acquire_uplink(
            &self,
        ) -> Result<Box<dyn TransportSession>, ConnError> {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            Err(ConnError::Closed)
        }

        async fn acquire_downlink(
            &self,
        ) -> Result<Box<dyn TransportSession>, ConnError> {
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
            Err(ConnError::Closed)
        }

        async fn release(&self, _session: Box<dyn TransportSession>) {}

        fn is_healthy(&self) -> bool {
            false
        }

        async fn shutdown(&self) {}
    }

    fn test_client(
        slots: Vec<Arc<MlessMultiplexer>>,
    ) -> Arc<MlessOutboundClient> {
        let pool_size = slots.len();
        test_client_with_pool_size(slots, pool_size)
    }

    fn test_client_with_pool_size(
        slots: Vec<Arc<MlessMultiplexer>>, pool_size: usize,
    ) -> Arc<MlessOutboundClient> {
        test_client_with_conn_mgr(slots, pool_size, Arc::new(DeadConnMgr))
    }

    fn test_client_with_conn_mgr(
        slots: Vec<Arc<MlessMultiplexer>>,
        pool_size: usize,
        conn_mgr: Arc<dyn ConnectionManager>,
    ) -> Arc<MlessOutboundClient> {
        Arc::new(MlessOutboundClient {
            pool: tokio::sync::Mutex::new(
                slots
                    .into_iter()
                    .map(|mux| MuxSlot {
                        mux,
                        consecutive_fails: AtomicU32::new(0),
                        conn_mgr: Arc::clone(&conn_mgr),
                    })
                    .collect(),
            ),
            next: AtomicUsize::new(0),
            pool_size,
            wiring: MuxPoolWiring {
                max_streams: 0,
                capacity_notify: Arc::new(Notify::new()),
                pool_gate: PoolRetireGate::new(),
                disconnect_signal: Arc::new(Notify::new()),
            },
            uuid: [0u8; 16],
            uuid_str: String::new(),
            crypto_factory: Arc::new(TestCryptoFactory),
            direct_fallback: DirectOutboundClient::default(),
            pool_keepalive: std::sync::OnceLock::new(),
        })
    }

    fn new_relay(rx: mpsc::UnboundedReceiver<Vec<u8>>) -> MlessStreamRelay {
        MlessStreamRelay {
            slot: 1,
            stream_id: 1,
            rx,
            multiplexer: Weak::new(),
            first_write: false,
            vless_header: Vec::new(),
            read_buf: Vec::new(),
            read_pos: 0,
            ever_received: false,
            pending_vless_response: true,
            vless_resp_prefix: Vec::new(),
        }
    }

    /// The 2-byte VLESS response header arriving as its own frame must not
    /// be reported as EOF — the payload comes in the next frame.
    #[tokio::test]
    async fn standalone_response_header_is_not_eof() {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut relay = new_relay(rx);
        tx.send(vec![0x00, 0x00]).unwrap();
        tx.send(vec![1, 2, 3]).unwrap();

        let mut buf = [0u8; 16];
        let n = relay.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &[1, 2, 3]);
    }

    /// Header split across frames: no EOF in between, payload intact.
    #[tokio::test]
    async fn split_response_header_is_not_eof() {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut relay = new_relay(rx);
        tx.send(vec![0x00]).unwrap();
        tx.send(vec![0x00, 0xaa, 0xbb]).unwrap();

        let mut buf = [0u8; 16];
        let n = relay.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], &[0xaa, 0xbb]);
    }

    /// After the header-only frame, EOF still surfaces correctly once the
    /// channel closes.
    #[tokio::test]
    async fn eof_after_header_only_frame_still_works() {
        let (tx, rx) = mpsc::unbounded_channel();
        let mut relay = new_relay(rx);
        tx.send(vec![0x00, 0x00]).unwrap();
        drop(tx);

        let mut buf = [0u8; 16];
        let n = relay.read(&mut buf).await.unwrap();
        assert_eq!(n, 0, "channel close must surface EOF");
    }

    /// Dropping the claim guard — on completion, failure or cancellation —
    /// must release the slot's `reconnecting` flag. This is the invariant
    /// whose absence wedged all five pool slots in the 2026-11-07 outage.
    #[tokio::test]
    async fn guard_releases_reconnecting_flag_on_drop() {
        let (mux, _ws_rx) = MlessMultiplexer::test_mux(
            1,
            0,
            PoolRetireGate::new(),
        );
        mux.dead.store(true, Ordering::Relaxed);
        let client = test_client(vec![Arc::clone(&mux)]);

        let (claimed, _) = client.claim_dead_slot().await;
        let (_, guard) = claimed.expect("dead slot must be claimable");
        assert!(mux.reconnecting.load(Ordering::Acquire));
        assert!(mux.reconnecting_since.lock().is_some());

        drop(guard);
        assert!(!mux.reconnecting.load(Ordering::Acquire));
        assert!(mux.reconnecting_since.lock().is_none());
    }

    /// A claiming task aborted mid-reconnect (a probe timeout dropping the
    /// dial, a relay task dropped on client disconnect) must leave the slot
    /// claimable again. Regression test for the 2026-11-07 outage: five
    /// probe timeouts leaked five `reconnecting` flags, every dial then
    /// spun on the 200 ms poll forever, and the proxy stayed dead until the
    /// process was restarted.
    #[tokio::test]
    async fn aborted_claimer_releases_reconnecting_flag() {
        let (mux, _ws_rx) = MlessMultiplexer::test_mux(
            1,
            0,
            PoolRetireGate::new(),
        );
        mux.dead.store(true, Ordering::Relaxed);
        let client = test_client(vec![Arc::clone(&mux)]);

        let task = tokio::spawn({
            let client = Arc::clone(&client);
            async move {
                // Claim like a dial-path reconnect would, then park —
                // standing in for the 30 s backoff a probe timeout would
                // cut short.
                let (claimed, _) = client.claim_dead_slot().await;
                let _guard = claimed.expect("dead slot claimable").1;
                futures_util::future::pending::<()>().await;
            }
        });
        for _ in 0..100 {
            if mux.reconnecting.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            mux.reconnecting.load(Ordering::Acquire),
            "claim must be visible before the abort"
        );

        task.abort();
        let _ = task.await;
        assert!(
            !mux.reconnecting.load(Ordering::Acquire),
            "aborting the claiming task must release the reconnecting flag"
        );
        assert!(mux.reconnecting_since.lock().is_none());
    }

    // ---- dial-stall watchdog + suspect-slot routing ------------------------
    //
    // 2026-11-16 Foker: two video-pumped tunnels collapsed under congestion
    // — dial frames left the client but the worker never processed them —
    // and the pool kept round-robining fresh dials into the black hole for
    // minutes (browser-perceived: every page hang for 30-65 s). The watchdog
    // first quarantines a slot whose oldest unanswered dial exceeds
    // PENDING_DIAL_STALL (no fresh dials; the tunnel keeps its streams), and
    // recycles it only when the stall outlives PENDING_DIAL_RECYCLE_GRACE.
    // The dial path deprioritises suspect slots before that threshold hits,
    // while quarantined slots are skipped outright.

    #[tokio::test]
    async fn suspect_slot_skipped_for_fresh_dials() {
        let (m1, _ws1) = MlessMultiplexer::test_mux(1, 0, PoolRetireGate::new());
        let (m2, _ws2) = MlessMultiplexer::test_mux(2, 0, PoolRetireGate::new());
        let client = test_client(vec![Arc::clone(&m1), Arc::clone(&m2)]);

        // Slot 1 owns a dial that has hung past the suspect threshold.
        let (_sid, _srx) = m1.try_register_stream().unwrap();
        *m1.pending_dial_since.lock() = Some(
            Instant::now() - PENDING_DIAL_SUSPECT - std::time::Duration::from_secs(1),
        );

        // Fresh dials must land on the clean slot 2.
        let (picked, sid, _rx) = client.try_register_stream().await.unwrap();
        assert!(
            Arc::ptr_eq(&picked, &m2),
            "a suspect slot must not attract fresh dials"
        );
        assert_eq!(sid, 1, "the picked tunnel never dialed before");

        // With the clean slot dead, the suspect slot is still usable — a
        // stalled dial is a warning, not proof of death.
        m2.dead.store(true, Ordering::Relaxed);
        let (picked2, _sid2, _rx2) = client.try_register_stream().await.unwrap();
        assert!(
            Arc::ptr_eq(&picked2, &m1),
            "the suspect slot must serve as the last resort"
        );
    }

    #[tokio::test]
    async fn watchdog_recycles_only_stalled_slots() {
        let (stalled, _ws1) = MlessMultiplexer::test_mux(1, 0, PoolRetireGate::new());
        let (healthy, _ws2) = MlessMultiplexer::test_mux(2, 0, PoolRetireGate::new());
        let client = test_client(vec![Arc::clone(&stalled), Arc::clone(&healthy)]);

        stalled.try_register_stream().unwrap();
        healthy.try_register_stream().unwrap();
        *stalled.pending_dial_since.lock() = Some(
            Instant::now() - PENDING_DIAL_STALL - std::time::Duration::from_secs(1),
        );

        // First sweep: past the stall threshold but inside the grace window,
        // so the slot is only quarantined, never marked dead.
        client.recycle_dial_stalled_slots().await;
        assert!(
            stalled.quarantined.load(Ordering::Acquire),
            "a dial hung past the stall threshold must quarantine the slot"
        );
        assert!(
            !stalled.dead.load(Ordering::Relaxed),
            "quarantine must not tear the tunnel down before the grace expires"
        );
        assert!(
            !healthy.dead.load(Ordering::Relaxed),
            "a freshly dialed slot must never be recycled"
        );
        assert!(!healthy.quarantined.load(Ordering::Acquire));

        // A second sweep inside the grace window still must not recycle.
        client.recycle_dial_stalled_slots().await;
        assert!(!stalled.dead.load(Ordering::Relaxed));

        // Once the stall persists through the grace window, recycle.
        *stalled.pending_dial_since.lock() = Some(
            Instant::now() - PENDING_DIAL_RECYCLE - std::time::Duration::from_secs(1),
        );
        client.recycle_dial_stalled_slots().await;
        assert!(
            stalled.dead.load(Ordering::Relaxed),
            "a stall past stall + grace must recycle the slot"
        );
        assert!(
            !stalled.quarantined.load(Ordering::Acquire),
            "a recycled slot is dead, no longer merely quarantined"
        );
        assert!(
            !healthy.dead.load(Ordering::Relaxed),
            "a freshly dialed slot must never be recycled"
        );

        // The stalled slot's bookkeeping clears when its dial leaves the
        // table.
        stalled.close_stream(1);
        assert!(stalled.pending_dial_since.lock().is_none());
    }

    #[tokio::test]
    async fn quarantined_slot_skipped_for_fresh_dials() {
        let (m1, _ws1) = MlessMultiplexer::test_mux(1, 0, PoolRetireGate::new());
        let (m2, _ws2) = MlessMultiplexer::test_mux(2, 0, PoolRetireGate::new());
        let client = test_client(vec![Arc::clone(&m1), Arc::clone(&m2)]);

        // Drive slot 1 into quarantine through the watchdog (9 s-old dial).
        let (_sid1, _rx1) = m1.try_register_stream().unwrap();
        *m1.pending_dial_since.lock() = Some(
            Instant::now() - PENDING_DIAL_STALL - std::time::Duration::from_secs(1),
        );
        client.recycle_dial_stalled_slots().await;
        assert!(m1.quarantined.load(Ordering::Acquire));
        assert!(!m1.dead.load(Ordering::Relaxed));

        // Fresh dials land on the clean slot 2.
        let (picked, _sid2, _rx2) = client.try_register_stream().await.unwrap();
        assert!(
            Arc::ptr_eq(&picked, &m2),
            "a quarantined slot must not attract fresh dials"
        );

        // With slot 2 dead, a quarantined slot is not a last resort either:
        // unlike a merely suspect slot it serves no fresh dials at all.
        m2.dead.store(true, Ordering::Relaxed);
        assert!(
            client.try_register_stream().await.is_none(),
            "a quarantined slot must never serve fresh dials"
        );
    }

    #[tokio::test]
    async fn quarantine_cleared_when_pending_dial_answered() {
        let (mux, _ws) = MlessMultiplexer::test_mux(1, 0, PoolRetireGate::new());
        let client = test_client(vec![Arc::clone(&mux)]);

        let (sid, _rx) = mux.try_register_stream().unwrap();
        *mux.pending_dial_since.lock() = Some(
            Instant::now() - PENDING_DIAL_STALL - std::time::Duration::from_secs(1),
        );
        client.recycle_dial_stalled_slots().await;
        assert!(mux.quarantined.load(Ordering::Acquire));
        assert!(!mux.dead.load(Ordering::Relaxed));

        // The late answer arrives: pending clears and the quarantine lifts.
        mux.on_frame(sid, FLAG_DATA, b"\x00\x00".to_vec());
        assert!(mux.pending_dial_since.lock().is_none());
        assert!(
            !mux.quarantined.load(Ordering::Acquire),
            "an answered dial must lift the quarantine"
        );

        // The next sweep finds nothing pending and must not recycle it, and
        // the healed slot serves fresh dials again.
        client.recycle_dial_stalled_slots().await;
        assert!(!mux.dead.load(Ordering::Relaxed));
        let (picked, _sid2, _rx2) = client.try_register_stream().await.unwrap();
        assert!(Arc::ptr_eq(&picked, &mux));
    }

    /// A quarantined slot whose stream is still open (and whose dialog never
    /// answers) is recycled once the grace expires — the recycle marks the
    /// slot dead without touching the live stream table.
    #[tokio::test]
    async fn quarantined_slot_with_open_stream_recycled_after_grace() {
        let (mux, _ws) = MlessMultiplexer::test_mux(1, 0, PoolRetireGate::new());
        let client = test_client(vec![Arc::clone(&mux)]);

        let (_sid, _rx) = mux.try_register_stream().unwrap();
        *mux.pending_dial_since.lock() = Some(
            Instant::now() - PENDING_DIAL_STALL - std::time::Duration::from_secs(1),
        );
        client.recycle_dial_stalled_slots().await;
        assert!(mux.quarantined.load(Ordering::Acquire));
        assert!(!mux.dead.load(Ordering::Relaxed));
        assert_eq!(mux.inner.lock().streams.len(), 1);

        *mux.pending_dial_since.lock() = Some(
            Instant::now() - PENDING_DIAL_RECYCLE - std::time::Duration::from_secs(1),
        );
        client.recycle_dial_stalled_slots().await;
        assert!(
            mux.dead.load(Ordering::Relaxed),
            "grace expiry recycles the slot even with its stream still open"
        );
        assert!(!mux.quarantined.load(Ordering::Acquire));
        assert_eq!(mux.inner.lock().streams.len(), 1);
    }

    /// `open_stream` must wake and succeed when a quarantined slot heals
    /// (pending dial answered) instead of sleeping until its deadline.
    #[tokio::test(start_paused = true)]
    async fn open_stream_wakes_when_quarantined_slot_heals() {
        let (mux, _ws) = MlessMultiplexer::test_mux(1, 0, PoolRetireGate::new());
        let client = test_client(vec![Arc::clone(&mux)]);

        let (sid, _rx) = mux.try_register_stream().unwrap();
        *mux.pending_dial_since.lock() = Some(
            Instant::now() - PENDING_DIAL_STALL - std::time::Duration::from_secs(1),
        );
        client.recycle_dial_stalled_slots().await;
        assert!(mux.quarantined.load(Ordering::Acquire));

        let dialer = tokio::spawn({
            let client = Arc::clone(&client);
            // `Box<dyn Error>` is not `Send`, so map inside the future.
            async move {
                client
                    .open_stream()
                    .await
                    .map(|(m, _, _)| m.slot)
                    .map_err(|e| e.to_string())
            }
        });
        // Let `open_stream` reach its wait, then heal the slot.
        tokio::task::yield_now().await;
        mux.on_frame(sid, FLAG_DATA, b"\x00\x00".to_vec());
        let result = dialer.await.unwrap();
        assert!(
            result.is_ok(),
            "an answered dial must wake open_stream and serve the slot"
        );
    }

    /// With every live slot quarantined and none healing, `open_stream` still
    /// gives up at its deadline (never hangs) and logs the pool snapshot.
    #[tokio::test(start_paused = true)]
    async fn open_stream_gives_up_when_all_slots_quarantined() {
        let (mux, _ws) = MlessMultiplexer::test_mux(1, 0, PoolRetireGate::new());
        let client = test_client(vec![Arc::clone(&mux)]);

        let (_sid, _rx) = mux.try_register_stream().unwrap();
        *mux.pending_dial_since.lock() = Some(
            Instant::now() - PENDING_DIAL_STALL - std::time::Duration::from_secs(1),
        );
        client.recycle_dial_stalled_slots().await;
        assert!(mux.quarantined.load(Ordering::Acquire));

        let result = client.open_stream().await;
        assert!(
            result.is_err(),
            "all slots quarantined must not hang past the deadline"
        );
        let summary = client.pool_state_summary().await;
        assert_eq!(summary, "live=1 dead=0 reconnecting=0 quarantined=1");
    }

    // ---- partial pool initialization + background refill -------------------

    /// Missing slots are exactly the configured logical slots absent from
    /// the pool; duplicates and out-of-range entries in `present` are
    /// ignored.
    #[test]
    fn missing_pool_slots_reports_gaps() {
        assert_eq!(
            missing_pool_slots(&[1, 2, 3, 4, 5], 5),
            Vec::<usize>::new()
        );
        assert_eq!(
            missing_pool_slots(&[5, 3, 1, 2, 4], 5),
            Vec::<usize>::new()
        );
        assert_eq!(missing_pool_slots(&[1, 3], 5), vec![2, 4, 5]);
        assert_eq!(
            missing_pool_slots(&[1, 1, 0, 7], 5),
            vec![2, 3, 4, 5]
        );
        assert_eq!(missing_pool_slots(&[], 3), vec![1, 2, 3]);
        assert_eq!(missing_pool_slots(&[1], 0), Vec::<usize>::new());
    }

    /// A pool shorter than the configured `pool_size` (some slots failed to
    /// connect at construction) must keep round-robining streams across the
    /// surviving slots without panicking.
    #[tokio::test]
    async fn partial_pool_serves_streams_round_robin() {
        let (m1, _ws1) = MlessMultiplexer::test_mux(1, 0, PoolRetireGate::new());
        let (m3, _ws3) = MlessMultiplexer::test_mux(3, 0, PoolRetireGate::new());
        let client = test_client_with_pool_size(
            vec![Arc::clone(&m1), Arc::clone(&m3)],
            5,
        );

        let mut from_slot_1 = Vec::new();
        for _ in 0..6 {
            let (mux, _sid, _rx) = client
                .try_register_stream()
                .await
                .expect("a partial pool must still yield streams");
            assert!(
                mux.slot == 1 || mux.slot == 3,
                "only live logical slots may serve streams"
            );
            from_slot_1.push(Arc::ptr_eq(&mux, &m1));
        }
        assert_eq!(
            from_slot_1,
            vec![true, false, true, false, true, false],
            "round-robin must index modulo the live pool length"
        );
    }

    /// `reconnect_slot` must key on the claimed mux's logical slot, not the
    /// pool index: with slot 2 missing, pool index 1 is logical slot 3.
    #[tokio::test(start_paused = true)]
    async fn reconnect_slot_keeps_logical_slot_on_partial_pool() {
        let (m1, _ws1) = MlessMultiplexer::test_mux(1, 0, PoolRetireGate::new());
        let (m3, _ws3) = MlessMultiplexer::test_mux(3, 0, PoolRetireGate::new());
        let client = test_client_with_pool_size(
            vec![Arc::clone(&m1), Arc::clone(&m3)],
            5,
        );

        m3.dead.store(true, Ordering::Relaxed);
        let (claimed, _) = client.claim_dead_slot().await;
        let (idx, guard) = claimed.expect("dead slot claimable");
        assert_eq!(idx, 1, "logical slot 3 sits at pool index 1");

        // DeadConnMgr fails the dial; the failed reconnect must leave the
        // slot's mux in place and report the logical slot (exercised for
        // absence of panics/indexing errors).
        let revived = client.reconnect_slot(idx).await;
        assert!(revived.is_none(), "DeadConnMgr cannot revive a slot");
        assert!(m3.dead.load(Ordering::Relaxed));
        {
            let pool = client.pool.lock().await;
            assert!(
                Arc::ptr_eq(&pool[1].mux, &m3),
                "failed reconnect must not replace the slot's mux"
            );
            assert!(Arc::ptr_eq(&pool[0].mux, &m1));
        }
        drop(guard);
        assert!(!m3.reconnecting.load(Ordering::Acquire));
    }

    /// Regression test for the 2026-12-18 log (slot 6 unanswered 29.6 s):
    /// a slow reconnect in flight must not block the keepalive sweep, so the
    /// dial-stall watchdog still recycles a stalled slot on the next tick.
    #[tokio::test]
    async fn keepalive_watchdog_sweeps_while_reconnect_in_flight() {
        let (m1, _ws1) = MlessMultiplexer::test_mux(1, 0, PoolRetireGate::new());
        let (m2, _ws2) = MlessMultiplexer::test_mux(2, 0, PoolRetireGate::new());
        let client = test_client_with_conn_mgr(
            vec![Arc::clone(&m1), Arc::clone(&m2)],
            2,
            Arc::new(SlowConnMgr),
        );
        m1.dead.store(true, Ordering::Relaxed);

        let keepalive =
            MlessOutboundClient::spawn_pool_keepalive(Arc::clone(&client));

        // Kick the first sweep: it must claim slot 1 and spawn its reconnect
        // off the loop, leaving the loop free for the next sweep.
        let mut claimed = false;
        for _ in 0..50 {
            client.wiring.disconnect_signal.notify_waiters();
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            if m1.reconnecting.load(Ordering::Acquire) {
                claimed = true;
                break;
            }
        }
        assert!(claimed, "keepalive sweep must claim the dead slot");

        // Slot 2 has a dial stalled past the recycle threshold. A sweep must
        // recycle it even though slot 1's reconnect is still in flight.
        *m2.pending_dial_since.lock() = Some(
            Instant::now()
                - PENDING_DIAL_RECYCLE
                - std::time::Duration::from_secs(1),
        );
        let mut recycled = false;
        for _ in 0..50 {
            client.wiring.disconnect_signal.notify_waiters();
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            if m2.dead.load(Ordering::Relaxed) {
                recycled = true;
                break;
            }
        }
        assert!(
            recycled,
            "watchdog must recycle the stalled slot while a reconnect runs"
        );
        assert!(
            m1.reconnecting.load(Ordering::Acquire),
            "the slow reconnect must still be in flight when the watchdog ran"
        );

        // Aborting the keepalive drops its JoinSet, which must abort the
        // spawned reconnects and release their claim guards.
        keepalive.abort();
        let _ = keepalive.await;
        let mut released = false;
        for _ in 0..100 {
            if !m1.reconnecting.load(Ordering::Acquire) {
                released = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(
            released,
            "dropping the keepalive must abort spawned reconnects and release their claims"
        );
    }
}
