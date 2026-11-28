// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! Punch engine: drives the candidate exchange and the probe race that
//! turns two NAT-bound UDP sockets into one working QUIC data path.
//!
//! Roles (see [`EngineRole`]):
//!
//! - **Leaf** ([`PunchEngine::leaf_punch`]) — bind punch sockets, discover
//!   reflexive addresses, publish our candidates, wait for the peer's, then
//!   race probes until the FIRST inbound datagram confirms a path. The
//!   source address of that datagram is ground truth for the peer's mapped
//!   address (NATs remap; registered candidates may lie), and the hub's
//!   probe packet itself doubles as the "hub is alive" beacon — there is no
//!   echo protocol. Confirmation hands the socket to
//!   [`PunchSocket::connect_and_release`], and the released connected
//!   socket becomes the caller's QUIC data path ([`PunchedPath`]).
//!   [`PunchEngine::try_next`] resumes the race and then falls back to
//!   unconfirmed connects — the handshake itself is the arbiter — for
//!   filterless peer NATs where confirmation is impossible.
//! - **Hub** ([`PunchEngine::hub_prepare`]) — the hub must probe the leaf
//!   BEFORE the leaf's QUIC Initials arrive: v6 stateful firewalls drop
//!   inbound traffic unless the endpoint sent outbound first, and the
//!   leaf-side QUIC Initials are the leaf's first outbound packets on the
//!   punch socket. Phase A therefore keeps engine ownership of the socket:
//!   publish, poll the leaf's candidates, probe them at
//!   `hub_probe_interval`, absorb the leaf's probes (they only prove the
//!   leaf is alive), and — on the first QUIC-sized datagram (the leaf is
//!   already handshaking) or on window expiry — return the socket for the
//!   `tokio_quiche::listen` handoff. Phase B (continuous probing after the
//!   handoff) is deliberately out of scope for v1: `listen` consumes the
//!   socket, which is why the hub is two-phase at all, and re-punch epochs
//!   are the recovery path — path-level NAT rebinding mid-session is
//!   handled passively by quiche.
//!
//! [`PunchEngine::spawn_monitor`] runs the signal-side housekeeping loop
//! for both roles: TTL re-register of the published candidate set,
//! interface-change detection (WiFi↔cellular), and epoch bumps published
//! when the local candidate set changes. It never touches an established
//! QUIC connection.
//!
//! Everything here runs on bypass-bound sockets ([`PunchSocket::bind`]) so
//! discovery and probes escape our own TUN — see the `p2p` module docs for
//! the self-DDoS rationale. STUN failure is never fatal: v6-direct punching
//! works without any reflexive candidate, so discovery problems log a
//! warning and continue with local candidates only.

mod hub;
mod leaf;

use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;

use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;
use tokio::time::interval;
use tokio_util::sync::CancellationToken;

use crate::p2p::AddressFamily;
use crate::p2p::candidate::Candidate;
use crate::p2p::candidate::CandidateKind;
use crate::p2p::candidate::gather_local_candidates;
use crate::p2p::candidate::reflexive_candidates;
use crate::p2p::candidate::resolve_candidate_strings;
use crate::p2p::natmap;
use crate::p2p::natmap::Mapping;
use crate::p2p::signal::AnySignal;
use crate::p2p::sock::PunchSocket;

/// Per-server budget for one STUN Binding exchange. The compressed RFC 8489
/// retransmit schedule in [`crate::p2p::stun::RECV_WINDOWS`] needs ~1.75s;
/// 2s lets all three attempts run without eating the whole punch budget.
const STUN_TIMEOUT: Duration = Duration::from_secs(2);

/// A datagram at least this long, and not a probe, is treated as QUIC on
/// the hub's punch socket: Initial packets are padded to 1200 bytes by both
/// quiche stacks, probes are 14 bytes, STUN responses < 100.
const QUIC_LIKE_MIN_LEN: usize = 1200;

/// Maximum datagram read on a punch socket. Probes are 14 bytes, STUN
/// responses < 100, QUIC Initials ~1200-1500; 2048 covers all with slack.
const MAX_DATAGRAM: usize = 2048;

/// Gap between peer polls in the leaf's wait loop (spec cadence).
const POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Local candidate re-gather cadence for the monitor's change detection.
const IFACE_POLL_INTERVAL: Duration = Duration::from_secs(10);

/// Monitor reflexive-refresh cadence (leaf only, diagnostics only).
const STUN_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// Hard budget for the whole UPnP mapping request (`natmap` stages sum to
/// 12s worst-case; the hub must never serialize startup behind a slow
/// router, so the engine caps the whole conversation at 10s).
const UPNP_MAPPING_BUDGET: Duration = Duration::from_secs(10);

/// Default-gateway lookup budget (a `route`/`/proc` read; generous cap).
const UPNP_GATEWAY_BUDGET: Duration = Duration::from_secs(2);

/// Monitor cadence for renewal-due checks ([`Mapping::renew_at`] carries
/// the actual lease/2 timing; the tick just notices it passed).
const UPNP_RENEW_TICK: Duration = Duration::from_secs(2);

/// Renewal attempts: 1 + 2 retries (spec: "renew (2 retries, 1 s apart)").
const UPNP_RENEW_ATTEMPTS: u32 = 3;

/// Gap between renewal retry attempts.
const UPNP_RENEW_RETRY_GAP: Duration = Duration::from_secs(1);

/// Per-attempt renewal budget (covers one compressed UDP exchange or one
/// SOAP round trip; the monitor tolerates the inline stall).
const UPNP_RENEW_ATTEMPT_BUDGET: Duration = Duration::from_secs(4);

/// Best-effort mapping delete budget on shutdown (never blocks teardown
/// longer than this; the lease expiry is the backstop).
const UPNP_DELETE_BUDGET: Duration = Duration::from_secs(3);

/// Which side of the punch this engine drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineRole {
    /// The connecting side: races probes, confirms, then runs the QUIC
    /// client handshake on the punched socket.
    Leaf,
    /// The listening side: probes the leaf first, then hands the socket to
    /// `tokio_quiche::listen` ([`PunchEngine::hub_prepare`]).
    Hub,
}

/// Tunables for the punch engine. The defaults encode the v1 protocol
/// timings; the loopback test shortens them.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Which side this engine drives.
    pub role: EngineRole,
    /// Pre-resolved STUN servers for reflexive discovery. Empty = skip STUN
    /// entirely (log, continue) — v6-direct punching needs none.
    pub stun_servers: Vec<SocketAddr>,
    /// Leaf race budget: how long the leaf keeps probing before giving up
    /// on confirmation.
    pub punch_timeout: Duration,
    /// Leaf probe send interval.
    pub probe_interval: Duration,
    /// Hub probe send interval (phase A).
    pub hub_probe_interval: Duration,
    /// Hub phase-A window: how long the engine owns the socket before
    /// handing it to the listener regardless (best effort).
    pub hub_probe_window: Duration,
    /// TTL requested for published candidate sets. The signal backends
    /// currently use the hermes server default (120s) and the engine
    /// re-registers every [`Self::keepalive_secs`], well inside it — the
    /// field is reserved for a ttl-aware register API.
    pub register_ttl_secs: u64,
    /// Signal re-register cadence (keeps the published set's TTL fresh).
    pub keepalive_secs: u64,
    /// Punch epoch: starts at 0, bumped by the monitor on re-punch signals
    /// and carried in every publish so the peer can tell offers apart.
    pub epoch: u64,
    /// Interface names excluded from local candidate gathering (the TUN's
    /// names — a candidate pointing into our own TUN is the self-DDoS
    /// failure mode the bypass machinery exists to prevent).
    pub exclude_ifaces: Vec<String>,
    /// User-asserted externally reachable candidate strings ("host:port",
    /// `"[v6]:port"`; DDNS hostnames allowed) — hub side only: they are
    /// resolved (`candidate::resolve_candidate_strings`) and merged into
    /// the published offer with static entries winning the addr dedupe,
    /// and re-resolved every keepalive cycle for DDNS freshness. Leaf-side
    /// static candidates live in the signal backend (`StaticSignal`), not
    /// here.
    pub static_candidates: Vec<String>,
    /// Hub-side automatic UPnP/NAT-PMP/PCP port mapping (opt-in, H2): the
    /// hub asks its default gateway for a UDP mapping of the punch
    /// socket's port and republishes the offer with the assigned external
    /// address as a `V4External` candidate. Pure-incremental: every
    /// failure logs one warning and leaves the candidate set unchanged.
    /// Only meaningful for [`EngineRole::Hub`]; ignored on leaves.
    pub upnp: bool,
    /// Requested mapping lease. `natmap` clamps to [30s, 86400s] and the
    /// gateway may grant less — renewal runs at lease/2 of the GRANTED
    /// lifetime and the mapping is deleted best-effort on shutdown.
    pub upnp_lease_secs: Duration,
    /// Test seam: override the default-gateway lookup with a loopback fake
    /// responder's address (the mapping request then targets `gw:5351`).
    /// Never set in production configs.
    #[doc(hidden)]
    pub upnp_test_gateway: Option<IpAddr>,
}

impl EngineConfig {
    /// Protocol defaults for `role`; STUN off until servers are configured.
    pub fn new(role: EngineRole) -> Self {
        Self {
            role,
            stun_servers: Vec::new(),
            punch_timeout: Duration::from_secs(8),
            probe_interval: Duration::from_millis(100),
            hub_probe_interval: Duration::from_millis(500),
            hub_probe_window: Duration::from_secs(15),
            register_ttl_secs: 120,
            keepalive_secs: 30,
            epoch: 0,
            exclude_ifaces: Vec::new(),
            static_candidates: Vec::new(),
            upnp: false,
            upnp_lease_secs: Duration::from_secs(
                natmap::DEFAULT_UPNP_LEASE_SECS,
            ),
            upnp_test_gateway: None,
        }
    }
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self::new(EngineRole::Leaf)
    }
}

/// Punch failure modes.
#[derive(Debug)]
pub enum PunchError {
    /// The peer never appeared in signaling within the punch budget.
    NoPeer,
    /// Every candidate pair and fallback attempt is spent.
    Exhausted,
    /// Socket-level failure.
    Socket(io::Error),
    /// Signaling-level failure (backend message).
    Signal(String),
    /// The race budget elapsed without a single confirmation.
    Timeout,
}

impl std::fmt::Display for PunchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoPeer => {
                write!(f, "p2p punch: peer never appeared in signaling")
            },
            Self::Exhausted => write!(f, "p2p punch: candidate pairs exhausted"),
            Self::Socket(e) => write!(f, "p2p punch socket: {e}"),
            Self::Signal(msg) => write!(f, "p2p punch signaling: {msg}"),
            Self::Timeout => {
                write!(f, "p2p punch: race budget spent with no confirmation")
            },
        }
    }
}

impl std::error::Error for PunchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Socket(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for PunchError {
    fn from(e: io::Error) -> Self {
        Self::Socket(e)
    }
}

/// A punched UDP path: the connected socket (the future QUIC data path via
/// `Socket::try_from`), the peer address as observed, and the local half of
/// the punched tuple.
#[derive(Debug)]
pub struct PunchedPath {
    /// Connected UDP socket — `connect()` pins the peer so the kernel
    /// drops spoofed datagrams racing the punch.
    pub socket: UdpSocket,
    /// The peer's mapped address as OBSERVED (probe source), not as
    /// registered — NATs remap, registered candidates may lie.
    pub peer: SocketAddr,
    /// Local half of the punched tuple.
    pub local: SocketAddr,
    /// Address family of the punched pair.
    pub family: AddressFamily,
    /// Confirmed by an inbound datagram (true), or an unconfirmed fallback
    /// attempt whose only arbiter is the caller's handshake (false).
    pub confirmed: bool,
}

/// Leaf-side state shared between [`PunchEngine::leaf_punch`] and
/// [`PunchEngine::try_next`].
#[derive(Debug, Default)]
struct LeafState {
    /// Engine-owned punch sockets not yet released in a [`PunchedPath`].
    /// Arc-wrapped because race reader tasks hold clones while probing;
    /// the Arcs are recovered once the readers are joined.
    sockets: Vec<(AddressFamily, Arc<PunchSocket>)>,
    /// Peer candidates: family-filtered, deduped, rank-ordered.
    peers: Vec<Candidate>,
    /// (family, peer) pairs already confirmed and handed over.
    confirmed: HashSet<(AddressFamily, SocketAddr)>,
    /// Peer addrs already tried unconfirmed by the fallback ladder.
    attempted: HashSet<SocketAddr>,
    /// The race has run to its deadline — resuming it is pointless.
    race_done: bool,
    /// A peer candidate set was ever seen (gates `try_next`).
    ever_had_peer: bool,
}

/// A landed gateway mapping plus the context its renewal and deletion
/// need: the gateway the request went to (the test seam may override the
/// OS default) and the internal client address the original request
/// carried (IGD `NewInternalClient` must stay the hub's actual LAN
/// address across renewals). `Clone` because the monitor clones entries
/// out of the engine's tokio Mutex across awaits.
#[derive(Debug, Clone)]
struct MappingEntry {
    gateway: IpAddr,
    local_ip: IpAddr,
    mapping: Mapping,
}

/// The punch engine. One instance drives one punch session for its role;
/// the role flows and the monitor share its state.
#[derive(Debug)]
pub struct PunchEngine {
    /// Tunables (role, timings, STUN servers).
    pub config: EngineConfig,
    /// Signaling backend (hermes worker or static candidates).
    pub signal: AnySignal,
    /// Monitor shutdown. Cancelling stops the monitor loop; it does NOT
    /// tear down any established QUIC connection.
    ///
    /// Belt-and-suspenders only: the repo's teardown convention is task
    /// ABORTION, not cooperative cancellation — the p2p outbound registers
    /// its monitor + epoch-watcher abort handles through
    /// [`crate::outbound::OutboundClient::background_abort_handles`] and the
    /// registry's `shutdown_test_loops` aborts them on in-process reload
    /// (the same mechanism that reaps the mless pool keepalive). Nothing
    /// cancels this token today; it exists so a future graceful-shutdown
    /// path can let the monitor finish its in-flight publish before
    /// exiting (`monitor_loop` already `select!`s on it).
    pub shutdown: CancellationToken,
    /// Punch sockets provided at construction (loopback tests, callers that
    /// must control binding). Consumed by the leaf flow before any bind.
    prebound: Mutex<Vec<PunchSocket>>,
    /// Leaf-side punch state (`leaf_punch` ↔ `try_next`).
    leaf: Mutex<LeafState>,
    /// Last successfully published candidate set — the keepalive baseline.
    published: Mutex<Vec<Candidate>>,
    /// Addr set of the static candidates that were merged into the last
    /// successfully published offer — the monitor keepalive's DDNS
    /// baseline ("has the resolved set changed?"). Updated only on
    /// successful publishes so a failed register keeps retrying the
    /// change instead of silently matching the baseline.
    static_addrs: Mutex<HashSet<SocketAddr>>,
    /// Current punch epoch (config seed, bumped by the monitor).
    epoch: AtomicU64,
    /// Hub-side UPnP mapping state (H2): the active lease plus the
    /// gateway/local context. `tokio::sync::Mutex` because renewal awaits
    /// network I/O while holding it. Written (and cleared) only by the
    /// monitor; read by every publish path so all offers converge on the
    /// same candidate set.
    mapping: tokio::sync::Mutex<Option<MappingEntry>>,
    /// Landing notification from the phase-A mapping task → the monitor.
    /// watch (not mpsc): one value at a time, latest wins, and the monitor
    /// is the sole consumer (subscribes in `monitor_loop`).
    mapping_tx: watch::Sender<Option<MappingEntry>>,
    /// Latest published offer, fanned out to the phase-A signal task so its
    /// keepalive re-registers the CURRENT set (with the mapping candidate
    /// once it lands) instead of the snapshot taken at phase-A start — a
    /// stale re-register would flap the leaf-visible candidate set for up
    /// to one keepalive cycle.
    published_tx: watch::Sender<Vec<Candidate>>,
}

impl PunchEngine {
    /// Build an engine that binds its own punch sockets.
    pub fn new(config: EngineConfig, signal: AnySignal) -> Self {
        Self::with_sockets(config, signal, Vec::new())
    }

    /// Build an engine starting from pre-bound punch sockets (loopback
    /// tests, or callers that must control binding themselves — e.g. an
    /// Android path that protects the fd before tokio ever sees it). The
    /// leaf flow consumes them before binding any of its own.
    pub fn with_sockets(
        config: EngineConfig, signal: AnySignal, sockets: Vec<PunchSocket>,
    ) -> Self {
        let epoch = AtomicU64::new(config.epoch);
        let (mapping_tx, _) = watch::channel(None);
        let (published_tx, _) = watch::channel(Vec::new());
        Self {
            shutdown: CancellationToken::new(),
            prebound: Mutex::new(sockets),
            leaf: Mutex::new(LeafState::default()),
            published: Mutex::new(Vec::new()),
            static_addrs: Mutex::new(HashSet::new()),
            mapping: tokio::sync::Mutex::new(None),
            mapping_tx,
            published_tx,
            epoch,
            config,
            signal,
        }
    }

    /// Current punch epoch (config seed + monitor bumps). A re-punch run
    /// publishes under this epoch.
    pub fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::SeqCst)
    }

    /// Spawn the monitor loop (TTL re-register, interface-change detection,
    /// epoch bumps on local candidate changes). `self` must live behind an
    /// `Arc` anyway (the session layer holds it), and the spawned task owns
    /// a clone. The handle exposes `abort_handle()` for the registry's
    /// `background_abort_handles` pattern; graceful shutdown cancels
    /// [`PunchEngine::shutdown`] instead.
    pub fn spawn_monitor(engine: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let engine = Arc::clone(engine);
        tokio::spawn(async move { engine.monitor_loop().await })
    }

    async fn monitor_loop(self: Arc<Self>) {
        log::info!(
            "p2p: monitor started (device {}, role {:?}, keepalive {}s)",
            self.signal.device(),
            self.config.role,
            self.config.keepalive_secs
        );
        let mut local_sig = local_signature(&gather_local_candidates(
            &self.config.exclude_ifaces,
        ));
        let mut iface_tick = interval(IFACE_POLL_INTERVAL);
        iface_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut ka_tick =
            interval(Duration::from_secs(self.config.keepalive_secs));
        ka_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut stun_tick = interval(STUN_REFRESH_INTERVAL);
        stun_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut mapping_rx = self.mapping_tx.subscribe();
        // A late subscribe treats the CURRENT watch value as already seen —
        // a mapping that landed before this point would never fire
        // `changed()`. Consume the initial value explicitly.
        let initial = mapping_rx.borrow_and_update().clone();
        if let Some(entry) = initial {
            self.on_mapping_landed(entry, None).await;
        }
        let mut upnp_renew_tick = interval(UPNP_RENEW_TICK);
        upnp_renew_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = self.shutdown.cancelled() => {
                    self.delete_mapping_on_shutdown().await;
                    log::info!("p2p: monitor stopping (shutdown)");
                    break;
                },
                _ = iface_tick.tick() => {
                    local_sig = self.on_iface_tick(local_sig).await;
                },
                _ = ka_tick.tick() => self.on_keepalive_tick().await,
                _ = stun_tick.tick(),
                    if self.config.role == EngineRole::Leaf
                        && !self.config.stun_servers.is_empty() =>
                {
                    self.on_stun_tick().await;
                },
                _ = mapping_rx.changed() => {
                    // Clone out and drop the watch guard BEFORE awaiting —
                    // the guard is not Send and must not cross the publish
                    // await below.
                    let landed = mapping_rx.borrow_and_update().clone();
                    if let Some(entry) = landed {
                        self.on_mapping_landed(entry, None).await;
                    }
                },
                _ = upnp_renew_tick.tick() => self.on_upnp_renew_tick().await,
            }
        }
    }

    /// Re-gather local candidates; on an interface change (iface add/remove,
    /// WiFi↔cellular) publish a re-punch offer with a bumped epoch. Returns
    /// the signature to compare against next tick — unchanged when the
    /// publish could not be built, so the next tick retries the change.
    async fn on_iface_tick(
        &self, local_sig: Vec<(IpAddr, u8)>,
    ) -> Vec<(IpAddr, u8)> {
        let fresh = gather_local_candidates(&self.config.exclude_ifaces);
        let sig = local_signature(&fresh);
        if sig == local_sig {
            return local_sig;
        }
        log::info!("p2p: local candidates changed, signaling re-punch");

        // The offer must carry real ports (a port-0 candidate is useless to
        // the peer), so bind short-lived refresh sockets first and let STUN
        // ride them. The data socket belongs to the session; a monitor-side
        // bind only feeds discovery. On a total bind failure keep the old
        // signature so the next tick retries instead of publishing a
        // useless set.
        let mut sockets = Vec::new();
        for fam in [AddressFamily::V6, AddressFamily::V4] {
            match PunchSocket::bind(fam).await {
                Ok(socket) => sockets.push((fam, socket)),
                Err(e) => {
                    log::debug!("p2p: monitor {fam:?} refresh bind failed: {e}")
                },
            }
        }
        if sockets.is_empty() {
            log::warn!("p2p: monitor refresh bind failed; retrying");
            return local_sig;
        }
        let mut socket_refs = Vec::with_capacity(sockets.len());
        let mut reflexives = Vec::new();
        for (fam, socket) in &sockets {
            if let Ok(local) = socket.local_addr() {
                socket_refs.push((*fam, local));
            }
            if !self.config.stun_servers.is_empty() {
                match reflexive_candidates(
                    socket.udp_socket(),
                    &self.config.stun_servers,
                    STUN_TIMEOUT,
                )
                .await
                {
                    Ok(cands) => reflexives.extend(cands),
                    Err(e) => {
                        log::debug!("p2p: monitor STUN refresh failed: {e}")
                    },
                }
            }
        }
        let epoch = self.epoch.fetch_add(1, Ordering::SeqCst) + 1;
        if self
            .build_and_publish(fresh, &socket_refs, reflexives)
            .await
        {
            log::info!("p2p: monitor published re-punch (epoch {epoch})");
            sig
        } else {
            log::warn!("p2p: monitor re-punch publish failed, retrying");
            local_sig
        }
    }

    /// Re-register the last published set (same epoch) to refresh its TTL.
    /// With static candidates configured (hub side), this tick doubles as
    /// the DDNS refresh point: the configured strings are re-resolved and,
    /// when the resolved addr set changed (add/remove — the DDNS record
    /// moved), the whole offer is republished so leaves see the new
    /// address within one keepalive cycle instead of waiting for an
    /// interface change. DDNS TTLs are typically minutes; one getaddrinfo
    /// per keepalive cycle (30 s default) bounds staleness well below a
    /// record's lifetime without hammering the resolver. A transient
    /// resolution failure removes the addr set for one cycle and heals on
    /// the next — same contract as the leaf's per-epoch re-resolution.
    async fn on_keepalive_tick(&self) {
        let cached = self.published.lock().unwrap().clone();
        if cached.is_empty() {
            return; // nothing published yet (pre-punch)
        }
        if self.config.static_candidates.is_empty() {
            self.republish_cached(&cached).await;
            return;
        }
        let statics =
            resolve_candidate_strings(&self.config.static_candidates).await;
        let fresh: HashSet<SocketAddr> =
            statics.iter().map(|c| c.addr).collect();
        if fresh == *self.static_addrs.lock().unwrap() {
            self.republish_cached(&cached).await;
            return;
        }
        // Changed: rebuild the offer — drop the previously-static addrs
        // and anything colliding with a fresh static addr (statics win the
        // dedupe), then merge the fresh set in.
        let prev = self.static_addrs.lock().unwrap().clone();
        let mut offer: Vec<Candidate> = cached
            .into_iter()
            .filter(|c| !prev.contains(&c.addr) && !fresh.contains(&c.addr))
            .collect();
        offer.extend(statics);
        offer.sort_by_key(|c| (c.rank(), c.addr));
        offer.dedup();
        let epoch = self.current_epoch();
        match self.signal.register(&offer, epoch).await {
            Ok(()) => {
                self.record_published(&offer);
                *self.static_addrs.lock().unwrap() = fresh;
                log::info!(
                    "p2p: static candidate set re-resolved — republished \
                     (epoch {epoch})"
                );
            },
            Err(e) => {
                // Baseline untouched: the next keepalive retries the change.
                log::warn!("p2p: keepalive static re-publish failed: {e}")
            },
        }
    }

    /// Cheap keepalive: re-register the cached published set, same epoch.
    async fn republish_cached(&self, cached: &[Candidate]) {
        let epoch = self.current_epoch();
        match self.signal.register(cached, epoch).await {
            Ok(()) => {
                log::debug!(
                    "p2p: keepalive re-registered {} candidate(s)",
                    cached.len()
                );
            },
            Err(e) => log::warn!("p2p: keepalive re-register failed: {e}"),
        }
    }

    /// Full publish path for the hub (phase A) and the monitor's re-punch:
    /// local + reflexive candidates via [`build_offer`], then the
    /// configured static candidates resolved and merged in (static entries
    /// win the addr dedupe — the user's DNAT/DDNS view is the authoritative
    /// external view; a reflexive mapping identical to a static one is
    /// redundant), then the UPnP mapping candidate overlaid (it wins — it
    /// was just created against the live gateway). On a successful publish
    /// the resolved static addr set becomes the keepalive DDNS baseline; on
    /// failure nothing is recorded so the next tick retries the change.
    async fn build_and_publish(
        &self, locals: Vec<Candidate>, sockets: &[(AddressFamily, SocketAddr)],
        reflexives: Vec<Candidate>,
    ) -> bool {
        let offer = build_offer(locals, sockets, reflexives);
        let statics =
            resolve_candidate_strings(&self.config.static_candidates).await;
        let static_addrs: HashSet<SocketAddr> =
            statics.iter().map(|c| c.addr).collect();
        let offer = merge_static_candidates(offer, statics);
        let offer = merge_mapping_candidate(offer, &self.mapping).await;
        if self.publish(&offer).await {
            *self.static_addrs.lock().unwrap() = static_addrs;
            true
        } else {
            false
        }
    }

    /// Leaf-only reflexive refresh: log a changed NAT mapping. No epoch
    /// bump — a symmetric-NAT refresh socket would observe a different
    /// mapping than the data socket and churn the signaling; path-level
    /// rebinding is handled passively by quiche.
    async fn on_stun_tick(&self) {
        let Ok(socket) = PunchSocket::bind(AddressFamily::V4).await else {
            return;
        };
        let Ok(cands) = reflexive_candidates(
            socket.udp_socket(),
            &self.config.stun_servers,
            STUN_TIMEOUT,
        )
        .await
        else {
            return;
        };
        let fresh: HashSet<SocketAddr> = cands.iter().map(|c| c.addr).collect();
        let known: HashSet<SocketAddr> = self
            .published
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.kind == CandidateKind::V4Reflexive)
            .map(|c| c.addr)
            .collect();
        if fresh != known {
            log::info!("p2p: reflexive mapping changed {known:?} → {fresh:?}");
        }
    }

    /// Record a successfully registered offer as the keepalive baseline and
    /// fan it out to the phase-A signal task (its keepalive re-registers
    /// the latest set, never the stale spawn-time snapshot).
    fn record_published(&self, offer: &[Candidate]) {
        *self.published.lock().unwrap() = offer.to_vec();
        let _ = self.published_tx.send(offer.to_vec());
    }

    /// Publish `offer` under the current epoch and cache it as the
    /// keepalive baseline. Failure is a warning, not an error: the leaf
    /// retries on its poll cadence and the monitor re-registers anyway.
    async fn publish(&self, offer: &[Candidate]) -> bool {
        let epoch = self.current_epoch();
        match self.signal.register(offer, epoch).await {
            Ok(()) => {
                self.record_published(offer);
                log::info!(
                    "p2p: published {} candidate(s) (device {}, epoch {epoch})",
                    offer.len(),
                    self.signal.device()
                );
                true
            },
            Err(e) => {
                log::warn!("p2p: publish failed (will retry): {e}");
                false
            },
        }
    }

    /// A UPnP mapping landed (watch notification from the phase-A side
    /// task): store it and republish the offer with the `V4External`
    /// candidate. `replace` purges a previous external address (a renewal
    /// that moved the mapping). The mapping candidate wins the addr dedupe
    /// over anything published at the same address (it was just created
    /// against the live gateway).
    async fn on_mapping_landed(
        &self, entry: MappingEntry, replace: Option<SocketAddr>,
    ) {
        *self.mapping.lock().await = Some(entry.clone());
        let external = entry.mapping.external;
        let cached = self.published.lock().unwrap().clone();
        if cached.is_empty() {
            // Phase A has not published yet; its build_and_publish merges
            // the stored mapping (ordering-safe in both directions).
            return;
        }
        let mut offer: Vec<Candidate> = cached
            .into_iter()
            .filter(|c| c.addr != external && Some(c.addr) != replace)
            .collect();
        offer.push(Candidate {
            addr: external,
            kind: CandidateKind::V4External,
        });
        offer.sort_by_key(|c| (c.rank(), c.addr));
        offer.dedup();
        let epoch = self.current_epoch();
        match self.signal.register(&offer, epoch).await {
            Ok(()) => {
                self.record_published(&offer);
                log::info!(
                    "p2p: upnp mapping published as v4_external {} (device \
                     {}, epoch {epoch})",
                    external,
                    self.signal.device()
                );
            },
            Err(e) => log::warn!(
                "p2p: upnp mapping publish failed (monitor keepalive will \
                 retry): {e}"
            ),
        }
    }

    /// Monitor-side renewal: when [`Mapping::renew_at`] (lease/2 of the
    /// granted lifetime) has passed, renew with 2 retries 1s apart.
    /// Success arms the next renew_at (and republishes when the gateway
    /// reassigned a different external address); exhaustion drops the
    /// mapping and republishes WITHOUT the upnp candidate — the DNAT may
    /// have expired and a stale candidate would waste leaf probes. The
    /// renewal runs inline in the monitor loop (worst case ~14s): the
    /// monitor's other duties are low-frequency ticks, and spawning it
    /// would race the shutdown-delete path.
    async fn on_upnp_renew_tick(&self) {
        let Some(entry) = self.mapping.lock().await.clone() else {
            return;
        };
        if entry.mapping.renew_at > Instant::now() {
            return;
        }
        let via = entry.mapping.via;
        log::info!(
            "p2p: upnp mapping renewal due (via {via}, external {})",
            entry.mapping.external
        );
        for attempt in 1..=UPNP_RENEW_ATTEMPTS {
            if attempt > 1 {
                tokio::time::sleep(UPNP_RENEW_RETRY_GAP).await;
            }
            let renewed = tokio::time::timeout(
                UPNP_RENEW_ATTEMPT_BUDGET,
                natmap::renew(&entry.mapping, entry.gateway, entry.local_ip),
            )
            .await;
            match renewed {
                Ok(Ok(mapping)) => {
                    let next = MappingEntry {
                        gateway: entry.gateway,
                        local_ip: entry.local_ip,
                        mapping,
                    };
                    if next.mapping.external != entry.mapping.external {
                        log::info!(
                            "p2p: upnp mapping renewed with a NEW external \
                             address {} → {} — republishing",
                            entry.mapping.external,
                            next.mapping.external
                        );
                        self.on_mapping_landed(
                            next,
                            Some(entry.mapping.external),
                        )
                        .await;
                    } else {
                        log::info!(
                            "p2p: upnp mapping renewed via {via} (lease \
                             {}s, next attempt at lease/2)",
                            next.mapping.lease.as_secs()
                        );
                        *self.mapping.lock().await = Some(next);
                    }
                    return;
                },
                Ok(Err(e)) => log::warn!(
                    "p2p: upnp mapping renewal attempt \
                     {attempt}/{UPNP_RENEW_ATTEMPTS} failed: {e}"
                ),
                Err(_) => log::warn!(
                    "p2p: upnp mapping renewal attempt \
                     {attempt}/{UPNP_RENEW_ATTEMPTS} exceeded \
                     {UPNP_RENEW_ATTEMPT_BUDGET:?}"
                ),
            }
        }
        log::warn!(
            "p2p: upnp mapping renewal failed after \
             {UPNP_RENEW_ATTEMPTS} attempts — dropping the mapping and \
             republishing without the upnp candidate (the DNAT may have \
             expired)"
        );
        let external = entry.mapping.external;
        *self.mapping.lock().await = None;
        let cached = self.published.lock().unwrap().clone();
        if cached.is_empty() {
            return;
        }
        // Same rebuild contract as the keepalive DDNS path: drop the
        // mapping's address, then re-merge the statics so a user static
        // candidate that shared the address survives the mapping loss.
        let offer: Vec<Candidate> =
            cached.into_iter().filter(|c| c.addr != external).collect();
        let statics =
            resolve_candidate_strings(&self.config.static_candidates).await;
        let static_addrs: HashSet<SocketAddr> =
            statics.iter().map(|c| c.addr).collect();
        let offer = merge_static_candidates(offer, statics);
        let epoch = self.current_epoch();
        match self.signal.register(&offer, epoch).await {
            Ok(()) => {
                self.record_published(&offer);
                *self.static_addrs.lock().unwrap() = static_addrs;
            },
            Err(e) => log::warn!(
                "p2p: upnp mapping drop republish failed (keepalive \
                 retries): {e}"
            ),
        }
    }

    /// Shutdown path: delete the gateway mapping best-effort (bounded —
    /// never blocks teardown past [`UPNP_DELETE_BUDGET`]; an expired lease
    /// is the router's own backstop). Mirrors H1's shutdown observation:
    /// the monitor `select!`s on the cancellation token, so a future
    /// graceful-shutdown path gets the delete; task-abort teardown (the
    /// registry's `background_abort_handles`) skips it, exactly as H1
    /// documents.
    async fn delete_mapping_on_shutdown(&self) {
        let Some(entry) = self.mapping.lock().await.clone() else {
            return;
        };
        log::info!(
            "p2p: deleting the upnp mapping on shutdown (via {}, external \
             {})",
            entry.mapping.via,
            entry.mapping.external
        );
        if tokio::time::timeout(
            UPNP_DELETE_BUDGET,
            natmap::delete(&entry.mapping, entry.gateway),
        )
        .await
        .is_err()
        {
            log::warn!(
                "p2p: upnp mapping delete exceeded the \
                 {UPNP_DELETE_BUDGET:?} shutdown budget — the router will \
                 expire it with the lease"
            );
        }
    }

    /// Reflexive discovery on `socket` — never fatal (v6-direct punching
    /// needs no STUN): failure logs a warning and continues with local
    /// candidates only.
    async fn discover_reflexives(&self, socket: &PunchSocket) -> Vec<Candidate> {
        if self.config.stun_servers.is_empty() {
            log::debug!(
                "p2p: no STUN servers configured — skipping reflexive discovery"
            );
            return Vec::new();
        }
        match reflexive_candidates(
            socket.udp_socket(),
            &self.config.stun_servers,
            STUN_TIMEOUT,
        )
        .await
        {
            Ok(cands) => cands,
            Err(e) => {
                log::warn!(
                    "p2p: STUN discovery failed ({e}) — continuing with local \
                     candidates only"
                );
                Vec::new()
            },
        }
    }
}

/// Build the published offer: local candidates with the punch sockets' real
/// ports overlaid (T1's gather uses port-0 placeholders — a local v6
/// candidate with port 0 is useless to the peer) plus the reflexive
/// candidates as discovered. Rank-sorted and deduped.
fn build_offer(
    mut locals: Vec<Candidate>, sockets: &[(AddressFamily, SocketAddr)],
    reflexives: Vec<Candidate>,
) -> Vec<Candidate> {
    for cand in &mut locals {
        if cand.addr.port() != 0 {
            continue;
        }
        let fam = AddressFamily::of(cand.addr);
        if let Some((_, socket)) = sockets.iter().find(|(f, _)| *f == fam) {
            cand.addr = SocketAddr::new(cand.addr.ip(), socket.port());
        }
    }
    let mut offer = locals;
    offer.extend(reflexives);
    offer.sort_by_key(|c| (c.rank(), c.addr));
    offer.dedup();
    offer
}

/// Merge user-asserted static candidates into a built offer: static
/// entries win the addr dedupe over local/reflexive candidates (the
/// user's DNAT/DDNS view is the authoritative external view; a reflexive
/// or local mapping identical to a static one is redundant), and the
/// result is rank-sorted again. Call after [`build_offer`].
fn merge_static_candidates(
    mut offer: Vec<Candidate>, statics: Vec<Candidate>,
) -> Vec<Candidate> {
    if statics.is_empty() {
        return offer;
    }
    let static_addrs: HashSet<SocketAddr> =
        statics.iter().map(|c| c.addr).collect();
    offer.retain(|c| !static_addrs.contains(&c.addr));
    offer.extend(statics);
    offer.sort_by_key(|c| (c.rank(), c.addr));
    offer.dedup();
    offer
}

/// Overlay the hub's UPnP mapping candidate (`V4External`) onto an offer.
/// The mapping was just created against the live gateway, so it is
/// authoritative — it wins the addr dedupe over a static candidate at the
/// same address (contrast [`merge_static_candidates`], where statics win).
/// No-op when no mapping has landed yet; this is what keeps every publish
/// path (phase A, re-punch, mapping landing) converging on the same set.
async fn merge_mapping_candidate(
    mut offer: Vec<Candidate>,
    mapping: &tokio::sync::Mutex<Option<MappingEntry>>,
) -> Vec<Candidate> {
    let Some(entry) = mapping.lock().await.clone() else {
        return offer;
    };
    let addr = entry.mapping.external;
    offer.retain(|c| c.addr != addr);
    offer.push(Candidate {
        addr,
        kind: CandidateKind::V4External,
    });
    offer.sort_by_key(|c| (c.rank(), c.addr));
    offer.dedup();
    offer
}

/// The internal address a mapping request carries: the punch socket IS the
/// wildcard-bound listener, so its own ip is unspecified — derive the hub's
/// actual LAN v4 from the gathered candidates. IGD `NewInternalClient` and
/// the PCP client-IP field must name a real host address: no wildcard DNAT.
fn mapping_local_ip(local: SocketAddr, exclude_ifaces: &[String]) -> IpAddr {
    if let IpAddr::V4(v4) = local.ip()
        && !v4.is_unspecified()
    {
        return local.ip();
    }
    gather_local_candidates(exclude_ifaces)
        .into_iter()
        .find(|c| c.kind == CandidateKind::V4Lan)
        .map(|c| c.addr.ip())
        .unwrap_or(local.ip())
}

/// Resolve the gateway and request the hub's port mapping (H2, hub side
/// only). The gateway comes from the test override or the OS default;
/// everything is budgeted and every failure path logs exactly one line and
/// returns None — pure-incremental, the candidate set is untouched.
async fn request_mapping_entry(
    config: &EngineConfig, local: SocketAddr,
) -> Option<MappingEntry> {
    let gateway = match config.upnp_test_gateway {
        Some(gateway) => gateway,
        None => {
            match tokio::time::timeout(
                UPNP_GATEWAY_BUDGET,
                natmap::default_gateway(),
            )
            .await
            {
                Ok(Ok(gateway)) => gateway,
                Ok(Err(e)) => {
                    log::warn!(
                        "p2p: upnp mapping skipped — no default gateway: {e}"
                    );
                    return None;
                },
                Err(_) => {
                    log::warn!(
                        "p2p: upnp mapping skipped — default-gateway \
                         lookup exceeded {UPNP_GATEWAY_BUDGET:?}"
                    );
                    return None;
                },
            }
        },
    };
    let local_ip = mapping_local_ip(local, &config.exclude_ifaces);
    log::info!(
        "p2p: upnp mapping starting (gateway {gateway}, internal \
         {local_ip}:{}, lease {}s)",
        local.port(),
        config.upnp_lease_secs.as_secs()
    );
    match tokio::time::timeout(
        UPNP_MAPPING_BUDGET,
        natmap::request_mapping(
            gateway,
            local.port(),
            config.upnp_lease_secs,
            local_ip,
        ),
    )
    .await
    {
        Ok(Ok(mapping)) => {
            log::info!(
                "p2p: upnp mapping acquired via {} — external {} → \
                 {local_ip}:{} (lease {}s, renewed at lease/2)",
                mapping.via,
                mapping.external,
                mapping.internal_port,
                mapping.lease.as_secs()
            );
            Some(MappingEntry {
                gateway,
                local_ip,
                mapping,
            })
        },
        Ok(Err(e)) => {
            log::warn!(
                "p2p: upnp mapping unavailable — tried NAT-PMP, PCP, UPnP \
                 IGD: {e}"
            );
            None
        },
        Err(_) => {
            log::warn!(
                "p2p: upnp mapping unavailable — exceeded the \
                 {UPNP_MAPPING_BUDGET:?} budget (NAT-PMP, PCP, UPnP IGD \
                 tried)"
            );
            None
        },
    }
}

/// Filter peer candidates to the families we hold sockets for, dedupe by
/// address and rank-order them (probe/connect priority order).
fn usable_peers(
    cands: Vec<Candidate>, families: &[AddressFamily],
) -> Vec<Candidate> {
    let mut seen = HashSet::new();
    let mut out: Vec<Candidate> = cands
        .into_iter()
        .filter(|c| {
            families.contains(&AddressFamily::of(c.addr)) && seen.insert(c.addr)
        })
        .collect();
    out.sort_by_key(|c| (c.rank(), c.addr));
    out
}

/// Port-less local-candidate signature for interface-change detection
/// (WiFi↔cellular swaps addresses; ports are intentionally excluded — they
/// change with every socket bind, not with the interface set). Kinds sort
/// via their rank (`CandidateKind` itself is not `Ord`, and the rank is a
/// faithful proxy: it is 1:1 with the kind).
fn local_signature(cands: &[Candidate]) -> Vec<(IpAddr, u8)> {
    let mut sig: Vec<(IpAddr, u8)> = cands
        .iter()
        .map(|c| (c.addr.ip(), c.kind.rank()))
        .collect();
    sig.sort();
    sig.dedup();
    sig
}

/// Fresh 8-byte probe tag (system CSPRNG, the same entropy source the STUN
/// client's transaction ids use).
fn random_tag() -> [u8; 8] {
    let mut tag = [0u8; 8];
    getrandom::fill(&mut tag).expect("getrandom: system CSPRNG failed");
    tag
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Compile-time Send gate: the leaf futures are awaited by
    /// `outbound::p2p` behind `async_trait`'s `Send`-bound futures on the
    /// caller's runtime, so a `!Send` value (the signal backend's
    /// `Box<dyn Error>`) must never be held across an await point inside
    /// them. The futures are only constructed here, never polled.
    #[test]
    fn leaf_punch_and_try_next_futures_are_send() {
        use std::future::Future;

        fn assert_send<T: Future + Send>(_: T) {}

        let signal = AnySignal::static_(
            &crate::p2p::signal::SignalConfig {
                signal_url: "static://unused".to_string(),
                punch_token: String::new(),
                device: "leaf".to_string(),
                stun_servers: Vec::new(),
            },
            "hub",
            Vec::new(),
        );
        let engine =
            PunchEngine::new(EngineConfig::new(EngineRole::Leaf), signal);
        assert_send(engine.leaf_punch());
        assert_send(engine.try_next());
    }

    #[test]
    fn engine_config_defaults() {
        let cfg = EngineConfig::new(EngineRole::Hub);
        assert_eq!(cfg.role, EngineRole::Hub);
        assert_eq!(cfg.punch_timeout, Duration::from_secs(8));
        assert_eq!(cfg.probe_interval, Duration::from_millis(100));
        assert_eq!(cfg.hub_probe_interval, Duration::from_millis(500));
        assert_eq!(cfg.hub_probe_window, Duration::from_secs(15));
        assert_eq!(cfg.register_ttl_secs, 120);
        assert_eq!(cfg.keepalive_secs, 30);
        assert_eq!(cfg.epoch, 0);
        assert!(cfg.stun_servers.is_empty());
        assert!(cfg.exclude_ifaces.is_empty());
        assert!(cfg.static_candidates.is_empty());
        assert!(!cfg.upnp, "upnp is opt-in");
        assert_eq!(
            cfg.upnp_lease_secs,
            Duration::from_secs(crate::p2p::natmap::DEFAULT_UPNP_LEASE_SECS)
        );
        assert!(cfg.upnp_test_gateway.is_none());
        assert_eq!(EngineConfig::default().role, EngineRole::Leaf);
    }

    #[test]
    fn mapping_local_ip_prefers_a_concrete_listener_address() {
        // A concrete v4 listener address passes through (tests bind loopback;
        // production binds a literal LAN address when listen names one).
        let local: SocketAddr = "127.0.0.1:4433".parse().unwrap();
        assert_eq!(mapping_local_ip(local, &[]), IpAddr::V4(
            "127.0.0.1".parse().unwrap()
        ));
        // A wildcard listener (the usual `listen = "[::]:4433"` hub) falls
        // back to the first gathered LAN v4 candidate — real machines have
        // one, and it must be a v4 LAN address, never a wildcard.
        let wildcard: SocketAddr = "[::]:4433".parse().unwrap();
        let derived = mapping_local_ip(wildcard, &[]);
        assert!(
            derived.is_ipv4(),
            "wildcard listener derives a LAN v4: {derived}"
        );
        assert!(!derived.is_unspecified());
    }

    #[tokio::test]
    async fn merge_mapping_candidate_wins_the_addr_dedupe() {
        // The mapping was just created against the live gateway: it wins
        // the addr dedupe over a static candidate at the same address —
        // the reverse of merge_static_candidates' precedence.
        let mapping_addr: SocketAddr = "203.0.113.9:4433".parse().unwrap();
        let entry = MappingEntry {
            gateway: "192.168.1.1".parse().unwrap(),
            local_ip: "192.168.1.7".parse().unwrap(),
            mapping: Mapping {
                external: mapping_addr,
                internal_port: 4433,
                lease: Duration::from_secs(300),
                via: crate::p2p::natmap::MappingVia::NatPmp,
                renew_at: Instant::now() + Duration::from_secs(150),
                state: crate::p2p::natmap::MappingState::None,
            },
        };
        let offer = vec![
            Candidate {
                addr: "[2001:db8::9]:4433".parse().unwrap(),
                kind: CandidateKind::V6Direct,
            },
            Candidate {
                addr: mapping_addr,
                kind: CandidateKind::V4Reflexive,
            },
        ];
        let merged =
            merge_mapping_candidate(offer, &tokio::sync::Mutex::new(
                Some(entry),
            ))
            .await;
        let kinds: Vec<CandidateKind> =
            merged.iter().map(|c| c.kind).collect();
        assert_eq!(
            kinds,
            vec![CandidateKind::V6Direct, CandidateKind::V4External],
            "the reflexive entry at the mapping's address is replaced: \
             {merged:?}"
        );
        // No mapping → the offer passes through untouched.
        let plain = vec![Candidate {
            addr: "192.168.1.7:0".parse().unwrap(),
            kind: CandidateKind::V4Lan,
        }];
        let untouched =
            merge_mapping_candidate(plain, &tokio::sync::Mutex::new(None))
                .await;
        assert_eq!(
            untouched[0].kind,
            CandidateKind::V4Lan,
            "no mapping: offer unchanged"
        );
    }

    #[test]
    fn punch_error_display_and_from_io() {
        let e: PunchError = io::Error::other("boom").into();
        assert!(matches!(e, PunchError::Socket(_)));
        assert!(e.to_string().contains("boom"));
        assert!(PunchError::NoPeer.to_string().contains("peer"));
        assert!(PunchError::Exhausted.to_string().contains("exhausted"));
        assert!(PunchError::Timeout.to_string().contains("budget"));
        assert!(PunchError::Signal("x".into()).to_string().contains("x"));
        // Source chain surfaces the io error only.
        assert!(std::error::Error::source(&e).is_some());
        assert!(std::error::Error::source(&PunchError::Timeout).is_none());
    }

    #[test]
    fn build_offer_overlays_ports_and_sorts() {
        let locals = vec![
            Candidate {
                addr: "[2001:db8::9]:0".parse().unwrap(),
                kind: CandidateKind::V6Direct,
            },
            Candidate {
                addr: "192.168.1.7:0".parse().unwrap(),
                kind: CandidateKind::V4Lan,
            },
        ];
        let sockets = vec![
            (AddressFamily::V6, "[::]:4444".parse().unwrap()),
            (AddressFamily::V4, "127.0.0.1:5555".parse().unwrap()),
        ];
        let reflexives = vec![Candidate {
            addr: "203.0.113.9:7777".parse().unwrap(),
            kind: CandidateKind::V4Reflexive,
        }];
        let offer = build_offer(locals, &sockets, reflexives);
        // Rank order: v6 direct first, then LAN v4, then reflexive, each
        // carrying a real port.
        assert_eq!(offer[0].addr.port(), 4444, "v6 local got the v6 port");
        assert_eq!(offer[1].addr.port(), 5555, "v4 local got the v4 port");
        assert_eq!(offer[2].addr, "203.0.113.9:7777".parse().unwrap());

        // A family with no bound socket keeps its placeholder port: the
        // peer's probe at port 0 fails harmlessly, better candidates still
        // exist.
        let no_v6 = build_offer(
            vec![Candidate {
                addr: "[2001:db8::9]:0".parse().unwrap(),
                kind: CandidateKind::V6Direct,
            }],
            &[(AddressFamily::V4, "127.0.0.1:5555".parse().unwrap())],
            Vec::new(),
        );
        assert_eq!(no_v6[0].addr.port(), 0);
    }

    #[test]
    fn merge_static_candidates_wins_on_duplicate_addr() {
        // Static entries win the addr dedupe over local/reflexive
        // candidates, and the merged offer is rank-sorted (v6 direct,
        // external, LAN, reflexive).
        let offer = build_offer(
            vec![
                Candidate {
                    addr: "[2001:db8::9]:0".parse().unwrap(),
                    kind: CandidateKind::V6Direct,
                },
                Candidate {
                    addr: "192.168.1.7:0".parse().unwrap(),
                    kind: CandidateKind::V4Lan,
                },
            ],
            &[
                (AddressFamily::V6, "[::]:4444".parse().unwrap()),
                (AddressFamily::V4, "127.0.0.1:5555".parse().unwrap()),
            ],
            vec![Candidate {
                // Same addr as the static candidate below — redundant.
                addr: "203.0.113.9:4433".parse().unwrap(),
                kind: CandidateKind::V4Reflexive,
            }],
        );
        let statics = vec![Candidate {
            addr: "203.0.113.9:4433".parse().unwrap(),
            kind: CandidateKind::V4External,
        }];
        let merged = merge_static_candidates(offer, statics);
        let kinds: Vec<CandidateKind> =
            merged.iter().map(|c| c.kind).collect();
        assert_eq!(
            kinds,
            vec![
                CandidateKind::V6Direct,
                CandidateKind::V4External,
                CandidateKind::V4Lan,
            ],
            "static V4External wins its addr over the reflexive entry: \
             {merged:?}"
        );
        // An empty static set leaves the offer untouched.
        let plain = build_offer(
            vec![Candidate {
                addr: "192.168.1.7:0".parse().unwrap(),
                kind: CandidateKind::V4Lan,
            }],
            &[(AddressFamily::V4, "127.0.0.1:5555".parse().unwrap())],
            Vec::new(),
        );
        assert_eq!(merge_static_candidates(plain.clone(), Vec::new()), plain);
    }

    #[test]
    fn usable_peers_filters_dedupes_and_ranks() {
        let cands = vec![
            Candidate {
                addr: "203.0.113.9:1".parse().unwrap(),
                kind: CandidateKind::V4Reflexive,
            },
            Candidate {
                addr: "192.168.1.7:2".parse().unwrap(),
                kind: CandidateKind::V4Lan,
            },
            // v6: no v4 socket can use it.
            Candidate {
                addr: "[2001:db8::9]:3".parse().unwrap(),
                kind: CandidateKind::V6Direct,
            },
            // Exact duplicate of the LAN candidate.
            Candidate {
                addr: "192.168.1.7:2".parse().unwrap(),
                kind: CandidateKind::V4Lan,
            },
        ];
        let out = usable_peers(cands, &[AddressFamily::V4]);
        assert_eq!(out.len(), 2, "v6 and the duplicate are dropped");
        assert_eq!(out[0].addr.port(), 2, "LAN v4 ranks before reflexive");
        assert_eq!(out[1].addr.port(), 1);
    }

    #[test]
    fn local_signature_detects_iface_change() {
        let before = vec![Candidate {
            addr: "192.168.1.7:0".parse().unwrap(),
            kind: CandidateKind::V4Lan,
        }];
        let after = vec![Candidate {
            addr: "10.20.30.40:0".parse().unwrap(),
            kind: CandidateKind::V4Lan,
        }];
        assert_ne!(local_signature(&before), local_signature(&after));
        // Port-only differences are not an interface change.
        let same_ip = vec![Candidate {
            addr: "192.168.1.7:1234".parse().unwrap(),
            kind: CandidateKind::V4Lan,
        }];
        assert_eq!(local_signature(&before), local_signature(&same_ip));
    }

    #[test]
    fn random_tag_is_randomish() {
        let a = random_tag();
        let b = random_tag();
        assert_ne!(a, b, "CSPRNG tags never repeat");
    }

    // --- hub_prepare publish capture (static candidates over the wire) ---

    /// One captured signaling request.
    #[derive(Debug, Clone)]
    struct CapturedRequest {
        method: String,
        path: String,
        body: String,
    }

    /// Minimal loopback mock of the hermes signaling endpoints: answers
    /// `punch/register` with ok and `punch/peer/<device>` with an empty
    /// peer list, recording every request. This is the capturing "fake
    /// SignalBackend" of this module: `SignalBackend` is not
    /// dyn-compatible and the engine holds the concrete `AnySignal` enum,
    /// so the capture rides the real `HermesSignal` against this mock
    /// (same pattern as the signal.rs unit tests).
    async fn spawn_signal_mock(
    ) -> (SocketAddr, Arc<Mutex<Vec<CapturedRequest>>>) {
        use tokio::io::AsyncReadExt;
        use tokio::io::AsyncWriteExt;

        async fn read_request(
            stream: &mut tokio::net::TcpStream,
        ) -> Option<CapturedRequest> {
            let mut buf: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 1024];
            let head_end = loop {
                let n = stream.read(&mut chunk).await.ok()?;
                if n == 0 {
                    return None;
                }
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) =
                    buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    break pos + 4;
                }
                if buf.len() > 64 * 1024 {
                    return None;
                }
            };
            let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
            let mut lines = head.split("\r\n");
            let request_line = lines.next().unwrap_or("");
            let mut parts = request_line.split(' ');
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let content_length = head
                .split("\r\n")
                .find_map(|l| {
                    l.split_once(':').and_then(|(name, value)| {
                        name.trim().eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().ok())?
                    })
                })
                .unwrap_or(0);
            let mut body = buf[head_end..].to_vec();
            while body.len() < content_length {
                let n = stream.read(&mut chunk).await.ok()?;
                if n == 0 {
                    break;
                }
                body.extend_from_slice(&chunk[..n]);
            }
            body.truncate(content_length.min(body.len()));
            Some(CapturedRequest {
                method,
                path,
                body: String::from_utf8_lossy(&body).to_string(),
            })
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock listener");
        let addr = listener.local_addr().unwrap();
        let captured: Arc<Mutex<Vec<CapturedRequest>>> =
            Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&captured);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let sink = Arc::clone(&sink);
                tokio::spawn(async move {
                    let Some(request) = read_request(&mut stream).await else {
                        return;
                    };
                    let body = if request.path.starts_with("/punch/peer/") {
                        r#"{"peers":[]}"#
                    } else {
                        r#"{"ok":true,"registered":true}"#
                    };
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: \
                         application/json\r\nContent-Length: {}\r\n\
                         Connection: close\r\n\r\n{body}",
                        body.len()
                    );
                    sink.lock().unwrap().push(request);
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        });
        (addr, captured)
    }

    #[tokio::test]
    async fn hub_prepare_publishes_static_candidates_merged() {
        let _ = env_logger::try_init();
        let (addr, captured) = spawn_signal_mock().await;
        let engine = PunchEngine::new(
            EngineConfig {
                role: EngineRole::Hub,
                hub_probe_window: Duration::from_millis(400),
                hub_probe_interval: Duration::from_millis(100),
                static_candidates: vec![
                    "203.0.113.9:4433".to_string(),
                    "[2001:db8::9]:4433".to_string(),
                ],
                ..EngineConfig::new(EngineRole::Hub)
            },
            AnySignal::hermes(crate::p2p::signal::SignalConfig {
                signal_url: format!("http://{addr}"),
                punch_token: "tok".to_string(),
                device: "hub".to_string(),
                stun_servers: Vec::new(),
            }),
        );
        let socket = PunchSocket::bind_at("127.0.0.1:0".parse().unwrap())
            .await
            .expect("bind punch socket");
        let prepared = tokio::time::timeout(
            Duration::from_secs(5),
            engine.hub_prepare(socket),
        )
        .await
        .expect("hub_prepare budget")
        .expect("phase A ends on window expiry");
        drop(prepared);

        let registers: Vec<CapturedRequest> = captured
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.path == "/punch/register")
            .cloned()
            .collect();
        assert!(
            !registers.is_empty(),
            "hub_prepare must publish the merged offer"
        );
        assert_eq!(registers[0].method, "POST", "register is a POST");
        let body: crate::p2p::signal::RegisterBody =
            serde_json::from_str(&registers[0].body)
                .expect("register body is a RegisterBody");
        assert_eq!(body.device, "hub");
        for (addr_text, kind) in [
            ("203.0.113.9:4433", "v4_external"),
            ("[2001:db8::9]:4433", "v6_direct"),
        ] {
            assert!(
                body.candidates.iter().any(|c| {
                    c.kind == kind && c.addr == addr_text
                }),
                "static candidate {addr_text} ({kind}) must be published, \
                 got {:?}",
                body.candidates
            );
        }
    }

    // --- hub_prepare + upnp mapping (H2, fake gateway on loopback) ---

    /// Fake NAT-PMP gateway bound to 127.0.0.1:5351 (the port the mapping
    /// client targets). Answers opcode 0 with `public_ip` and opcode 1
    /// with `external_port`/`lifetime_secs`; `refuse` flips opcode 1 to
    /// "out of resources" (result 4) so the renewal-drop scenario can be
    /// driven over the wire. Both scenarios run inside ONE test function
    /// because they share the fixed 5351 port.
    async fn spawn_fake_gateway_5351(
        public_ip: std::net::Ipv4Addr, external_port: u16, lifetime_secs: u32,
    ) -> (Arc<std::sync::atomic::AtomicBool>, tokio::task::JoinHandle<()>)
    {
        use std::sync::atomic::AtomicBool;
        use std::sync::atomic::Ordering;

        let refuse = Arc::new(AtomicBool::new(false));
        let socket = {
            // The previous scenario's abort may still be releasing the
            // port; retry briefly before giving up.
            let mut bound = None;
            for _ in 0..20 {
                if let Ok(s) = UdpSocket::bind("127.0.0.1:5351").await {
                    bound = Some(s);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            bound.expect("bind fake gateway 5351 (20 retries)")
        };
        let refuse2 = Arc::clone(&refuse);
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                let pkt = &buf[..n];
                if pkt.len() < 2 || pkt[0] != 0 {
                    continue;
                }
                let response: Vec<u8> = match pkt[1] {
                    0 => {
                        let mut r = vec![0u8, 0x80, 0, 0];
                        r.extend_from_slice(&1u32.to_be_bytes());
                        r.extend_from_slice(&public_ip.octets());
                        r
                    },
                    1 => {
                        let mut r = vec![0u8, 0x81, 0, 0];
                        r.extend_from_slice(&2u32.to_be_bytes());
                        if refuse2.load(Ordering::SeqCst) {
                            r[2..4].copy_from_slice(&4u16.to_be_bytes());
                            r.resize(16, 0);
                        } else {
                            r.extend_from_slice(&pkt[4..6]);
                            r.extend_from_slice(&external_port.to_be_bytes());
                            r.extend_from_slice(&lifetime_secs.to_be_bytes());
                        }
                        r
                    },
                    _ => continue,
                };
                let _ = socket.send_to(&response, from).await;
            }
        });
        (refuse, task)
    }

    const UPNP_CANDIDATE_TEXT: &str = "\"203.0.113.1:54321\"";

    /// Hub engine with `upnp` on and the gateway overridden to loopback —
    /// the `#[doc(hidden)] EngineConfig::upnp_test_gateway` seam lets the
    /// real `natmap::request_mapping` path (real wire bytes, real merge)
    /// run against the fake responder.
    async fn spawn_upnp_engine(
        captured_addr: SocketAddr, lease_secs: u64,
    ) -> Arc<PunchEngine> {
        Arc::new(PunchEngine::new(
            EngineConfig {
                role: EngineRole::Hub,
                hub_probe_window: Duration::from_millis(400),
                hub_probe_interval: Duration::from_millis(100),
                keepalive_secs: 1,
                upnp: true,
                upnp_test_gateway: Some("127.0.0.1".parse().unwrap()),
                upnp_lease_secs: Duration::from_secs(lease_secs),
                ..EngineConfig::new(EngineRole::Hub)
            },
            AnySignal::hermes(crate::p2p::signal::SignalConfig {
                signal_url: format!("http://{captured_addr}"),
                punch_token: "tok".to_string(),
                device: "hub".to_string(),
                stun_servers: Vec::new(),
            }),
        ))
    }

    #[tokio::test]
    async fn hub_prepare_upnp_mapping_lands_then_renewal_drop_republishes() {
        let _ = env_logger::try_init();
        use std::sync::atomic::Ordering;

        // --- scenario 1: the mapping lands → the offer gains the
        // v4_external candidate via the monitor's watch path.
        let (_refuse, fake) =
            spawn_fake_gateway_5351("203.0.113.1".parse().unwrap(), 54321, 3600)
                .await;
        let (addr, captured) = spawn_signal_mock().await;
        let engine = spawn_upnp_engine(addr, 3600).await;
        PunchEngine::spawn_monitor(&engine);
        let socket = PunchSocket::bind_at("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let prepared = tokio::time::timeout(
            Duration::from_secs(5),
            engine.hub_prepare(socket),
        )
        .await
        .expect("hub_prepare budget")
        .expect("phase A ends on window expiry");
        drop(prepared);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let published = captured.lock().unwrap().iter().any(|r| {
                r.path == "/punch/register"
                    && r.body.contains(UPNP_CANDIDATE_TEXT)
                    && r.body.contains("v4_external")
            });
            if published {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the upnp mapping candidate never reached signaling"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        fake.abort();
        let _ = fake.await;

        // --- scenario 2: a short lease (renew_at = lease/2 = 1s) plus a
        // gateway that starts refusing → renewal fails after 3 attempts →
        // the mapping is dropped and the offer republished WITHOUT it.
        let (refuse, fake) =
            spawn_fake_gateway_5351("203.0.113.1".parse().unwrap(), 54321, 2)
                .await;
        let (addr, captured) = spawn_signal_mock().await;
        let engine = spawn_upnp_engine(addr, 2).await;
        PunchEngine::spawn_monitor(&engine);
        let socket = PunchSocket::bind_at("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let prepared = tokio::time::timeout(
            Duration::from_secs(5),
            engine.hub_prepare(socket),
        )
        .await
        .expect("hub_prepare budget")
        .expect("phase A ends on window expiry");
        drop(prepared);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut landed_index: Option<usize> = None;
        loop {
            let registers: Vec<CapturedRequest> = captured
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.path == "/punch/register")
                .cloned()
                .collect();
            if let Some(index) = landed_index {
                // Any register after the landing that lacks the candidate
                // proves the drop republish (keepalives re-register the
                // cached set, so this repeats every second after the drop).
                if registers[index + 1..]
                    .iter()
                    .any(|r| !r.body.contains(UPNP_CANDIDATE_TEXT))
                {
                    break;
                }
            } else if let Some(index) = registers
                .iter()
                .position(|r| r.body.contains(UPNP_CANDIDATE_TEXT))
            {
                landed_index = Some(index);
                // The mapping landed — now make the gateway refuse renewals.
                refuse.store(true, Ordering::SeqCst);
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the renewal drop was never observed (landed: \
                 {landed_index:?})"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        fake.abort();
        let _ = fake.await;
    }
}
