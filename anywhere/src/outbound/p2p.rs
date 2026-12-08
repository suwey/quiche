// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! P2P outbound: the leaf side of the punch engine wired into the proxy's
//! outbound registry.
//!
//! A `type = "p2p"` outbound dials the peer THROUGH a punched UDP path
//! instead of a relay: on first use it runs
//! [`PunchEngine::leaf_punch`] (candidate exchange + probe race — see
//! `p2p::engine`), hands the confirmed socket to
//! [`QuicOutboundClient::from_connected`] (the QUIC handshake itself must
//! run on the punched socket — re-binding would create a NAT mapping no
//! punch covers), and caches the resulting client as the session. TCP
//! dials become H3 CONNECT streams and UDP dials become UoT v2 sessions,
//! exactly like the `quic` outbound — the hub inbound can't tell the
//! punched path from a direct one.
//!
//! Session lifecycle:
//!
//! - **Lazy.** Nothing punches at construction (a urltest group holding a
//!   p2p child must not trigger a punch on every probe cycle);
//!   [`OutboundClient::test_latency`] reports `None` until a session
//!   exists, which deprioritizes unpunched p2p nodes in latency groups.
//! - **Resumable.** `leaf_punch` failure → one [`PunchEngine::try_next`]
//!   (resume the race, then the unconfirmed ladder — the handshake is the
//!   arbiter). Still failing → the configured `fallback` outbound (if any)
//!   is dialed instead, so a node whose peer is offline degrades to the
//!   relay path instead of dying.
//! - **Refreshed.** An inner dial failure (dead QUIC connection) clears the
//!   session and re-punches ONCE — T4 parks the race sockets, so the second
//!   punch reuses the same NAT mappings — then falls back. The epoch
//!   watcher drops the session when the monitor bumps the punch epoch
//!   (interface change, WiFi↔cellular): the next dial re-punches on the new
//!   candidate set.
//!
//! Fallback resolution is late-bound: the registry publishes its finished
//! tag→client map into a [`SharedOutboundLookup`] slot after constructing
//! every outbound, and the resolver closure captured here reads it at dial
//! time. That keeps construction order irrelevant (a p2p outbound may list
//! `fallback` targets defined after it) and reuses the same map the
//! urltest second pass resolves children against — no new machinery.
//! Validation (`outbound::registry::validate_config_refs`) rejects
//! fallback tags that are missing, the p2p outbound itself, or another p2p
//! outbound, so the reference graph stays a star (no fallback chains).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::time::Duration;

use async_trait::async_trait;
use tokio::time::MissedTickBehavior;
use tokio::time::interval;

use crate::config::OutboundConfig;
use crate::inbound::Destination;
use crate::outbound::OutboundClient;
use crate::outbound::quic::QuicClientParams;
use crate::outbound::quic::QuicOutboundClient;
use crate::p2p::EngineConfig;
use crate::p2p::EngineRole;
use crate::p2p::PunchEngine;
use crate::p2p::signal::AnySignal;
use crate::p2p::signal::SignalConfig;
use crate::certpin::TrustConfig;
use crate::relay::PacketRelay;
use crate::relay::StreamRelay;

/// The registry-level late-bound tag→client map. `None` until
/// `OutboundRegistry::from_config` finishes constructing all outbounds
/// (leaf pass, deferred wrappers, urltest groups); set exactly once.
pub type OutboundLookup = Arc<HashMap<String, Arc<dyn OutboundClient>>>;

/// Shared slot every p2p outbound's resolver closure reads against.
pub type SharedOutboundLookup =
    Arc<std::sync::OnceLock<OutboundLookup>>;

/// Lazy tag→client lookup used for `fallback` resolution at dial time.
pub type FallbackResolver =
    Arc<dyn Fn(&str) -> Option<Arc<dyn OutboundClient>> + Send + Sync>;

/// Leaf race budget when `punch_timeout_secs` is unset (mirrors
/// `EngineConfig::new`'s default).
const DEFAULT_PUNCH_TIMEOUT_SECS: u64 = 8;

/// Hard budget for the QUIC handshake over a punched path. A responsive
/// peer answers within one RTT; a dead (unconfirmed-ladder) candidate must
/// fail BOUNDED so the dial degrades to the fallback in seconds instead of
/// hanging for QUIC's full idle timeout on Initial retransmits.
const HANDSHAKE_BUDGET: Duration = Duration::from_secs(5);

/// Epoch watcher poll cadence. The monitor bumps the epoch on local
/// candidate changes (interface add/remove, WiFi↔cellular); the watcher
/// notices within 5s and drops the session so the next dial re-punches.
const EPOCH_POLL_INTERVAL: Duration = Duration::from_secs(5);

/// Device id when `device` is unset (static-candidate mode needs a name
/// only for logs; the hermes path validates its own requirements).
const DEFAULT_DEVICE: &str = "anywhere";

/// P2P leaf outbound: punch, establish QUIC over the punched socket, dial
/// through it, fall back to another outbound when the punch fails.
pub struct P2pOutboundClient {
    /// The punch engine (leaf role) driving candidate exchange + probing.
    engine: Arc<PunchEngine>,
    /// Established QUIC-over-punched-path session, if any. `Arc` so the
    /// epoch watcher task can tear it down on epoch bumps.
    session: Arc<tokio::sync::Mutex<Option<Arc<QuicOutboundClient>>>>,
    /// Serializes punch + handshake establishment (double-checked: two
    /// concurrent dials must not run two races on the same peer).
    establishing: tokio::sync::Mutex<()>,
    /// anywhere-auth password for the hub's CONNECT check.
    password: String,
    /// Explicit SNI for the QUIC handshake. `None` → the peer's IP (an IP
    /// literal sends no SNI — RFC 6066 forbids it and quiche agrees).
    sni: Option<String>,
    /// Extra CA anchors / leaf pins (`certificate` + `certificate_pin`).
    trust: Option<Arc<TrustConfig>>,
    /// Skip certificate verification (self-signed hub certs).
    insecure: bool,
    /// Chrome TLS fingerprint on the ClientHello.
    fp: bool,
    /// Enforce post-quantum key exchange on the QUIC TLS handshake
    /// (`OutboundConfig::pq_tls`).
    pq_tls: bool,
    /// Offer a GREASE ECH extension when no real config is published.
    ech: bool,
    /// Explicit ECH config (base64).
    ech_config: Option<String>,
    /// Outbound tag dialed when punching/dialing fails (`None` = no
    /// fallback; the punch error propagates to the caller).
    fallback: Option<String>,
    /// Late-bound tag→client lookup for [`Self::fallback`].
    fallback_resolver: FallbackResolver,
    /// Abort handles of the monitor + epoch watcher background tasks
    /// (collected by the registry's `background_abort_handles`; aborted by
    /// `shutdown_test_loops` on in-process reload — the repo's teardown
    /// convention, same as the mless pool keepalive). The engine's
    /// `shutdown: CancellationToken` is not wired to these: aborting is the
    /// primary mechanism, the token stays available for a future graceful
    /// path (see `PunchEngine::shutdown`).
    abort_handles: Vec<tokio::task::AbortHandle>,
    /// One "falling back" info line per failure burst: set when logged,
    /// cleared when a session is established again.
    fallback_logged: AtomicBool,
}

impl P2pOutboundClient {
    /// Build the leaf client from its config block. `fallback_map` is the
    /// registry's shared late-bound lookup (see the module docs).
    pub async fn from_config(
        config: &OutboundConfig, fallback_map: SharedOutboundLookup,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let password = config.password.clone().unwrap_or_default();
        let trust = TrustConfig::from_config(
            config.certificate.as_deref(),
            config.certificate_pin.as_deref(),
        )
        .map_err(|e| format!("p2p: {e}"))?
        .map(Arc::new);
        if trust.is_some() && config.insecure {
            log::warn!(
                "p2p: certificate/certificate_pin ignored (insecure = true)"
            );
        }

        let signal = build_signal(config).await?;
        let stun_servers = crate::p2p::resolve_stun_servers(
            config.stun_servers.as_deref().unwrap_or_default(),
        )
        .await;

        let mut engine_config = EngineConfig::new(EngineRole::Leaf);
        engine_config.stun_servers = stun_servers;
        engine_config.punch_timeout = Duration::from_secs(
            config
                .punch_timeout_secs
                .unwrap_or(DEFAULT_PUNCH_TIMEOUT_SECS),
        );
        // No TUN name is auto-appended: the TUN's interface name is only
        // known once the inbound constructed it, and there is no clean
        // accessor from here. On TUN-hosting devices, configure the name
        // explicitly (`exclude_ifaces`) — a candidate pointing into our own
        // TUN is the self-DDoS failure mode the bypass machinery exists to
        // prevent (see the p2p module docs).
        engine_config.exclude_ifaces =
            config.exclude_ifaces.clone().unwrap_or_default();

        let engine = Arc::new(PunchEngine::new(engine_config, signal));
        let monitor = PunchEngine::spawn_monitor(&engine);

        let session = Arc::new(tokio::sync::Mutex::new(None));
        let watcher = spawn_epoch_watcher(&engine, Arc::clone(&session));

        let fallback_resolver: FallbackResolver = {
            let slot = Arc::clone(&fallback_map);
            Arc::new(move |tag| slot.get().and_then(|map| map.get(tag).cloned()))
        };

        Ok(Self {
            abort_handles: vec![monitor.abort_handle(), watcher.abort_handle()],
            engine,
            session,
            establishing: tokio::sync::Mutex::new(()),
            password,
            sni: config.sni.clone(),
            trust,
            insecure: config.insecure,
            fp: config.fp,
            pq_tls: config.pq_tls,
            ech: config.ech,
            ech_config: config.ech_config.clone(),
            fallback: config.fallback.clone(),
            fallback_resolver,
            fallback_logged: AtomicBool::new(false),
        })
    }

    /// Established session, establishing one if needed. Concurrent callers
    /// share one punch: the double-checked `establishing` mutex means the
    /// loser waits for the winner's session instead of racing a second one.
    async fn ensure_session(
        &self,
    ) -> Result<Arc<QuicOutboundClient>, Box<dyn std::error::Error>> {
        if let Some(client) = self.session.lock().await.clone() {
            return Ok(client);
        }
        let _guard = self.establishing.lock().await;
        if let Some(client) = self.session.lock().await.clone() {
            return Ok(client);
        }
        self.establish_session().await
    }

    /// One full establishment attempt: punch (leaf_punch → one try_next
    /// resume) → QUIC handshake over the punched socket → cache. Every
    /// failure path leaves the session empty so the caller's next attempt
    /// starts clean.
    async fn establish_session(
        &self,
    ) -> Result<Arc<QuicOutboundClient>, Box<dyn std::error::Error>> {
        // Direct awaits on the caller's runtime: the engine's leaf futures
        // are `Send` by construction — `leaf_punch` erases the signal
        // backend's `!Send` `Box<dyn Error>` to a `String` before any await
        // (p2p/engine/leaf.rs, locked by the Send gate in
        // `p2p::engine::tests`) — so they cross the `async_trait` Send
        // boundary with no side-runtime bridge.
        let path = match self.engine.leaf_punch().await {
            Ok(path) => path,
            Err(first) => {
                // One resume: T4's try_next continues the race, then walks
                // the unconfirmed ladder (the handshake is the arbiter for
                // filterless peer NATs). Still failing → punch failed.
                match self.engine.try_next().await {
                    Ok(path) => path,
                    Err(second) => {
                        return Err(format!(
                            "p2p punch failed: {first}; resume: {second}"
                        )
                        .into());
                    },
                }
            },
        };
        log::info!(
            "p2p: punched path ready {local} → {peer} \
             (confirmed = {confirmed})",
            local = path.local,
            peer = path.peer,
            confirmed = path.confirmed
        );

        let peer = path.peer;
        // The punch ran on this same runtime — the socket needs no detach /
        // re-register; the QUIC handshake consumes it as-is (same fd, same
        // NAT mapping, same port).
        let udp = path.socket;
        let server_host =
            self.sni.clone().unwrap_or_else(|| peer.ip().to_string());
        let params = QuicClientParams {
            password: self.password.clone(),
            server_host,
            fp: self.fp,
            ech_config: self.ech_config.clone(),
            ech: self.ech,
            pq_tls: self.pq_tls,
            insecure: self.insecure,
            trust: self.trust.clone(),
        };
        let client = match tokio::time::timeout(
            HANDSHAKE_BUDGET,
            QuicOutboundClient::from_connected(udp, peer, params),
        )
        .await
        {
            Ok(Ok(client)) => client,
            Ok(Err(e)) => {
                return Err(format!(
                    "p2p: QUIC handshake over the punched path to {peer} \
                     failed: {e}"
                )
                .into());
            },
            Err(_) => {
                return Err(format!(
                    "p2p: QUIC handshake over the punched path to {peer} \
                     timed out ({HANDSHAKE_BUDGET:?})"
                )
                .into());
            },
        };

        let client = Arc::new(client);
        *self.session.lock().await = Some(Arc::clone(&client));
        self.fallback_logged.store(false, Ordering::Relaxed);
        Ok(client)
    }

    /// Dial with the full failure ladder: punch failure or both dial
    /// attempts failing → the `fallback` outbound (if configured), else the
    /// underlying error to the caller.
    async fn dial_with_fallback(
        &self, dest: &Destination, punch_err: String,
    ) -> Result<Box<dyn StreamRelay>, Box<dyn std::error::Error>> {
        let Some(tag) = self.fallback.as_deref() else {
            return Err(punch_err.into());
        };
        let Some(client) = (self.fallback_resolver)(tag) else {
            log::warn!(
                "p2p: fallback tag '{tag}' not resolvable — returning the \
                 punch error"
            );
            return Err(punch_err.into());
        };
        if !self.fallback_logged.swap(true, Ordering::Relaxed) {
            log::info!("p2p punch failed, falling back to '{tag}'");
        }
        client.dial(dest).await
    }

    /// UDP analogue of [`Self::dial_with_fallback`]: the fallback target's
    /// own `dial_udp` decides (a direct fallback answers
    /// `ERR_UDP_NOT_SUPPORTED`, a p2p-capable one tunnels — but p2p targets
    /// are rejected by validation, so this surfaces the target's contract).
    async fn dial_udp_with_fallback(
        &self, dest: &Destination, punch_err: String,
    ) -> Result<Box<dyn PacketRelay>, Box<dyn std::error::Error>> {
        let Some(tag) = self.fallback.as_deref() else {
            return Err(punch_err.into());
        };
        let Some(client) = (self.fallback_resolver)(tag) else {
            log::warn!(
                "p2p: fallback tag '{tag}' not resolvable — returning the \
                 punch error"
            );
            return Err(punch_err.into());
        };
        if !self.fallback_logged.swap(true, Ordering::Relaxed) {
            log::info!("p2p punch failed, falling back to '{tag}' (udp)");
        }
        client.dial_udp(dest).await
    }

    /// Clear the session (dead QUIC connection) and re-punch once: T4 parks
    /// the race sockets, so the second punch reuses the same NAT mappings
    /// and published ports. String error — see [`Self::ensure_session_msg`].
    async fn repunch(&self) -> Result<Arc<QuicOutboundClient>, String> {
        *self.session.lock().await = None;
        self.ensure_session_msg().await
    }

    /// [`Self::ensure_session`] with the error stringified. The split
    /// statement matters: `Box<dyn std::error::Error>` is not `Send`, and
    /// holding the match scrutinee temporary (which owns it) across a
    /// later await would make the async_trait wrapper's future not `Send`
    /// (same pattern as `DeferredOutboundClient::dial`).
    async fn ensure_session_msg(
        &self,
    ) -> Result<Arc<QuicOutboundClient>, String> {
        match self.ensure_session().await {
            Ok(session) => Ok(session),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Build the signaling backend from the flat config fields: `signal_url` →
/// hermes worker, else `candidates` → static list, else an error. Startup
/// validation (`registry::validate_config_refs`) rejects the incomplete
/// shapes; the deferred-retry path lands here too, so missing hermes fields
/// degrade to warnings with documented defaults instead of a second gate.
async fn build_signal(
    config: &OutboundConfig,
) -> Result<AnySignal, Box<dyn std::error::Error>> {
    if let Some(url) = config
        .signal_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let punch_token = config.punch_token.clone().unwrap_or_default();
        if punch_token.is_empty() {
            log::warn!(
                "p2p: signal_url set without punch_token — signaling calls \
                 will be rejected (missing config field)"
            );
        }
        let device = config
            .device
            .clone()
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| {
                log::warn!(
                    "p2p: signal_url set without device — using \
                     '{DEFAULT_DEVICE}'"
                );
                DEFAULT_DEVICE.to_string()
            });
        if config.peer_device.is_none() {
            log::warn!(
                "p2p: signal_url set without peer_device — the worker returns \
                 the freshest peer under the token, but name it explicitly for \
                 two-party clarity"
            );
        }
        return Ok(AnySignal::hermes(SignalConfig {
            signal_url: url.to_string(),
            punch_token,
            device,
            stun_servers: config.stun_servers.clone().unwrap_or_default(),
        }));
    }

    if let Some(candidates) = config
        .candidates
        .as_ref()
        .map(|c| c.iter().map(String::as_str).collect::<Vec<_>>())
        .filter(|c| !c.is_empty())
    {
        let Some(peer_device) = config.peer_device.clone() else {
            return Err("p2p: static candidates require peer_device".into());
        };
        let device = config
            .device
            .clone()
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| DEFAULT_DEVICE.to_string());
        // Hostnames are legal now (DDNS re-resolves per punch epoch), so
        // candidates are stored RAW in the backend and resolved lazily at
        // poll time (`StaticSignal`, skip+warn per failure). Only the
        // DNS-free SHAPE is gated here, so a typo fails at construction
        // instead of silently producing an empty candidate set forever.
        let mut strings = Vec::new();
        for cand in candidates {
            if looks_like_candidate_string(cand) {
                strings.push(cand.to_string());
            } else {
                log::warn!("p2p: skipping unparsable candidate '{cand}'")
            }
        }
        if strings.is_empty() {
            return Err("p2p: no parsable static candidates".into());
        }
        let signal_cfg = SignalConfig {
            // Static candidates never touch the worker; the URL/token fields
            // are unused dead values required by the shared struct.
            signal_url: "static://unused".to_string(),
            punch_token: String::new(),
            device,
            stun_servers: Vec::new(),
        };
        return Ok(AnySignal::static_(&signal_cfg, peer_device, strings));
    }

    Err("p2p outbound requires signal_url or candidates".into())
}

/// DNS-free shape gate for user-asserted candidate strings (`"host:port"`,
/// `"[v6]:port"`): a non-empty host part and a non-empty numeric port.
/// Deliberately NOT an address parse — a DDNS hostname is a legal host
/// part, and reachability/resolution failures surface at poll time with a
/// warning instead ([`crate::p2p::candidate::resolve_candidate_strings`]).
fn looks_like_candidate_string(s: &str) -> bool {
    let s = s.trim();
    if s.starts_with('[') {
        // Bracketed v6 literal: "[...]:port".
        return s.rsplit_once("]:").is_some_and(|(_, port)| {
            !port.is_empty() && port.chars().all(|c| c.is_ascii_digit())
        });
    }
    match s.rsplit_once(':') {
        Some((host, port)) => {
            // A bare v6 literal without brackets is ambiguous with
            // host:port — rejected here just like the old SocketAddr parse.
            !host.is_empty()
                && !host.contains(':')
                && !port.is_empty()
                && port.chars().all(|c| c.is_ascii_digit())
        },
        None => false,
    }
}

/// Drop the session whenever the monitor bumps the punch epoch (local
/// candidate set changed — interface add/remove, WiFi↔cellular). Cheap and
/// correct: no proactive dialing, the next dial re-punches on the fresh
/// candidate set. Runs until aborted by the registry reload path.
fn spawn_epoch_watcher(
    engine: &Arc<PunchEngine>,
    session: Arc<tokio::sync::Mutex<Option<Arc<QuicOutboundClient>>>>,
) -> tokio::task::JoinHandle<()> {
    let engine = Arc::clone(engine);
    tokio::spawn(async move {
        let mut last = engine.current_epoch();
        let mut tick = interval(EPOCH_POLL_INTERVAL);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let now = engine.current_epoch();
            if now > last {
                log::info!(
                    "p2p: punch epoch {last} → {now} — dropping the session; \
                     the next dial re-punches"
                );
                *session.lock().await = None;
                last = now;
            }
        }
    })
}

#[async_trait]
impl OutboundClient for P2pOutboundClient {
    async fn dial(
        &self, dest: &Destination,
    ) -> Result<Box<dyn StreamRelay>, Box<dyn std::error::Error>> {
        let session = match self.ensure_session_msg().await {
            Ok(session) => session,
            Err(msg) => return self.dial_with_fallback(dest, msg).await,
        };
        // Stringify the inner error before any further await (not Send).
        let attempted = match session.dial(dest).await {
            Ok(relay) => Ok(relay),
            Err(e) => Err(e.to_string()),
        };
        match attempted {
            Ok(relay) => return Ok(relay),
            Err(err) => {
                // Connection-level failure (dead QUIC session): one
                // re-punch, then the fallback.
                log::warn!(
                    "p2p: session dial to {dest} failed ({err}) — re-punching"
                );
                match self.repunch().await {
                    Ok(fresh) => fresh.dial(dest).await,
                    Err(_) => self.dial_with_fallback(dest, err).await,
                }
            },
        }
    }

    /// UoT v2 UDP session over the punched QUIC path (same wire contract
    /// as the `quic` outbound — the hub's `udp` flag + magic authority
    /// decide the session).
    async fn dial_udp(
        &self, initial_dest: &Destination,
    ) -> Result<Box<dyn PacketRelay>, Box<dyn std::error::Error>> {
        let session = match self.ensure_session_msg().await {
            Ok(session) => session,
            Err(msg) => {
                return self
                    .dial_udp_with_fallback(initial_dest, msg)
                    .await
            },
        };
        let attempted = match session.dial_udp(initial_dest).await {
            Ok(relay) => Ok(relay),
            Err(e) => Err(e.to_string()),
        };
        match attempted {
            Ok(relay) => return Ok(relay),
            Err(err) => match self.repunch().await {
                Ok(fresh) => fresh.dial_udp(initial_dest).await,
                Err(_) => self.dial_udp_with_fallback(initial_dest, err).await,
            },
        }
    }

    /// `None` while unpunched — urltest must deprioritize a p2p node that
    /// has no session (probing would trigger a full punch cycle per probe).
    /// With a live session, the probe rides the real data path.
    async fn test_latency(&self, url: &str) -> Option<u64> {
        let session = self.session.lock().await.clone()?;
        session.test_latency(url).await
    }

    fn background_abort_handles(&self) -> Vec<tokio::task::AbortHandle> {
        self.abort_handles.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p2p_config(fields: &[(&str, &str)]) -> OutboundConfig {
        let mut text = String::from(
            "[[outbounds]]\ntype = \"p2p\"\ntag = \"p2p\"\n",
        );
        for (key, value) in fields {
            text.push_str(&format!("{key} = {value}\n"));
        }
        let config: crate::config::Config = toml::from_str(&text).unwrap();
        config.outbounds[0].clone()
    }

    #[test]
    fn candidate_string_shape_gate() {
        // Legal shapes: hostnames (DDNS), v4/v6 literals with ports.
        assert!(looks_like_candidate_string("home.example.com:4433"));
        assert!(looks_like_candidate_string("127.0.0.1:9000"));
        assert!(looks_like_candidate_string("[2001:db8::1]:4433"));
        assert!(looks_like_candidate_string(" 192.168.50.1:4433 "));
        // Illegal shapes: no port, empty halves, bare bracketed v6,
        // ambiguous bare-v6, non-numeric port.
        assert!(!looks_like_candidate_string("not-an-addr"));
        assert!(!looks_like_candidate_string("home.example.com"));
        assert!(!looks_like_candidate_string("[2001:db8::1]"));
        assert!(!looks_like_candidate_string("host:"));
        assert!(!looks_like_candidate_string(":4433"));
        assert!(!looks_like_candidate_string("host:port"));
        assert!(!looks_like_candidate_string("2001:db8::1"));
    }

    #[tokio::test]
    async fn hostname_candidates_build_static_signal() {
        // DDNS hostnames are legal: no DNS at construction (stored raw in
        // the backend, resolved per punch attempt).
        let config = p2p_config(&[
            ("password", "\"pw\""),
            ("candidates", "[\"home.example.com:4433\", \"[2001:db8::1]:4433\"]"),
            ("peer_device", "\"hub\""),
        ]);
        let client = P2pOutboundClient::from_config(
            &config,
            Arc::new(std::sync::OnceLock::new()),
        )
        .await
        .expect("hostname static-candidate config builds without DNS");
        assert!(matches!(client.engine.signal, AnySignal::Static(_)));
    }

    #[tokio::test]
    async fn static_candidates_build_static_signal() {
        let config = p2p_config(&[
            ("password", "\"pw\""),
            ("candidates", "[\"127.0.0.1:9000\"]"),
            ("peer_device", "\"hub\""),
        ]);
        // from_config spawns the monitor + watcher tasks; run it inside the
        // test runtime and drop the client afterwards (the tasks die with
        // the runtime).
        let client = P2pOutboundClient::from_config(
            &config,
            Arc::new(std::sync::OnceLock::new()),
        )
        .await
        .expect("static-candidate p2p config builds");
        assert_eq!(client.fallback, None);
        assert_eq!(client.engine.signal.device(), DEFAULT_DEVICE);
        assert_eq!(client.abort_handles.len(), 2, "monitor + epoch watcher");
        assert!(client.engine.config.stun_servers.is_empty());
        assert_eq!(client.engine.config.punch_timeout, Duration::from_secs(8));
    }

    #[tokio::test]
    async fn hermes_signal_url_builds_hermes_signal() {
        let config = p2p_config(&[
            ("password", "\"pw\""),
            ("signal_url", "\"https://hermes.example.com\""),
            ("punch_token", "\"tok\""),
            ("device", "\"phone\""),
            ("peer_device", "\"hub\""),
            ("stun_servers", "[\"stun://127.0.0.1:3478\"]"),
            ("punch_timeout_secs", "3"),
        ]);
        let client = P2pOutboundClient::from_config(
            &config,
            Arc::new(std::sync::OnceLock::new()),
        )
        .await
        .expect("hermes p2p config builds");
        assert!(matches!(
            client.engine.signal,
            AnySignal::Hermes(_)
        ));
        assert_eq!(client.engine.config.punch_timeout, Duration::from_secs(3));
    }

    #[tokio::test]
    async fn missing_signal_and_candidates_is_error() {
        let config = p2p_config(&[("password", "\"pw\"")]);
        let err = P2pOutboundClient::from_config(
            &config,
            Arc::new(std::sync::OnceLock::new()),
        )
        .await
        .err()
        .expect("neither signal_url nor candidates");
        assert!(err.to_string().contains("signal_url"), "{err}");
    }

    #[tokio::test]
    async fn static_candidates_require_peer_device() {
        let config = p2p_config(&[
            ("password", "\"pw\""),
            ("candidates", "[\"127.0.0.1:9000\"]"),
        ]);
        let err = P2pOutboundClient::from_config(
            &config,
            Arc::new(std::sync::OnceLock::new()),
        )
        .await
        .err()
        .expect("candidates without peer_device");
        assert!(err.to_string().contains("peer_device"), "{err}");
    }

    #[tokio::test]
    async fn unparsable_candidates_are_skipped_and_empty_is_error() {
        let config = p2p_config(&[
            ("password", "\"pw\""),
            ("candidates", "[\"not-an-addr\"]"),
            ("peer_device", "\"hub\""),
        ]);
        let err = P2pOutboundClient::from_config(
            &config,
            Arc::new(std::sync::OnceLock::new()),
        )
        .await
        .err()
        .expect("all candidates unparsable");
        assert!(err.to_string().contains("no parsable"), "{err}");
    }
}
