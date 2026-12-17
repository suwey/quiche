//! TUN inbound: transparent proxy via userspace NAT.
//!
//! Creates a TUN device, captures all traffic via a default route, and
//! proxies TCP/UDP through the anywhere outbound pipeline.

mod handler;
mod nat;
pub mod packet;
pub(crate) mod platform;
pub mod reverse_dns;

pub use handler::TunWriter;
// macOS is the only consumer (setup_system_dns's v6 DNS hijack address);
// gating keeps the re-export from warning as unused on windows/linux.
#[cfg(target_os = "macos")]
pub(crate) use handler::next_addr_v6;

#[cfg(target_os = "linux")]
pub use platform::linux::cleanup_stale_routing;
#[cfg(target_os = "macos")]
pub use platform::macos::cleanup_stale_routing;
#[cfg(target_os = "windows")]
pub use platform::windows::cleanup_stale_routing;

/// Guard-only ULA address configured on a v4-only macOS TUN so the
/// `-interface` v6 capture routes can be installed (an address-less
/// interface cannot carry AF_INET6 routes — ENETUNREACH). Deliberately in a
/// different /64 than the fake-ip pool (`fdfe:dcba:9876::/64`) and than the
/// guard DNS address, so nothing collides with on-link /128 semantics. See
/// `TunInbound::new` (macOS address block) and `macos.rs` guard routes.
/// macOS-only: Linux/Windows guard mechanics need no interface address.
#[cfg(target_os = "macos")]
pub(crate) const V6_GUARD_TUN_ADDR: std::net::Ipv6Addr = std::net::Ipv6Addr::new(
    0xfdfe, 0xdcba, 0x9877, 0, 0, 0, 0, 1,
);

/// Guard-only IPv4 address configured on a v6-primary macOS/Windows TUN so
/// the `0.0.0.0/1` + `128.0.0.0/1` v4 capture routes can be installed (an
/// address-less interface cannot carry AF_INET routes — same rationale as
/// `V6_GUARD_TUN_ADDR`). TEST-NET-1 (RFC 5737, documentation range): never
/// a real LAN subnet, outside the fake-ip pool (198.18.0.0/15 default), the
/// default TUN subnet (10.0.0.1/24) and every LAN bypass range
/// (172.16/12, 192.168/16, 169.254/16, 224/4). Added as /32 so the only
/// connected route is the address itself (mirror of the v6 /128 rationale).
/// macOS/Windows-only: Linux's guard captures at the policy-rule level and
/// Android's VPN builder has no equivalent address slot.
#[cfg(any(target_os = "macos", target_os = "windows"))]
pub(crate) const V4_GUARD_TUN_ADDR: std::net::Ipv4Addr =
    std::net::Ipv4Addr::new(192, 0, 2, 1);

/// The async TUN device type shared across the handler, writer and session
/// tasks. Android borrows VpnService's file descriptor
/// (`BorrowedAsyncDevice` does not close it on drop — VpnService owns it);
/// desktop platforms own the device created by the tun_rs builder.
/// Both variants Deref to `tun_rs::AsyncDevice`, so `recv`/`send` and the
/// address-management methods work identically.
#[cfg(target_os = "android")]
pub type TunDevice = tun_rs::BorrowedAsyncDevice<'static>;
#[cfg(not(target_os = "android"))]
pub type TunDevice = tun_rs::AsyncDevice;


#[cfg(target_os = "android")]
pub use platform::android::create_tun_from_fd;

use std::collections::HashMap;
use std::net::IpAddr;
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
))]
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

#[inline]
fn now_micros() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as u64)
        .unwrap_or(0)
}

use async_trait::async_trait;
#[cfg(target_os = "android")]
pub use platform::android::AndroidTunManager;
#[cfg(target_os = "linux")]
pub use platform::linux::BYPASS_FWMARK;
#[cfg(target_os = "linux")]
pub use platform::linux::TunRouteManager;
#[cfg(target_os = "macos")]
pub use platform::macos::MacosTunManager;
#[cfg(target_os = "windows")]
pub use platform::windows::WindowsTunManager;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::config::InboundConfig;
use crate::dns::DnsHijack;
use crate::inbound::Address;
use crate::inbound::Destination;
use crate::inbound::Inbound;
use crate::inbound::InboundConn;
use crate::inbound::tun::nat::TCPNat;
use crate::inbound::tun::reverse_dns::ReverseDnsCache;
use crate::relay::StreamRelay;

/// Builder handed to [`TunInbound::new`] that wires the DNS hijack loop once
/// the TUN writer and reverse cache exist.
type DnsHijackBuilder = Box<
    dyn FnOnce(handler::TunWriter, Arc<ReverseDnsCache>, CancellationToken)
        -> DnsHijack
    + Send,
>;

#[cfg(target_os = "android")]
use std::os::fd::RawFd;

const TUN_TCP_NAT_TIMEOUT: Duration = Duration::from_secs(120);
const TUN_TCP_NAT_CLEANUP_INTERVAL: Duration = Duration::from_secs(30);
const TUN_TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(900);

type TcpCancelRegistry = Arc<Mutex<HashMap<u16, CancellationToken>>>;

/// Configuration for the TUN inbound.
#[derive(Debug, Clone)]
pub struct TunConfig {
    pub addr: IpAddr,
    pub mask_len: u8,
    /// Secondary IPv6 interface address (from `tun.addr6`, or the address
    /// itself when `tun.addr` is an IPv6 CIDR). `None` keeps the tunnel
    /// v4-only: the v6 data plane is off and the IPv6 leak guard contains
    /// any physical-network v6.
    pub v6_addr: Option<Ipv6Addr>,
    /// Prefix length for `v6_addr` (64 for a ULA-style `addr6` CIDR).
    pub v6_prefix: u8,
    pub mtu: u16,
    pub name: String,
    /// Automatically manage routing and iptables. True for router environments.
    /// Set to false on desktop Linux (only the TUN device is created).
    pub auto_hijack: bool,
    /// Automatically manage policy routing rules (`ip rule`/`ip route`).
    /// When false, only the TUN device is created; no routing rules are
    /// installed. Cleanup of stale rules from previous runs still happens
    /// at startup. Default: true.
    pub auto_route: bool,
    /// WAN interfaces to monitor for `from <wan_ip> lookup main` bypass rules.
    pub monitor_wan_ifaces: Vec<String>,
    /// LAN interfaces to install `from <ip>` / `to <subnet>` bypass rules for.
    pub bypass_lan_ifaces: Vec<String>,
    /// When true, DNS queries from local processes (127.0.0.1) skip rule
    /// matching and go directly to the direct upstream. Only effective when
    /// auto_hijack is true.
    pub local_direct: bool,
    /// When true, sniff TLS SNI / HTTP Host from TCP streams to recover
    /// domain information lost in TUN mode. Default: true.
    pub sniff: bool,
    /// Proxy server IPs that should bypass TUN routing (macOS only).
    /// On macOS, split routes capture all traffic; we install host routes
    /// for these IPs via the original gateway so direct outbound
    /// connections to proxy servers don't loop back through TUN.
    pub bypass_ips: Vec<String>,
    /// Whether fake-ip DNS mode is enabled. On macOS, this controls whether
    /// system DNS servers are changed to public IPs (only when fakeip is on).
    /// Set by runner from DnsConfig before setup_routing is called.
    pub fakeip_enabled: bool,
}

/// Probe targets for the uplink family check: plain-IP public anycast
/// resolvers — the same literals that lead the mode-scoped DNS defaults
/// (`default_direct` / `default_direct_v6`). UDP `connect()` is a pure
/// kernel route lookup: no packets are sent, no reply is awaited, so the
/// probe generates no traffic and returns instantly with the verdict.
pub(crate) const UPLINK_PROBE_V4: (&str, &str) = ("IPv4", "223.5.5.5:53");
pub(crate) const UPLINK_PROBE_V6: (&str, &str) = ("IPv6", "[2400:3200::1]:53");

/// A boxed route-probe future: `Ok` = the family has a route on the
/// physical uplink, `Err` = the reason it does not.
type ProbeFuture = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<(), String>> + Send>,
>;

/// Which families the tunnel will capture, from the parsed [`TunConfig`]:
/// a v6 CIDR in `tun.addr` is v6-primary (v6 only), a v4 `addr` with
/// `addr6` is dual-stack (both), a bare v4 `addr` is v4-only.
fn tunnel_plane_requirements(
    addr: &IpAddr, v6_addr: &Option<Ipv6Addr>,
) -> (bool, bool) {
    match addr {
        IpAddr::V4(_) => (true, v6_addr.is_some()),
        IpAddr::V6(_) => (false, true),
    }
}

fn tunnel_mode_name(want_v4: bool, want_v6: bool) -> &'static str {
    match (want_v4, want_v6) {
        (true, true) => "dual-stack",
        (true, false) => "v4-primary",
        (false, true) => "v6-primary",
        (false, false) => "addressless",
    }
}

/// Refuse to start when the tunnel captures a family the physical uplink
/// cannot route.
///
/// A tunnel whose primary family has no route on the physical link would
/// come up "Ready" and then refuse every direct dial and every direct DNS
/// query for the whole session (observed 2026-11-17: a v6-primary tunnel on
/// a v4-only LAN — 102/102 direct DNS queries EHOSTUNREACH against the v6
/// resolver defaults, every direct-ruled domain answered REFUSED). Failing
/// fast at startup with the reason beats a silently half-broken VPN.
///
/// The probe dials a public anycast address through the platform bypass
/// socket — IP_BOUND_IF/IPV6_BOUND_IF on macOS, IP[_V6]_UNICAST_IF on
/// Windows, SO_MARK on Linux, VpnService.protect on Android — so the route
/// lookup is scoped to the default-route physical interface and immune to
/// stale capture routes left behind by a crashed previous run. On Android
/// the protector may not be wired up yet when this runs; an unprotected
/// probe can then follow the already-established VpnService routes and
/// report the family reachable even when the physical network lacks it
/// (false pass, never a false refusal — the check stays advisory there).
pub async fn verify_uplink_families(tun: &InboundConfig) -> Result<(), String> {
    verify_uplink_families_in(tun, |target| {
        Box::pin(probe_uplink_family(target))
    })
    .await
}

/// Test-injectable core of [`verify_uplink_families`]: `probe(target)`
/// yields the route-lookup verdict for one probe address, Ok = routable.
async fn verify_uplink_families_in(
    tun: &InboundConfig, probe: impl Fn(String) -> ProbeFuture,
) -> Result<(), String> {
    let tc = TunConfig::from_inbound_config(tun)?;
    let (want_v4, want_v6) =
        tunnel_plane_requirements(&tc.addr, &tc.v6_addr);
    let mut probed: Vec<&str> = Vec::new();
    for (wanted, (family, target)) in
        [(want_v4, UPLINK_PROBE_V4), (want_v6, UPLINK_PROBE_V6)]
    {
        if !wanted {
            continue;
        }
        probed.push(family);
        if let Err(e) = probe(target.to_string()).await {
            let mode = tunnel_mode_name(want_v4, want_v6);
            return Err(format!(
                "{mode} tunnel captures {family} but the physical uplink has \
                 no route to {target} ({e}) — direct {family} traffic and \
                 direct DNS cannot leave the machine. Bring {family} up on \
                 the network, or point tun.addr/addr6 at a family the uplink \
                 actually has"
            ));
        }
    }
    if !probed.is_empty() {
        log::info!(
            "uplink probe: {} routable on the physical uplink",
            probed.join(" + ")
        );
    }
    Ok(())
}

/// Route-lookup probe against one public address, pinned to the physical
/// uplink via the platform bypass bind. Instant by construction: UDP
/// connect either finds a route or fails with EHOSTUNREACH/ENETUNREACH.
async fn probe_uplink_family(target: String) -> Result<(), String> {
    let addr: SocketAddr = target
        .parse()
        .map_err(|e| format!("invalid probe target '{target}': {e}"))?;
    let sock = crate::outbound::common::bind_udp_bypass(
        crate::outbound::common::wildcard_bind_addr_for(addr),
    )
    .await
    .map_err(|e| format!("bypass bind: {e}"))?;
    sock.connect(addr)
        .await
        .map_err(|e| format!("connect: {e}"))
}

/// The source address the kernel picks for `target`, using the same bypass
/// route lookup as [`probe_uplink_family`] (a connected UDP socket triggers a
/// route decision and sends nothing, so this is instant).
///
/// This is the only dependable answer to "what is this host's address": on
/// Android a mobile interface (`rmnet_dataN`, flags just `UP,LOWER_UP`, a /32)
/// stays up beside WLAN and outranks it in any enumeration order, and the
/// VPN's own `tun0` outranks both. `None` when that family has no route.
pub(crate) async fn uplink_source_addr(target: SocketAddr) -> Option<IpAddr> {
    let sock = crate::outbound::common::bind_udp_bypass(
        crate::outbound::common::wildcard_bind_addr_for(target),
    )
    .await
    .ok()?;
    sock.connect(target).await.ok()?;
    sock.local_addr().ok().map(|local| local.ip())
}

impl TunConfig {
    /// Parse from an InboundConfig.
    pub fn from_inbound_config(cfg: &InboundConfig) -> Result<Self, String> {
        let addr_cidr = cfg.addr.as_deref().unwrap_or("10.0.0.1/24");
        let (addr_s, prefix_s) = addr_cidr.split_once('/').ok_or_else(|| {
            "invalid addr: expected CIDR like 10.0.0.1/24".to_string()
        })?;
        let addr = addr_s
            .parse::<IpAddr>()
            .map_err(|e| format!("invalid addr: {e}"))?;
        let mask_len = prefix_s
            .parse::<u8>()
            .map_err(|e| format!("invalid addr prefix: {e}"))?;
        let max_prefix = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if mask_len > max_prefix {
            return Err(format!("invalid addr prefix: {mask_len}"));
        }

        // IPv6 data plane: `addr` itself being an IPv6 CIDR makes it the
        // interface's v6 address; otherwise an explicit `addr6` adds a
        // second (dual-stack) address to a v4-primary tunnel.
        let (v6_addr, v6_prefix) = match addr {
            IpAddr::V6(v6) => {
                // addr6 only means anything on a v4-primary tunnel; on a
                // v6-primary one it is dead config. Warn instead of letting
                // the user believe it did something ("" is the explicit-off
                // sentinel and stays silent).
                if cfg
                    .addr6
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                {
                    log::warn!(
                        "tun: addr6 '{}' ignored — addr is already IPv6, \
                         so this is a v6-primary tunnel",
                        cfg.addr6.as_deref().unwrap_or_default()
                    );
                }
                (Some(v6), mask_len)
            },
            IpAddr::V4(_) => match cfg.addr6.as_deref() {
                None | Some("") => (None, 64),
                Some(cidr) => {
                    let (v6_s, prefix_s) = cidr
                        .split_once('/')
                        .ok_or_else(|| {
                            "invalid addr6: expected CIDR like \
                             fdfe:dcba:9876::1/64"
                                .to_string()
                        })?;
                    // Family-specific error: a v4 literal here is a common
                    // mix-up and std's "invalid IP address syntax" doesn't
                    // say which family addr6 wants.
                    if v6_s.trim().parse::<std::net::Ipv4Addr>().is_ok() {
                        return Err(format!(
                            "invalid addr6: '{v6_s}' is an IPv4 address — \
                             addr6 must be an IPv6 CIDR like \
                             fdfe:dcba:9876::1/64"
                        ));
                    }
                    let v6: Ipv6Addr = v6_s
                        .trim()
                        .parse()
                        .map_err(|e| format!("invalid addr6: {e}"))?;
                    let prefix: u8 = prefix_s
                        .trim()
                        .parse()
                        .map_err(|e| format!("invalid addr6 prefix: {e}"))?;
                    if prefix > 128 {
                        return Err(format!("invalid addr6 prefix: {prefix}"));
                    }
                    (Some(v6), prefix)
                },
            },
        };
        let auto_route = cfg.auto_route;

        // Per-app VPN filtering is applied by the Android shell
        // (VpnService.addAllowedApplication/addDisallowedApplication) before
        // the TUN fd is ever created — the engine never sees excluded apps'
        // traffic. Elsewhere the fields have no meaning; say so once.
        if !cfg!(target_os = "android")
            && (cfg.include_package.is_some() || cfg.exclude_package.is_some())
        {
            log::warn!(
                "tun: include_package/exclude_package only apply to the \
                 Android VPN layer — ignored on this platform"
            );
        }

        let mtu = cfg.mtu.unwrap_or(1500);

        let name = cfg.name.clone().unwrap_or_else(|| "tun0".to_string());
        let auto_hijack = cfg.auto_hijack;
        let monitor_wan_ifaces =
            cfg.monitor_wan_ifaces.clone().unwrap_or_default();
        let bypass_lan_ifaces = cfg.bypass_lan_ifaces.clone().unwrap_or_default();
        let local_direct = cfg.local_direct;
        let sniff = cfg.sniff.unwrap_or(true);

        Ok(Self {
            addr,
            mask_len,
            v6_addr,
            v6_prefix,
            mtu,
            name,
            auto_hijack,
            auto_route,
            monitor_wan_ifaces,
            bypass_lan_ifaces,
            local_direct,
            sniff,
            bypass_ips: Vec::new(),
            fakeip_enabled: false,
        })
    }
}

/// TUN inbound: captures all machine traffic via a virtual network interface.
pub struct TunInbound {
    conn_rx: mpsc::Receiver<InboundConn>,
}

/// RAII guard that deletes the TUN interface on drop.
///
/// Must be held on the caller's stack (not inside a spawned task) so Drop
/// is guaranteed to run when main() returns.
pub struct TunGuard {
    #[cfg(target_os = "linux")]
    _inner: Option<Arc<std::sync::Mutex<TunRouteManager>>>,
    #[cfg(target_os = "android")]
    _inner: Option<AndroidTunManager>,
    #[cfg(target_os = "macos")]
    _inner: Option<Arc<std::sync::Mutex<MacosTunManager>>>,
    #[cfg(target_os = "windows")]
    _inner: Option<Arc<std::sync::Mutex<WindowsTunManager>>>,
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    )))]
    _inner: (),
}

impl TunGuard {
    /// Return a clone of the inner TUN route manager, if available.
    #[cfg(target_os = "linux")]
    pub fn tun_mgr(&self) -> Option<Arc<std::sync::Mutex<TunRouteManager>>> {
        self._inner.clone()
    }
    #[cfg(target_os = "macos")]
    pub fn tun_mgr(&self) -> Option<Arc<std::sync::Mutex<MacosTunManager>>> {
        self._inner.clone()
    }
    #[cfg(target_os = "windows")]
    pub fn tun_mgr(&self) -> Option<Arc<std::sync::Mutex<WindowsTunManager>>> {
        self._inner.clone()
    }
}

impl Drop for TunGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if let Some(mgr) = self._inner.take() {
            if let Ok(mut mgr) = mgr.lock() {
                mgr.cleanup_routing();

                let status = std::process::Command::new("ip")
                    .args(["link", "delete", &mgr.iface_name])
                    .status();
                match status {
                    Ok(s) if s.success() => {
                        log::info!("TUN interface {} deleted", mgr.iface_name);
                    },
                    Ok(s) => {
                        log::warn!(
                            "Failed to delete TUN interface {} (exit {})",
                            mgr.iface_name,
                            s.code().unwrap_or(-1)
                        );
                    },
                    Err(e) => {
                        log::warn!("Failed to run ip link delete: {e}");
                    },
                }
            }
        }

        #[cfg(target_os = "android")]
        if let Some(_mgr) = self._inner.take() {
            // AndroidTunManager::drop handles logging.
            // VpnService is responsible for closing the TUN fd and
            // tearing down the interface.
        }

        #[cfg(target_os = "macos")]
        if let Some(mgr) = self._inner.take() {
            if let Ok(mut mgr) = mgr.lock() {
                mgr.cleanup_routing();
            }
            // utun interface is automatically destroyed when the fd is closed
            // (which happens when the Device is dropped). No explicit deletion
            // needed.
            log::info!("macOS TUN interface cleaned up");
        }

        #[cfg(target_os = "windows")]
        if let Some(mgr) = self._inner.take() {
            if let Ok(mut mgr) = mgr.lock() {
                mgr.cleanup_routing();
            }
            // Wintun adapter is destroyed when the session closes (Device drop).
            log::info!("Windows TUN interface cleaned up");
        }
    }
}

#[async_trait]
impl Inbound for TunInbound {
    async fn accept(&mut self) -> Option<InboundConn> {
        self.conn_rx.recv().await
    }
}

/// Owned handles to the background tasks spawned by `TunInbound::new`
/// (the TUN I/O reader, the NAT accept loop, the NAT cleanup loop, and the
/// DNS hijack listeners), plus the shared shutdown token.
///
/// `shutdown()` cancels the token and aborts+awaits every task so the
/// `Arc<AsyncDevice>` (and on Windows the Wintun session/adapter) is fully
/// released **before** the next `run()` iteration recreates the TUN device.
/// Without this, the orphaned tasks keep the old adapter open; the next
/// `tun::create` reopens it and starts a second session that never receives
/// traffic, leaving the UI with no connections after an in-process reload.
pub struct TunLifecycle {
    shutdown: CancellationToken,
    handles: Vec<JoinHandle<()>>,
    tcp_sessions: TcpCancelRegistry,
}

/// Cancel and forget every registered TCP relay session.
///
/// Relay tasks are owned by the runner, not by `handles`, so aborting the
/// TUN tasks alone would leave them relaying through the outbound after an
/// in-process reload. Their `TunTcpRelay` observes the cancelled token and
/// ends the copy loop, which drops the loopback socket and the outbound.
async fn cancel_all_tcp_sessions(registry: &TcpCancelRegistry) -> usize {
    let sessions: Vec<CancellationToken> =
        registry.lock().await.drain().map(|(_, t)| t).collect();
    let n = sessions.len();
    for token in sessions {
        token.cancel();
    }
    n
}

impl TunLifecycle {
    /// Cancel all TUN tasks, abort their join handles, and wait for them to
    /// finish (bounded) so the device handle is dropped before returning.
    pub async fn shutdown(mut self) {
        let n = self.handles.len();
        log::info!(
            "TUN lifecycle shutdown: cancelling token + aborting {n} task(s)"
        );
        self.shutdown.cancel();
        // Take the handles out so Drop (which runs on `self` at the end of
        // this method) sees an empty vec and the join_all can consume them.
        let handles = std::mem::take(&mut self.handles);
        for handle in &handles {
            handle.abort();
        }
        // Await so the task futures (and the `Arc<AsyncDevice>` they hold)
        // are actually dropped before the caller proceeds. Bounded so a
        // stuck task cannot hang shutdown.
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            futures_util::future::join_all(handles),
        )
        .await;
        // Last, because the relay tasks belong to the runner rather than
        // `handles`: cancelling their tokens after the accept loop is dead
        // also guarantees no session can be registered behind the drain.
        let sessions = cancel_all_tcp_sessions(&self.tcp_sessions).await;
        if sessions > 0 {
            log::info!(
                "TUN lifecycle shutdown: cancelled {sessions} TCP relay session(s)"
            );
        }
        log::info!(
            "TUN lifecycle shutdown: complete (device handle should be released)"
        );
    }
}

impl Drop for TunLifecycle {
    fn drop(&mut self) {
        // Best-effort cleanup if shutdown() wasn't awaited explicitly (e.g.
        // run() returns early on a config error after TUN setup). Cancels
        // the token so transient DNS tasks exit and aborts the long-running
        // tasks so they don't outlive the TUN device they reference.
        self.shutdown.cancel();
        for handle in &self.handles {
            handle.abort();
        }
        // `try_lock` because blocking a tokio mutex from Drop can panic when
        // Drop runs on an async thread; the awaited shutdown() path above is
        // the one that guarantees the drain.
        if let Ok(mut sessions) = self.tcp_sessions.try_lock() {
            for (_, token) in sessions.drain() {
                token.cancel();
            }
        }
    }
}

impl TunInbound {
    /// Create TUN device, set up routing, and return (inbound, guard,
    /// lifecycle).
    ///
    /// The caller MUST keep `guard` alive for the lifetime of the inbound.
    /// When `guard` is dropped, the TUN interface is deleted and routes
    /// are cleaned up. The caller MUST call `lifecycle.shutdown().await`
    /// before dropping the guard (and before recreating the TUN device) so
    /// the background I/O tasks release the device handle.
    ///
    /// The `dns_hijack_builder` receives a `TunWriter`, the TUN-owned
    /// `ReverseDnsCache`, and the shared shutdown `CancellationToken` (so
    /// in-flight DNS query tasks exit promptly on reload) so the DNS hijack
    /// can populate IP->domain mappings.
    ///
    /// On Android, `tun_fd` must be `Some(fd)` - the fd comes from
    /// VpnService.establish() via JNI. On Linux, `tun_fd` is ignored
    /// (the TUN device is created internally via rtnetlink).
    #[allow(unused_variables)]
    pub async fn new(
        config: &TunConfig,
        dns_hijack_builder: Option<DnsHijackBuilder>,
        #[cfg(target_os = "android")] tun_fd: Option<RawFd>,
    ) -> Result<(Self, TunGuard, TunLifecycle), Box<dyn std::error::Error>> {
        let addr = config.addr;
        let mask_len = config.mask_len;
        let mtu = config.mtu;
        let name = &config.name;

        // 1. Create TUN device. Stage markers bracket the wintun/driver
        // interaction so crash.log shows whether a startup crash happened
        // during device creation (the adapter open/create race window).
        crate::crash_report::set_stage("tun device create started");
        // Device creation via tun_rs. A v6-primary tunnel (tun.addr = a v6
        // CIDR) creates the device without a v4 address — tun_rs configures
        // IPv6 natively on every platform (macOS siocaifaddr_in6, Windows
        // CreateUnicastIpAddressEntry, Linux siocsifaddr_in6), so the
        // placeholder-address workaround the old `tun` crate forced on us
        // (its setters panic on IPv6) is retired.
        //
        // macOS platform parameters (via `.with`):
        //   - associate_route(false): we install and manage all routes
        //     ourselves (setup_routing); the default true would race with it.
        //   - packet_information(false): tun_rs strips the 4-byte AF header
        //     by default — the OPPOSITE polarity of the old crate's
        //     `packet_information(true)`. Explicit for defensive clarity:
        //     our packet.rs classifies raw IP packets.
        #[cfg(target_os = "linux")]
        let device = {
            let mut builder = tun_rs::DeviceBuilder::new()
                .mtu(mtu)
                .name(name.as_str())
                .enable(true);
            if addr.is_ipv4() {
                builder = builder.ipv4(addr, mask_len, None::<std::net::IpAddr>);
            }
            Arc::new(builder.build_async()?)
        };

        #[cfg(target_os = "android")]
        let device = {
            let fd = tun_fd.ok_or("tun_fd is required on Android")?;
            let device = platform::android::create_tun_from_fd(fd)?;
            Arc::new(device)
        };

        #[cfg(target_os = "macos")]
        let device = {
            let mut builder = tun_rs::DeviceBuilder::new().mtu(mtu).enable(true);
            if addr.is_ipv4() {
                builder = builder.ipv4(addr, mask_len, None::<std::net::IpAddr>);
            } else if config.auto_route {
                // v6-primary + v4 leak guard: the guard-only TEST-NET-1
                // address lets the 0.0.0.0/1 + 128.0.0.0/1 capture routes
                // install (macos.rs).
                builder = builder.ipv4(
                    crate::inbound::tun::V4_GUARD_TUN_ADDR,
                    32,
                    None::<std::net::Ipv4Addr>,
                );
            }
            // Do NOT set tun_name on macOS — the kernel assigns utunN
            // automatically; the real name is read from the device below.
            builder = builder.with(|b| {
                b.associate_route(false);
                b.packet_information(false);
            });
            Arc::new(builder.build_async()?)
        };

        #[cfg(target_os = "windows")]
        let device = {
            let mut builder = tun_rs::DeviceBuilder::new().mtu(mtu).enable(true);
            if addr.is_ipv4() {
                builder = builder.ipv4(addr, mask_len, None::<std::net::IpAddr>);
            } else if config.auto_route {
                // v6-primary + v4 leak guard: the guard-only TEST-NET-1
                // address lets the 0.0.0.0/1 + 128.0.0.0/1 capture routes
                // install (the Windows manager consumes it — macos.rs is the
                // reference implementation).
                builder = builder.ipv4(
                    crate::inbound::tun::V4_GUARD_TUN_ADDR,
                    32,
                    None::<std::net::Ipv4Addr>,
                );
            }
            // Wintun adapter: tun_rs loads wintun.dll from the working
            // directory (`.wintun_file()` overrides), matching the previous
            // deployment layout.
            Arc::new(builder.build_async()?)
        };

        crate::crash_report::set_stage("tun device created");

        // macOS: read the actual interface name assigned by the kernel.
        #[cfg(target_os = "macos")]
        let name = {
            // tun_rs exposes the kernel-assigned utunN directly — no
            // address-based reverse discovery needed.
            match device.name() {
                Ok(n) => {
                    log::info!("macOS TUN: kernel assigned interface {n}");
                    n
                },
                Err(e) => {
                    log::warn!(
                        "macOS TUN: device.name() failed: {e}, using configured '{name}'"
                    );
                    name.clone()
                },
            }
        };

        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "windows"
        )))]
        {
            return Err(
                "TUN is only supported on Linux, Android, macOS, and Windows"
                    .into(),
            );
        }

        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "windows"
        )))]
        let device: Arc<tun::AsyncDevice> = unreachable!();

        log::info!("TUN device {name} created at {addr}");

        // IPv6 data-plane address. All platforms share the same semantics:
        // `tun.addr6` set → dual-stack data plane; unset → v4-only with the
        // leak guard covering the physical v6 (windows.rs / linux.rs /
        // ProxyVpnService.kt).
        #[cfg(target_os = "windows")]
        let v6_addr: Option<Ipv6Addr> = config.v6_addr;
        #[cfg(not(target_os = "windows"))]
        let v6_addr = config.v6_addr;

        // Configure the v6 address (the `addr6` secondary, or the
        // v6-primary address itself) natively via tun_rs — macOS ioctl,
        // Windows iphlpapi — replacing the former ifconfig subprocess and
        // hand-written FFI. Warn-only: a failed add surfaces at the v6
        // listener bind, which has its own DAD-aware retry. Linux keeps its
        // rtnetlink path in setup_interface.
        //
        // macOS keeps the interface address at /128: with any wider subnet
        // the kernel generates an on-link connected route for it and treats
        // every in-subnet destination (fake-ip v6, the guard DNS address)
        // as a neighbour to be NDP-resolved — utun has no NDP, so those
        // packets die silently. With /128 the only connected route is the
        // interface's own address; everything else falls to the ::/1 +
        // 8000::/1 capture routes into the TUN. (Linux/Windows keep the
        // configured prefix: their tun devices deliver on-link packets
        // without neighbour resolution.)
        #[cfg(target_os = "macos")]
        {
            const MACOS_V6_PREFIX: u8 = 128;
            if let Some(v6) = v6_addr
                && let Err(e) = device.add_address_v6(v6, MACOS_V6_PREFIX)
            {
                log::warn!(
                    "TUN v6 address add {v6}/128 failed: {e} — the v6 listener \
                     bind will fail without it"
                );
            }
            // v4-only + leak guard: give the TUN a guard-only ULA address
            // (/128, outside the fake-ip pool). macOS cannot install the
            // ::/1 + 8000::/1 `-interface` capture routes on an interface
            // without a v6 address (ENETUNREACH — both the `-reject` and
            // gateway shapes fail as well), and the captured packets reach
            // the handler, which answers ICMPv6 no-route. Linux/Windows use
            // different guard mechanics (unreachable routes / VpnService).
            if v6_addr.is_none()
                && config.auto_route
                && let Err(e) = device.add_address_v6(V6_GUARD_TUN_ADDR, 128)
            {
                log::warn!(
                    "TUN guard v6 address add {V6_GUARD_TUN_ADDR}/128 failed: \
                     {e} — the v6 leak guard routes will not install"
                );
            }
        }
        #[cfg(target_os = "windows")]
        if let Some(v6) = v6_addr
            && let Err(e) = device.add_address_v6(v6, config.v6_prefix)
        {
            log::warn!(
                "TUN v6 address add {v6}/{} failed: {e} — the v6 listener \
                 bind will fail without it",
                config.v6_prefix
            );
        }

        // 2. Initialize NAT table.
        let nat = Arc::new(Mutex::new(TCPNat::new(TUN_TCP_NAT_TIMEOUT)));

        // Create the reverse DNS cache (TUN-owned lifecycle).
        let reverse_dns = Arc::new(ReverseDnsCache::new(
            std::num::NonZeroUsize::new(4096).unwrap(),
        ));

        // Create DNS hijack handle early — it's needed inside the guard block
        // for the loopback listener on routers.
        // Shared shutdown token for all TUN background tasks. Cancelling it
        // (via TunLifecycle::shutdown) makes the I/O reader, accept loop,
        // NAT cleanup, and DNS hijack listeners/tasks exit promptly so the
        // `Arc<AsyncDevice>` is released before the next run() iteration.
        let shutdown = CancellationToken::new();
        // Join handles for every task spawned below; owned by TunLifecycle.
        let mut tun_handles: Vec<JoinHandle<()>> = Vec::new();

        let dns_hijack = dns_hijack_builder.map(|b| {
            Arc::new(b(
                handler::TunWriter::new(device.clone()),
                reverse_dns.clone(),
                shutdown.clone(),
            ))
        });

        // Pass reverse_dns to the handler so it can look up IP→domain.
        let reverse_dns_for_handler = reverse_dns.clone();
        // 4. Set up routing via rtnetlink (Linux only).
        #[cfg(target_os = "linux")]
        let guard = {
            let (rt_conn, handle, _) = rtnetlink::new_connection()?;
            tokio::spawn(rt_conn);

            use futures_util::TryStreamExt;
            let mut links =
                handle.link().get().match_name(name.to_string()).execute();
            let link_index = if let Some(link) = links.try_next().await? {
                link.header.index
            } else {
                return Err(format!("TUN interface '{name}' not found").into());
            };

            let monitor_wan_ifaces = config.monitor_wan_ifaces.clone();
            let bypass_lan_ifaces = config.bypass_lan_ifaces.clone();

            let mut mgr = platform::linux::TunRouteManager::new(
                handle,
                link_index,
                addr,
                v6_addr,
                config.v6_prefix,
                name.clone(),
                config.auto_hijack,
                monitor_wan_ifaces,
                bypass_lan_ifaces,
            );

            if let Err(e) = mgr.setup_interface().await {
                log::warn!(
                    "Failed to setup TUN interface (may already be configured): {e}"
                );
            }

            if config.auto_route {
                if let Err(e) = mgr.setup_routing(config.auto_hijack) {
                    log::warn!("Failed to set up routing: {e}");
                }
            }

            // Start DNS loopback listener only when auto-hijack installs
            // iptables REDIRECT 53 → 1053. TUN-internal UDP/53 packets are
            // handled directly in run_tun_handler() and do not need this
            // listener.
            if config.auto_hijack {
                if let Some(ref hijack) = dns_hijack {
                    tun_handles.extend(hijack.start_hijack_listener());
                }
            }
            let mgr = Arc::new(std::sync::Mutex::new(mgr));
            if config.auto_route {
                // Leak-guard poll watcher (10 s, same as Windows):
                // re-evaluate both guards when the physical interfaces gain
                // or lose a global v6 address (v4-primary tunnels) or a
                // global v4 address (v6-primary tunnels) mid-session. Linux
                // has no route monitor equivalent wired up; the
                // `ip -o -6 addr` / `ip -o -4 addr` probes are cheap enough
                // for a poll.
                let watcher_mgr = mgr.clone();
                let watcher_shutdown = shutdown.clone();
                tun_handles.push(tokio::spawn(async move {
                    let mut tick =
                        tokio::time::interval(std::time::Duration::from_secs(10));
                    tick.set_missed_tick_behavior(
                        tokio::time::MissedTickBehavior::Delay,
                    );
                    loop {
                        tokio::select! {
                            _ = watcher_shutdown.cancelled() => break,
                            _ = tick.tick() => {
                                let mut m = watcher_mgr.lock().expect(
                                    "Linux TUN manager mutex poisoned",
                                );
                                m.reconcile_v6_guard();
                                m.reconcile_v4_guard();
                            },
                        }
                    }
                }));
            }
            TunGuard { _inner: Some(mgr) }
        };

        // Android: no routing setup needed (VpnService handles it).
        #[cfg(target_os = "android")]
        let guard = TunGuard {
            _inner: Some(AndroidTunManager::new()),
        };

        // macOS: manage routes + DNS hijack via shell commands.
        // (Interface addressing is fully handled by tun_rs at creation
        // time — v4 via the builder, v6 via add_address_v6 above — so
        // there is no setup_interface step left here.)
        #[cfg(target_os = "macos")]
        let guard = {
            let mut mgr =
                MacosTunManager::new(name.clone(), addr, config.auto_hijack);
            mgr.set_fakeip_enabled(config.fakeip_enabled);
            mgr.set_v6_addr(v6_addr, config.v6_prefix);

            if config.auto_route
                && let Err(e) =
                    mgr.setup_routing(config.auto_hijack, &config.bypass_ips)
                {
                    log::warn!("Failed to set up routing: {e}");
                }

            // Start DNS loopback listener when auto_hijack is enabled.
            if config.auto_hijack
                && let Some(ref hijack) = dns_hijack {
                    tun_handles.extend(hijack.start_hijack_listener());
                }

            let mgr = Arc::new(std::sync::Mutex::new(mgr));
            if config.auto_route {
                let watcher_mgr = mgr.clone();
                let watcher_shutdown = shutdown.clone();
                tun_handles.push(tokio::spawn(async move {
                    platform::macos::run_route_watcher(
                        watcher_mgr,
                        watcher_shutdown,
                    )
                    .await;
                }));
            }

            TunGuard { _inner: Some(mgr) }
        };

        // Windows: routes via iphlpapi; DNS relies on the TUN :53 port
        // interception, so the system resolver is never modified.
        // (Interface addressing is fully handled by tun_rs at creation
        // time — v4 via the builder, v6 via add_address_v6 above.)
        #[cfg(target_os = "windows")]
        let guard = {
            let mut mgr = WindowsTunManager::new(name.clone(), addr);
            mgr.set_v6_addr(v6_addr, config.v6_prefix);

            if config.auto_route {
                if let Err(e) = mgr.setup_routing(&config.bypass_ips) {
                    log::warn!("Failed to set up routing: {e}");
                }
            }

            if config.auto_hijack {
                if let Some(hijack) = &dns_hijack {
                    tun_handles.extend(hijack.start_hijack_listener());
                }
            }

            let mgr = Arc::new(std::sync::Mutex::new(mgr));
            if config.auto_route {
                // Leak-guard poll watcher: the physical interface can gain
                // or lose a global v6 or v4 address mid-session (router RA
                // after tunnel start, Wi-Fi roam). A 10 s poll re-evaluates
                // both guard state machines (each is internally a no-op
                // when not applicable); the iphlpapi calls are quick enough
                // that no event-driven FFI is needed (macOS uses a real
                // route monitor, `mod.rs` watcher above).
                let watcher_mgr = mgr.clone();
                let watcher_shutdown = shutdown.clone();
                tun_handles.push(tokio::spawn(async move {
                    let mut tick = tokio::time::interval(std::time::Duration::from_secs(10));
                    tick.set_missed_tick_behavior(
                        tokio::time::MissedTickBehavior::Delay,
                    );
                    loop {
                        tokio::select! {
                            _ = watcher_shutdown.cancelled() => break,
                            _ = tick.tick() => {
                                let mut m = watcher_mgr.lock().expect(
                                    "Windows TUN manager mutex poisoned",
                                );
                                m.reconcile_v6_guard();
                                m.reconcile_v4_guard();
                            },
                        }
                    }
                }));
            }

            TunGuard { _inner: Some(mgr) }
        };

        #[cfg(not(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            target_os = "windows"
        )))]
        let guard = TunGuard { _inner: () };

        // 5. Bind TCP listener(s) on the TUN address. Deliberately after the
        // platform setup above: on a dual-stack tunnel the v6 address is
        // only configured on the interface there (Linux rtnetlink / macOS
        // ifconfig alias), and binding to an unassigned address fails.
        //
        // Both families must share ONE port: the TCP NAT rewrites every
        // connection's destination port to `listener_port`, so the reverse
        // path (src_port == listener_port) works regardless of family.
        let listener = bind_with_dad_retry(SocketAddr::new(addr, 0)).await?;
        let listener_port = listener.local_addr()?.port();
        let listener_v6 = match (addr, v6_addr) {
            (IpAddr::V4(_), Some(v6)) => {
                let l = bind_with_dad_retry(SocketAddr::new(
                    IpAddr::V6(v6),
                    listener_port,
                ))
                .await?;
                log::info!(
                    "TUN TCP listener (v6) bound to [{v6}]:{listener_port}"
                );
                Some(l)
            },
            // The primary address is already the v6 interface address; no
            // second listener needed. A v4-only tunnel binds nothing extra.
            _ => None,
        };

        // 6. Create channels.
        let (conn_tx, conn_rx) = mpsc::channel::<InboundConn>(1024);

        // Shared TCP session registry: nat_port -> relay cancel token. The
        // accept loop fills it and clears entries when a relay finishes, and
        // TunLifecycle drains it on shutdown so relay tasks cannot outlive the
        // TUN device they are associated with.
        let cancel_registry: TcpCancelRegistry =
            Arc::new(Mutex::new(HashMap::new()));

        // 7. Spawn the TUN I/O handler.
        let tun_clone = device.clone();
        let nat_clone = nat.clone();
        let relay_ctx = handler::TunRelayCtx {
            conn_tx: conn_tx.clone(),
            reverse_dns: Some(reverse_dns_for_handler),
            dns_hijack: dns_hijack.clone(),
        };
        let relay_ctx_accept = relay_ctx.clone();
        let relay_ctx_accept6 = relay_ctx.clone();
        let shutdown_handler = shutdown.clone();
        let tun_addrs = handler::TunAddrs {
            v4: match addr {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            },
            v6: v6_addr,
        };
        tun_handles.push(tokio::spawn(async move {
            handler::run_tun_handler(
                tun_clone,
                tun_addrs,
                nat_clone,
                listener_port,
                relay_ctx,
                shutdown_handler,
            )
            .await;
        }));

        // 8. Spawn the accept loops — one per family listener. Both share
        // the NAT table and session registry; a v6 accept is indistinguishable
        // from a v4 one at this layer (the NAT entry carries SocketAddrs).
        let nat_accept = nat.clone();
        let cancel_accept = cancel_registry.clone();
        let sniff_enabled = config.sniff;
        let shutdown_accept = shutdown.clone();
        tun_handles.push(tokio::spawn(async move {
            accept_loop(
                listener,
                nat_accept,
                cancel_accept,
                relay_ctx_accept,
                sniff_enabled,
                shutdown_accept,
            )
            .await;
        }));

        if let Some(listener_v6) = listener_v6 {
            let nat_accept6 = nat.clone();
            let cancel_accept6 = cancel_registry.clone();
            let shutdown_accept6 = shutdown.clone();
            tun_handles.push(tokio::spawn(async move {
                accept_loop(
                    listener_v6,
                    nat_accept6,
                    cancel_accept6,
                    relay_ctx_accept6,
                    sniff_enabled,
                    shutdown_accept6,
                )
                .await;
            }));
        }

        let nat_cleanup = nat.clone();
        let cancel_cleanup = cancel_registry.clone();
        let shutdown_cleanup = shutdown.clone();
        tun_handles.push(tokio::spawn(async move {
            loop {
                tokio::time::sleep(TUN_TCP_NAT_CLEANUP_INTERVAL).await;
                if shutdown_cleanup.is_cancelled() {
                    return;
                }
                let expired = {
                    let mut guard = nat_cleanup.lock().await;
                    guard.cleanup_expired()
                };

                if expired.is_empty() {
                    continue;
                }

                let mut cancels = cancel_cleanup.lock().await;
                for port in expired {
                    if let Some(token) = cancels.remove(&port) {
                        token.cancel();
                    }
                }
            }
        }));

        Ok((
            Self { conn_rx },
            guard,
            TunLifecycle {
                shutdown,
                handles: tun_handles,
                tcp_sessions: cancel_registry,
            },
        ))
    }
}

/// Accept TCP connections from the NAT listener and forward them as
/// InboundConns.
async fn accept_loop(
    listener: tokio::net::TcpListener, nat: Arc<Mutex<TCPNat>>,
    cancel_registry: TcpCancelRegistry, ctx: handler::TunRelayCtx,
    sniff_enabled: bool, shutdown: CancellationToken,
) {
    let mut backoff = Duration::from_millis(100);
    loop {
        if shutdown.is_cancelled() {
            return;
        }
        let (stream, remote) = match listener.accept().await {
            Ok(accepted) => {
                backoff = Duration::from_millis(100);
                accepted
            },
            Err(e) => {
                let is_fd_exhausted = e.raw_os_error() == Some(24) /* EMFILE */
                    || e.raw_os_error() == Some(23) /* ENFILE */;
                if is_fd_exhausted {
                    log::error!(
                        "TUN listener accept error: too many open files ({e}), retrying in {backoff:?}..."
                    );
                } else {
                    log::error!(
                        "TUN listener accept error: {e}, retrying in {backoff:?}..."
                    );
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            },
        };

        let nat_port = remote.port();
        let session = {
            let guard = nat.lock().await;
            guard.lookup_back(nat_port).cloned()
        };

        match session {
            Some(session) => {
                // DNS-over-TCP hijack: Windows resolvers fall back to TCP/53
                // when a UDP answer is late or truncated (RFC 1035 §4.2.2);
                // without this the flow is dialed through an outbound
                // (direct → the ISP resolver, frequently unreachable) and
                // the domain simply dies — the failure class observed on
                // v6-primary tunnels as `Failed to dial [240e:…]:53 via
                // direct`. Same engine instance as the UDP hijack, so the
                // fake-ip table and rules stay consistent. Framed per RFC
                // 1035 (2-byte big-endian length prefix per message).
                if session.target_addr.port() == 53
                    && let Some(hijack) = ctx.dns_hijack.clone()
                {
                    let client_ip = session.client_addr.ip();
                    let nat_dns = nat.clone();
                    tokio::spawn(async move {
                        serve_dns_over_tcp(stream, hijack, client_ip).await;
                        // Reclaim the NAT entry the packet handler allocated
                        // for this flow (TunTcpRelay would normally do it).
                        nat_dns.lock().await.remove(nat_port);
                    });
                    continue;
                }
                let address = match (session.target_addr.ip(), &ctx.reverse_dns)
                {
                    (std::net::IpAddr::V4(v4), Some(rev)) => {
                        match rev.lookup_ipv4(v4).await {
                            Some(domain) => {
                                log::debug!(
                                    "TUN restore domain: {}:{} -> {}:{}",
                                    v4,
                                    session.target_addr.port(),
                                    domain,
                                    session.target_addr.port(),
                                );
                                Address::Domain(domain)
                            },
                            None => {
                                let is_fakeip = match &ctx.dns_hijack {
                                    Some(hj) => {
                                        hj.fakeip_contains(
                                            session.target_addr.ip(),
                                        )
                                    },
                                    None => false,
                                };
                                if is_fakeip {
                                    log::warn!(
                                        "TUN fake-ip missing reverse mapping: {}:{}",
                                        v4,
                                        session.target_addr.port(),
                                    );
                                }
                                ip_to_addr(session.target_addr.ip())
                            },
                        }
                    },
                    (std::net::IpAddr::V6(v6), Some(rev)) => {
                        match rev.lookup_ipv6(v6).await {
                            Some(domain) => {
                                log::debug!(
                                    "TUN restore domain: {}:{} -> {}:{}",
                                    v6,
                                    session.target_addr.port(),
                                    domain,
                                    session.target_addr.port(),
                                );
                                Address::Domain(domain)
                            },
                            None => {
                                let is_fakeip = match &ctx.dns_hijack {
                                    Some(hj) => {
                                        hj.fakeip_contains(
                                            session.target_addr.ip(),
                                        )
                                    },
                                    None => false,
                                };
                                if is_fakeip {
                                    log::warn!(
                                        "TUN fake-ip missing reverse mapping: {}:{}",
                                        v6,
                                        session.target_addr.port(),
                                    );
                                }
                                ip_to_addr(session.target_addr.ip())
                            },
                        }
                    },
                    _ => ip_to_addr(session.target_addr.ip()),
                };
                let cancel = CancellationToken::new();
                cancel_registry
                    .lock()
                    .await
                    .insert(nat_port, cancel.clone());

                let conn = InboundConn::Tcp {
                    destination: Destination::with_resolved(
                        address,
                        session.target_addr.port(),
                        session.target_addr.ip(),
                    ),
                    stream: Box::new(TunTcpRelay::new(
                        stream,
                        nat.clone(),
                        cancel_registry.clone(),
                        cancel,
                        nat_port,
                        TUN_TCP_IDLE_TIMEOUT,
                    )),
                    source: session.client_addr,
                    type_: "tun".into(),
                    sniff: sniff_enabled,
                };
                if ctx.conn_tx.try_send(conn).is_err() {
                    // No task owns this session: drop the registry token too,
                    // otherwise it outlives its NAT entry (the expiry loop
                    // only visits ports still mapped).
                    cancel_registry.lock().await.remove(&nat_port);
                    let mut guard = nat.lock().await;
                    guard.remove(nat_port);
                    continue;
                }
            },
            None => {
                drop(stream);
            },
        }
    }
}

struct TunTcpRelay {
    stream: TcpStream,
    nat: Arc<Mutex<TCPNat>>,
    cancel_registry: TcpCancelRegistry,
    cancel: CancellationToken,
    nat_port: u16,
    last_activity: std::sync::atomic::AtomicU64,
    last_nat_touch: std::sync::atomic::AtomicU64,
    idle_timeout_ms: u64,
}

/// Minimum interval between NAT touch operations (microseconds).
const NAT_TOUCH_INTERVAL_US: u64 = 5_000_000; // 5 seconds

impl TunTcpRelay {
    fn new(
        stream: TcpStream, nat: Arc<Mutex<TCPNat>>,
        cancel_registry: TcpCancelRegistry, cancel: CancellationToken,
        nat_port: u16, idle_timeout: Duration,
    ) -> Self {
        let now_us = now_micros();
        Self {
            stream,
            nat,
            cancel_registry,
            cancel,
            nat_port,
            last_activity: std::sync::atomic::AtomicU64::new(now_us),
            last_nat_touch: std::sync::atomic::AtomicU64::new(now_us),
            idle_timeout_ms: idle_timeout.as_millis() as u64,
        }
    }

    #[inline]
    fn expired(&self) -> bool {
        now_micros().saturating_sub(
            self.last_activity
                .load(std::sync::atomic::Ordering::Relaxed),
        ) >= self.idle_timeout_ms * 1000
    }

    /// Update local activity timestamp and, at most once every
    /// `NAT_TOUCH_INTERVAL_US`, also update the NAT table's timestamp.
    /// This avoids locking the shared NAT mutex on every I/O call.
    async fn touch(&self) -> bool {
        let now = now_micros();
        self.last_activity
            .store(now, std::sync::atomic::Ordering::Relaxed);
        let last = self
            .last_nat_touch
            .load(std::sync::atomic::Ordering::Relaxed);
        if now.saturating_sub(last) < NAT_TOUCH_INTERVAL_US {
            return true; // Skip NAT touch — too recent.
        }
        self.last_nat_touch
            .store(now, std::sync::atomic::Ordering::Relaxed);
        let mut guard = self.nat.lock().await;
        guard.touch_by_port(self.nat_port)
    }

    async fn close_nat(&self) {
        self.cancel.cancel();
        let mut guard = self.nat.lock().await;
        guard.remove(self.nat_port);
        drop(guard);
        self.cancel_registry.lock().await.remove(&self.nat_port);
    }
}

#[async_trait]
impl StreamRelay for TunTcpRelay {
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.is_cancelled() || self.expired() {
            return Ok(0);
        }

        let n = tokio::select! {
            _ = self.cancel.cancelled() => return Ok(0),
            result = self.stream.read(buf) => result?,
        };

        if n == 0 {
            return Ok(0);
        }

        // Update local activity (atomic, no lock). NAT touch is throttled.
        if !self.touch().await {
            return Ok(0); // NAT entry removed, close connection
        }
        Ok(n)
    }

    async fn write(&mut self, buf: &[u8]) -> std::io::Result<()> {
        if self.cancel.is_cancelled() || self.expired() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "stale TUN TCP NAT session",
            ));
        }

        tokio::select! {
            _ = self.cancel.cancelled() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionAborted,
                    "cancelled TUN TCP NAT session",
                ));
            },
            result = self.stream.write_all(buf) => result?,
        }

        // Update local activity (atomic, no lock). NAT touch is throttled.
        if !self.touch().await {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "NAT entry removed",
            ));
        }
        Ok(())
    }

    async fn shutdown(&mut self) -> std::io::Result<()> {
        // Only shut down the write side (send FIN). Do NOT close_nat() here —
        // the read side may still need to drain the server's response after
        // the client half-closes. NAT cleanup happens when read returns 0
        // or the idle timeout fires.
        self.stream.shutdown().await
    }

    async fn reset(&mut self) {
        // Full teardown: cancel the NAT session and remove the mapping.
        // This is called by the runner after bidirectional_relay completes
        // to ensure NAT ports are reclaimed immediately rather than waiting
        // for the 120s idle timeout.
        self.close_nat().await;
    }

    async fn finish(&mut self) {
        // Normal end-of-connection: reclaim the NAT port immediately. The
        // underlying socket is closed (FIN) when TunTcpRelay is dropped.
        self.close_nat().await;
    }
}

/// Read one RFC 1035 §4.2.2 TCP-DNS frame (2-byte big-endian length prefix
/// + payload).
///
/// Returns `Ok(None)` on clean EOF before any frame byte; `Err` on malformed
/// frames (zero / oversized length) or a stalled client.
async fn read_dns_tcp_frame(
    stream: &mut TcpStream, max_len: usize, idle: Duration,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 2];
    match tokio::time::timeout(idle, stream.read_exact(&mut len_buf)).await {
        // EOF before the first length byte = clean client close.
        Ok(Ok(0)) => return Ok(None),
        Ok(Ok(_)) => {},
        // EOF mid-frame or idle timeout — both end the flow.
        _ => return Ok(None),
    }
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("dns-tcp frame out of bounds ({len})"),
        ));
    }
    let mut query = vec![0u8; len];
    if tokio::time::timeout(idle, stream.read_exact(&mut query))
        .await
        .is_err()
    {
        return Ok(None);
    }
    Ok(Some(query))
}

/// Frame a DNS message for TCP transport (2-byte big-endian length prefix).
fn frame_dns_tcp_message(msg: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(2 + msg.len());
    frame.extend_from_slice(&(msg.len() as u16).to_be_bytes());
    frame.extend_from_slice(msg);
    frame
}

/// Serve DNS-over-TCP on a hijacked tun TCP/53 flow. Windows resolvers fall
/// back to TCP when a UDP answer is late or truncated; without this hijack
/// the flow is dialed through an outbound (direct → the ISP resolver,
/// frequently unreachable) and the domain simply dies. Each flow is one
/// spawned task; queries are answered by the same engine instance as the
/// UDP hijack (shared fake-ip table + rules). REFUSED when the engine has
/// no answer, so the client sees a real DNS response either way.
async fn serve_dns_over_tcp(
    mut stream: TcpStream, hijack: Arc<DnsHijack>, client_ip: IpAddr,
) {
    const IDLE: Duration = Duration::from_secs(30);
    // EDNS0 practical bound; a larger frame is malformed for our purposes.
    const MAX_QUERY: usize = 4096;

    loop {
        let Some(query) = (match read_dns_tcp_frame(&mut stream, MAX_QUERY, IDLE)
            .await
        {
            Ok(frame) => frame,
            Err(e) => {
                log::debug!("TUN dns-tcp: malformed frame: {e}");
                return;
            },
        }) else {
            return; // clean EOF
        };
        log::debug!(
            "TUN dns-tcp: {}-byte query from {client_ip}",
            query.len()
        );
        let response = match hijack.resolve_query(&query, client_ip).await {
            Some(r) if r.len() <= u16::MAX as usize => r,
            Some(r) => {
                log::warn!(
                    "TUN dns-tcp: response too large to frame ({})",
                    r.len()
                );
                return;
            },
            None => {
                match crate::dns::wire::build_refused_response(&query) {
                    Some(r) => r,
                    None => return,
                }
            },
        };
        if stream.write_all(&frame_dns_tcp_message(&response)).await.is_err()
        {
            return;
        }
    }
}

fn ip_to_addr(ip: std::net::IpAddr) -> Address {
    match ip {
        std::net::IpAddr::V4(v4) => Address::Ipv4(v4.octets()),
        std::net::IpAddr::V6(v6) => Address::Ipv6(v6.octets()),
    }
}

/// Convert a prefix length to an IPv4 netmask.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "windows"
))]
/// Bind a TCP listener, retrying briefly on `EADDRNOTAVAIL`. A freshly
/// configured IPv6 interface address may still be in DAD (tentative) state
/// — macOS reports that as "Can't assign requested address" for a second
/// or two after an address add.
async fn bind_with_dad_retry(
    sa: SocketAddr,
) -> std::io::Result<tokio::net::TcpListener> {
    for attempt in 0..6 {
        match tokio::net::TcpListener::bind(sa).await {
            Ok(l) => return Ok(l),
            Err(e) if attempt < 5 => {
                log::debug!(
                    "TUN listener bind {sa} attempt {} failed: {e} \
                     (DAD pending?) — retrying",
                    attempt + 1
                );
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            },
            Err(e) => return Err(e),
        }
    }
    unreachable!("retry loop always returns")
}

#[allow(dead_code)]
fn mask_to_ipv4_addr(len: u8) -> Ipv4Addr {
    let bits = if len >= 32 {
        !0u32
    } else {
        !0u32 << (32 - len)
    };
    Ipv4Addr::from(bits.to_be_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a TunConfig from a minimal TOML inbound stanza.
    fn tun_config_from(toml_text: &str) -> TunConfig {
        let cfg: crate::config::InboundConfig =
            toml::from_str(toml_text).unwrap();
        TunConfig::from_inbound_config(&cfg).unwrap()
    }

    // ---- DNS-over-TCP framing (serve_dns_over_tcp helpers) ----

    async fn loopback_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn dns_tcp_frame_roundtrip() {
        let (mut client, mut server) = loopback_pair().await;
        let msg = b"\x12\x34\x01\x00fake-query";
        client
            .write_all(&frame_dns_tcp_message(msg))
            .await
            .unwrap();
        let frame = read_dns_tcp_frame(
            &mut server,
            4096,
            Duration::from_secs(5),
        )
        .await
        .unwrap()
        .expect("frame expected");
        assert_eq!(frame, msg);
    }

    #[tokio::test]
    async fn dns_tcp_frame_eof_before_frame_is_clean_none() {
        let (client, mut server) = loopback_pair().await;
        drop(client);
        let frame = read_dns_tcp_frame(
            &mut server,
            4096,
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        assert!(frame.is_none(), "EOF must map to None, not an error");
    }

    #[tokio::test]
    async fn dns_tcp_frame_rejects_oversized_length() {
        let (mut client, mut server) = loopback_pair().await;
        client.write_all(&[0xFF, 0xFF]).await.unwrap();
        let err = read_dns_tcp_frame(
            &mut server,
            4096,
            Duration::from_secs(5),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("out of bounds"));
    }

    #[tokio::test]
    async fn dns_tcp_frame_rejects_zero_length() {
        let (mut client, mut server) = loopback_pair().await;
        client.write_all(&[0x00, 0x00]).await.unwrap();
        assert!(
            read_dns_tcp_frame(&mut server, 4096, Duration::from_secs(5))
                .await
                .is_err()
        );
    }

    fn gate_inbound(toml_text: &str) -> crate::config::InboundConfig {
        toml::from_str(toml_text).unwrap()
    }

    #[tokio::test]
    async fn uplink_gate_refuses_when_required_family_unroutable() {
        // v6-primary on a v4...er, v6-less link: exactly the 2026-11-17
        // field failure, replayed with a mock probe — the gate must refuse
        // instead of coming up "Ready" and REFUSING every direct query.
        let cfg =
            gate_inbound("type = \"tun\"\naddr = \"fdfe:dcba:9876::1/64\"");
        let no_route = |_target: String| {
            Box::pin(async {
                Err("connect: No route to host (os error 65)".to_string())
                    as Result<(), String>
            }) as ProbeFuture
        };
        let err = verify_uplink_families_in(&cfg, no_route)
            .await
            .unwrap_err();
        assert!(err.contains("v6-primary"), "{err}");
        assert!(err.contains("IPv6"), "{err}");
        assert!(err.contains("[2400:3200::1]:53"), "{err}");

        // Healthy v6 link: the gate passes.
        let routable = |_target: String| {
            Box::pin(async { Ok(()) }) as ProbeFuture
        };
        verify_uplink_families_in(&cfg, routable)
            .await
            .expect("v6-primary on a routable v6 uplink must start");

        // Dual-stack on a v6-less link: v4 probes fine, v6 refusal says so.
        let cfg = gate_inbound(
            "type = \"tun\"\naddr = \"10.0.0.1/24\"\naddr6 = \"fdfe:dcba:9876::1/64\"",
        );
        let v4_ok_v6_dead = |target: String| {
            Box::pin(async move {
                // v6 probe targets are bracketed literals ("[2400:...]:53");
                // the v4 one is "223.5.5.5:53" — which also contains a ':'
                // for the port, so the bracket is the family discriminator.
                if target.starts_with('[') {
                    Err("connect: No route to host".to_string())
                } else {
                    Ok(())
                }
            }) as ProbeFuture
        };
        let err = verify_uplink_families_in(&cfg, v4_ok_v6_dead)
            .await
            .unwrap_err();
        assert!(err.contains("dual-stack"), "{err}");
        assert!(err.contains("IPv6"), "{err}");

        // v4-primary on a v4-less (pure v6) link: refused, family named.
        let cfg = gate_inbound("type = \"tun\"");
        let v4_dead = |target: String| {
            Box::pin(async move {
                if target.starts_with('[') {
                    Ok(())
                } else {
                    Err("connect: No route to host".to_string())
                }
            }) as ProbeFuture
        };
        let err =
            verify_uplink_families_in(&cfg, v4_dead).await.unwrap_err();
        assert!(err.contains("v4-primary"), "{err}");
        assert!(err.contains("IPv4"), "{err}");
    }

    #[test]
    fn uplink_probe_requirements_match_tunnel_planes() {
        // The uplink family gate must require exactly the planes the TUN
        // will bring up — derived from the same from_inbound_config the
        // runtime uses, so the config shape and the check cannot drift.
        let v4_only = tun_config_from("type = \"tun\"");
        assert_eq!(
            tunnel_plane_requirements(&v4_only.addr, &v4_only.v6_addr),
            (true, false)
        );

        let dual = tun_config_from(
            "type = \"tun\"\naddr = \"10.0.0.1/24\"\naddr6 = \"fdfe:dcba:9876::1/64\"",
        );
        assert_eq!(
            tunnel_plane_requirements(&dual.addr, &dual.v6_addr),
            (true, true)
        );

        let v6_primary =
            tun_config_from("type = \"tun\"\naddr = \"fdfe:dcba:9876::1/64\"");
        assert_eq!(
            tunnel_plane_requirements(&v6_primary.addr, &v6_primary.v6_addr),
            (false, true)
        );

        assert_eq!(tunnel_mode_name(true, true), "dual-stack");
        assert_eq!(tunnel_mode_name(true, false), "v4-primary");
        assert_eq!(tunnel_mode_name(false, true), "v6-primary");
    }

    #[test]
    fn tun_addr_defaults_to_v4_cidr_without_v6() {
        let cfg = tun_config_from("type = \"tun\"");
        assert_eq!(cfg.addr, IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(cfg.mask_len, 24);
        // v4-only tunnel: the v6 data plane stays off (default principle).
        assert_eq!(cfg.v6_addr, None);
        assert_eq!(cfg.v6_prefix, 64);
    }

    #[test]
    fn tun_addr6_adds_dual_stack_address() {
        let cfg = tun_config_from(
            "type = \"tun\"\naddr = \"10.0.0.1/24\"\naddr6 = \"fdfe:dcba:9876::1/64\"",
        );
        assert_eq!(cfg.addr, IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(
            cfg.v6_addr,
            Some("fdfe:dcba:9876::1".parse::<Ipv6Addr>().unwrap())
        );
        assert_eq!(cfg.v6_prefix, 64);
    }

    #[test]
    fn tun_addr6_caps_prefix_at_128() {
        let cfg = tun_config_from("type = \"tun\"\naddr6 = \"fdfe:dcba:9876::1/128\"");
        assert_eq!(cfg.v6_prefix, 128);

        let err = TunConfig::from_inbound_config(
            &toml::from_str::<crate::config::InboundConfig>(
                "type = \"tun\"\naddr6 = \"fdfe:dcba:9876::1/129\"",
            )
            .unwrap(),
        )
        .unwrap_err();
        assert!(err.contains("invalid addr6 prefix"), "{err}");
    }

    #[test]
    fn tun_addr6_empty_string_disables_the_v6_plane() {
        let cfg = tun_config_from("type = \"tun\"\naddr6 = \"\"");
        assert_eq!(cfg.v6_addr, None);
    }

    #[test]
    fn tun_addr_v6_cidr_becomes_the_primary_address() {
        // `addr` itself being an IPv6 CIDR makes it the interface's v6
        // address; /128 is the cap, like addr6.
        let cfg = tun_config_from("type = \"tun\"\naddr = \"fd00::1/128\"");
        assert_eq!(cfg.addr, IpAddr::V6("fd00::1".parse().unwrap()));
        assert_eq!(cfg.v6_addr, Some("fd00::1".parse::<Ipv6Addr>().unwrap()));
        assert_eq!(cfg.v6_prefix, 128);

        let err = TunConfig::from_inbound_config(
            &toml::from_str::<crate::config::InboundConfig>(
                "type = \"tun\"\naddr = \"fd00::1/129\"",
            )
            .unwrap(),
        )
        .unwrap_err();
        assert!(err.contains("invalid addr prefix"), "{err}");
    }

    #[test]
    fn tun_addr_rejects_v4_prefix_above_32_and_missing_cidr() {
        for bad in ["type = \"tun\"\naddr = \"10.0.0.1/33\"", "type = \"tun\"\naddr = \"10.0.0.1\""] {
            assert!(
                TunConfig::from_inbound_config(
                    &toml::from_str::<crate::config::InboundConfig>(bad).unwrap()
                )
                .is_err(),
                "{bad} must be rejected"
            );
        }
    }

    #[test]
    fn tun_addr6_rejects_v4_literal_with_family_specific_error() {
        // The classic mix-up — addr6 fed a v4 CIDR — must say which family
        // was wrong, not std's generic "invalid IP address syntax".
        let err = TunConfig::from_inbound_config(
            &toml::from_str::<crate::config::InboundConfig>(
                "type = \"tun\"\naddr6 = \"10.0.0.1/24\"",
            )
            .unwrap(),
        )
        .unwrap_err();
        assert!(err.contains("IPv4 address"), "{err}");
    }

    #[test]
    fn tun_addr6_on_v6_primary_tunnel_is_ignored_not_fatal() {
        // addr already IPv6 → v6-primary; addr6 is dead config there (a
        // startup warn fires, parsing stays green with addr's own values).
        let cfg = tun_config_from(
            "type = \"tun\"\naddr = \"fd00::1/64\"\naddr6 = \
             \"fdfe:dcba:9876::1/64\"",
        );
        assert_eq!(cfg.addr, IpAddr::V6("fd00::1".parse().unwrap()));
        assert_eq!(cfg.v6_addr, Some("fd00::1".parse::<Ipv6Addr>().unwrap()));
        assert_eq!(cfg.v6_prefix, 64);
    }

    #[tokio::test]
    async fn shutdown_drains_the_tcp_session_registry() {
        let registry: TcpCancelRegistry = Arc::new(Mutex::new(HashMap::new()));
        let first = CancellationToken::new();
        let second = CancellationToken::new();
        registry.lock().await.insert(10001, first.clone());
        registry.lock().await.insert(10002, second.clone());

        assert_eq!(cancel_all_tcp_sessions(&registry).await, 2);
        assert!(first.is_cancelled());
        assert!(second.is_cancelled());
        assert!(registry.lock().await.is_empty());

        // Draining an empty registry stays quiet (idempotent shutdown).
        assert_eq!(cancel_all_tcp_sessions(&registry).await, 0);
    }
}
