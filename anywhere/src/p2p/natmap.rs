// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! Automatic gateway port mapping (NAT-PMP / PCP / UPnP IGD) — the hub-side
//! automation of the manual DNAT that `CandidateKind::V4External` already
//! publishes (H1). The hub asks its default router for a UDP mapping of the
//! punch socket's port; the assigned external address becomes an
//! address-independent candidate that punches through even an
//! endpoint-dependent hub NAT. Opt-in (`P2pHubConfig::upnp`), hub side only,
//! pure-incremental: every failure path logs and returns, leaving the punch
//! engine exactly where it was without the feature.
//!
//! ## Why every socket here is a bypass socket
//!
//! Mapping traffic goes to the LAN gateway. A naive bind follows the system
//! routing table into our own TUN (the 2026-11-16 self-DDoS shape), so the
//! UDP exchanges use [`crate::outbound::common::bind_udp_bypass`] and the
//! IGD HTTP hop uses [`crate::outbound::common::connect_tcp_bypass`] — the
//! same machinery the punch socket itself relies on. Loopback gateways
//! (tests) take the plain-bind early return instead: forcing loopback
//! traffic out the physical interface blackholes it (same rationale as
//! `connect_tcp_bypass`'s loopback branch).
//!
//! ## Protocol try-order and budgets
//!
//! `request_mapping` tries, in order: NAT-PMP (RFC 6886, 2 s) → PCP MAP
//! (RFC 6887, 2 s) → UPnP IGD via SSDP + SOAP (UDA 1.x, 8 s). Each UDP
//! exchange retransmits on a compressed 250/500/1000 ms schedule (3
//! attempts, ~1.75 s) — the same interactive-client compression the STUN
//! client uses; RFC 6886 §3.1's and RFC 6887 §8.1.1's longer schedules do
//! not fit a startup that must never serialize behind a slow router.
//!
//! PCP is implemented per RFC 6887 (MAP opcode **1** per §19.2 — note the
//! PEER opcode is 2; the 24-octet common header of §7.1/§7.2 carries the
//! result code in the response's byte 3, and the 36-octet MAP payload of
//! §11.1 carries the 96-bit mapping nonce that renewals and deletes must
//! echo).
//!
//! ## Security posture (enforced here, not just documented)
//!
//! - **Random external port.** NAT-PMP/PCP request external port 0 (the
//!   gateway picks — RFC 6886's own security default); IGD picks a random
//!   port in 40000–60000 so fixed-port port-scan signatures do not match.
//! - **UDP only.** Every request maps protocol UDP; no TCP wildcard DNAT.
//! - **No wildcard DNAT.** The IGD `NewInternalClient` / PCP client-IP
//!   field carry the hub's actual LAN address, never 0.0.0.0.
//! - **Short lease.** Requested lifetime is clamped to [30 s, 86400 s];
//!   the granted lifetime (which may be smaller) drives renewal at
//!   lease/2 and the mapping is deleted best-effort on shutdown.
//!
//! ## Why the HTTP/1.1 client is hand-rolled
//!
//! The repo carries no HTTP client dependency, and `crate::http_client`'s
//! helpers pull in the bypass-TLS stack for what is plain HTTP on the LAN.
//! The subset needed here (GET device description, POST SOAP, parse a
//! Content-Length / chunked response) is ~150 lines and keeps the module
//! self-contained, mirroring the hand-rolled HTTP in `p2p/signal.rs`'s
//! test mocks. HTTPS control URLs are rejected explicitly: UDA 1.x IGD has
//! no TLS profile in residential deployments.

use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::time::Duration;
use std::time::Instant;

use tokio::io::AsyncReadExt;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::net::UdpSocket;

use crate::outbound::common::bind_udp_bypass;
use crate::outbound::common::connect_tcp_bypass;
use crate::outbound::common::wildcard_bind_addr_for;

/// Configured-lease default (`P2pHubConfig::upnp_lease_secs`), also the
/// `EngineConfig::upnp_lease_secs` seed.
pub const DEFAULT_UPNP_LEASE_SECS: u64 = 300;

/// Lease ceiling: a mapping that outlives a day is a forgotten DNAT. The
/// request and any longer gateway grant are both clamped to this.
const LEASE_MAX_SECS: u32 = 86400;

/// Lease floor: below this the lease/2 renewal cadence would thrash the
/// gateway (and, on PCP, RFC 6887 §15 recommends a ≥120 s minimum anyway).
const LEASE_MIN_SECS: u32 = 30;

/// NAT-PMP and PCP share UDP 5351 (RFC 6887 §19.1 reassigned NAT-PMP's
/// ports to PCP; both servers answer there).
const NATPMP_PCP_PORT: u16 = 5351;

/// Per-protocol stage budget for `request_mapping` (see the module docs for
/// the try-order rationale).
const NATPMP_STAGE_BUDGET: Duration = Duration::from_secs(2);
const PCP_STAGE_BUDGET: Duration = Duration::from_secs(2);
const IGD_STAGE_BUDGET: Duration = Duration::from_secs(8);

/// SSDP M-SEARCH collection window (UPnP UDA: MX-bounded response phase).
const SSDP_BUDGET: Duration = Duration::from_secs(3);

/// Per-HTTP-hop budget for the IGD description fetch and SOAP actions.
const IGD_HTTP_BUDGET: Duration = Duration::from_secs(3);

/// Compressed retransmit schedule for one UDP request/response exchange
/// (3 attempts, ~1.75 s) — mirrors `p2p::stun::RECV_WINDOWS` and its
/// interactive-client rationale.
const EXCHANGE_WINDOWS: [Duration; 3] = [
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_millis(1000),
];

/// Hard budget for one whole `delete` (the engine wraps shutdown with 3 s;
/// keep the protocol attempts inside it).
const DELETE_BUDGET: Duration = Duration::from_secs(2);

/// Maximum UDP datagram parsed. NAT-PMP responses are ≤16 B, PCP ≤1100 B
/// (RFC 6887 §7), SSDP responses < 1 KB.
const MAX_DATAGRAM: usize = 2048;

/// Response head + body cap for the hand-rolled HTTP client (device
/// descriptions are a few KB; 256 KiB is generous).
const MAX_HTTP_BYTES: usize = 256 * 1024;

/// IGD external-port randomization window (see the module docs: a random
/// port avoids the fixed-port signature of "always forward 4433").
const IGD_PORT_MIN: u16 = 40000;
const IGD_PORT_MAX: u16 = 60000;

/// SSDP multicast endpoint for M-SEARCH (UPnP UDA §1.3.2).
const SSDP_MULTICAST_ADDR: &str = "239.255.255.250:1900";

/// Search targets in priority order: WANIPConnection v2 first (lease
/// support is guaranteed in IGDv2), then v1, then the PPP variant used by
/// PPPoE-fronted routers.
const IGD_SEARCH_TARGETS: [&str; 3] = [
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
];

/// User-agent for the IGD HTTP hops.
const NATMAP_USER_AGENT: &str = "anywhere-p2p-natmap/1";

// ---------------------------------------------------------------------------
// Public model
// ---------------------------------------------------------------------------

/// Which protocol granted a mapping (for logs and `renew`/`delete` dispatch).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingVia {
    /// NAT-PMP (RFC 6886) — the simplest, binary protocol.
    NatPmp,
    /// PCP MAP (RFC 6887).
    Pcp,
    /// UPnP IGD (SSDP + SOAP).
    Igd,
}

impl std::fmt::Display for MappingVia {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NatPmp => f.write_str("NAT-PMP"),
            Self::Pcp => f.write_str("PCP"),
            Self::Igd => f.write_str("UPnP IGD"),
        }
    }
}

/// Opaque per-protocol state a mapping needs to carry so `renew`/`delete`
/// are self-contained: the PCP mapping nonce (RFC 6887 §11.2 — renewals and
/// deletes MUST echo it) or the IGD control endpoint. Zeros/None for
/// NAT-PMP. Callers pass the Mapping around opaquely.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MappingState {
    /// No extra state (NAT-PMP).
    None,
    /// PCP: the 96-bit mapping nonce.
    Nonce([u8; 12]),
    /// IGD: where to re-POST, and whether the router only grants permanent
    /// leases (725 — renewals must then keep requesting lease 0).
    Igd {
        control_url: String,
        service_type: String,
        permanent: bool,
    },
}

/// A granted gateway port mapping. `external` is the address the hub
/// publishes as `CandidateKind::V4External` (gateway WAN ip : assigned
/// external port); `renew_at` is the lease/2 point when the monitor must
/// renew (RFC 6887 §11.2.1 recommends renewing well before expiry).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    /// Gateway WAN ip : assigned external port (UDP).
    pub external: SocketAddr,
    /// The hub-internal port the mapping forwards to (the punch socket's).
    pub internal_port: u16,
    /// GRANTED lifetime (the gateway may grant less than requested — the
    /// clamp to what was granted is what the RFCs mandate honoring).
    pub lease: Duration,
    /// Protocol that granted it.
    pub via: MappingVia,
    /// When the monitor must renew (lease/2 policy, from grant time).
    pub renew_at: Instant,
    /// Per-protocol renewal state — see [`MappingState`].
    #[doc(hidden)]
    pub state: MappingState,
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Try the protocols in order (NAT-PMP 2 s → PCP 2 s → UPnP IGD 8 s) and
/// return the first granted mapping. `gateway` is the default gateway's v4
/// address ([`default_gateway`]); `internal_port` is the port to forward to
/// (the punch socket's local port); `local_ip` is the hub's actual LAN
/// address (IGD `NewInternalClient` / PCP client-IP — never a wildcard).
pub async fn request_mapping(
    gateway: IpAddr, internal_port: u16, lease: Duration, local_ip: IpAddr,
) -> Result<Mapping, String> {
    request_mapping_inner(
        SocketAddr::new(gateway, NATPMP_PCP_PORT),
        internal_port,
        lease,
        local_ip,
    )
    .await
}

/// [`request_mapping`] with the UDP server address injected — the engine's
/// test seam (loopback fake responders on ephemeral ports).
pub(crate) async fn request_mapping_inner(
    server: SocketAddr, internal_port: u16, lease: Duration, local_ip: IpAddr,
) -> Result<Mapping, String> {
    let lease = clamp_lease(lease);

    // --- NAT-PMP (RFC 6886): public-address query, then the UDP map
    // request with external port 0 (gateway chooses — its own random-port
    // security default). One stage budget covers both round trips.
    let natpmp = async {
        let socket = bind_mapping_socket(server.ip()).await?;
        let wan = natpmp_public_ip(&socket, server).await?;
        if wan.is_unspecified() {
            return Err("natpmp: gateway reports no WAN address".to_string());
        }
        if wan.is_private() {
            log::warn!(
                "p2p: natpmp WAN address {wan} is private (double NAT?) — \
                 the published candidate may be unreachable from outside"
            );
        }
        let granted = natpmp_map(&socket, server, internal_port, 0, lease).await?;
        Ok((wan, granted))
    };
    match tokio::time::timeout(NATPMP_STAGE_BUDGET, natpmp).await {
        Ok(Ok((wan, granted))) => {
            match natpmp_mapping(wan, internal_port, granted) {
                Some(mapping) => return Ok(mapping),
                None => {
                    return Err(
                        "natpmp: gateway granted a zero lifetime".to_string()
                    );
                },
            }
        },
        Ok(Err(e)) => log::debug!("p2p: natpmp attempt failed: {e}"),
        Err(_) => log::debug!("p2p: natpmp attempt exceeded the 2s budget"),
    }

    // --- PCP MAP (RFC 6887): one request carries everything (the response
    // brings back the assigned external address too).
    let pcp = async {
        let socket = bind_mapping_socket(server.ip()).await?;
        let nonce = random_nonce();
        pcp_map(
            &socket,
            server,
            local_ip,
            &nonce,
            internal_port,
            None,
            None,
            lease,
        )
        .await
        .map(|granted| (nonce, granted))
    };
    match tokio::time::timeout(PCP_STAGE_BUDGET, pcp).await {
        Ok(Ok((nonce, granted))) => {
            if granted.external_ip.is_unspecified() {
                return Err("pcp: gateway assigned no external address".into());
            }
            let external = SocketAddr::new(
                IpAddr::V4(granted.external_ip),
                granted.external_port,
            );
            let granted_lease = clamp_granted_lease(granted.lifetime_secs);
            if granted_lease.is_zero() {
                return Err("pcp: gateway granted a zero lifetime".into());
            }
            return Ok(Mapping {
                external,
                internal_port,
                lease: granted_lease,
                via: MappingVia::Pcp,
                renew_at: renew_at(granted_lease),
                state: MappingState::Nonce(nonce),
            });
        },
        Ok(Err(e)) => log::debug!("p2p: pcp attempt failed: {e}"),
        Err(_) => log::debug!("p2p: pcp attempt exceeded the 2s budget"),
    }

    // --- UPnP IGD (UDA 1.x): SSDP discovery → device description → SOAP.
    let igd = igd_map(server.ip(), internal_port, lease, local_ip);
    match tokio::time::timeout(IGD_STAGE_BUDGET, igd).await {
        Ok(Ok(mapping)) => Ok(mapping),
        Ok(Err(e)) => Err(format!("NAT-PMP and PCP unavailable: {e}")),
        Err(_) => Err(format!(
            "UPnP IGD exceeded the {IGD_STAGE_BUDGET:?} stage budget"
        )),
    }
}

/// Renew an existing mapping (same internal/external ports, same
/// per-protocol state). Returns the refreshed Mapping — the gateway may
/// grant a different (shorter/longer) lifetime and, if it lost state, even
/// a different external port; the caller republishes when that happens.
pub async fn renew(
    m: &Mapping, gateway: IpAddr, local_ip: IpAddr,
) -> Result<Mapping, String> {
    renew_inner(SocketAddr::new(gateway, NATPMP_PCP_PORT), m, local_ip).await
}

/// [`renew`] with the UDP server address injected (test seam).
pub(crate) async fn renew_inner(
    server: SocketAddr, m: &Mapping, local_ip: IpAddr,
) -> Result<Mapping, String> {
    let lease = clamp_lease(m.lease);
    match m.via {
        MappingVia::NatPmp => {
            let socket = bind_mapping_socket(server.ip()).await?;
            // Fresh WAN address (a DHCP renewal may have moved it); keep the
            // previously published one if the query fails.
            let wan = natpmp_public_ip(&socket, server)
                .await
                .unwrap_or_else(|_| wan_of(m.external));
            // Renewal = the same map request with the ASSIGNED external port
            // (RFC 6886 §3.2: the port must be re-requested to survive).
            let granted = natpmp_map(
                &socket,
                server,
                m.internal_port,
                m.external.port(),
                lease,
            )
            .await?;
            natpmp_mapping(wan, m.internal_port, granted).ok_or_else(
                || "natpmp: renewal granted a zero lifetime".to_string(),
            )
        },
        MappingVia::Pcp => {
            let MappingState::Nonce(nonce) = &m.state else {
                return Err("pcp: mapping carries no nonce".to_string());
            };
            let socket = bind_mapping_socket(server.ip()).await?;
            // RFC 6887 §11.2.1: renewals SHOULD suggest the currently
            // assigned external address+port so a stateless-reboot gateway
            // recreates the same mapping.
            let granted = pcp_map(
                &socket,
                server,
                local_ip,
                nonce,
                m.internal_port,
                Some(m.external.port()),
                Some(wan_of(m.external)),
                lease,
            )
            .await?;
            if granted.external_ip.is_unspecified() {
                return Err("pcp: renewal assigned no external address".into());
            }
            let granted_lease = clamp_granted_lease(granted.lifetime_secs);
            if granted_lease.is_zero() {
                return Err("pcp: renewal granted a zero lifetime".into());
            }
            Ok(Mapping {
                external: SocketAddr::new(
                    IpAddr::V4(granted.external_ip),
                    granted.external_port,
                ),
                internal_port: m.internal_port,
                lease: granted_lease,
                via: MappingVia::Pcp,
                renew_at: renew_at(granted_lease),
                state: MappingState::Nonce(*nonce),
            })
        },
        MappingVia::Igd => {
            let MappingState::Igd {
                control_url,
                service_type,
                permanent,
            } = &m.state
            else {
                return Err("igd: mapping carries no control URL".to_string());
            };
            let url = parse_http_url(control_url)?;
            // Re-POST AddPortMapping with the SAME (not random) port; the
            // router refreshes the lease. A permanent-lease router (725 on
            // the original add) must keep being asked for lease 0.
            let lease_secs = if *permanent { 0 } else { lease.as_secs() as u32 };
            igd_add(
                &url,
                service_type,
                m.external.port(),
                m.internal_port,
                local_ip,
                lease_secs,
            )
            .await
            .map_err(|e| format!("igd: renewal AddPortMapping: {e}"))?;
            let wan = igd_get_external_ip(&url, service_type)
                .await
                .unwrap_or_else(|_| {
                    log::debug!(
                        "p2p: igd renewal external-ip query failed — keeping \
                         the previously published WAN address"
                    );
                    wan_of(m.external)
                });
            if wan.is_unspecified() {
                return Err("igd: renewal external ip is unspecified".into());
            }
            Ok(Mapping {
                external: SocketAddr::new(IpAddr::V4(wan), m.external.port()),
                internal_port: m.internal_port,
                lease,
                via: MappingVia::Igd,
                renew_at: renew_at(lease),
                state: m.state.clone(),
            })
        },
    }
}

/// Best-effort delete (NAT-PMP lifetime-0 map request / PCP MAP lifetime 0
/// / IGD DeletePortMapping). Never errors out to the caller — failures are
/// logged and the lease simply expires on the router.
pub async fn delete(m: &Mapping, gateway: IpAddr) {
    let server = SocketAddr::new(gateway, NATPMP_PCP_PORT);
    match tokio::time::timeout(DELETE_BUDGET, delete_inner(server, m)).await {
        Ok(()) => {},
        // delete_inner logs its own outcome; only the budget is ours.
        Err(_) => log::warn!(
            "p2p: upnp mapping delete exceeded {DELETE_BUDGET:?} — the \
             lease will expire on the router on its own"
        ),
    }
}

/// [`delete`] with the UDP server address injected (test seam).
pub(crate) async fn delete_inner(server: SocketAddr, m: &Mapping) {
    let result: Result<(), String> = async {
        match m.via {
            MappingVia::NatPmp => {
                let socket = bind_mapping_socket(server.ip()).await?;
                // RFC 6886 §3.2: a map request with requested lifetime 0
                // deletes the mapping. Keep the assigned external port so
                // the delete names the exact mapping we created.
                let _ = natpmp_map(
                    &socket,
                    server,
                    m.internal_port,
                    m.external.port(),
                    Duration::ZERO,
                )
                .await?;
                Ok(())
            },
            MappingVia::Pcp => {
                let MappingState::Nonce(nonce) = &m.state else {
                    return Err("pcp: mapping carries no nonce".to_string());
                };
                let socket = bind_mapping_socket(server.ip()).await?;
                // Best-effort client IP: the concrete socket address when
                // the bind provides one, else the first gathered LAN v4
                // (a strict server answers ADDRESS_MISMATCH to a wildcard
                // field and the lease simply expires — the backstop).
                let client_ip = concrete_socket_ip(&socket);
                // RFC 6887 §15.1: lifetime 0 deletes; the Suggested External
                // fields MUST be zero on transmission for such requests.
                let _ = pcp_map(
                    &socket,
                    server,
                    client_ip,
                    nonce,
                    m.internal_port,
                    None,
                    None,
                    Duration::ZERO,
                )
                .await?;
                Ok(())
            },
            MappingVia::Igd => {
                let MappingState::Igd {
                    control_url,
                    service_type,
                    ..
                } = &m.state
                else {
                    return Err(
                        "igd: mapping carries no control URL".to_string()
                    );
                };
                let url = parse_http_url(control_url)?;
                igd_delete_port_mapping(
                    &url,
                    service_type,
                    m.external.port(),
                )
                .await
            },
        }
    }
    .await;
    match result {
        Ok(()) => log::info!(
            "p2p: upnp mapping delete sent (via {}, external {})",
            m.via,
            m.external
        ),
        Err(e) => log::warn!(
            "p2p: upnp mapping delete failed (best-effort; the lease will \
             expire): {e}"
        ),
    }
}

// ---------------------------------------------------------------------------
// Default gateway (cross-platform)
// ---------------------------------------------------------------------------

/// The default gateway's v4 address — the NAT-PMP/PCP/IGD server address.
///
/// Per-OS (all mirroring mechanisms the crate already uses):
/// - **macOS**: `route -n get default` output parsed for `gateway:` — the
///   same mechanism `inbound::tun::platform::macos::get_default_gateway`
///   uses (that helper is private to the TUN layer and macOS-only).
/// - **Linux**: `/proc/net/route` row with destination `00000000`.
/// - **Windows**: `GetIpForwardTable` walk for the `0.0.0.0/0` entry,
///   reading `dwForwardNextHop` (network byte order) — the same table
///   `outbound::common::physical_iface_index` walks for the interface
///   index.
/// - **Android**: not implemented (the JNI layer owns connectivity there);
///   mapping is skipped with a warning.
pub async fn default_gateway() -> Result<IpAddr, String> {
    #[cfg(target_os = "macos")]
    {
        let parsed = tokio::task::spawn_blocking(
            || -> Result<Option<IpAddr>, String> {
                let output = std::process::Command::new("route")
                    .args(["-n", "get", "default"])
                    .output()
                    .map_err(|e| format!("route spawn failed: {e}"))?;
                Ok(parse_macos_route_output(&output.stdout))
            },
        )
        .await
        .map_err(|e| format!("route task failed: {e}"))??;
        parsed.ok_or_else(|| {
            "route -n get default has no v4 gateway line".to_string()
        })
    }
    #[cfg(target_os = "linux")]
    {
        let table = std::fs::read_to_string("/proc/net/route")
            .map_err(|e| format!("/proc/net/route unreadable: {e}"))?;
        parse_proc_net_route(&table).ok_or_else(|| {
            "/proc/net/route has no default (00000000) route".to_string()
        })
    }
    #[cfg(target_os = "windows")]
    {
        default_gateway_windows().ok_or_else(|| {
            "GetIpForwardTable has no 0.0.0.0/0 route".to_string()
        })
    }
    #[cfg(target_os = "android")]
    {
        Err("android: default-gateway lookup is not implemented (the JNI \
             layer owns connectivity); upnp mapping skipped"
            .to_string())
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "linux",
        target_os = "windows",
        target_os = "android"
    )))]
    {
        Err("default-gateway lookup is not implemented on this platform"
            .to_string())
    }
}

/// Parse `route -n get default` stdout for the `gateway:` line. Pure so it
/// is testable on any host (the command only exists on macOS/BSD).
#[cfg(any(target_os = "macos", test))]
fn parse_macos_route_output(stdout: &[u8]) -> Option<IpAddr> {
    let text = String::from_utf8_lossy(stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:")
            && let Ok(ip) = rest.trim().parse::<IpAddr>()
            && ip.is_ipv4()
        {
            return Some(ip);
        }
    }
    None
}

/// Parse `/proc/net/route` for the default route's gateway. The Gateway
/// column is the hex of the address octets in network order (a gateway of
/// 192.168.1.1 prints `C0A80101`), so `Ipv4Addr::from(u32)` recovers it.
#[cfg(any(target_os = "linux", test))]
fn parse_proc_net_route(table: &str) -> Option<IpAddr> {
    for line in table.lines().skip(1) {
        // Iface Destination Gateway ...
        let mut fields = line.split_whitespace();
        let _iface = fields.next()?;
        let dest = fields.next()?;
        let gateway = fields.next()?;
        if dest != "00000000" {
            continue;
        }
        if let Ok(v) = u32::from_str_radix(gateway, 16) {
            let ip = Ipv4Addr::from(v);
            if !ip.is_unspecified() {
                return Some(IpAddr::V4(ip));
            }
        }
    }
    None
}

/// Windows: `GetIpForwardTable` walk for the `0.0.0.0/0` row, reading its
/// next-hop address (network byte order). Same table walk as
/// `outbound::common::physical_iface_index`'s v4 branch: the two-call
/// pattern hands iphlpapi OUR buffer (no `FreeMibTable` — that is only for
/// the API-allocated `MIB_IPFORWARD_TABLE2` buffers), so the `Vec` owns
/// the memory and dropping it is the whole release story.
#[cfg(target_os = "windows")]
fn default_gateway_windows() -> Option<IpAddr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::GetIpForwardTable;
    use windows_sys::Win32::NetworkManagement::IpHelper::MIB_IPFORWARDTABLE;

    unsafe {
        let mut size: u32 = 0;
        GetIpForwardTable(std::ptr::null_mut(), &mut size, 0);
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let table = buf.as_mut_ptr() as *mut MIB_IPFORWARDTABLE;
        if GetIpForwardTable(table, &mut size, 0) != 0 {
            return None;
        }
        let table = &*table;
        let entries = std::slice::from_raw_parts(
            table.table.as_ptr(),
            table.dwNumEntries as usize,
        );
        entries
            .iter()
            .find(|e| e.dwForwardDest == 0 && e.dwForwardMask == 0)
            .map(|e| IpAddr::V4(Ipv4Addr::from(e.dwForwardNextHop.to_be())))
    }
}

// ---------------------------------------------------------------------------
// Shared UDP exchange
// ---------------------------------------------------------------------------

/// Bind the UDP socket for gateway traffic: a bypass socket (escape our own
/// TUN) for real gateways, a plain socket for loopback gateways (tests —
/// the macOS bypass source-bind would force loopback packets out the
/// physical interface where they blackhole; see the module docs).
async fn bind_mapping_socket(
    gateway: IpAddr,
) -> Result<UdpSocket, String> {
    let bind_addr = wildcard_bind_addr_for(SocketAddr::new(gateway, 0));
    let socket = if gateway.is_loopback() {
        UdpSocket::bind(bind_addr).await
    } else {
        bind_udp_bypass(bind_addr).await
    };
    socket.map_err(|e| format!("gateway {gateway} UDP bind failed: {e}"))
}

/// Send `request` to `server` and receive the first datagram from that
/// source passing `is_valid`, retransmitting on the compressed schedule
/// until `budget` is spent. RFC 6886 §3.1 / RFC 6887 §8.3 both require
/// verifying the response source; foreign datagrams are dropped silently
/// (the socket is ours, but the LAN is not).
async fn udp_exchange(
    socket: &UdpSocket, server: SocketAddr, request: &[u8],
    is_valid: impl Fn(&[u8]) -> bool, budget: Duration,
) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + budget;
    for window in EXCHANGE_WINDOWS {
        socket
            .send_to(request, server)
            .await
            .map_err(|e| format!("udp send to {server}: {e}"))?;
        let remaining = deadline.saturating_duration_since(Instant::now());
        let window = window.min(remaining);
        if window.is_zero() {
            break;
        }
        let mut buf = [0u8; MAX_DATAGRAM];
        loop {
            let recv =
                tokio::time::timeout(window, socket.recv_from(&mut buf));
            match recv.await {
                Err(_elapsed) => break, // window over: retransmit
                Ok(Err(e)) => return Err(format!("udp recv: {e}")),
                Ok(Ok((n, from))) => {
                    if from != server {
                        continue;
                    }
                    let pkt = &buf[..n];
                    if !is_valid(pkt) {
                        continue;
                    }
                    return Ok(pkt.to_vec());
                },
            }
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    Err(format!("no valid response from {server} within {budget:?}"))
}

fn random_nonce() -> [u8; 12] {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).expect("getrandom: system CSPRNG failed");
    nonce
}

/// Random external port for IGD AddPortMapping, uniform in
/// [40000, 60000] — see the module docs for the randomization rationale.
fn random_igd_port() -> u16 {
    let mut bytes = [0u8; 2];
    getrandom::fill(&mut bytes).expect("getrandom: system CSPRNG failed");
    let spread = u32::from(IGD_PORT_MAX - IGD_PORT_MIN) + 1;
    IGD_PORT_MIN + (u32::from(u16::from_be_bytes(bytes)) % spread) as u16
}

/// A fresh random port that is guaranteed different from `conflict` (the
/// 718-retry path).
fn next_igd_port(conflict: u16) -> u16 {
    let mut port = random_igd_port();
    while port == conflict {
        port = random_igd_port();
    }
    port
}

/// The socket's concrete IPv4 address, or — when the bind is a wildcard
/// (Linux/Windows) — the first gathered LAN v4 candidate. Best-effort
/// client-IP derivation for the delete path's PCP header.
fn concrete_socket_ip(socket: &UdpSocket) -> IpAddr {
    if let Ok(local) = socket.local_addr()
        && local.ip() != IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    {
        return local.ip();
    }
    crate::p2p::candidate::gather_local_candidates(&[])
        .into_iter()
        .find(|c| c.kind == crate::p2p::candidate::CandidateKind::V4Lan)
        .map(|c| c.addr.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

fn clamp_lease(lease: Duration) -> Duration {
    let secs = lease.as_secs().min(u64::from(LEASE_MAX_SECS));
    Duration::from_secs(secs.max(u64::from(LEASE_MIN_SECS)))
}

/// Clamp a gateway-granted lifetime (it may exceed what we asked for).
/// Zero stays zero — callers treat it as "no lifetime granted".
fn clamp_granted_lease(secs: u32) -> Duration {
    Duration::from_secs(u64::from(secs.min(LEASE_MAX_SECS)))
}

/// The lease/2 renewal point (monitor policy).
fn renew_at(lease: Duration) -> Instant {
    Instant::now() + lease / 2
}

/// The WAN address of a mapping (its external ip) as an Ipv4Addr.
fn wan_of(m: SocketAddr) -> Ipv4Addr {
    match m.ip() {
        IpAddr::V4(v4) => v4,
        // The engine only ever creates v4 mappings; a v6 here would be a
        // caller bug, but keep the renew path total.
        IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
    }
}

/// Build a NAT-PMP mapping from the granted response (None when the gateway
/// granted no lifetime — that is a delete acknowledgement, not a lease).
fn natpmp_mapping(
    wan: Ipv4Addr, internal_port: u16, granted: NatPmpMapResponse,
) -> Option<Mapping> {
    let granted_lease = clamp_granted_lease(granted.lifetime_secs);
    if granted_lease.is_zero() {
        return None;
    }
    Some(Mapping {
        external: SocketAddr::new(IpAddr::V4(wan), granted.external_port),
        internal_port,
        lease: granted_lease,
        via: MappingVia::NatPmp,
        renew_at: renew_at(granted_lease),
        state: MappingState::None,
    })
}

// ---------------------------------------------------------------------------
// NAT-PMP (RFC 6886)
// ---------------------------------------------------------------------------

/// NAT-PMP UDP map request (RFC 6886 §3.2): 12 bytes — version 0, opcode 1,
/// reserved, internal port, requested external port, requested lifetime.
/// `requested_external_port == 0` lets the gateway choose (its random-port
/// security default); `lifetime == 0` deletes a previously granted mapping.
fn natpmp_map_request(
    internal_port: u16, requested_external_port: u16, lifetime_secs: u32,
) -> [u8; 12] {
    let mut req = [0u8; 12];
    req[1] = 1; // opcode: UDP port mapping
    req[4..6].copy_from_slice(&internal_port.to_be_bytes());
    req[6..8].copy_from_slice(&requested_external_port.to_be_bytes());
    req[8..12].copy_from_slice(&lifetime_secs.to_be_bytes());
    req
}

/// Parse a NAT-PMP map response (RFC 6886 §3.2): version 0, opcode 0x81,
/// result code, epoch, internal port, mapped external port, lifetime.
fn natpmp_parse_map_response(pkt: &[u8]) -> Result<NatPmpMapResponse, String> {
    if pkt.len() < 4 || pkt[0] != 0 || pkt[1] != 0x81 {
        return Err("natpmp: not a UDP map response".to_string());
    }
    if pkt.len() < 16 {
        return Err(format!(
            "natpmp: map response truncated ({} bytes < 16)",
            pkt.len()
        ));
    }
    let code = u16::from_be_bytes([pkt[2], pkt[3]]);
    if code != 0 {
        return Err(format!(
            "natpmp: map refused: {} ({code})",
            natpmp_result_code_text(code)
        ));
    }
    Ok(NatPmpMapResponse {
        internal_port: u16::from_be_bytes([pkt[8], pkt[9]]),
        external_port: u16::from_be_bytes([pkt[10], pkt[11]]),
        lifetime_secs: u32::from_be_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]),
        epoch: u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]),
    })
}

/// Parse a NAT-PMP public-address response (RFC 6886 §3.1): the 4-byte
/// request (version 0, opcode 0) gets 12 bytes back with the WAN IPv4.
fn natpmp_parse_public_ip_response(pkt: &[u8]) -> Result<Ipv4Addr, String> {
    if pkt.len() < 4 || pkt[0] != 0 || pkt[1] != 0x80 {
        return Err("natpmp: not a public-address response".to_string());
    }
    if pkt.len() < 12 {
        return Err(format!(
            "natpmp: public-address response truncated ({} bytes < 12)",
            pkt.len()
        ));
    }
    let code = u16::from_be_bytes([pkt[2], pkt[3]]);
    if code != 0 {
        return Err(format!(
            "natpmp: public address refused: {} ({code})",
            natpmp_result_code_text(code)
        ));
    }
    Ok(Ipv4Addr::new(pkt[8], pkt[9], pkt[10], pkt[11]))
}

/// RFC 6886 §3.3 result codes → log-friendly text.
fn natpmp_result_code_text(code: u16) -> &'static str {
    match code {
        1 => "unsupported version",
        2 => "not authorized/refused",
        3 => "network failure",
        4 => "out of resources",
        5 => "unsupported opcode",
        _ => "unknown result code",
    }
}

#[derive(Debug)]
struct NatPmpMapResponse {
    #[allow(dead_code)] // echoed by the wire format; tests assert it
    internal_port: u16,
    external_port: u16,
    lifetime_secs: u32,
    #[allow(dead_code)] // carried for parity with the wire format
    epoch: u32,
}

/// Query the gateway's WAN IPv4 (RFC 6886 §3.1 opcode 0 request).
async fn natpmp_public_ip(
    socket: &UdpSocket, server: SocketAddr,
) -> Result<Ipv4Addr, String> {
    // version 0, opcode 0, reserved 2 bytes.
    let req = [0u8, 0, 0, 0];
    let pkt = udp_exchange(
        socket,
        server,
        &req,
        |p| p.len() >= 4 && p[0] == 0 && p[1] == 0x80,
        NATPMP_STAGE_BUDGET,
    )
    .await?;
    natpmp_parse_public_ip_response(&pkt)
}

/// Send one UDP map request (create/renew/delete depending on the
/// requested lifetime) and parse the response.
async fn natpmp_map(
    socket: &UdpSocket, server: SocketAddr, internal_port: u16,
    requested_external_port: u16, lifetime: Duration,
) -> Result<NatPmpMapResponse, String> {
    let req = natpmp_map_request(
        internal_port,
        requested_external_port,
        lifetime.as_secs() as u32,
    );
    let pkt = udp_exchange(
        socket,
        server,
        &req,
        |p| p.len() >= 4 && p[0] == 0 && p[1] == 0x81,
        NATPMP_STAGE_BUDGET,
    )
    .await?;
    natpmp_parse_map_response(&pkt)
}

// ---------------------------------------------------------------------------
// PCP (RFC 6887) — MAP opcode
// ---------------------------------------------------------------------------

/// PCP MAP opcode value (RFC 6887 §19.2 IANA registry: 0 = ANNOUNCE,
/// **1 = MAP**, 2 = PEER). The R bit lives in bit 7 of the same octet.
const PCP_VERSION: u8 = 2;
const PCP_OPCODE_MAP: u8 = 1;
const PCP_PROTO_UDP: u8 = 17;

/// Common request header (RFC 6887 §7.1) is 24 octets: version (1),
/// R|opcode (1), reserved (2), requested lifetime (4), client IP (16).
const PCP_HEADER_LEN: usize = 24;
/// MAP opcode payload (§11.1) is 36 octets: nonce (12), protocol (1),
/// reserved (3), internal port (2), suggested external port (2), suggested
/// external IP (16). Request and response share the size: 24 + 36 = 60.
const PCP_MAP_TOTAL_LEN: usize = PCP_HEADER_LEN + 36;

/// Encode `ip` into PCP's fixed-size 128-bit address field (RFC 6887 §5):
/// v6 stored as-is, v4 as an IPv4-mapped address (::ffff:0:0/96).
fn pcp_address_field(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => {
            let mut field = [0u8; 16];
            field[10] = 0xFF;
            field[11] = 0xFF;
            field[12..16].copy_from_slice(&v4.octets());
            field
        },
        IpAddr::V6(v6) => v6.octets(),
    }
}

/// Build a PCP MAP request (RFC 6887 §7.1 + §11.1).
///
/// - `client_ip`: the packet's own source address (§8.1 mandates the
///   header copy; a mismatch yields ADDRESS_MISMATCH).
/// - `suggested_external_port`: 0 = gateway chooses; a renewal passes the
///   assigned port so a rebooted gateway recreates the same mapping.
/// - `suggested_external_ip`: None encodes the address-family all-zeros
///   address (::ffff:0:0 for v4 — RFC 6887 §5). Lifetime 0 with zeroed
///   suggestion fields is the delete form (§15.1).
/// - `nonce`: random per mapping; renewals and deletes MUST echo it
///   (§11.2 / §11.3).
fn pcp_map_request(
    client_ip: IpAddr, nonce: &[u8; 12], internal_port: u16,
    suggested_external_port: u16, suggested_external_ip: Option<Ipv4Addr>,
    lifetime_secs: u32,
) -> [u8; PCP_MAP_TOTAL_LEN] {
    let mut req = [0u8; PCP_MAP_TOTAL_LEN];
    req[0] = PCP_VERSION;
    req[1] = PCP_OPCODE_MAP; // R = 0 (request) | opcode MAP
    // req[2..4] reserved = 0
    req[4..8].copy_from_slice(&lifetime_secs.to_be_bytes());
    req[8..24].copy_from_slice(&pcp_address_field(client_ip));
    // MAP opcode payload:
    req[24..36].copy_from_slice(nonce);
    req[36] = PCP_PROTO_UDP;
    // req[37..40] reserved = 0
    req[40..42].copy_from_slice(&internal_port.to_be_bytes());
    req[42..44].copy_from_slice(&suggested_external_port.to_be_bytes());
    let suggested_ip = match suggested_external_ip {
        Some(v4) => pcp_address_field(IpAddr::V4(v4)),
        // "no preference" for v4 = the all-zeros IPv4 address ::ffff:0:0
        // (RFC 6887 §5: 80 zero bits, 16 one bits, 32 zero bits).
        None => {
            let mut zeros = [0u8; 16];
            zeros[10] = 0xFF;
            zeros[11] = 0xFF;
            zeros
        },
    };
    req[44..60].copy_from_slice(&suggested_ip);
    req
}

/// One parsed PCP MAP response's opcode payload (§11.1 response diagram).
#[derive(Debug)]
struct PcpMapResponse {
    lifetime_secs: u32,
    // §8.5 epoch handling is out of scope for v1; the wire format carries it.
    #[allow(dead_code)]
    epoch: u32,
    internal_port: u16,
    external_port: u16,
    external_ip: Ipv4Addr,
}

/// Parse a PCP MAP response (§7.2 + §11.1): the common response header
/// moves result code into byte 3 and turns the requested-lifetime field
/// into the assigned lifetime, followed by the server epoch and a 96-bit
/// reserved block; the MAP payload echoes nonce/protocol/internal port and
/// carries the assigned external port + address (v4 as v4-mapped).
fn pcp_parse_map_response(pkt: &[u8]) -> Result<PcpMapResponse, String> {
    if pkt.len() < PCP_HEADER_LEN {
        return Err(format!(
            "pcp: response truncated ({} bytes < {PCP_HEADER_LEN})",
            pkt.len()
        ));
    }
    if pkt[0] != PCP_VERSION {
        return Err(format!("pcp: unexpected version {}", pkt[0]));
    }
    if pkt[1] & 0x80 == 0 {
        return Err("pcp: response without the R bit".to_string());
    }
    if pkt[1] & 0x7F != PCP_OPCODE_MAP {
        return Err(format!(
            "pcp: response opcode {} is not MAP",
            pkt[1] & 0x7F
        ));
    }
    let code = pkt[3];
    if code != 0 {
        return Err(format!(
            "pcp: MAP refused: {} ({code})",
            pcp_result_code_text(code)
        ));
    }
    if pkt.len() < PCP_MAP_TOTAL_LEN {
        return Err(format!(
            "pcp: MAP response truncated ({} bytes < {PCP_MAP_TOTAL_LEN})",
            pkt.len()
        ));
    }
    let lifetime_secs =
        u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    let epoch = u32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
    let internal_port = u16::from_be_bytes([pkt[40], pkt[41]]);
    let external_port = u16::from_be_bytes([pkt[42], pkt[43]]);
    let external_field = &pkt[44..60];
    // RFC 6887 §5: a v4 answer arrives as an IPv4-mapped address; a native
    // v6 field means the gateway assigned a v6 mapping — not what a NAT44
    // client asked for.
    let external_ip = if external_field[..10] == [0u8; 10]
        && external_field[10..12] == [0xFF, 0xFF]
    {
        Ipv4Addr::new(
            external_field[12],
            external_field[13],
            external_field[14],
            external_field[15],
        )
    } else {
        return Err(
            "pcp: assigned external address is not IPv4 (unexpected family)"
                .to_string(),
        );
    };
    Ok(PcpMapResponse {
        lifetime_secs,
        epoch,
        internal_port,
        external_port,
        external_ip,
    })
}

/// RFC 6887 §7.4 result codes → log-friendly text.
fn pcp_result_code_text(code: u8) -> &'static str {
    match code {
        1 => "unsupported version",
        2 => "not authorized",
        3 => "malformed request",
        4 => "unsupported opcode",
        5 => "unsupported option",
        6 => "malformed option",
        7 => "network failure",
        8 => "no resources",
        9 => "unsupported protocol",
        10 => "user ex quota",
        11 => "cannot provide external",
        12 => "address mismatch",
        13 => "excessive remote peers",
        _ => "unknown result code",
    }
}

/// Send one PCP MAP request and parse the response. The exchange's
/// validity filter enforces the RFC-mandated response matching (§8.3: R
/// bit set, MAP opcode; §11.4: nonce echoed) so a spoofed or foreign
/// datagram cannot be mistaken for our mapping. `client_ip` goes into the
/// header's client-IP field (§8.1: the packet's own source address — a
/// wildcard bind's `local_addr` would be 0.0.0.0, which strict servers
/// reject as ADDRESS_MISMATCH).
#[allow(clippy::too_many_arguments)]
async fn pcp_map(
    socket: &UdpSocket, server: SocketAddr, client_ip: IpAddr,
    nonce: &[u8; 12], internal_port: u16,
    suggested_external_port: Option<u16>,
    suggested_external_ip: Option<Ipv4Addr>, lifetime: Duration,
) -> Result<PcpMapResponse, String> {
    let req = pcp_map_request(
        client_ip,
        nonce,
        internal_port,
        suggested_external_port.unwrap_or(0),
        suggested_external_ip,
        lifetime.as_secs() as u32,
    );
    let expected_nonce = *nonce;
    let pkt = udp_exchange(
        socket,
        server,
        &req,
        |p| {
            p.len() >= PCP_MAP_TOTAL_LEN
                && p[0] == PCP_VERSION
                && p[1] == (0x80 | PCP_OPCODE_MAP)
                && p[24..36] == expected_nonce
        },
        PCP_STAGE_BUDGET,
    )
    .await?;
    let resp = pcp_parse_map_response(&pkt)?;
    // §11.3: the response copies protocol and internal port from the
    // request — a mismatch means the datagram is not for this mapping.
    if resp.internal_port != internal_port {
        return Err(format!(
            "pcp: response internal port {} does not match {internal_port}",
            resp.internal_port
        ));
    }
    Ok(resp)
}

// ---------------------------------------------------------------------------
// UPnP IGD (UDA 1.x) — SSDP discovery + SOAP control
// ---------------------------------------------------------------------------

/// One M-SEARCH datagram (UPnP UDA §1.3.2): `HOST` names the multicast
/// group, `MAN` must be the quoted literal, `MX` bounds the response
/// phase, `ST` selects the device/service type.
fn msearch_packet(st: &str) -> String {
    format!(
        "M-SEARCH * HTTP/1.1\r\n\
         HOST: {SSDP_MULTICAST_ADDR}\r\n\
         MAN: \"ssdp:discover\"\r\n\
         MX: 2\r\n\
         ST: {st}\r\n\
         \r\n"
    )
}

/// SSDP discovery: send one M-SEARCH per search target and collect unicast
/// HTTP/1.1 200 responses until `budget` is spent. The best-priority
/// target's LOCATION wins (an exact WANIPConnection:2 answer returns
/// immediately; a :1/PPP answer is kept while waiting for a better one).
/// Returns `(service_type_as_seen, location_url)`.
async fn ssdp_discover(
    socket: &UdpSocket, budget: Duration,
) -> Result<(String, String), String> {
    // UDA bounds M-SEARCH reach at 2 hops; the multicast TTL carries it.
    let sock_ref = socket2::SockRef::from(socket);
    if let Err(e) = sock_ref.set_multicast_ttl_v4(2) {
        log::debug!("p2p: igd ssdp multicast TTL set failed: {e}");
    }
    let deadline = Instant::now() + budget;
    for st in IGD_SEARCH_TARGETS {
        let _ = socket
            .send_to(msearch_packet(st).as_bytes(), SSDP_MULTICAST_ADDR)
            .await;
    }
    let mut buf = [0u8; MAX_DATAGRAM];
    let mut best: Option<(usize, String, String)> = None;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let recv = tokio::time::timeout(remaining, socket.recv_from(&mut buf));
        match recv.await {
            Err(_elapsed) => break,
            Ok(Err(e)) => return Err(format!("ssdp: recv failed: {e}")),
            Ok(Ok((n, _from))) => {
                let text = String::from_utf8_lossy(&buf[..n]);
                if !text.starts_with("HTTP/1.") {
                    continue;
                }
                let Some(location) = http_header(&text, "LOCATION") else {
                    continue;
                };
                let seen = http_header(&text, "ST").unwrap_or_default();
                let prio = IGD_SEARCH_TARGETS
                    .iter()
                    .position(|st| seen.contains(st))
                    .unwrap_or(IGD_SEARCH_TARGETS.len());
                if prio == 0 {
                    return Ok((seen, location));
                }
                if best.as_ref().is_none_or(|(b, _, _)| prio < *b) {
                    best = Some((prio, seen, location));
                }
            },
        }
    }
    best.map(|(_, st, location)| (st, location)).ok_or_else(|| {
        format!("ssdp: no IGD control point answered within {budget:?}")
    })
}

/// Minimal absolute-URL record for the IGD HTTP hops (see the module docs
/// for why the HTTP client is local and http-only).
struct HttpUrl {
    addr: SocketAddr,
    host: String,
    port: u16,
    path: String,
}

/// Parse `http://host[:port][/path]` with an IP-literal host (SSDP
/// LOCATION URLs are router addresses; a hostname would need the TUN-aware
/// resolver and never occurs in practice).
fn parse_http_url(url: &str) -> Result<HttpUrl, String> {
    let url = url.trim();
    let rest = url.strip_prefix("http://").ok_or_else(|| {
        format!("igd: unsupported URL '{url}' (only http:// control URLs)")
    })?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (
            h,
            p.parse::<u16>()
                .map_err(|_| format!("igd: bad port in '{hostport}'"))?,
        ),
        None => (hostport, 80),
    };
    let ip: IpAddr = if let Some(stripped) = host.strip_prefix('[') {
        let v6 = stripped
            .split_once(']')
            .ok_or_else(|| format!("igd: unterminated v6 host '{host}'"))?
            .0;
        v6.parse()
            .map_err(|_| format!("igd: unparsable v6 host '{host}'"))?
    } else {
        host.parse().map_err(|_| {
            format!("igd: control host '{host}' is not an IP literal")
        })?
    };
    Ok(HttpUrl {
        addr: SocketAddr::new(ip, port),
        host: host.to_string(),
        port,
        path: path.to_string(),
    })
}

/// Join a description-XML `controlURL` against its base URL (URLBase when
/// present, else the LOCATION origin): absolute stays absolute, a leading
/// `/` attaches to the origin, anything else attaches to the base path's
/// directory (RFC 3986 merge for the shapes IGD actually emits).
fn resolve_control_url(base: &HttpUrl, control: &str) -> String {
    let control = control.trim();
    if control.starts_with("http://") || control.starts_with("https://") {
        return control.to_string();
    }
    if control.starts_with('/') {
        return format!("http://{}:{}{control}", base.host, base.port);
    }
    let dir = match base.path.rfind('/') {
        Some(i) => &base.path[..=i],
        None => "/",
    };
    format!("http://{}:{}{dir}{control}", base.host, base.port)
}

/// Case-insensitive single-header lookup in an HTTP/1.1 head block.
fn http_header(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|line| {
        let (h, v) = line.split_once(':')?;
        h.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_string())
    })
}

/// XML-unescape the five predefined entities (the only ones router
/// descriptions and SOAP responses carry in URLs/messages).
fn xml_unescape(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// First occurrence of `<[prefix:]tag …>value</[prefix:]tag>` — trimmed and
/// XML-unescaped. Hand-rolled scan: the repo carries no XML dependency and
/// the payloads here are small, flat and router-generated.
fn xml_element(doc: &str, tag: &str) -> Option<String> {
    let mut search_from = 0usize;
    while let Some(rel) = doc[search_from..].find(tag) {
        let abs = search_from + rel;
        // An open tag reference: preceded by '<' (no prefix) or ':' (a
        // namespace prefix, e.g. `<u:NewExternalIPAddress>`).
        let prev =
            doc[..abs].chars().last().filter(|_| abs > 0).unwrap_or('\0');
        if prev != '<' && prev != ':' {
            search_from = abs + tag.len();
            continue;
        }
        // The name must end here (not be a prefix of a longer element name).
        let after = &doc[abs + tag.len()..];
        let ends_name = after.starts_with('>')
            || after.starts_with('/')
            || after.starts_with(' ')
            || after.starts_with('\t')
            || after.starts_with('\r')
            || after.starts_with('\n');
        if !ends_name {
            search_from = abs + tag.len();
            continue;
        }
        let gt_rel = after.find('>')?;
        let value_start = abs + tag.len() + gt_rel + 1;
        let close_rel = doc[value_start..].find(tag)?;
        let close_abs = value_start + close_rel;
        // A real closing tag: "</tag>" or "</prefix:tag>" — the LAST "</"
        // before the close-tag name is its marker, so the value is
        // everything up to that marker.
        let between = &doc[value_start..close_abs];
        let value_end = between.rfind("</").filter(|p| {
            let between_close = &between[*p + 2..];
            between_close.is_empty() || between_close.ends_with(':')
        })?;
        return Some(xml_unescape(between[..value_end].trim()));
    }
    None
}

/// The `<service>…</service>` blocks of a device-description document
/// (`<serviceList>` must not match — the char after `<service` must start
/// the element's terminator or whitespace).
fn xml_service_blocks(doc: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while let Some(start_rel) = doc[cursor..].find("<service") {
        let start = cursor + start_rel;
        let after_open = &doc[start + "<service".len()..];
        if !after_open.starts_with('>')
            && !after_open.starts_with(' ')
            && !after_open.starts_with('\t')
            && !after_open.starts_with('\r')
            && !after_open.starts_with('\n')
        {
            cursor = start + "<service".len();
            continue;
        }
        let Some(gt_rel) = doc[start..].find('>') else { break };
        let body_start = start + gt_rel + 1;
        let Some(end_rel) = doc[body_start..].find("</service>") else { break };
        out.push(doc[body_start..body_start + end_rel].to_string());
        cursor = body_start + end_rel + "</service>".len();
    }
    out
}

/// SOAP envelope wrapper (UPnP UDA §4.2 control-message shape).
fn soap_envelope(action: &str, service_type: &str, args: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\r\n\
         <s:Envelope \
         xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
         s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\r\n\
         <s:Body><u:{action} xmlns:u=\"{service_type}\">{args}\
         </u:{action}></s:Body></s:Envelope>"
    )
}

/// AddPortMapping argument block — UDP only, no wildcard DNAT
/// (`NewRemoteHost` empty, `NewInternalClient` the hub's actual LAN
/// address), lease clamped by the caller.
fn soap_add_port_mapping(
    service_type: &str, external_port: u16, internal_port: u16,
    internal_client: IpAddr, lease_secs: u32,
) -> String {
    let args = format!(
        "<u:NewRemoteHost></u:NewRemoteHost>\
         <u:NewExternalPort>{external_port}</u:NewExternalPort>\
         <u:NewProtocol>UDP</u:NewProtocol>\
         <u:NewInternalPort>{internal_port}</u:NewInternalPort>\
         <u:NewInternalClient>{internal_client}</u:NewInternalClient>\
         <u:NewEnabled>1</u:NewEnabled>\
         <u:NewPortMappingDescription>anywhere p2p</u:NewPortMappingDescription>\
         <u:NewLeaseDuration>{lease_secs}</u:NewLeaseDuration>"
    );
    soap_envelope("AddPortMapping", service_type, &args)
}

/// DeletePortMapping argument block.
fn soap_delete_port_mapping(service_type: &str, external_port: u16) -> String {
    let args = format!(
        "<u:NewRemoteHost></u:NewRemoteHost>\
         <u:NewExternalPort>{external_port}</u:NewExternalPort>\
         <u:NewProtocol>UDP</u:NewProtocol>"
    );
    soap_envelope("DeletePortMapping", service_type, &args)
}

/// Extract a UPnP fault `errorCode` from a SOAP response body.
fn soap_error_code(body: &str) -> Option<u32> {
    let value = xml_element(body, "errorCode")?;
    value.trim().parse().ok()
}

/// The handful of IGD error codes this client distinguishes; everything
/// else surfaces numerically.
fn igd_error_text(code: u32) -> &'static str {
    match code {
        714 => "NoSuchEntryInArray",
        718 => "ConflictInMappingEntry",
        725 => "OnlyPermanentLeasesSupported",
        726 => "OnlyWildcardLeasesSupported",
        _ => "UPnP error",
    }
}

/// SOAP action failure modes: a parsed UPnP fault (with its errorCode) or
/// an HTTP-transport-level failure.
enum IgdActionError {
    Fault(u32),
    Http(String),
}

impl std::fmt::Display for IgdActionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Fault(code) => {
                write!(f, "UPnP error {code} ({})", igd_error_text(*code))
            },
            Self::Http(e) => f.write_str(e),
        }
    }
}

/// Issue one SOAP POST and return (HTTP status, body).
async fn http_post_soap(
    url: &HttpUrl, service_type: &str, action: &str, body: &str,
) -> Result<(u16, String), String> {
    let head = format!(
        "POST {} HTTP/1.1\r\n\
         HOST: {}:{}\r\n\
         CONTENT-LENGTH: {}\r\n\
         CONTENT-TYPE: text/xml; charset=\"utf-8\"\r\n\
         SOAPACTION: \"{}#{}\"\r\n\
         CONNECTION: close\r\n\
         USER-AGENT: {NATMAP_USER_AGENT}\r\n\
         \r\n",
        url.path,
        url.host,
        url.port,
        body.len(),
        service_type,
        action
    );
    let (status, _, resp_body) =
        http_exchange(url, &head, Some(body.as_bytes())).await?;
    Ok((status, resp_body))
}

/// GET a device-description document.
async fn http_get(url: &HttpUrl) -> Result<String, String> {
    let head = format!(
        "GET {} HTTP/1.1\r\n\
         HOST: {}:{}\r\n\
         CONNECTION: close\r\n\
         USER-AGENT: {NATMAP_USER_AGENT}\r\n\
         \r\n",
        url.path, url.host, url.port
    );
    let (_, _, body) = http_exchange(url, &head, None).await?;
    Ok(body)
}

/// Connect (bypass TCP — loopback early-returns for tests), send one HTTP
/// request, and read the response (Content-Length, chunked, or to-EOF).
async fn http_exchange(
    url: &HttpUrl, head: &str, body: Option<&[u8]>,
) -> Result<(u16, String, String), String> {
    let mut stream = connect_tcp_bypass(url.addr).await.map_err(|e| {
        format!("igd: TCP connect to {} failed: {e}", url.addr)
    })?;
    let _ = stream.set_nodelay(true);
    let mut msg = head.as_bytes().to_vec();
    if let Some(bytes) = body {
        msg.extend_from_slice(bytes);
    }
    tokio::time::timeout(IGD_HTTP_BUDGET, async {
        stream
            .write_all(&msg)
            .await
            .map_err(|e| format!("igd: HTTP write failed: {e}"))?;
        stream
            .flush()
            .await
            .map_err(|e| format!("igd: HTTP flush failed: {e}"))?;
        http_read_response(&mut stream).await
    })
    .await
    .map_err(|_| {
        format!(
            "igd: HTTP exchange with {} exceeded {IGD_HTTP_BUDGET:?}",
            url.addr
        )
    })?
}

/// Read one HTTP/1.1 response off `stream`: head until \r\n\r\n, then the
/// body per Content-Length / chunked framing / connection close.
async fn http_read_response(
    stream: &mut TcpStream,
) -> Result<(u16, String, String), String> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if buf.len() > MAX_HTTP_BYTES {
            return Err("igd: HTTP response head too large".to_string());
        }
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| format!("igd: HTTP read failed: {e}"))?;
        if n == 0 {
            return Err("igd: connection closed before the response head"
                .to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let status = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| "igd: unparsable HTTP status line".to_string())?;
    let content_length = http_header(&head, "CONTENT-LENGTH")
        .and_then(|v| v.parse::<usize>().ok());
    let chunked = http_header(&head, "TRANSFER-ENCODING")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let mut body: Vec<u8> = buf[head_end..].to_vec();
    if chunked {
        loop {
            match decode_chunked(&body)? {
                Some(decoded) => {
                    body = decoded;
                    break;
                },
                None => {
                    let n = stream.read(&mut chunk).await.map_err(|e| {
                        format!("igd: HTTP chunked read failed: {e}")
                    })?;
                    if n == 0 {
                        return Err(
                            "igd: connection closed mid-chunked-body"
                                .to_string()
                        );
                    }
                    body.extend_from_slice(&chunk[..n]);
                    if body.len() > MAX_HTTP_BYTES {
                        return Err("igd: chunked body too large".to_string());
                    }
                },
            }
        }
    } else if let Some(len) = content_length {
        while body.len() < len {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| format!("igd: HTTP body read failed: {e}"))?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        body.truncate(len.min(body.len()));
    } // else: no framing headers — the remainder before close IS the body
      // (we always send CONNECTION: close).
    Ok((
        status,
        head,
        String::from_utf8_lossy(&body).into_owned(),
    ))
}

/// Decode a chunked transfer body. `Ok(None)` = need more bytes;
/// `Ok(Some(bytes))` = terminal chunk reached (trailers ignored).
fn decode_chunked(raw: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let Some(line_end) = raw[pos..].windows(2).position(|w| w == b"\r\n")
        else {
            return Ok(None);
        };
        let size_line = String::from_utf8_lossy(&raw[pos..pos + line_end]);
        let size_text = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| format!("igd: bad chunk size '{size_text}'"))?;
        pos += line_end + 2;
        if size == 0 {
            return Ok(Some(out));
        }
        if pos + size > raw.len() {
            return Ok(None);
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size;
        if raw.len() < pos + 2 {
            return Ok(None);
        }
        pos += 2; // the CRLF after each chunk's data
    }
}

/// SOAP GetExternalIPAddress → the router's WAN IPv4.
async fn igd_get_external_ip(
    url: &HttpUrl, service_type: &str,
) -> Result<Ipv4Addr, String> {
    let body = soap_envelope("GetExternalIPAddress", service_type, "");
    let (status, resp) =
        http_post_soap(url, service_type, "GetExternalIPAddress", &body)
            .await?;
    if !(200..300).contains(&status) {
        return match soap_error_code(&resp) {
            Some(code) => Err(format!(
                "igd: GetExternalIPAddress failed with UPnP error {code} \
                 ({})",
                igd_error_text(code)
            )),
            None => Err(format!(
                "igd: GetExternalIPAddress returned HTTP {status}"
            )),
        };
    }
    let text = xml_element(&resp, "NewExternalIPAddress")
        .ok_or_else(|| "igd: GetExternalIPAddress response has no \
                         NewExternalIPAddress element"
            .to_string())?;
    text.parse::<Ipv4Addr>().map_err(|_| {
        format!("igd: unparsable external address '{text}'")
    })
}

/// SOAP AddPortMapping with a specific external port (no retry policy
/// here — `igd_map_via` owns the 718/725 retries).
async fn igd_add(
    url: &HttpUrl, service_type: &str, external_port: u16,
    internal_port: u16, internal_client: IpAddr, lease_secs: u32,
) -> Result<(), IgdActionError> {
    let body = soap_add_port_mapping(
        service_type,
        external_port,
        internal_port,
        internal_client,
        lease_secs,
    );
    let (status, resp) = http_post_soap(
        url,
        service_type,
        "AddPortMapping",
        &body,
    )
    .await
    .map_err(IgdActionError::Http)?;
    if (200..300).contains(&status) {
        return Ok(());
    }
    match soap_error_code(&resp) {
        Some(code) => Err(IgdActionError::Fault(code)),
        None => Err(IgdActionError::Http(format!(
            "SOAP AddPortMapping returned HTTP {status}"
        ))),
    }
}

/// SOAP DeletePortMapping (cleanup path; a missing entry is fine — the
/// mapping already expired).
async fn igd_delete_port_mapping(
    url: &HttpUrl, service_type: &str, external_port: u16,
) -> Result<(), String> {
    let body = soap_delete_port_mapping(service_type, external_port);
    let (status, resp) =
        http_post_soap(url, service_type, "DeletePortMapping", &body).await?;
    if (200..300).contains(&status) {
        return Ok(());
    }
    match soap_error_code(&resp) {
        // 714 = NoSuchEntryInArray: the mapping is already gone.
        Some(714) => Ok(()),
        Some(code) => Err(format!(
            "igd: DeletePortMapping failed with UPnP error {code} ({})",
            igd_error_text(code)
        )),
        None => Err(format!(
            "igd: DeletePortMapping returned HTTP {status}"
        )),
    }
}

/// The full IGD flow with SSDP discovery: M-SEARCH → LOCATION → device
/// description XML (control URL for the matching service) → external IP →
/// AddPortMapping. Never reaches tests (live multicast is skipped there —
/// `igd_map_via` below is the test seam).
async fn igd_map(
    gateway: IpAddr, internal_port: u16, lease: Duration, local_ip: IpAddr,
) -> Result<Mapping, String> {
    let socket = bind_mapping_socket(gateway).await?;
    let (seen_service_type, location) =
        ssdp_discover(&socket, SSDP_BUDGET).await?;
    let location_url = parse_http_url(&location)
        .map_err(|e| format!("igd: SSDP LOCATION unusable: {e}"))?;
    let xml = http_get(&location_url).await?;
    // The description's serviceType may drift from the SSDP ST (routers
    // advertise :2 and describe :1); prefer an exact match, then the same
    // service family.
    let family = seen_service_type
        .rsplit_once(':')
        .map(|(f, _)| f.to_string())
        .unwrap_or_else(|| seen_service_type.clone());
    let blocks = xml_service_blocks(&xml);
    let mut services = blocks.iter().filter_map(|block| {
        Some((
            xml_element(block, "serviceType")?,
            xml_element(block, "controlURL")?,
        ))
    });
    let (service_type, control_url_raw) = services
        .find(|(st, _)| st == &seen_service_type)
        .or_else(|| {
            services.find(|(st, _)| st.contains(&family))
        })
        .ok_or_else(|| {
            format!(
                "igd: description at {} has no {} service",
                location_url.addr, family
            )
        })?;
    // UDA 1.0 devices put a URLBase element in the description; UDA 1.1
    // resolves against the LOCATION origin. Either satisfies the join.
    let base = xml_element(&xml, "URLBase")
        .and_then(|b| parse_http_url(&b).ok())
        .unwrap_or(location_url);
    let control_url = resolve_control_url(&base, &control_url_raw);
    igd_map_via(
        &control_url,
        &service_type,
        None,
        internal_port,
        lease,
        local_ip,
    )
    .await
}

/// The IGD control half against an explicit control URL — the test seam
/// (a loopback TCP fake stands in for the router). Requests a random
/// external port, retries once on 718 (port conflict) with a fresh random
/// port, and once on 725 (permanent-leases-only) with lease 0 — the
/// permanent lease then depends on delete-on-shutdown for cleanup.
async fn igd_map_via(
    control_url: &str, service_type: &str, requested_port: Option<u16>,
    internal_port: u16, lease: Duration, local_ip: IpAddr,
) -> Result<Mapping, String> {
    let url = parse_http_url(control_url)?;
    let wan = igd_get_external_ip(&url, service_type).await?;
    if wan.is_unspecified() {
        return Err("igd: router reports no external address".to_string());
    }
    if wan.is_private() {
        log::warn!(
            "p2p: igd WAN address {wan} is private (double NAT?) — the \
             published candidate may be unreachable from outside"
        );
    }
    let mut port = requested_port.unwrap_or_else(random_igd_port);
    let mut lease_secs = lease.as_secs().min(u64::from(LEASE_MAX_SECS)) as u32;
    // Each fault type retries at most once → at most 3 attempts.
    let mut retried_conflict = false;
    let mut retried_permanent = false;
    loop {
        match igd_add(
            &url,
            service_type,
            port,
            internal_port,
            local_ip,
            lease_secs,
        )
        .await
        {
            Ok(()) => {
                if lease_secs == 0 {
                    log::info!(
                        "p2p: igd granted a permanent lease (725) — \
                         cleanup relies on the delete-on-shutdown path"
                    );
                }
                let granted = if lease_secs == 0 {
                    Duration::from_secs(u64::from(LEASE_MAX_SECS))
                } else {
                    Duration::from_secs(u64::from(lease_secs))
                };
                return Ok(Mapping {
                    external: SocketAddr::new(IpAddr::V4(wan), port),
                    internal_port,
                    lease: granted,
                    via: MappingVia::Igd,
                    renew_at: renew_at(granted),
                    state: MappingState::Igd {
                        control_url: control_url.to_string(),
                        service_type: service_type.to_string(),
                        permanent: lease_secs == 0,
                    },
                });
            },
            // 718 ConflictInMappingEntry: the random port lost a race —
            // try exactly one more random port.
            Err(IgdActionError::Fault(718)) if !retried_conflict => {
                retried_conflict = true;
                log::debug!(
                    "p2p: igd port {port} conflicted (718) — retrying \
                     with a new random port"
                );
                port = next_igd_port(port);
            },
            // 725 OnlyPermanentLeasesSupported: lease 0 is the only kind
            // this router grants; retry once with it.
            Err(IgdActionError::Fault(725))
                if !retried_permanent && lease_secs != 0 =>
            {
                retried_permanent = true;
                log::debug!(
                    "p2p: igd router grants permanent leases only (725) — \
                     retrying with lease 0"
                );
                lease_secs = 0;
            },
            Err(e) => return Err(format!("igd: AddPortMapping: {e}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::atomic::AtomicUsize;
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    use std::sync::Mutex;

    // --- NAT-PMP wire format (RFC 6886 §3.1 / §3.2 / §3.3) ---

    /// A PCP 128-bit address field holding `v4`: 10 zero bytes, FF FF, the
    /// v4 octets (RFC 6887 §5 IPv4-mapped encoding).
    fn v4_mapped_bytes(v4: [u8; 4]) -> Vec<u8> {
        [0u8; 10]
            .into_iter()
            .chain([0xFFu8, 0xFF])
            .chain(v4)
            .collect()
    }

    #[test]
    fn natpmp_map_request_layout() {
        // 12 B: ver 0 | op 1 | reserved | internal | external | lifetime.
        let req = natpmp_map_request(4433, 0, 300);
        assert_eq!(req.len(), 12);
        assert_eq!(req[0], 0, "version");
        assert_eq!(req[1], 1, "opcode = UDP map");
        assert_eq!(&req[2..4], &[0, 0], "reserved");
        assert_eq!(&req[4..6], &4433u16.to_be_bytes(), "internal port");
        assert_eq!(&req[6..8], &0u16.to_be_bytes(), "external port 0 = choose");
        assert_eq!(&req[8..12], &300u32.to_be_bytes(), "lifetime");
    }

    #[test]
    fn natpmp_map_response_parse_success() {
        // ver 0 | 0x81 | code 0 | epoch | internal | external | lifetime.
        let mut pkt = vec![0u8, 0x81, 0, 0];
        pkt.extend_from_slice(&77u32.to_be_bytes());
        pkt.extend_from_slice(&4433u16.to_be_bytes());
        pkt.extend_from_slice(&54321u16.to_be_bytes());
        pkt.extend_from_slice(&3600u32.to_be_bytes());
        let resp = natpmp_parse_map_response(&pkt).expect("parse");
        assert_eq!(resp.internal_port, 4433);
        assert_eq!(resp.external_port, 54321);
        assert_eq!(resp.lifetime_secs, 3600);
        assert_eq!(resp.epoch, 77);
    }

    #[test]
    fn natpmp_result_codes_surface_as_errors() {
        for (code, expect) in [
            (1u16, "unsupported version"),
            (2, "not authorized"),
            (3, "network failure"),
            (4, "out of resources"),
            (5, "unsupported opcode"),
        ] {
            // Error responses carry the full map-response layout.
            let mut pkt = vec![0u8, 0x81];
            pkt.extend_from_slice(&code.to_be_bytes());
            pkt.resize(16, 0);
            let err = natpmp_parse_map_response(&pkt).unwrap_err();
            assert!(err.contains(expect), "{code}: {err}");
        }
        // Short/wrong-opcode datagrams are parse errors, not panics.
        assert!(natpmp_parse_map_response(&[0, 0x80, 0, 0]).is_err());
        assert!(natpmp_parse_map_response(&[0u8, 0x81, 0, 0]).is_err());
    }

    #[test]
    fn natpmp_public_ip_response_parse() {
        let mut pkt = vec![0u8, 0x80, 0, 0];
        pkt.extend_from_slice(&41u32.to_be_bytes());
        pkt.extend_from_slice(&[203, 0, 113, 1]);
        let ip = natpmp_parse_public_ip_response(&pkt).expect("parse");
        assert_eq!(ip, Ipv4Addr::new(203, 0, 113, 1));
        // Refused (e.g. no WAN address yet) → error text, not an address.
        // Error responses still carry the full 12-byte layout.
        let mut refused = vec![0u8, 0x80];
        refused.extend_from_slice(&3u16.to_be_bytes());
        refused.resize(12, 0);
        assert!(natpmp_parse_public_ip_response(&refused)
            .unwrap_err()
            .contains("network failure"));
    }

    // --- PCP wire format (RFC 6887 §5 / §7.1 / §7.2 / §7.4 / §11.1) ---

    #[test]
    fn pcp_map_request_layout() {
        // 24 B common header + 36 B MAP payload = 60 B.
        let nonce = [0xA5u8; 12];
        let req = pcp_map_request(
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7)),
            &nonce,
            4433,
            0,
            None,
            300,
        );
        assert_eq!(req.len(), 60);
        assert_eq!(req[0], 2, "version = 2");
        assert_eq!(req[1], 1, "R = 0 | opcode MAP = 1 (RFC 6887 §19.2)");
        assert_eq!(&req[2..4], &[0, 0], "reserved");
        assert_eq!(&req[4..8], &300u32.to_be_bytes(), "requested lifetime");
        assert_eq!(
            &req[8..24],
            &v4_mapped_bytes([192, 168, 1, 7]),
            "client IP as v4-mapped (§5)"
        );
        assert_eq!(&req[24..36], &nonce, "mapping nonce");
        assert_eq!(req[36], 17, "protocol = UDP");
        assert_eq!(&req[37..40], &[0, 0, 0], "reserved");
        assert_eq!(&req[40..42], &4433u16.to_be_bytes(), "internal port");
        assert_eq!(
            &req[42..44],
            &0u16.to_be_bytes(),
            "suggested external port 0 = choose"
        );
        assert_eq!(
            &req[44..60],
            &v4_mapped_bytes([0, 0, 0, 0]),
            "no-preference external IP = ::ffff:0:0 (§5)"
        );
    }

    #[test]
    fn pcp_map_response_parse_success_and_nonce_check() {
        let nonce = [0x5Au8; 12];
        // ver 2 | R|MAP 0x81 | reserved | code 0 | lifetime | epoch |
        // reserved 96 | nonce | proto | internal | assigned | ext ip.
        let mut pkt = vec![2u8, 0x81, 0, 0];
        pkt.extend_from_slice(&3600u32.to_be_bytes());
        pkt.extend_from_slice(&9u32.to_be_bytes());
        pkt.extend_from_slice(&[0u8; 12]);
        pkt.extend_from_slice(&nonce);
        pkt.push(17);
        pkt.extend_from_slice(&[0, 0, 0]);
        pkt.extend_from_slice(&4433u16.to_be_bytes());
        pkt.extend_from_slice(&54321u16.to_be_bytes());
        pkt.extend_from_slice(&pcp_address_field(IpAddr::V4(
            Ipv4Addr::new(203, 0, 113, 1),
        )));
        let resp = pcp_parse_map_response(&pkt).expect("parse");
        assert_eq!(resp.lifetime_secs, 3600);
        assert_eq!(resp.internal_port, 4433);
        assert_eq!(resp.external_port, 54321);
        assert_eq!(resp.external_ip, Ipv4Addr::new(203, 0, 113, 1));
        // A native-v6 external field is not what a NAT44 request asked for.
        let mut v6_pkt = pkt.clone();
        v6_pkt[44..60]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0,
                               0, 0, 0, 0, 0, 1]);
        assert!(pcp_parse_map_response(&v6_pkt).is_err());
    }

    #[test]
    fn pcp_result_codes_surface_as_errors() {
        // Result code lives in byte 3 of the response header (§7.2); error
        // responses are full copies of the request (≥ 24 octets, §8.2).
        let mut pkt = vec![2u8, 0x81, 0, 12]; // 12 = ADDRESS_MISMATCH
        pkt.resize(24, 0);
        let err = pcp_parse_map_response(&pkt).unwrap_err();
        assert!(err.contains("address mismatch"), "{err}");
        let mut pkt = vec![2u8, 0x81, 0, 2]; // 2 = NOT_AUTHORIZED
        pkt.resize(24, 0);
        assert!(pcp_parse_map_response(&pkt)
            .unwrap_err()
            .contains("not authorized"));
        // Without the R bit, or wrong opcode: not a MAP response at all.
        assert!(pcp_parse_map_response(&[2u8, 0x01, 0, 0]).is_err());
        assert!(pcp_parse_map_response(&[2u8, 0x82, 0, 0]).is_err());
    }

    // --- Fake NAT-PMP responder (stun.rs's fake-server pattern) ---

    struct FakeNatPmp {
        server: SocketAddr,
        requests: Arc<Mutex<Vec<Vec<u8>>>>,
        task: tokio::task::JoinHandle<()>,
    }

    /// A UDP responder answering NAT-PMP opcode 0 (public address) and
    /// opcode 1 (map grant/refusal) — the loopback stand-in for the home
    /// router. `refuse` flips the map opcode to "out of resources" so
    /// renewal-failure tests can drive the engine's drop path.
    async fn spawn_fake_natpmp(
        public_ip: Ipv4Addr, external_port: u16, lifetime_secs: u32,
        refuse: Arc<AtomicBool>,
    ) -> FakeNatPmp {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind fake");
        let server = socket.local_addr().expect("fake local addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            let mut buf = [0u8; MAX_DATAGRAM];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                let pkt = &buf[..n];
                sink.lock().unwrap().push(pkt.to_vec());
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
                        if refuse.load(Ordering::SeqCst) {
                            // Full-length error response: code 4 = out of
                            // resources (RFC 6886 §3.3).
                            r[2..4].copy_from_slice(&4u16.to_be_bytes());
                            r.resize(16, 0);
                        } else {
                            // RFC 6886 §3.2 response: epoch, internal port
                            // (echoed), mapped external port, lifetime.
                            r.extend_from_slice(&pkt[4..6]); // internal echo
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
        FakeNatPmp { server, requests, task }
    }

    impl Drop for FakeNatPmp {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl FakeNatPmp {
        fn request_count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }

        fn last_request(&self) -> Vec<u8> {
            self.requests
                .lock()
                .unwrap()
                .last()
                .cloned()
                .expect("fake saw at least one request")
        }
    }

    /// The full request_mapping flow (NAT-PMP stage first) against a fake
    /// on an ephemeral port: public ip 203.0.113.1 + map grant port 54321.
    #[tokio::test]
    async fn request_mapping_via_fake_natpmp() {
        let fake = spawn_fake_natpmp(
            Ipv4Addr::new(203, 0, 113, 1),
            54321,
            3600,
            Arc::new(AtomicBool::new(false)),
        )
        .await;
        let mapping = request_mapping_inner(
            fake.server,
            4433,
            Duration::from_secs(3600),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7)),
        )
        .await
        .expect("mapping granted");
        assert_eq!(mapping.external, "203.0.113.1:54321".parse().unwrap());
        assert_eq!(mapping.internal_port, 4433);
        assert_eq!(mapping.lease, Duration::from_secs(3600));
        assert_eq!(mapping.via, MappingVia::NatPmp);
        // lease/2 renewal policy.
        assert!(mapping.renew_at > Instant::now());
        assert!(mapping.renew_at <= Instant::now() + Duration::from_secs(1800));
        // Two requests: opcode 0 (public ip) then opcode 1 (map).
        assert_eq!(fake.request_count(), 2);
        let map_req = fake.last_request();
        assert_eq!(map_req[1], 1);
        assert_eq!(&map_req[4..6], &4433u16.to_be_bytes());
        assert_eq!(&map_req[6..8], &0u16.to_be_bytes(), "port 0 = choose");
    }

    /// Renewal re-sends the map request with the ASSIGNED external port and
    /// the granted lifetime; delete sends the lifetime-0 form (RFC 6886
    /// §3.2) — the responder must observe both.
    #[tokio::test]
    async fn natpmp_renew_and_delete_observable_on_the_wire() {
        let fake = spawn_fake_natpmp(
            Ipv4Addr::new(203, 0, 113, 1),
            54321,
            3600,
            Arc::new(AtomicBool::new(false)),
        )
        .await;
        let mapping = request_mapping_inner(
            fake.server,
            4433,
            Duration::from_secs(3600),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7)),
        )
        .await
        .expect("mapping granted");
        assert_eq!(fake.request_count(), 2);

        let renewed = renew_inner(fake.server, &mapping, IpAddr::V4(
            Ipv4Addr::new(192, 168, 1, 7),
        ))
        .await
        .expect("renewal granted");
        assert_eq!(renewed.external, mapping.external, "same ports");
        assert_eq!(renewed.lease, Duration::from_secs(3600));
        assert!(renewed.renew_at > Instant::now(), "renew_at re-armed");
        let renew_req = fake.last_request();
        assert_eq!(renew_req[1], 1);
        assert_eq!(
            &renew_req[6..8],
            &54321u16.to_be_bytes(),
            "renewal re-requests the ASSIGNED external port"
        );
        assert_eq!(
            &renew_req[8..12],
            &3600u32.to_be_bytes(),
            "renewal asks for the granted lease again"
        );

        delete_inner(fake.server, &mapping).await;
        let delete_req = fake.last_request();
        assert_eq!(delete_req[1], 1);
        assert_eq!(&delete_req[6..8], &54321u16.to_be_bytes());
        assert_eq!(
            &delete_req[8..12],
            &0u32.to_be_bytes(),
            "delete = lifetime 0 (RFC 6886 §3.2)"
        );
    }

    /// A gateway that only speaks PCP (NAT-PMP request silently ignored):
    /// request_mapping falls through to the PCP stage and takes the nonce
    /// from the response. Skips nothing else — the wire is the assertion.
    #[tokio::test]
    async fn request_mapping_falls_through_to_pcp() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind fake");
        let server = socket.local_addr().expect("fake local addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut buf = [0u8; MAX_DATAGRAM];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                let pkt = &buf[..n];
                sink.lock().unwrap().push(pkt.to_vec());
                // NAT-PMP requests (ver 0) are ignored: the PCP server must
                // not answer them. PCP MAP (ver 2, op 1) gets a grant.
                if pkt.len() < 36 || pkt[0] != 2 || pkt[1] != 1 {
                    continue;
                }
                let mut r = vec![2u8, 0x81, 0, 0];
                r.extend_from_slice(&3600u32.to_be_bytes());
                r.extend_from_slice(&7u32.to_be_bytes());
                r.extend_from_slice(&[0u8; 12]);
                r.extend_from_slice(&pkt[24..36]); // echo the nonce
                r.push(17);
                r.extend_from_slice(&[0, 0, 0]);
                r.extend_from_slice(&pkt[40..44]); // internal + suggested
                r.extend_from_slice(&pcp_address_field(IpAddr::V4(
                    Ipv4Addr::new(203, 0, 113, 1),
                )));
                r[42..44].copy_from_slice(&54321u16.to_be_bytes());
                let _ = socket.send_to(&r, from).await;
            }
        });
        let mapping = request_mapping_inner(
            server,
            4433,
            Duration::from_secs(3600),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7)),
        )
        .await
        .expect("pcp mapping granted");
        assert_eq!(mapping.via, MappingVia::Pcp);
        assert_eq!(mapping.external, "203.0.113.1:54321".parse().unwrap());
        let MappingState::Nonce(nonce) = &mapping.state else {
            panic!("pcp mapping must carry its nonce");
        };
        assert_ne!(*nonce, [0u8; 12], "nonce is random");
        let pcp_req = seen.lock().unwrap().iter().find(|p| p[0] == 2
            && p.len() == 60).cloned().expect("a PCP request went out");
        assert_eq!(pcp_req[36], 17, "protocol UDP");
    }

    /// PCP delete: lifetime-0 MAP request echoing the mapping's nonce
    /// (RFC 6887 §15.1), suggested fields zeroed.
    #[tokio::test]
    async fn pcp_delete_sends_lifetime_zero_with_nonce() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.expect("bind fake");
        let server = socket.local_addr().expect("fake local addr");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        tokio::spawn(async move {
            let mut buf = [0u8; MAX_DATAGRAM];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                let pkt = &buf[..n];
                sink.lock().unwrap().push(pkt.to_vec());
                if pkt.len() < 36 || pkt[0] != 2 || pkt[1] != 1 {
                    continue;
                }
                let mut r = vec![2u8, 0x81, 0, 0];
                r.extend_from_slice(&0u32.to_be_bytes()); // lifetime 0 ack
                r.extend_from_slice(&1u32.to_be_bytes());
                r.extend_from_slice(&[0u8; 12]);
                r.extend_from_slice(&pkt[24..36]);
                r.extend_from_slice(&pkt[36..44]);
                r.extend_from_slice(&[0u8; 16]);
                let _ = socket.send_to(&r, from).await;
            }
        });
        let mapping = Mapping {
            external: "203.0.113.1:54321".parse().unwrap(),
            internal_port: 4433,
            lease: Duration::from_secs(300),
            via: MappingVia::Pcp,
            renew_at: renew_at(Duration::from_secs(300)),
            state: MappingState::Nonce([0x42u8; 12]),
        };
        delete_inner(server, &mapping).await;
        let req = seen.lock().unwrap().last().cloned().expect("seen");
        assert_eq!(req[0], 2);
        assert_eq!(&req[4..8], &0u32.to_be_bytes(), "lifetime 0");
        assert_eq!(&req[24..36], &[0x42u8; 12], "nonce echoed");
        assert_eq!(
            &req[44..60],
            &v4_mapped_bytes([0, 0, 0, 0]),
            "suggested external zeroed for deletes (§15.1)"
        );
    }

    // --- IGD: string/XML/SOAP builders + fault parsing ---

    #[test]
    fn msearch_packets_cover_the_search_targets_in_order() {
        let packets: Vec<String> =
            IGD_SEARCH_TARGETS.iter().map(|st| msearch_packet(st)).collect();
        assert_eq!(packets.len(), 3);
        assert!(packets[0].starts_with("M-SEARCH * HTTP/1.1\r\n"));
        for (packet, st) in packets.iter().zip(IGD_SEARCH_TARGETS) {
            assert!(packet.contains(&format!("ST: {st}\r\n")), "{packet}");
            assert!(packet.contains("HOST: 239.255.255.250:1900\r\n"));
            assert!(packet.contains("MAN: \"ssdp:discover\"\r\n"));
            assert!(packet.contains("MX: 2\r\n"));
            assert!(packet.ends_with("\r\n\r\n"));
        }
        assert!(IGD_SEARCH_TARGETS[0].ends_with("WANIPConnection:2"));
        assert!(IGD_SEARCH_TARGETS[1].ends_with("WANIPConnection:1"));
        assert!(IGD_SEARCH_TARGETS[2].ends_with("WANPPPConnection:1"));
    }

    /// Minimal device-description document: URLBase + two services with
    /// relative controlURLs (the shapes IGD actually emits).
    const DEVICE_XML: &str = "<?xml version=\"1.0\"?>\
        <root><URLBase>http://192.168.1.1:5000</URLBase>\
        <serviceList>\
        <service><serviceType>urn:schemas-upnp-org:service:\
        WANIPConnection:1</serviceType><serviceId>urn:upnp-org:\
        serviceId:WANIPConn1</serviceId>\
        <controlURL>&amp;/ctl/IPConn</controlURL></service>\
        <service><serviceType>urn:schemas-upnp-org:service:\
        WANPPPConnection:1</serviceType>\
        <controlURL>/ppp/ctl</controlURL></service>\
        </serviceList></root>";

    #[test]
    fn device_xml_yields_service_blocks_and_control_urls() {
        let blocks = xml_service_blocks(DEVICE_XML);
        assert_eq!(blocks.len(), 2, "<serviceList> must not match");
        let ipconn = blocks
            .iter()
            .find(|b| {
                xml_element(b, "serviceType")
                    .is_some_and(|st| st.ends_with("WANIPConnection:1"))
            })
            .expect("WANIPConnection block");
        assert_eq!(
            xml_element(ipconn, "controlURL").as_deref(),
            Some("&/ctl/IPConn"),
            "XML-escaped controlURL is unescaped"
        );
        assert!(xml_element(DEVICE_XML, "URLBase")
            .is_some_and(|b| b == "http://192.168.1.1:5000"));
    }

    #[test]
    fn control_url_resolution_covers_the_igd_shapes() {
        let base = parse_http_url("http://192.168.1.1:5000/rootDesc.xml")
            .expect("base");
        assert_eq!(
            resolve_control_url(&base, "/ctl/IPConn"),
            "http://192.168.1.1:5000/ctl/IPConn"
        );
        assert_eq!(
            resolve_control_url(&base, "ipc/conn"),
            "http://192.168.1.1:5000/ipc/conn",
            "relative controlURL merges into the base path's directory"
        );
        assert_eq!(
            resolve_control_url(&base, "http://192.168.1.1/abs/ctl"),
            "http://192.168.1.1/abs/ctl",
            "absolute controlURL passes through"
        );
        // URLBase (origin only) as the base keeps the same joins working.
        let origin = parse_http_url("http://192.168.1.1:5000").expect("base");
        assert_eq!(
            resolve_control_url(&origin, "/ctl/IPConn"),
            "http://192.168.1.1:5000/ctl/IPConn"
        );
    }

    #[test]
    fn soap_add_port_mapping_body_carries_the_required_args() {
        let body = soap_add_port_mapping(
            "urn:schemas-upnp-org:service:WANIPConnection:1",
            54321,
            4433,
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7)),
            300,
        );
        assert!(body.contains("<u:AddPortMapping xmlns:u=\"urn:schemas-\
            upnp-org:service:WANIPConnection:1\">"));
        assert!(body.contains("<u:NewRemoteHost></u:NewRemoteHost>"));
        assert!(body.contains("<u:NewExternalPort>54321</u:NewExternalPort>"));
        assert!(body.contains("<u:NewProtocol>UDP</u:NewProtocol>"));
        assert!(body.contains("<u:NewInternalPort>4433</u:NewInternalPort>"));
        assert!(body
            .contains("<u:NewInternalClient>192.168.1.7</u:NewInternalClient>"));
        assert!(body.contains("<u:NewEnabled>1</u:NewEnabled>"));
        let desc = "<u:NewPortMappingDescription>anywhere p2p\
                    </u:NewPortMappingDescription>";
        assert!(body.contains(desc));
        assert!(body.contains("<u:NewLeaseDuration>300</u:NewLeaseDuration>"));
    }

    #[test]
    fn soap_fault_parsing_and_igd_error_texts() {
        let fault = "<s:Envelope><s:Body><s:Fault><detail><UPnPError \
            xmlns=\"urn:schemas-upnp-org:control-1-0\">\
            <errorCode>718</errorCode>\
            <errorDescription>ConflictInMappingEntry</errorDescription>\
            </UPnPError></detail></s:Fault></s:Body></s:Envelope>";
        assert_eq!(soap_error_code(fault), Some(718));
        let success = "<s:Envelope><s:Body>\
            <u:AddPortMappingResponse \
            xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"/>\
            </s:Body></s:Envelope>";
        assert_eq!(soap_error_code(success), None, "success envelope");
        assert_eq!(igd_error_text(718), "ConflictInMappingEntry");
        assert_eq!(igd_error_text(725), "OnlyPermanentLeasesSupported");
    }

    #[test]
    fn random_igd_port_stays_in_range() {
        for _ in 0..1000 {
            let port = random_igd_port();
            assert!(
                (IGD_PORT_MIN..=IGD_PORT_MAX).contains(&port),
                "{port} out of range"
            );
        }
    }

    /// The fake servers' counterpart of `http_read_response`: one HTTP
    /// request (head + Content-Length body) off the stream, returned whole.
    async fn read_http_request(
        stream: &mut tokio::net::TcpStream,
    ) -> Option<String> {
        let mut buf: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            let n = stream.read(&mut chunk).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
            if buf.len() > 64 * 1024 {
                return None;
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
        let content_length = http_header(&head, "CONTENT-LENGTH")
            .and_then(|v| v.parse::<usize>().ok())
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
        Some(head + &String::from_utf8_lossy(&body))
    }

    /// `igd_map_via` against a loopback TCP fake playing the router's SOAP
    /// endpoint: GetExternalIPAddress (203.0.113.1) then AddPortMapping
    /// (200). This skips live SSDP multicast by design — discovery is
    /// covered by the string-level test above.
    #[tokio::test]
    async fn igd_map_via_fake_soap_server() {
        let add_count = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake igd");
        let addr = listener.local_addr().unwrap();
        let sink = Arc::clone(&add_count);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let sink = Arc::clone(&sink);
                tokio::spawn(async move {
                    let Some(request) = read_http_request(&mut stream).await
                    else {
                        return;
                    };
                    let (status, body) = if request.contains(
                        "GetExternalIPAddress",
                    ) {
                        (
                            200,
                            "<s:Envelope><s:Body>\
                             <u:GetExternalIPAddressResponse xmlns:u=\"x\">\
                             <u:NewExternalIPAddress>203.0.113.1\
                             </u:NewExternalIPAddress>\
                             </u:GetExternalIPAddressResponse>\
                             </s:Body></s:Envelope>"
                                .to_string(),
                        )
                    } else {
                        sink.fetch_add(1, Ordering::SeqCst);
                        (
                            200,
                            "<s:Envelope><s:Body>\
                             <u:AddPortMappingResponse xmlns:u=\"x\"/>\
                             </s:Body></s:Envelope>"
                                .to_string(),
                        )
                    };
                    let response = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Type: text/xml\r\n\
                         Content-Length: {}\r\nConnection: close\r\n\r\n\
                         {body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        });
        let control_url = format!("http://{addr}/ctl/IPConn");
        let mapping = igd_map_via(
            &control_url,
            "urn:schemas-upnp-org:service:WANIPConnection:1",
            Some(54321),
            4433,
            Duration::from_secs(300),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7)),
        )
        .await
        .expect("igd mapping");
        assert_eq!(mapping.external, "203.0.113.1:54321".parse().unwrap());
        assert_eq!(mapping.internal_port, 4433);
        assert_eq!(mapping.via, MappingVia::Igd);
        assert_eq!(mapping.lease, Duration::from_secs(300));
        let MappingState::Igd {
            control_url: stored,
            permanent,
            ..
        } = &mapping.state
        else {
            panic!("igd mapping must carry its control URL");
        };
        assert_eq!(stored, &control_url);
        assert!(!permanent);
    }

    /// 718 ConflictInMappingEntry on the first random port → exactly one
    /// retry with a fresh random port; 725 → one retry asking for a
    /// permanent lease (lease 0), which the renewal path must keep asking
    /// for.
    #[tokio::test]
    async fn igd_retries_on_conflict_and_permanent_lease() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fake igd");
        let addr = listener.local_addr().unwrap();
        let add_seen: Arc<Mutex<Vec<String>>> =
            Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&add_seen);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let sink = Arc::clone(&sink);
                tokio::spawn(async move {
                    let Some(request) = read_http_request(&mut stream).await
                    else {
                        return;
                    };
                    let (status, resp) = if request
                        .contains("GetExternalIPAddress")
                    {
                        (
                            200,
                            "<u:NewExternalIPAddress>203.0.113.1\
                             </u:NewExternalIPAddress>".to_string(),
                        )
                    } else {
                        // The SOAP body rides the request tail; the port
                        // argument is extractable from it.
                        let body_start = request
                            .find("\r\n\r\n")
                            .map(|i| i + 4)
                            .unwrap_or(request.len());
                        sink.lock()
                            .unwrap()
                            .push(request[body_start..].to_string());
                        let adds = sink.lock().unwrap().len();
                        // 1st add: 718; 2nd add: 725; 3rd add: success.
                        match adds {
                            1 => fault_response(718),
                            2 => fault_response(725),
                            _ => (
                                200,
                                "<u:AddPortMappingResponse xmlns:u=\"x\"/>"
                                    .to_string(),
                            ),
                        }
                    };
                    let response = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\n\
                         Connection: close\r\n\r\n{resp}",
                        resp.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        });
        fn fault_response(code: u32) -> (u16, String) {
            (
                500,
                format!(
                    "<s:Fault><detail><UPnPError><errorCode>{code}\
                     </errorCode></UPnPError></detail></s:Fault>"
                ),
            )
        }

        let mapping = igd_map_via(
            &format!("http://{addr}/ctl/IPConn"),
            "urn:schemas-upnp-org:service:WANIPConnection:1",
            None,
            4433,
            Duration::from_secs(300),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 7)),
        )
        .await
        .expect("igd mapping after retries");
        assert_eq!(
            mapping.external.ip(),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1))
        );
        assert_eq!(
            mapping.lease,
            Duration::from_secs(u64::from(LEASE_MAX_SECS)),
            "permanent lease maps to the lease ceiling for renewal pacing"
        );
        let adds = add_seen.lock().unwrap().clone();
        assert_eq!(adds.len(), 3, "718 retry + 725 retry + success");
        assert!(adds[0].contains("<u:NewLeaseDuration>300"));
        assert!(adds[2].contains("<u:NewLeaseDuration>0"),
            "permanent-lease retry asks for lease 0");
        let MappingState::Igd { permanent, .. } = &mapping.state else {
            panic!("igd state");
        };
        assert!(permanent, "renewals must keep asking for lease 0");
        // The conflict retry uses a DIFFERENT random port.
        let first_port = adds[0]
            .split_once("<u:NewExternalPort>")
            .and_then(|(_, rest)| rest.split('<').next())
            .and_then(|v| v.parse::<u16>().ok())
            .expect("first port");
        let second_port = adds[1]
            .split_once("<u:NewExternalPort>")
            .and_then(|(_, rest)| rest.split('<').next())
            .and_then(|v| v.parse::<u16>().ok())
            .expect("second port");
        assert_ne!(first_port, second_port);
    }

    // --- Default-gateway parsers (pure; portable across test hosts) ---

    #[test]
    fn macos_route_output_parser() {
        let output = b"   route to: default\n\
             destination: default\n\
             gateway: 192.168.1.1\n\
             interface: en0\n";
        assert_eq!(
            parse_macos_route_output(output),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
        );
        // A v6-only default (gateway fe80::1) must not be returned: the
        // mapping protocols are v4 NAT44 operations.
        let v6 = b"gateway: fe80::1\ninterface: en0\n";
        assert_eq!(parse_macos_route_output(v6), None);
        assert_eq!(parse_macos_route_output(b"no gateway line"), None);
    }

    #[test]
    fn proc_net_route_parser() {
        let table = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\t\
Metric\tMask\tMTU\tWindow\tIRTT\n\
eth0\t00000000\tC0A80101\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
eth0\tC0A80000\t00000000\t0001\t0\t0\t100\tFFF000\t0\t0\t0\n";
        assert_eq!(
            parse_proc_net_route(table),
            Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)))
        );
        // No default route row → None.
        let none = "Iface\tDestination\tGateway\neth0\tC0A80000\t00000000\n";
        assert_eq!(parse_proc_net_route(none), None);
    }

    #[test]
    fn lease_clamping() {
        assert_eq!(
            clamp_lease(Duration::from_secs(300)),
            Duration::from_secs(300)
        );
        assert_eq!(
            clamp_lease(Duration::from_secs(1_000_000)),
            Duration::from_secs(86400),
            "lease clamped ≤ 86400 (security posture)"
        );
        assert_eq!(
            clamp_lease(Duration::from_secs(1)),
            Duration::from_secs(30),
            "a too-short lease cannot thrash renewals"
        );
        assert_eq!(clamp_granted_lease(1_000_000), Duration::from_secs(86400));
        assert!(clamp_granted_lease(0).is_zero(), "zero stays zero");
    }
}
