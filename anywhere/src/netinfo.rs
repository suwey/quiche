// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! Network-plane snapshot of this host — v4 and v6 addresses plus a
//! NAT-type verdict — taken at engine startup and re-taken whenever the
//! uplink changes ([`watch`]; a Wi-Fi↔cellular switch on Android restarts
//! neither VpnService nor the engine, so a one-shot probe would leave the
//! app showing the previous network forever).
//!
//! The result lands in `engine_status.json` (the Android app renders it next
//! to the Web UI URL), in the info log, and nowhere else — it is
//! diagnostics, not routing state, so nothing in the data path reads it back.
//!
//! The cone/symmetric split needs **two** STUN servers that both answer: one
//! mapping cannot separate endpoint-independent from endpoint-dependent
//! filtering, and that distinction is what decides whether hole punching can
//! work at all (`docs/p2p.md` §5.2 — a double-symmetric pair is expected to
//! fall through to `fallback`, by design). Servers come from any configured
//! `stun_servers` (p2p outbounds, `[inbounds.p2p_hub]`); with none configured
//! [`DEFAULT_STUN_SERVERS`] is used.
//!
//! A note on interpreting `no-stun-answer`: it means "these servers did not
//! reply", never "UDP is filtered" — public STUN endpoints go stale and rate
//! limit. Measured on the same CN line: `stun.qq.com` and `stun.miwifi.com`
//! answer neither TCP nor UDP, while Google's, Twilio's and aebc's answer
//! UDP fine. A self-hosted STUN (or the STUN on your own TURN server) is
//! what makes this field informative on a network that filters the defaults.
//!
//! Requests go out through [`crate::outbound::common::bind_udp_bypass`] for
//! the same reason the p2p engine does — a socket routed into our own TUN
//! would report the TUN's address as the mapping — and, like `p2p/sock.rs`,
//! **one socket per address family**: an AF_INET socket cannot reach a v6
//! server at all, so a single wildcard socket silently loses half the list.

use std::collections::HashSet;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::time::Duration;

use futures_util::future::join_all;
use serde::Deserialize;
use serde::Serialize;

use crate::cache::SharedSink;
use crate::cache::StatusEvent;
use crate::config::Config;
use crate::inbound::tun::UPLINK_PROBE_V4;
use crate::inbound::tun::UPLINK_PROBE_V6;
use crate::inbound::tun::TunConfig;
use crate::inbound::tun::uplink_source_addr;
use crate::p2p::candidate::HostAddr;
use crate::p2p::candidate::gather_local_candidates;
use crate::p2p::candidate::interface_hosts;
use crate::p2p::resolve_stun_servers_via;
use crate::p2p::stun::binding_discovery;

/// Fallback servers when no config names any. Re-measured 2026-12-16
/// from a CN telecom home line (two UDP Binding rounds over ~40
/// candidates). The three chosen answer in both rounds, in three
/// distinct networks, ordered by RTT: `stun.chat.bilibili.com` →
/// ChinaNet IDC pool (106.12.251.52 etc., ~20 ms) — the only domestic
/// responder, hence the only one that can be trusted to answer from
/// CN cellular too; `global.stun.twilio.com` → AWS Singapore
/// (18.141.157.x / 13.229.255.29 rotate, ~70 ms); `stun.l.google.com`
/// → 74.125.250.129 (~150 ms) — the only one with a real AAAA
/// (`2001:4860:4864:5:8000::1` answered our v6 Binding), so the v6
/// half of the probe rides on it. The split needs servers that are
/// *different endpoints*: `resolve_stun_servers_via` takes one address
/// per name and all five `stunN.l.google.com` names resolve to
/// 74.125.250.129, so three google names would fake an "agreeing"
/// count of three off one machine. Rejected: `stun.voip.aebc.com`
/// (answered, ~170 ms, but AS25668 single-provider in Canada — the
/// same overseas-UDP class that left the cellular probe at 1/3),
/// `stun.voipbuster.com` / `stun.pjsip.org` (answered, NL/UK, 220+ ms
/// — no coverage edge), `stun.ekiga.net` / `stun.1und1.de` /
/// `stun.counterpath.com` / `stun.ddns.net` / `stun.antisip.com`
/// (resolved, never answered), `stun.qq.com` / `stun.miwifi.com` (no
/// answer on TCP or UDP), `stun.sipgate.net`, and a long tail
/// (`stun.stunprotocol.org`, `stun.163.com`, `stun.alwaysdata.net`,
/// `stun.iptel.org`, `stun.jitsi.net`, `stun.sogou.com`,
/// `stun.aliyun.com`, both `*.services.mozilla.com`) that is NXDOMAIN
/// on the system resolver *and* AliDNS *and* 8.8.8.8 — dead records,
/// not pollution. Hostnames beat literals here: twilio and bilibili
/// round-robin across their pools (two AWS IPs and seven IDC IPs
/// seen within minutes), so an IP would pin one node and rot on
/// rotation, while the bypass-DNS-then-getaddrinfo path resolved
/// every live name on this line.
const DEFAULT_STUN_SERVERS: [&str; 3] = [
    "stun.chat.bilibili.com:3478",
    "global.stun.twilio.com:3478",
    "stun.l.google.com:19302",
];

/// Per-server Binding budget. `stun.rs` runs three attempts with
/// 250/500/1000ms receive windows, so anything below their 1750ms sum
/// truncates the last retransmit and reports a silent server twice over.
const SERVER_BUDGET: Duration = Duration::from_millis(2000);

/// Hard cap on the whole probe — server-name resolution included.
const PROBE_BUDGET: Duration = Duration::from_secs(6);

/// Interval between uplink-fingerprint polls in [`watch`]. A poll is two
/// route lookups (bind + UDP connect, nothing ever sent), so it is cheap
/// enough to run forever; the expensive part (DNS + STUN) only runs when
/// the fingerprint actually changed.
const WATCH_INTERVAL: Duration = Duration::from_secs(5);

/// Minimum spacing between two real probes. Wi-Fi↔cellular failover flaps
/// the default route several times before settling; without a floor every
/// blip would cost a STUN round.
const MIN_PROBE_GAP: Duration = Duration::from_secs(10);

/// Verdict of the startup probe. Serialized in kebab-case so the Android UI
/// can show it verbatim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NatType {
    /// A global v4 is bound on the host itself (or STUN maps us to exactly
    /// that) — no NAT in front, peers can reach us directly.
    #[serde(rename = "public")]
    Public,
    /// Every answering server saw the same global mapping: the NAT is
    /// endpoint-independent, hole punching is viable.
    #[serde(rename = "endpoint-independent")]
    Independent,
    /// Servers saw different mappings: endpoint-dependent filtering, punch
    /// is expected to fail and the fallback path carries the traffic.
    #[serde(rename = "endpoint-dependent")]
    Symmetric,
    /// The mapping is itself private — another NAT sits in front of us
    /// (double NAT, e.g. a routed ONT ahead of the router).
    #[serde(rename = "double-nat")]
    Chained,
    /// No server answered. NOT a claim that UDP is filtered — see the module
    /// note. Means "unclassified with these servers".
    #[serde(rename = "no-stun-answer")]
    Unanswered,
    /// Fewer than two servers answered, so the independent/dependent split
    /// is undetermined.
    #[serde(rename = "unknown")]
    Unknown,
}

/// The snapshot Kotlin and the log both read.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NetInfo {
    /// Primary local v4: a global one when bound, else the LAN address.
    pub ipv4: Option<String>,
    /// Peer-usable global v6: the STUN-observed address when a v6 server
    /// answered (a path that rewrites v6 makes the interface address
    /// unreachable), else the enumerated global unicast. ULA and link-local
    /// are never reported — a peer cannot route to either.
    pub ipv6: Option<String>,
    /// STUN's view of our v4 (None when nothing answered).
    pub mapped: Option<String>,
    /// STUN's view of our v6 (None when no v6 server answered). When this
    /// differs from `ipv6`, the path rewrites v6 and only the observed
    /// address is reachable by a peer.
    pub mapped_v6: Option<String>,
    pub nat: NatType,
    /// When this snapshot was taken (local RFC 3339). A UI that caches the
    /// line needs it to tell a re-probe from a stale read after a network
    /// switch — without it, "the app is not refreshing" and "the engine is
    /// not re-probing" look identical.
    pub probed_at: String,
    /// One-line English summary, parameterized — the same `key + detail`
    /// split the config-error contract uses, so a UI can localize the `nat`
    /// token and keep this as the fallback line.
    pub detail: String,
}

impl NatType {
    /// Stable display token (mirrors the serde spelling; kept explicit so
    /// renaming a variant cannot silently change what the app shows).
    pub fn label(self) -> &'static str {
        match self {
            NatType::Public => "public",
            NatType::Independent => "endpoint-independent",
            NatType::Symmetric => "endpoint-dependent",
            NatType::Chained => "double-nat",
            NatType::Unanswered => "no-stun-answer",
            NatType::Unknown => "unknown",
        }
    }
}

/// `Ipv4Addr::is_private` covers RFC 1918 only. CGNAT space (RFC 6598) is
/// treated as private here too — that is precisely the case that hides
/// another NAT layer behind an apparently public mapping.
fn is_private_v4(v4: Ipv4Addr) -> bool {
    v4.is_private() || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64)
}

/// Every `stun_servers` entry the config names, in declaration order,
/// deduped. Empty result means "nothing configured" → the caller falls back
/// to [`DEFAULT_STUN_SERVERS`].
pub fn configured_servers(config: &Config) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut push = |list: &Option<Vec<String>>| {
        let Some(list) = list else { return };
        for server in list {
            if seen.insert(server.clone()) {
                out.push(server.clone());
            }
        }
    };
    for outbound in &config.outbounds {
        push(&outbound.stun_servers);
    }
    for inbound in &config.inbounds {
        if let Some(hub) = &inbound.p2p_hub {
            push(&hub.stun_servers);
        }
    }
    out
}

/// Everything the snapshot needs from the config, resolved on the caller's
/// thread before the probe is spawned (the engine's `Config` is borrowed, not
/// `'static`, so the task cannot reach into it).
pub struct ProbeTarget {
    /// `stun_servers` from the config; empty means "use the defaults".
    pub servers: Vec<String>,
    /// Interfaces to skip (the TUN's own name, p2p `exclude_ifaces`).
    pub exclude_ifaces: Vec<String>,
    /// The engine's own tunnel addresses, never reportable as host addresses.
    pub tunnel_addrs: Vec<IpAddr>,
}

/// Interface names and addresses that belong to the engine's own tunnel,
/// derived through `TunConfig` — the same conversion the TUN inbound uses,
/// which is where the defaults live (`addr` → `10.0.0.1/24`, `name` →
/// `tun0`). Reading the resolved struct instead of the raw config fields is
/// what makes the exclusion identical whether the operator wrote them, left
/// them default, or (as on Android, where Kotlin establishes `10.0.0.1/24`
/// unconditionally) has no `addr` in the file at all.
impl ProbeTarget {
    pub fn from_config(config: &Config) -> Self {
        let mut exclude_ifaces: Vec<String> = Vec::new();
        let mut tunnel_addrs: Vec<IpAddr> = Vec::new();
        let mut push_iface = |name: &str| {
            if !name.is_empty()
                && !exclude_ifaces.iter().any(|seen| seen == name)
            {
                exclude_ifaces.push(name.to_string());
            }
        };
        for inbound in &config.inbounds {
            if inbound.type_ == "tun" {
                // A malformed section yields no exclusions and is refused by
                // the engine elsewhere; never fatal here.
                if let Ok(tun) = TunConfig::from_inbound_config(inbound) {
                    tunnel_addrs.push(tun.addr);
                    if let Some(v6) = tun.v6_addr {
                        tunnel_addrs.push(IpAddr::V6(v6));
                    }
                    push_iface(&tun.name);
                }
            }
            if let Some(hub) = &inbound.p2p_hub {
                for iface in hub.exclude_ifaces.iter().flatten() {
                    push_iface(iface);
                }
            }
        }
        for outbound in &config.outbounds {
            for iface in outbound.exclude_ifaces.iter().flatten() {
                push_iface(iface);
            }
        }
        Self {
            servers: configured_servers(config),
            exclude_ifaces,
            tunnel_addrs,
        }
    }
}

/// Run the snapshot. Never fails: every error path degrades the verdict.
///
/// `dns_plain` is the same plain-upstream list the runner builds for geo
/// refresh; pass it empty only when there is no DNS plane to speak of. On
/// Android the VPN is already up before the engine starts, so omitting it
/// means every hostname STUN entry resolves to a fake-ip and the probe can
/// only ever report `no-stun-answer`.
pub async fn probe(
    target: &ProbeTarget, dns_plain: &[SocketAddr],
) -> NetInfo {
    let servers: Vec<String> = if target.servers.is_empty() {
        DEFAULT_STUN_SERVERS.iter().map(|s| (*s).to_string()).collect()
    } else {
        target.servers.clone()
    };
    let hosts = Hosts::collect(target);

    // Route lookup first, enumeration second: `hosts` alone mispicks on
    // Android (a live `rmnet_dataN` /32 sorts ahead of the WLAN address, and
    // before the tunnel skip was added even `tun0` did).
    let (route_v4, route_v6) = route_sources(dns_plain).await;
    let local_v4 = route_v4.or_else(|| hosts.v4());
    let local_v6 = route_v6.or_else(|| hosts.v6());
    let via = match (route_v4, route_v6) {
        (Some(_), Some(_)) => "route",
        (None, None) => "enumeration",
        _ => "mixed",
    };

    // Server-name resolution is inside the budget: a polluted resolver
    // would otherwise hold the probe open past the timeout.
    let found = match tokio::time::timeout(
        PROBE_BUDGET,
        discover(&servers, dns_plain),
    )
    .await
    {
        Ok(found) => found,
        Err(_) => Discovery {
            v4_answers: 0,
            v4_mapped: Vec::new(),
            tried: servers.len(),
            v6_mapped: None,
        },
    };

    let (nat, mapped_ip) =
        classify(found.v4_answers, &found.v4_mapped, local_v4);
    let detail = describe(
        nat,
        mapped_ip,
        local_v6,
        found.v6_mapped,
        found.v4_answers,
        found.tried,
    );

    log::info!(
        "net: via={via} v4={} v6={} mapped={} {}",
        local_v4.map(|ip| ip.to_string()).unwrap_or_else(|| "-".into()),
        local_v6.map(|ip| ip.to_string()).unwrap_or_else(|| "-".into()),
        mapped_ip.map(|ip| ip.to_string()).unwrap_or_else(|| "-".into()),
        detail,
    );

    NetInfo {
        ipv4: local_v4.map(|ip| ip.to_string()),
        // What a peer should actually dial: on a v6-rewriting path that is
        // STUN's answer rather than the interface address; `detail` names
        // both, so the local one is never lost.
        ipv6: found.v6_mapped.or(local_v6).map(|ip| ip.to_string()),
        mapped: mapped_ip.map(|ip| ip.to_string()),
        mapped_v6: found.v6_mapped.map(|ip| ip.to_string()),
        probed_at: chrono::Local::now().to_rfc3339(),
        nat,
        detail,
    }
}

/// Pick a public target for one family's route lookup: a configured plain DNS
/// upstream when there is one (public resolvers by definition, and the same
/// ones the engine will use anyway), else the TUN layer's uplink probe
/// constant.
fn route_target(dns_plain: &[SocketAddr], want_v6: bool) -> SocketAddr {
    dns_plain
        .iter()
        .find(|addr| addr.is_ipv6() == want_v6)
        .copied()
        .unwrap_or_else(|| {
            let (_, target) =
                if want_v6 { UPLINK_PROBE_V6 } else { UPLINK_PROBE_V4 };
            target.parse().expect("literal uplink probe target")
        })
}

/// Route-selected source address per family — the primary pick, ahead of any
/// enumeration. Each lookup is a bind + UDP connect (no datagram leaves), so
/// this is effectively instant; a family without a route yields `None` and the
/// enumeration fallback decides.
async fn route_sources(
    dns_plain: &[SocketAddr],
) -> (Option<IpAddr>, Option<IpAddr>) {
    let v4 = uplink_source_addr(route_target(dns_plain, false));
    let v6 = uplink_source_addr(route_target(dns_plain, true));
    let (v4, v6) = tokio::join!(v4, v6);
    (v4, v6)
}

/// The watcher's comparison key: what the routing table answers for the
/// default route right now, per family. Interface enumeration is
/// deliberately *not* part of it — IPv6 privacy extensions rotate temporary
/// addresses on perfectly healthy networks (seen on macOS and Android), and
/// every rotation would read as a network change and burn a STUN round.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Fingerprint {
    v4: Option<IpAddr>,
    v6: Option<IpAddr>,
}

/// Pure: build the key from the route-selected source addresses.
fn fingerprint(v4: Option<IpAddr>, v6: Option<IpAddr>) -> Fingerprint {
    Fingerprint { v4, v6 }
}

impl std::fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown = |ip: Option<IpAddr>| {
            ip.map(|v| v.to_string()).unwrap_or_else(|| "-".into())
        };
        write!(f, "v4 {} v6 {}", shown(self.v4), shown(self.v6))
    }
}

/// Route-only view of the network — no DNS, no STUN, no packets leave the
/// host, so this is safe to poll every few seconds.
async fn route_fingerprint(dns_plain: &[SocketAddr]) -> Fingerprint {
    let (v4, v6) = route_sources(dns_plain).await;
    fingerprint(v4, v6)
}

/// Pure half of the debounce: a re-probe is due when the uplink differs
/// from what the last snapshot was taken on **and** the minimum gap has
/// passed. Comparing against the last *probed* fingerprint (rather than the
/// previous tick) is what makes a flap that settles back — A→B→A — a no-op.
fn reprobe_due(
    probed: &Fingerprint, now: &Fingerprint, since_probe: Duration,
) -> bool {
    now != probed && since_probe >= MIN_PROBE_GAP
}

/// The engine's single netinfo task: snapshot immediately, then re-snapshot
/// on every uplink change.
///
/// The first probe runs at once so the app's network line appears without
/// waiting for a poll tick; the loop thereafter polls only the route
/// decision and pays for [`probe`] (DNS + STUN) when the fingerprint moved,
/// at most once per [`MIN_PROBE_GAP`]. Task lifetime is the runner's: it is
/// spawned onto the shutdown-aborted `tasks` list on desktop and dies with
/// the runtime on Android, so an in-process reload cannot leave a stale
/// watcher emitting old-network snapshots into the new engine's status.
pub async fn watch(
    target: ProbeTarget, dns_plain: Vec<SocketAddr>, sink: SharedSink,
) {
    let mut probed = route_fingerprint(&dns_plain).await;
    let mut last_probe = tokio::time::Instant::now();
    sink.emit(StatusEvent::Net(probe(&target, &dns_plain).await));
    let mut ticker = tokio::time::interval(WATCH_INTERVAL);
    loop {
        ticker.tick().await;
        let now = route_fingerprint(&dns_plain).await;
        if !reprobe_due(&probed, &now, last_probe.elapsed()) {
            continue;
        }
        log::info!(
            "net: uplink changed ({probed} -> {now}), re-probing snapshot"
        );
        sink.emit(StatusEvent::Net(probe(&target, &dns_plain).await));
        probed = now;
        last_probe = tokio::time::Instant::now();
    }
}

/// Enumerated host addresses plus everything that must never be presented as
/// "this device's address".
struct Hosts {
    enumerated: Vec<HostAddr>,
    /// Point-to-point links (our own TUN and any third-party tunnel —
    /// Android's VpnService interface, Linux `tun0`, macOS `utun`) plus the
    /// addresses the engine configured for its own tunnel.
    excluded: HashSet<IpAddr>,
    iface_filter: Vec<String>,
}

impl Hosts {
    fn collect(target: &ProbeTarget) -> Self {
        let enumerated = interface_hosts(&target.exclude_ifaces);
        let excluded = enumerated
            .iter()
            .filter(|host| host.pointopoint)
            .map(|host| host.ip)
            .chain(target.tunnel_addrs.iter().copied())
            .collect();
        Self {
            enumerated,
            excluded,
            iface_filter: target.exclude_ifaces.clone(),
        }
    }

    fn usable(&self, ip: &IpAddr) -> bool {
        !self.excluded.contains(ip)
    }

    /// Primary local v4 for display.
    ///
    /// A global v4 bound on the host (a router holding its own WAN address)
    /// wins: [`gather_local_candidates`] deliberately drops it because the
    /// punch path learns that from STUN anyway, but for a snapshot it *is*
    /// the answer. Everything else comes from the tested gathering path,
    /// which already excludes loopback, link-local and 169.254/16.
    fn v4(&self) -> Option<IpAddr> {
        let bound_public = self
            .enumerated
            .iter()
            .find(|host| {
                self.usable(&host.ip)
                    && matches!(host.ip, IpAddr::V4(v4) if !is_private_v4(v4) && !v4.is_loopback())
            })
            .map(|host| host.ip);
        bound_public.or_else(|| {
            gather_local_candidates(&self.iface_filter)
                .into_iter()
                .find(|c| c.addr.is_ipv4() && self.usable(&c.addr.ip()))
                .map(|c| c.addr.ip())
        })
    }

    /// Global-unicast v6, same predicate the candidate path uses, with tunnel
    /// addresses dropped. Without that drop the first Android run reported
    /// `10.0.0.1` — the VpnService address sorts ahead of the WLAN one.
    fn v6(&self) -> Option<IpAddr> {
        gather_local_candidates(&self.iface_filter)
            .into_iter()
            .find(|c| c.addr.is_ipv6() && self.usable(&c.addr.ip()))
            .map(|c| c.addr.ip())
    }
}

/// What the STUN round got. Only the v4 mappings drive the verdict — "NAT
/// type" is a v4 question — while a v6 answer merely confirms the v6 plane
/// reaches the public internet (the local GUA already implies no NAT).
struct Discovery {
    v4_answers: usize,
    v4_mapped: Vec<IpAddr>,
    /// Servers whose names resolved (answered or not).
    tried: usize,
    /// The v6 source a STUN server actually saw — when it differs from the
    /// enumerated interface address, the network rewrites v6 and any
    /// directly-addressed v6 candidate is a lie.
    v6_mapped: Option<IpAddr>,
}

/// One Binding request per server, concurrent within a family, so a dead
/// server costs one budget window instead of serializing the probe.
async fn discover(
    servers: &[String], dns_plain: &[SocketAddr],
) -> Discovery {
    let resolved = resolve_stun_servers_via(servers, dns_plain).await;
    let mut found = Discovery {
        v4_answers: 0,
        v4_mapped: Vec::new(),
        tried: resolved.len(),
        v6_mapped: None,
    };
    if resolved.is_empty() {
        return found;
    }
    // Family-split sockets: see the module note — one wildcard socket cannot
    // carry both families.
    for want_v6 in [false, true] {
        let family: Vec<SocketAddr> = resolved
            .iter()
            .copied()
            .filter(|addr| addr.is_ipv6() == want_v6)
            .collect();
        if family.is_empty() {
            continue;
        }
        let socket = match crate::outbound::common::bind_udp_bypass(
            crate::outbound::common::wildcard_bind_addr_for(family[0]),
        )
        .await
        {
            Ok(socket) => socket,
            Err(e) => {
                log::debug!("netinfo: v6={want_v6} bypass bind failed: {e}");
                continue;
            },
        };
        // Single-element slices materialized up front: each future must own a
        // reference that outlives the await below. Per-server calls are the
        // point — `binding_discovery` dedupes, which would otherwise collapse
        // "two servers agree" into the same shape as "one server answered".
        let singles: Vec<[SocketAddr; 1]> =
            family.iter().map(|server| [*server]).collect();
        let queries = singles.iter().map(|one| {
            binding_discovery(&socket, one.as_slice(), SERVER_BUDGET)
        });
        for (server, result) in family.iter().zip(join_all(queries).await) {
            let Some(addr) =
                result.ok().and_then(|addrs| addrs.first().copied())
            else {
                continue;
            };
            if server.is_ipv6() {
                log::debug!("netinfo: v6 server {server} answers as {addr}");
                found.v6_mapped = Some(addr.ip());
            } else {
                found.v4_answers += 1;
                found.v4_mapped.push(addr.ip());
            }
        }
    }
    found
}

/// Map (answers, mappings, local address) onto a verdict. Pure, so the split
/// is unit-testable without a network.
fn classify(
    answers: usize, mapped: &[IpAddr], local_v4: Option<IpAddr>,
) -> (NatType, Option<IpAddr>) {
    if answers == 0 || mapped.is_empty() {
        return (NatType::Unanswered, None);
    }
    let distinct: HashSet<IpAddr> = mapped.iter().copied().collect();
    let first = mapped[0];
    // Disagreement outranks the local comparison, which would otherwise
    // call a public-bound host "direct".
    if distinct.len() > 1 {
        return (NatType::Symmetric, Some(first));
    }
    if local_v4 == Some(first) {
        return (NatType::Public, Some(first));
    }
    if let IpAddr::V4(v4) = first
        && is_private_v4(v4)
    {
        return (NatType::Chained, Some(first));
    }
    if answers < 2 {
        return (NatType::Unknown, Some(first));
    }
    (NatType::Independent, Some(first))
}

fn describe(
    nat: NatType, mapped: Option<IpAddr>, local_v6: Option<IpAddr>,
    v6_mapped: Option<IpAddr>, answers: usize, tried: usize,
) -> String {
    let head = match nat {
        NatType::Public => format!(
            "{} is bound on this host — no NAT",
            mapped_display(mapped)
        ),
        NatType::Independent => format!(
            "{answers}/{tried} STUN servers agree on {} — \
             endpoint-independent, punching viable",
            mapped_display(mapped)
        ),
        NatType::Symmetric => format!(
            "STUN servers disagree about our mapping (first: {}) — \
             endpoint-dependent, expect punch to fall back",
            mapped_display(mapped)
        ),
        NatType::Chained => format!(
            "STUN mapped us to {}, still private — another NAT in front",
            mapped_display(mapped)
        ),
        NatType::Unanswered => format!(
            "no answer from any of {tried} STUN server(s) — NAT type \
             unclassified (this does not prove UDP is filtered; configure a \
             server you run)"
        ),
        NatType::Unknown => format!(
            "{} from {answers} server only — cone vs symmetric needs two \
             answers",
            mapped_display(mapped)
        ),
    };
    let v6 = match (local_v6, v6_mapped) {
        // Same /64 is not a rewrite: hosts routinely hold several addresses
        // in one prefix (RFC 8981 temporary addresses on macOS and Linux),
        // and every one of them is reachable. Only a different prefix means
        // the path is translating, in which case a peer must be handed the
        // observed address.
        (Some(v6), Some(seen)) if !same_v6_prefix(v6, seen) => format!(
            "; v6 {v6} but egress seen as {seen} — v6 is rewritten, only the \
             observed address is reachable"
        ),
        (Some(v6), Some(seen)) => {
            format!("; v6 {v6} global, STUN-confirmed (egress {seen})")
        },
        (Some(v6), None) => format!("; v6 {v6} global (no NAT)"),
        (None, _) => "; no global v6".to_string(),
    };
    format!("{head}{v6}")
}

/// Top 64 bits equal — the two addresses sit in one delegated prefix.
fn same_v6_prefix(a: IpAddr, b: IpAddr) -> bool {
    match (a, b) {
        (IpAddr::V6(x), IpAddr::V6(y)) => {
            x.segments()[..4] == y.segments()[..4]
        },
        _ => false,
    }
}

fn mapped_display(mapped: Option<IpAddr>) -> String {
    mapped.map(|ip| ip.to_string()).unwrap_or_else(|| "-".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn two_servers_agreeing_on_a_public_mapping_are_independent() {
        let mapped = vec![ip("203.0.113.9"), ip("203.0.113.9")];
        let (nat, addr) = classify(2, &mapped, Some(ip("192.168.50.30")));
        assert_eq!(nat, NatType::Independent);
        assert_eq!(addr, Some(ip("203.0.113.9")));
    }

    #[test]
    fn disagreeing_mappings_are_endpoint_dependent() {
        let mapped = vec![ip("203.0.113.9"), ip("203.0.113.21")];
        assert_eq!(
            classify(2, &mapped, Some(ip("192.168.50.30"))).0,
            NatType::Symmetric
        );
    }

    #[test]
    fn a_single_answer_cannot_split_cone_from_symmetric() {
        let mapped = vec![ip("203.0.113.9")];
        assert_eq!(
            classify(1, &mapped, Some(ip("192.168.50.30"))).0,
            NatType::Unknown
        );
    }

    #[test]
    fn mapping_equal_to_the_local_address_is_public() {
        let mapped = vec![ip("203.0.113.9")];
        assert_eq!(
            classify(2, &mapped, Some(ip("203.0.113.9"))).0,
            NatType::Public
        );
    }

    #[test]
    fn cgnat_mapping_counts_as_another_nat_layer() {
        // RFC 6598 is outside Ipv4Addr::is_private — the whole point of
        // is_private_v4.
        let mapped = vec![ip("100.64.5.6"), ip("100.64.5.6")];
        assert_eq!(
            classify(2, &mapped, Some(ip("192.168.50.30"))).0,
            NatType::Chained
        );
    }

    #[test]
    fn rfc1918_mapping_also_counts_as_chained() {
        let mapped = vec![ip("10.1.2.3"), ip("10.1.2.3")];
        assert_eq!(
            classify(2, &mapped, Some(ip("192.168.50.30"))).0,
            NatType::Chained
        );
    }

    #[test]
    fn no_answer_is_unclassified_and_carries_no_mapping() {
        let (nat, addr) = classify(0, &[], Some(ip("192.168.50.30")));
        assert_eq!(nat, NatType::Unanswered);
        assert_eq!(addr, None);
    }

    #[test]
    fn unanswered_detail_does_not_claim_udp_is_blocked() {
        let info = describe(NatType::Unanswered, None, None, None, 0, 3);
        assert!(info.contains("does not prove UDP is filtered"), "{info}");
    }

    #[test]
    fn tunnel_exclusion_is_identical_for_default_and_written_addr() {
        // The whole reason the exclusions go through `TunConfig` rather than
        // the raw fields: Android's Kotlin establishes `10.0.0.1/24` whether
        // or not the config says so, so a config-only read would let the
        // tunnel address win the v4 pick on the phone.
        let defaulted = Config::from_string(
            "[[inbounds]]\ntype = \"tun\"\n\n[[outbounds]]\ntype = \
             \"direct\"\ntag = \"direct\"\n",
        )
        .expect("bare tun inbound");
        let target = ProbeTarget::from_config(&defaulted);
        assert!(
            target.tunnel_addrs.contains(&ip("10.0.0.1")),
            "{:?}",
            target.tunnel_addrs
        );

        let written = Config::from_string(
            "[[inbounds]]\ntype = \"tun\"\naddr = \"172.20.0.1/24\"\nname = \
             \"vpn0\"\n\n[[outbounds]]\ntype = \"direct\"\ntag = \"direct\"\n",
        )
        .expect("explicit tun inbound");
        let target = ProbeTarget::from_config(&written);
        assert!(
            target.tunnel_addrs.contains(&ip("172.20.0.1")),
            "{:?}",
            target.tunnel_addrs
        );
        assert!(
            target.exclude_ifaces.iter().any(|name| name == "vpn0"),
            "{:?}",
            target.exclude_ifaces
        );
    }

    #[test]
    fn route_target_follows_the_configured_family_then_the_literals() {
        let v6_only = vec!["[2400:3200::1]:53".parse::<SocketAddr>().unwrap()];
        assert_eq!(
            route_target(&v6_only, true),
            "[2400:3200::1]:53".parse::<SocketAddr>().unwrap()
        );
        // A v4 lookup with no v4 upstream falls back to the TUN probe
        // constant rather than sending a v6 socket at a v4 target.
        assert_eq!(
            route_target(&v6_only, false),
            "223.5.5.5:53".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            route_target(&[], true),
            "[2400:3200::1]:53".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn json_field_names_are_the_contract_kotlin_reads() {
        // The Android app parses these keys out of engine_status.json. A
        // rename here silently blanks the on-screen line, so the spelling is
        // asserted rather than left to the serde derive defaults.
        let info = NetInfo {
            ipv4: Some("192.168.50.108".into()),
            ipv6: Some("240e:391::1".into()),
            mapped: Some("203.0.113.9".into()),
            mapped_v6: None,
            nat: NatType::Independent,
            probed_at: "2026-12-16T07:54:53+08:00".into(),
            detail: "3/3 STUN servers agree".into(),
        };
        let json = serde_json::to_string(&info).expect("serializable");
        for key in [
            "\"ipv4\":\"192.168.50.108\"",
            "\"ipv6\":\"240e:391::1\"",
            "\"mapped\":\"203.0.113.9\"",
            "\"mapped_v6\":null",
            "\"nat\":\"endpoint-independent\"",
            "\"probed_at\":\"2026-12-16T07:54:53+08:00\"",
            "\"detail\":\"3/3 STUN servers agree\"",
        ] {
            assert!(json.contains(key), "{key} missing from {json}");
        }
    }

    #[test]
    fn second_address_in_the_same_prefix_is_not_a_rewrite() {
        // Measured 2026-12-16: macOS holds a `secured` and a `temporary`
        // address in one /64 and picks either as source. Reporting that as
        // "v6 is rewritten" is a false alarm — both are reachable.
        let info = describe(
            NatType::Independent,
            Some(ip("183.158.166.197")),
            Some(ip("240e:391:e45:a210:8a8:9135:27e0:93d8")),
            Some(ip("240e:391:e45:a210:f494:fa8f:92ae:bbcb")),
            2,
            3,
        );
        assert!(info.contains("STUN-confirmed"), "{info}");
        assert!(!info.contains("rewritten"), "{info}");
    }

    #[test]
    fn rewritten_v6_egress_is_reported_as_such() {
        let info = describe(
            NatType::Independent,
            Some(ip("203.0.113.9")),
            Some(ip("240e:391:e45:a210::1")),
            Some(ip("240e:391:1332:23a::9")),
            2,
            3,
        );
        assert!(info.contains("v6 is rewritten"), "{info}");
        assert!(info.contains("240e:391:1332:23a::9"), "{info}");
    }

    #[test]
    fn matching_v6_egress_is_reported_as_confirmed() {
        let info = describe(
            NatType::Independent,
            Some(ip("203.0.113.9")),
            Some(ip("240e:391:e45:a210::1")),
            Some(ip("240e:391:e45:a210::1")),
            2,
            3,
        );
        assert!(info.contains("STUN-confirmed"), "{info}");
        assert!(!info.contains("rewritten"), "{info}");
    }

    #[test]
    fn nat_labels_match_their_serde_spellings() {
        assert_eq!(NatType::Unanswered.label(), "no-stun-answer");
        assert_eq!(NatType::Independent.label(), "endpoint-independent");
        assert_eq!(NatType::Chained.label(), "double-nat");
    }

    #[test]
    fn fingerprint_compares_route_sources_pairwise() {
        let wifi = fingerprint(
            Some(ip("192.168.50.108")),
            Some(ip("240e:391:e45:a210::1")),
        );
        assert_eq!(
            wifi,
            fingerprint(
                Some(ip("192.168.50.108")),
                Some(ip("240e:391:e45:a210::1"))
            )
        );
        // A v4-only switch is a change even when v6 kept its source — that
        // is the measured Wi-Fi↔cellular case.
        assert_ne!(
            wifi,
            fingerprint(Some(ip("10.42.7.9")), Some(ip("240e::1")))
        );
        // Losing the v6 route entirely is a change too, and so is the
        // all-down state differing from any live network.
        assert_ne!(wifi, fingerprint(Some(ip("192.168.50.108")), None));
        assert_eq!(fingerprint(None, None), fingerprint(None, None));
        assert_ne!(fingerprint(None, None), wifi);
    }

    #[test]
    fn reprobe_needs_both_a_change_and_the_gap() {
        let a = fingerprint(Some(ip("192.168.50.108")), None);
        let b = fingerprint(Some(ip("10.42.7.9")), None);
        assert!(!reprobe_due(&a, &b, Duration::from_secs(9)));
        assert!(reprobe_due(&a, &b, MIN_PROBE_GAP));
    }

    #[test]
    fn a_flap_back_to_the_probed_network_never_reprobes() {
        // A→B→A settles on the network the snapshot was taken on: no
        // matter how long ago that probe ran, there is nothing to redo.
        let a = fingerprint(Some(ip("192.168.50.108")), None);
        assert!(!reprobe_due(&a, &a, Duration::from_secs(3600)));
    }

    #[test]
    fn fingerprint_display_marks_a_missing_family_as_dash() {
        let fp = fingerprint(Some(ip("192.168.50.108")), None);
        assert_eq!(fp.to_string(), "v4 192.168.50.108 v6 -");
        assert_eq!(
            fingerprint(None, None).to_string(),
            "v4 - v6 -",
            "all-down reads as all-down in the log"
        );
    }
}
