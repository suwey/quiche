// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! P2P UDP hole punching (anywhere↔anywhere direct sessions).
//!
//! The proxy normally routes through a relay/hub, but when two anywhere
//! peers sit behind NATs that permit it, a direct UDP path is both cheaper
//! and faster. This module is the T1 foundation of that path:
//!
//! - [`stun`] — a minimal RFC 8489 STUN client (Binding method only) that
//!   learns our NAT-reflexive address from an existing bypass socket.
//! - [`candidate`] — gathers the addresses we could offer a peer: global
//!   v6 (`V6Direct`), LAN v4 (`V4Lan`) and STUN-reflexive (`V4Reflexive`),
//!   plus the user-asserted external v4 (`V4External` — manual DNAT/DDNS,
//!   resolved from config strings per punch epoch / keepalive cycle).
//! - [`natmap`] — automatic NAT-PMP/PCP/UPnP-IGD port mapping (hub side,
//!   opt-in): asks the default gateway for a UDP mapping of the punch
//!   socket's port and hands the assigned external address back as a
//!   `V4External` candidate — the automated form of the manual DNAT.
//! - [`sock`] — the punch socket: one bypass-bound UDP socket that walks
//!   the phases `gather → probe/punch → connect` and is then released to
//!   the QUIC data plane via `Socket::try_from`.
//! - [`signal`] — candidate exchange with the hermes Worker (or a static
//!   list, for tests/pre-provisioned peers).
//! - [`engine`] — the punch engine: drives the candidate exchange and the
//!   probe race per role (leaf race + hub phase A, see the module docs for
//!   the two-phase rationale), plus the keepalive/re-punch monitor.
//!
//! Design principles carried over from the rest of anywhere:
//!
//! - **v6 first.** Global v6 ranks ahead of LAN v4 and reflexive v4
//!   (`CandidateKind::rank`); the project's dual-stack routing work
//!   (tun/platform `is_global_v6`, v6 guard routes) exists precisely
//!   because v6 endpoints punch through without NAT at all.
//! - **Every packet-carrying socket is a bypass socket.** Punch sockets are
//!   created exclusively through `outbound::common::bind_udp_bypass` — the
//!   macOS source-bind + `IP_BOUND_IF` / Linux SO_MARK / Windows
//!   `IP_UNICAST_IF` machinery. A socket bound the naive way follows the
//!   system routing table into our own TUN and self-DDoSes the relay (the
//!   2026-11-16 retry storm).
//! - **Shared-socket discipline.** STUN discovery and probing run on the
//!   same unconnected socket that later carries QUIC; every receive loop
//!   here filters strictly on its own transaction id or probe magic and
//!   silently drops anything else.

pub mod candidate;
pub mod engine;
pub mod natmap;
pub mod signal;
pub mod sock;
pub mod stun;

use std::net::SocketAddr;

pub use candidate::Candidate;
pub use candidate::CandidateKind;
pub use engine::EngineConfig;
pub use engine::EngineRole;
pub use engine::PunchEngine;
pub use engine::PunchError;
pub use engine::PunchedPath;
pub use sock::PROBE_MAGIC;
pub use sock::PunchSocket;

/// Resolve configured STUN server strings into the pre-resolved
/// `SocketAddr`s the engine config expects ([`EngineConfig::stun_servers`]).
///
/// Accepts `stun://host:port`, `stun:host:port` and bare `host:port`
/// (port defaults to 3478 per RFC 8489). Literal addresses parse directly;
/// hostnames resolve via `ToSocketAddrs` on a blocking thread (mirrors
/// `outbound::quic`'s server resolution). Partial failure is tolerated —
/// each unresolvable server is skipped with a warning — because STUN
/// discovery is never fatal (v6-direct punching needs none).
pub async fn resolve_stun_servers(servers: &[String]) -> Vec<SocketAddr> {
    resolve_stun_servers_via(servers, &[]).await
}

/// `resolve_stun_servers` with the engine's plain DNS upstreams.
///
/// The hostname branch then resolves the way the geo refresh does: a bypass
/// UDP query first (which is fake-ip-rejected by construction), system
/// resolver only as fallback. Without `dns_plain` a hostname goes straight to
/// getaddrinfo — and under our own Android TUN that query is hijacked into
/// `198.18.0.0/15`, i.e. an address no STUN server lives at, so discovery
/// answers nothing and the failure looks like a dead server. Callers that run
/// once the DNS plane exists (hub, leaf, startup snapshot) should pass the
/// same list the runner builds for geo refresh. The bypass path is
/// A-records only, so an IPv6-only STUN hostname still lands on the system
/// resolver.
pub async fn resolve_stun_servers_via(
    servers: &[String], dns_plain: &[SocketAddr],
) -> Vec<SocketAddr> {
    use std::net::ToSocketAddrs;
    const DEFAULT_STUN_PORT: u16 = 3478;

    let mut out = Vec::new();
    for server in servers {
        let trimmed = server.trim();
        let normalized = trimmed
            .strip_prefix("stun://")
            .or_else(|| trimmed.strip_prefix("stun:"))
            .unwrap_or(trimmed);
        let normalized = if normalized.rfind(':').is_none() {
            format!("{normalized}:{DEFAULT_STUN_PORT}")
        } else {
            normalized.to_string()
        };
        // Literal first (no DNS), then hostname resolution off the async
        // executor — getaddrinfo blocks for seconds on dead resolvers.
        if let Ok(addr) = normalized.parse::<SocketAddr>() {
            out.push(addr);
            continue;
        }
        // Split back into host + port: the bypass resolver takes a name and
        // the port is ours to reattach.
        let (host, port_str) = normalized
            .rsplit_once(':')
            .unwrap_or((normalized.as_str(), ""));
        let port =
            port_str.parse::<u16>().unwrap_or(DEFAULT_STUN_PORT);
        if !dns_plain.is_empty() {
            let bypass =
                crate::rules::geo::GeoRuleSet::resolve_bypass(host, dns_plain)
                    .await;
            if let Some(ip) = bypass.first() {
                out.push(SocketAddr::new(*ip, port));
                continue;
            }
        }
        let lookup = normalized.clone();
        let lookup =
            tokio::task::spawn_blocking(move || {
                lookup.to_socket_addrs()
                    .map(|it| it.collect::<Vec<SocketAddr>>())
            })
            .await;
        match lookup {
            Ok(Ok(addrs)) if !addrs.is_empty() => out.push(addrs[0]),
            Ok(Ok(_)) => {
                log::warn!("p2p: STUN server '{server}' resolved to no addresses")
            },
            Ok(Err(e)) => {
                log::warn!("p2p: STUN server '{server}' unresolvable: {e}")
            },
            Err(e) => {
                log::warn!("p2p: STUN resolution task failed for '{server}': {e}")
            },
        }
    }
    out
}

/// Address family of a socket address or punch socket.
///
/// std has no enum for this; the punch socket needs it to bind a wildcard
/// of the matching family (an AF_INET socket cannot `connect()` to a v6
/// peer and vice versa — see `outbound::common::wildcard_bind_addr_for`),
/// and candidates are classified and ranked per family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AddressFamily {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl AddressFamily {
    /// Family of a socket address.
    pub fn of(addr: std::net::SocketAddr) -> Self {
        if addr.is_ipv4() { Self::V4 } else { Self::V6 }
    }
}

#[cfg(test)]
mod tests {
    use super::AddressFamily;
    use super::resolve_stun_servers;
    use std::net::SocketAddr;

    #[test]
    fn family_of_matches_socket_addr() {
        let v4: SocketAddr = "192.168.1.7:5432".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::7]:5432".parse().unwrap();
        assert_eq!(AddressFamily::of(v4), AddressFamily::V4);
        assert_eq!(AddressFamily::of(v6), AddressFamily::V6);
    }

    #[tokio::test]
    async fn resolve_stun_servers_literals_and_default_port() {
        // Literals parse without DNS, all three accepted spellings, and a
        // missing port defaults to 3478 (RFC 8489). Hostname resolution is
        // exercised in production configs only — offline-safe here.
        let resolved = resolve_stun_servers(&[
            "stun://203.0.113.1:3478".to_string(),
            "stun:203.0.113.2:3479".to_string(),
            "203.0.113.3".to_string(),
        ])
        .await;
        let expected = [
            "203.0.113.1:3478".parse().unwrap(),
            "203.0.113.2:3479".parse().unwrap(),
            "203.0.113.3:3478".parse().unwrap(),
        ];
        assert_eq!(resolved, expected);
    }

    #[tokio::test]
    async fn resolve_stun_servers_tolerates_garbage() {
        // Unparsable entries are skipped (STUN is never fatal).
        let resolved = resolve_stun_servers(&["not an addr".to_string()]).await;
        assert!(resolved.is_empty());
    }
}
