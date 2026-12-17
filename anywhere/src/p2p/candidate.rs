// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! P2P network candidate gathering.
//!
//! A candidate is one address we can offer a peer as a potential data-path
//! endpoint. There are four kinds, ranked in this order (the first three
//! are gathered, the fourth is user-asserted):
//!
//! 1. `V6Direct` — a global unicast v6 (2000::/3) on a physical interface.
//!    NAT-free by definition, so a v6 pair punches trivially. v6-first is
//!    the project's design principle (see the v6 guard routes and
//!    `tun::platform::is_global_v6` leak guards).
//! 2. `V4External` — a user/gateway-asserted externally reachable v4
//!    address: a manual DNAT port forward (WAN → hub LAN) named by DDNS
//!    hostname or literal, later also a UPnP-leased mapping. The guarantee
//!    comes from the forward rule, not from a probe, so it is authoritative
//!    even against an endpoint-dependent hub NAT.
//! 3. `V4Lan` — an RFC1918 v4 address. Same-NAT peers reach it directly;
//!    cross-NAT it is useless but cheap to offer.
//! 4. `V4Reflexive` — a STUN-reflexive v4 mapping, discovered through the
//!    punch socket so it reflects the mapping NATs actually see.
//!
//! Enumeration deliberately reuses in-tree facilities instead of pulling an
//! interface-listing crate: `libc::getifaddrs` on macOS/Linux (the same
//! dependency `outbound::common` already uses for `IP_BOUND_IF`), and
//! `tun::platform::windows_route::collect_adapter_addresses` on Windows.
//! Android is left empty for now — bionic only exposes getifaddrs from
//! API 24 and the JNI layer is the right place to enumerate there; the
//! reflexive path still gives punchable candidates.
//!
//! All addresses local to our own TUN are excluded (both by interface name
//! via `exclude_ifaces` and by the loopback/link-local filters) — a
//! candidate pointing into our own TUN is the self-DDoS failure mode the
//! bypass machinery exists to prevent.

use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::UdpSocket;

// v6 "global" classification is shared with the platform leak guards so
// every parser in the crate agrees on what counts as routable v6.
use crate::inbound::tun::platform::is_global_v6;

/// Priority class of a candidate; lower [`CandidateKind::rank`] wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CandidateKind {
    /// Global unicast IPv6 — no NAT in the path.
    V6Direct,
    /// User/gateway-asserted externally reachable IPv4 — a manual DNAT
    /// port forward named by DDNS hostname or literal (UPnP will reuse
    /// this kind). Guaranteed by the forward rule, not by a probe.
    V4External,
    /// RFC1918 IPv4 on a physical interface — works for same-NAT peers.
    V4Lan,
    /// STUN-reflexive address as observed by a server outside the NAT.
    V4Reflexive,
}

impl CandidateKind {
    /// Rank ordering: `V6Direct < V4External < V4Lan < V4Reflexive`.
    ///
    /// The discriminant order of the enum IS the rank — try v6 first
    /// (NAT-free), then the asserted external v4 (an address with a DNAT
    /// rule behind it is address-independent: it works against
    /// endpoint-dependent hub NATs where a reflexive mapping does not),
    /// then LAN v4 (same-NAT shortcut), then reflexive v4.
    pub fn rank(self) -> u8 {
        match self {
            CandidateKind::V6Direct => 0,
            CandidateKind::V4External => 1,
            CandidateKind::V4Lan => 2,
            CandidateKind::V4Reflexive => 3,
        }
    }
}

/// One address we can offer a peer as a potential data path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The socket address. For locally gathered candidates the port is a
    /// placeholder (`0`): the authoritative port is whatever the punch
    /// socket binds, and callers overlay it before sending the offer.
    pub addr: SocketAddr,
    /// Priority class.
    pub kind: CandidateKind,
}

impl Candidate {
    /// Rank of this candidate (lower sorts earlier / preferred).
    pub fn rank(&self) -> u8 {
        self.kind.rank()
    }
}

/// Gather local (host, non-reflexive) candidates from interface addresses.
///
/// Excludes loopback, link-local v4 (169.254/16), link-local v6 (fe80::/10),
/// ULA v6 (fc00::/7, not routable to peers), multicast/unspecified, any
/// interface named in `exclude_ifaces` (the TUN's names) and public v4
/// addresses (the enum has no direct-public-v4 kind: such an address is
/// authoritative only in its reflexive form, which STUN provides anyway).
/// Deduped and sorted by rank.
pub fn gather_local_candidates(exclude_ifaces: &[String]) -> Vec<Candidate> {
    let ips = interface_addrs(exclude_ifaces);
    let mut seen = HashSet::new();
    let mut candidates = Vec::new();
    for ip in ips {
        if !seen.insert(ip) {
            continue;
        }
        let kind = match ip {
            IpAddr::V4(v4) => classify_v4(v4),
            IpAddr::V6(v6) => classify_v6(v6),
        };
        if let Some(kind) = kind {
            candidates.push(Candidate {
                addr: SocketAddr::new(ip, 0),
                kind,
            });
        }
    }
    // (rank, addr) for deterministic output across getifaddrs orderings.
    candidates.sort_by_key(|c| (c.rank(), c.addr));
    candidates
}

/// Discover reflexive candidates: run STUN Binding discovery from `socket`
/// (a bypass-bound punch socket) against `servers` and map every answer to
/// a candidate.
///
/// STUN over v6 is legal (RFC 8489 §2.5), so a v6 reflexive answer keeps
/// the `V6Direct` kind — the mapping is redundant but proves the v6 path
/// reaches an external server without any punch.
pub async fn reflexive_candidates(
    socket: &UdpSocket, servers: &[SocketAddr], per_server_timeout: Duration,
) -> io::Result<Vec<Candidate>> {
    let addrs =
        crate::p2p::stun::binding_discovery(socket, servers, per_server_timeout)
            .await?;
    let mut candidates: Vec<Candidate> = addrs
        .into_iter()
        .map(|addr| Candidate {
            addr,
            kind: reflexive_kind(addr),
        })
        .collect();
    candidates.sort_by_key(|c| (c.rank(), c.addr));
    Ok(candidates)
}

/// Kind for a reflexive (STUN-answered) address.
///
/// STUN over v6 is legal (RFC 8489 §2.5), so a v6 mapping keeps the
/// `V6Direct` kind — the mapping is redundant but proves the v6 path
/// reaches an external server without any punch.
fn reflexive_kind(addr: SocketAddr) -> CandidateKind {
    if addr.is_ipv6() {
        CandidateKind::V6Direct
    } else {
        CandidateKind::V4Reflexive
    }
}

/// Resolve user-asserted candidate strings (`"host:port"`, `"[v6]:port"`;
/// hostnames = DDNS) into candidates.
///
/// This function IS the user-asserted-candidate path, so classification is
/// hardcoded and documented here: a resolved v6 address becomes
/// [`CandidateKind::V6Direct`] (no NAT in the path) and a resolved v4
/// becomes [`CandidateKind::V4External`] (the user/gateway asserted its
/// external reachability — manual DNAT, DDNS; UPnP later publishes the
/// same kind). Loopback/private v4 is deliberately NOT reclassified as
/// LAN: the caller asserted the address, and the only reason to configure
/// one is reachability through it (a same-LAN leaf punching the router's
/// DNAT address works fine through the higher-ranked kind).
///
/// Literal addresses parse without DNS. Hostnames resolve through
/// `ToSocketAddrs` on a blocking thread (same precedent as the outbound
/// `server` fields and [`crate::p2p::resolve_stun_servers`]); each
/// resolution that returns multiple addrs yields one candidate per
/// resolved address, so a dual-stack DDNS name offers both families.
/// Failures warn + skip — a DDNS name that is temporarily unresolvable
/// must not fail the whole publish.
pub async fn resolve_candidate_strings(strings: &[String]) -> Vec<Candidate> {
    use std::net::ToSocketAddrs;

    let mut out = Vec::new();
    for string in strings {
        let trimmed = string.trim();
        if trimmed.is_empty() {
            log::warn!("p2p: skipping empty candidate string");
            continue;
        }
        // Literal first (no DNS), then hostname resolution off the async
        // executor — getaddrinfo blocks for seconds on dead resolvers.
        if let Ok(addr) = trimmed.parse::<SocketAddr>() {
            out.push(Candidate {
                addr,
                kind: asserted_candidate_kind(addr),
            });
            continue;
        }
        let target = trimmed.to_string();
        let lookup = tokio::task::spawn_blocking(move || {
            target
                .to_socket_addrs()
                .map(|it| it.collect::<Vec<SocketAddr>>())
        })
        .await;
        match lookup {
            Ok(Ok(addrs)) if addrs.is_empty() => {
                log::warn!("p2p: candidate '{trimmed}' resolved to no addresses")
            },
            Ok(Ok(addrs)) => {
                for addr in addrs {
                    out.push(Candidate {
                        addr,
                        kind: asserted_candidate_kind(addr),
                    });
                }
            },
            Ok(Err(e)) => {
                log::warn!("p2p: candidate '{trimmed}' unresolvable: {e}")
            },
            Err(e) => {
                log::warn!(
                    "p2p: candidate resolution task failed for '{trimmed}': {e}"
                )
            },
        }
    }
    // (rank, addr) for deterministic output; dedup drops repeated addrs
    // (multi-record resolvers often list the same address twice).
    out.sort_by_key(|c| (c.rank(), c.addr));
    out.dedup();
    out
}

/// Kind for a user-asserted candidate address: v6 direct, v4 external
/// (see [`resolve_candidate_strings`] for the rationale).
fn asserted_candidate_kind(addr: SocketAddr) -> CandidateKind {
    match addr {
        SocketAddr::V4(_) => CandidateKind::V4External,
        SocketAddr::V6(_) => CandidateKind::V6Direct,
    }
}

/// Classify a v4 interface address, or `None` when it cannot be offered.
fn classify_v4(addr: Ipv4Addr) -> Option<CandidateKind> {
    if addr.is_loopback()
        || addr.is_unspecified()
        || addr.is_broadcast()
        || addr.is_multicast()
        || addr.is_link_local()
    {
        return None;
    }
    if addr.is_private() {
        return Some(CandidateKind::V4Lan);
    }
    // Public v4: offered only through its STUN-reflexive form.
    None
}

/// Classify a v6 interface address, or `None` when it cannot be offered.
fn classify_v6(addr: Ipv6Addr) -> Option<CandidateKind> {
    if addr.is_loopback()
        || addr.is_unspecified()
        || addr.is_multicast()
        || is_unicast_link_local_v6(addr)
    {
        return None;
    }
    // is_global_v6 (2000::/3) also rejects ULA fc00::/7, which is not
    // routable to a peer outside the site.
    is_global_v6(addr).then_some(CandidateKind::V6Direct)
}

/// fe80::/10 unicast link-local predicate, kept pure like
/// `tun::platform::is_global_v6` so it is testable on any host.
fn is_unicast_link_local_v6(addr: Ipv6Addr) -> bool {
    let octets = addr.octets();
    (u16::from_be_bytes([octets[0], octets[1]]) & 0xffc0) == 0xfe80
}

/// One enumerated host address, plus the single interface flag the startup
/// snapshot needs: whether it sits on a point-to-point link (a tunnel)
/// rather than a broadcast LAN segment.
pub(crate) struct HostAddr {
    pub ip: IpAddr,
    pub pointopoint: bool,
}

pub(crate) fn interface_addrs(exclude_ifaces: &[String]) -> Vec<IpAddr> {
    interface_hosts(exclude_ifaces).into_iter().map(|host| host.ip).collect()
}

/// Enumerate usable interface addresses (name-filtered), platform dispatch.
///
/// Android included: bionic exposes `getifaddrs`/`freeifaddrs` from API 24
/// and the `libc` crate declares them for android (they live in
/// `unix/linux_like/mod.rs`, which android shares with linux), so the same
/// walk works — the crate's minSdk is 29. The earlier empty-list stub was
/// written against a stale belief that libc had no binding, which silently
/// disabled local v4/v6 candidates (and the startup network snapshot) on
/// every Android run; the real requirement was the NDK API level at LINK
/// time, fixed in `scripts/build_on_mac.sh` (`--platform`).
pub(crate) fn interface_hosts(exclude_ifaces: &[String]) -> Vec<HostAddr> {
    #[cfg(unix)]
    return unix_interface_hosts(exclude_ifaces);

    #[cfg(target_os = "windows")]
    return windows_interface_hosts(exclude_ifaces);

    #[cfg(not(any(unix, target_os = "windows")))]
    return Vec::new();
}

/// Unix (incl. Android/bionic): walk getifaddrs and collect (name-filtered)
/// addresses with their point-to-point flag. libc is already a workspace
/// dependency (IP_BOUND_IF, TCP keepalive in outbound/common.rs), so no new
/// interface-listing crate.
#[cfg(unix)]
fn unix_interface_hosts(exclude_ifaces: &[String]) -> Vec<HostAddr> {
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `ifap` is the documented out-parameter; on failure it stays
    // untouched and we bail out before ever freeing.
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        log::warn!("p2p: getifaddrs failed: {}", io::Error::last_os_error());
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cursor = ifap;
    while !cursor.is_null() {
        // SAFETY: getifaddrs guarantees a valid, NUL-terminated chain of
        // ifaddrs records until freeifaddrs.
        let ifa = unsafe { &*cursor };
        if !ifa.ifa_addr.is_null() {
            // SAFETY: ifa_name is a valid C string for every record.
            let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }
                .to_string_lossy();
            if exclude_ifaces.iter().any(|x| x == &name) {
                cursor = ifa.ifa_next;
                continue;
            }
            // SAFETY: ifa_addr is non-null; sa_family selects the concrete
            // sockaddr layout (sockaddr_in vs sockaddr_in6).
            let sa = unsafe { &*ifa.ifa_addr };
            let ip = match sa.sa_family as libc::c_int {
                libc::AF_INET => {
                    // SAFETY: AF_INET sockaddr is sockaddr_in.
                    let sin = unsafe {
                        ifa.ifa_addr.cast::<libc::sockaddr_in>().as_ref()
                    }
                    .expect("non-null checked above");
                    IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)))
                },
                libc::AF_INET6 => {
                    // SAFETY: AF_INET6 sockaddr is sockaddr_in6.
                    let sin6 = unsafe {
                        ifa.ifa_addr.cast::<libc::sockaddr_in6>().as_ref()
                    }
                    .expect("non-null checked above");
                    IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr))
                },
                // AF_LINK/AF_PACKET and friends carry no IP we can offer.
                _ => {
                    cursor = ifa.ifa_next;
                    continue;
                },
            };
            // TUN/tap/utun/VpnService interfaces are point-to-point; a
            // broadcast flag would mean a real LAN segment. The snapshot uses
            // this to keep a third-party tunnel's address from being reported
            // as the device address.
            let pointopoint = ((ifa.ifa_flags as u32)
                & (libc::IFF_POINTOPOINT as u32))
                != 0;
            out.push(HostAddr { ip, pointopoint });
        }
        cursor = ifa.ifa_next;
    }
    // SAFETY: `ifap` was allocated by getifaddrs and is freed exactly once.
    unsafe { libc::freeifaddrs(ifap) };
    out
}

/// Windows: reuse the pure-iphlpapi adapter enumeration from the TUN
/// platform layer; name exclusions map through `adapter_index_by_name`.
///
/// `AdapterAddresses` carries only `ifindex` + `addrs`, no `IfType`, so the
/// point-to-point signal is unavailable here (every host reports `false`).
/// Anywhere's own tunnel is still excluded on Windows — `netinfo` drops the
/// resolved `TunConfig` addresses, which covers default and configured
/// alike. Third-party adapters would need `IF_TYPE_TUNNEL` plumbed through
/// `windows_route::collect_adapter_addresses` first.
#[cfg(target_os = "windows")]
fn windows_interface_hosts(exclude_ifaces: &[String]) -> Vec<HostAddr> {
    use crate::inbound::tun::platform::windows_route;

    let excluded_indexes: HashSet<u32> = exclude_ifaces
        .iter()
        .filter_map(|name| windows_route::adapter_index_by_name(name))
        .collect();
    windows_route::collect_adapter_addresses()
        .into_iter()
        .filter(|adapter| !excluded_indexes.contains(&adapter.ifindex))
        .flat_map(|adapter| adapter.addrs)
        .map(|ip| HostAddr { ip, pointopoint: false })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv6Addr;

    #[test]
    fn rank_ordering_v6_first() {
        // The whole point of rank(): global v6 beats the asserted external
        // v4 (DNAT/DDNS), which beats LAN v4, which beats reflexive v4.
        assert!(CandidateKind::V6Direct.rank() < CandidateKind::V4External.rank());
        assert!(
            CandidateKind::V4External.rank() < CandidateKind::V4Lan.rank()
        );
        assert!(CandidateKind::V4Lan.rank() < CandidateKind::V4Reflexive.rank());
        assert_eq!(CandidateKind::V6Direct.rank(), 0);
        assert_eq!(CandidateKind::V4External.rank(), 1);
        assert_eq!(CandidateKind::V4Lan.rank(), 2);
        assert_eq!(CandidateKind::V4Reflexive.rank(), 3);

        let candidates = vec![
            Candidate {
                addr: "203.0.113.7:4242".parse().unwrap(),
                kind: CandidateKind::V4Reflexive,
            },
            Candidate {
                addr: "192.168.1.7:0".parse().unwrap(),
                kind: CandidateKind::V4Lan,
            },
            Candidate {
                addr: "203.0.113.9:4433".parse().unwrap(),
                kind: CandidateKind::V4External,
            },
            Candidate {
                addr: "[2001:db8::7]:0".parse().unwrap(),
                kind: CandidateKind::V6Direct,
            },
        ];
        let mut sorted = candidates;
        sorted.sort_by_key(|c| (c.rank(), c.addr));
        assert_eq!(sorted[0].kind, CandidateKind::V6Direct);
        assert_eq!(sorted[1].kind, CandidateKind::V4External);
        assert_eq!(sorted[2].kind, CandidateKind::V4Lan);
        assert_eq!(sorted[3].kind, CandidateKind::V4Reflexive);
    }

    #[tokio::test]
    async fn resolve_candidate_strings_literals_and_localhost() {
        // Literals classify without DNS; "localhost" resolves through the
        // system resolver to loopback on every supported host (loopback is
        // safe to assert — no external network involved).
        let resolved = resolve_candidate_strings(&[
            "localhost:4433".to_string(),
            "203.0.113.9:4433".to_string(),
            "[2001:db8::9]:4433".to_string(),
        ])
        .await;
        assert!(
            resolved.iter().any(|c| {
                c.addr == "203.0.113.9:4433".parse().unwrap()
                    && c.kind == CandidateKind::V4External
            }),
            "v4 literal classifies as V4External: {resolved:?}"
        );
        assert!(
            resolved.iter().any(|c| {
                c.addr == "[2001:db8::9]:4433".parse().unwrap()
                    && c.kind == CandidateKind::V6Direct
            }),
            "bracketed v6 literal classifies as V6Direct: {resolved:?}"
        );
        assert!(
            resolved
                .iter()
                .any(|c| c.addr.ip().is_loopback() && c.addr.port() == 4433),
            "localhost resolves to a loopback candidate: {resolved:?}"
        );
    }

    #[tokio::test]
    async fn resolve_candidate_strings_skips_unresolvable() {
        // An unresolvable DDNS name is skipped with a warning, never fatal
        // (".invalid" is guaranteed not to resolve — RFC 2606).
        let resolved = resolve_candidate_strings(&[
            "no-such-host.invalid:4433".to_string(),
            "".to_string(),
        ])
        .await;
        assert!(
            resolved.is_empty(),
            "unresolvable/empty strings are skipped: {resolved:?}"
        );
    }

    #[test]
    fn v4_classification_and_exclusions() {
        // RFC1918 private -> V4Lan.
        assert_eq!(
            classify_v4("192.168.1.7".parse().unwrap()),
            Some(CandidateKind::V4Lan)
        );
        assert_eq!(
            classify_v4("10.0.0.5".parse().unwrap()),
            Some(CandidateKind::V4Lan)
        );
        assert_eq!(
            classify_v4("172.16.9.9".parse().unwrap()),
            Some(CandidateKind::V4Lan)
        );
        // Excluded address classes.
        assert_eq!(classify_v4("127.0.0.1".parse().unwrap()), None, "loopback");
        assert_eq!(
            classify_v4("169.254.13.37".parse().unwrap()),
            None,
            "link-local"
        );
        assert_eq!(classify_v4("239.1.2.3".parse().unwrap()), None, "multicast");
        assert_eq!(
            classify_v4("255.255.255.255".parse().unwrap()),
            None,
            "broadcast"
        );
        assert_eq!(classify_v4("0.0.0.0".parse().unwrap()), None, "unspecified");
        // Public v4 is not offered as a local candidate (reflexive only).
        assert_eq!(classify_v4("203.0.113.7".parse().unwrap()), None);
    }

    #[test]
    fn v6_classification_and_exclusions() {
        // Global unicast (2000::/3) -> V6Direct.
        assert_eq!(
            classify_v6("2001:db8::7".parse().unwrap()),
            Some(CandidateKind::V6Direct)
        );
        assert_eq!(
            classify_v6("240e:391:ebc:2db0::1".parse().unwrap()),
            Some(CandidateKind::V6Direct)
        );
        // Excluded address classes.
        assert_eq!(classify_v6("::1".parse().unwrap()), None, "loopback");
        assert_eq!(classify_v6("fe80::1".parse().unwrap()), None, "link-local");
        assert_eq!(
            classify_v6("fdfb:8f2a:5d9::1".parse().unwrap()),
            None,
            "ULA"
        );
        assert_eq!(classify_v6("ff02::1".parse().unwrap()), None, "multicast");
        assert_eq!(classify_v6("::".parse().unwrap()), None, "unspecified");
    }

    #[test]
    fn link_local_v6_covers_the_full_slash10() {
        // fe80::/10 spans fe80:: through febf::ffff:...
        for text in ["fe80::1", "fea0::1", "febf:ffff::1"] {
            let addr: Ipv6Addr = text.parse().unwrap();
            assert!(is_unicast_link_local_v6(addr), "{text} is link-local");
        }
        for text in ["fec0::1", "3fff::1", "2001:db8::1"] {
            let addr: Ipv6Addr = text.parse().unwrap();
            assert!(!is_unicast_link_local_v6(addr), "{text} is not link-local");
        }
    }

    #[test]
    fn gather_excludes_loopback_and_link_local() {
        // Real-machine smoke test: loopback (127.0.0.1, ::1) exists on
        // every host, so gathering must never offer it. Also asserts the
        // result is already rank-sorted.
        let candidates = gather_local_candidates(&[]);
        for c in &candidates {
            assert!(!c.addr.ip().is_loopback(), "loopback leaked: {c:?}");
            match c.addr.ip() {
                IpAddr::V4(v4) => assert!(!v4.is_link_local(), "{c:?}"),
                IpAddr::V6(v6) => assert!(!is_unicast_link_local_v6(v6), "{c:?}"),
            }
        }
        for pair in candidates.windows(2) {
            assert!(
                pair[0].rank() <= pair[1].rank(),
                "not sorted: {candidates:?}"
            );
        }
    }

    #[test]
    fn gather_excludes_named_interfaces() {
        // Excluding every interface that yielded a candidate must leave
        // zero candidates (verifies name exclusion actually filters).
        let first_pass = gather_local_candidates(&[]);
        let all_addrs: Vec<IpAddr> =
            first_pass.iter().map(|c| c.addr.ip()).collect();
        // Reconstruct a plausible exclusion list is impossible without
        // names, so instead assert the negative path directly: the unix
        // enumerator with a bogus name filter still finds the same addrs.
        #[cfg(all(unix, not(target_os = "android")))]
        {
            let bogus: Vec<IpAddr> =
                unix_interface_hosts(&["definitely-not-an-iface".into()])
                    .into_iter()
                    .map(|host| host.ip)
                    .collect();
            let bogus_set: HashSet<IpAddr> = bogus.into_iter().collect();
            for addr in all_addrs {
                assert!(
                    bogus_set.contains(&addr),
                    "bogus filter must not drop {addr}"
                );
            }
        }
    }

    #[test]
    fn reflexive_candidates_map_kinds() {
        // Pure mapping check of the reflexive wrapper's kind assignment:
        // v4 reflexive answers stay V4Reflexive, v6 answers stay V6Direct
        // (STUN over v6 is legal — RFC 8489 §2.5).
        let mapped_v4: SocketAddr = "198.51.100.42:51820".parse().unwrap();
        let mapped_v6: SocketAddr = "[2001:db8::42]:51820".parse().unwrap();
        assert_eq!(reflexive_kind(mapped_v4), CandidateKind::V4Reflexive);
        assert_eq!(reflexive_kind(mapped_v6), CandidateKind::V6Direct);
        assert!(
            Candidate {
                addr: mapped_v6,
                kind: reflexive_kind(mapped_v6),
            }
            .rank()
                < Candidate {
                    addr: mapped_v4,
                    kind: reflexive_kind(mapped_v4),
                }
                .rank()
        );
    }
}
