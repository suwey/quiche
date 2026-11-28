// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! Punch socket: the UDP socket a P2P session owns through both phases.
//!
//! Phase 1 (discovery/probing) — unconnected. The socket is bound through
//! `outbound::common::bind_udp_bypass(wildcard_bind_addr_for(..))` so its
//! traffic escapes our own TUN (macOS source-bind + `IP_BOUND_IF`, Linux
//! SO_MARK, Android VpnService.protect, Windows IP_UNICAST_IF). Everything
//! runs on this single socket: STUN discovery (`recv_stun`), candidate
//! probing, and QUIC later — which is why the STUN receive loop filters on
//! transaction ids instead of owning the socket exclusively.
//!
//! Phase 2 (punched) — connected. Once probing picks a winning peer,
//! [`PunchSocket::connect_and_release`] `connect()`s the socket to that
//! peer and hands it back:
//!
//! - `connect()` pins the peer, so the kernel drops spoofed datagrams that
//!   race the punch from third parties, and fixes the family (an AF_INET
//!   socket cannot talk to a v6 peer — hence [`crate::p2p::AddressFamily`]).
//! - The returned `tokio::net::UdpSocket` is then wrapped via
//!   `Socket::try_from` for tokio-quiche, reusing the same bypass socket as
//!   the data path (no rebind, no new NAT mapping to re-punch).
//!
//! Probe framing: a probe is `PROBE_MAGIC` (`ANYP01`) + an 8-byte tag = 14
//! bytes. The hub/peer echoes it back verbatim, so the client can (a)
//! distinguish punch probes from QUIC/STUN datagrams sharing the socket,
//! and (b) measure RTT and confirm bidirectional reachability of a
//! candidate pair by matching the tag it sent.

use std::io;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::net::UdpSocket;

use crate::outbound::common::bind_udp_bypass;
use crate::outbound::common::wildcard_bind_addr_for;
use crate::p2p::AddressFamily;

/// Leading bytes of every punch-probe datagram. Chosen ASCII so probes are
/// recognizable in hex dumps and cannot collide with QUIC long headers
/// (0xC0/0xE0) or short headers (0x30-0x3F), STUN (0x0001/0x0101...) or
/// DNS (fixed QDCOUNT layout).
pub const PROBE_MAGIC: [u8; 6] = *b"ANYP01";

/// Wire length of a probe datagram: 6 magic + 8 tag.
pub const PROBE_LEN: usize = PROBE_MAGIC.len() + 8;

/// Build a probe datagram: `ANYP01` + the 8-byte random tag.
pub fn build_probe(tag: &[u8; 8]) -> [u8; PROBE_LEN] {
    let mut pkt = [0u8; PROBE_LEN];
    pkt[0..PROBE_MAGIC.len()].copy_from_slice(&PROBE_MAGIC);
    pkt[PROBE_MAGIC.len()..].copy_from_slice(tag);
    pkt
}

/// Parse a received datagram as a probe, returning its tag.
///
/// `None` for anything that is not `ANYP1` + 8 bytes — this is the shared-
/// socket filter for the punch phase, same discipline as the STUN client's
/// transaction-id check.
pub fn parse_probe(buf: &[u8]) -> Option<[u8; 8]> {
    if buf.len() != PROBE_LEN || buf[0..PROBE_MAGIC.len()] != PROBE_MAGIC {
        return None;
    }
    Some(buf[PROBE_MAGIC.len()..].try_into().expect("8-byte tail"))
}

/// Whether a received datagram is the verbatim echo of a probe we sent.
///
/// Strict on length: the echo path copies the 14-byte probe, so a shorter
/// or longer datagram starting with the magic is foreign traffic.
pub fn is_probe_echo(buf: &[u8]) -> bool {
    buf.len() == PROBE_LEN && parse_probe(buf).is_some()
}

/// A bypass-bound UDP socket walking the punch phases.
#[derive(Debug)]
pub struct PunchSocket {
    socket: UdpSocket,
}

impl PunchSocket {
    /// Bind a wildcard bypass socket of the requested family.
    ///
    /// Uses the TUN-escaping bind (`SO_MARK` / `protect` / `IP_BOUND_IF` /
    /// `IP_UNICAST_IF`) — a plain `UdpSocket::bind` would route through our
    /// own TUN and the reflexive address/probes would be meaningless.
    pub async fn bind(family: AddressFamily) -> io::Result<Self> {
        // `wildcard_bind_addr_for` derives the wildcard (0.0.0.0:0 / [::]:0)
        // from a representative address of the target family, keeping the
        // family-correct domain selection in one place.
        let representative = match family {
            AddressFamily::V4 => {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            },
            AddressFamily::V6 => {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            },
        };
        let socket =
            bind_udp_bypass(wildcard_bind_addr_for(representative)).await?;
        let local = socket.local_addr()?;
        log::debug!("p2p: punch socket bound to {local} ({family:?})");
        Ok(Self { socket })
    }

    /// Plain-bind variant, loopback tests only.
    ///
    /// [`PunchSocket::bind`] deliberately routes through
    /// `bind_udp_bypass`, which on macOS source-binds the physical
    /// interface and pins `IP_BOUND_IF` — correct for production (escape
    /// our own TUN) but wrong for tests: a loopback peer is unreachable
    /// through the physical interface's source bind (the same rationale as
    /// `connect_tcp_bypass`'s loopback early-return). Tests bind a plain
    /// socket at a fixed address instead.
    #[doc(hidden)]
    pub async fn bind_at(addr: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr).await?;
        log::debug!("p2p: test punch socket bound to {addr}");
        Ok(Self { socket })
    }

    /// Wrap an EXISTING UDP socket as a punch socket — the hub's
    /// listen-handoff path: `inbound::quic` binds its listener itself
    /// (plain or bypass, per the inbound's own `bypass` flag) and hands it
    /// to [`PunchEngine::hub_prepare`](crate::p2p::PunchEngine::hub_prepare)
    /// for phase A, then releases it back via [`PunchSocket::into_inner`]
    /// for `tokio_quiche::listen`. The socket is taken by value; no
    /// re-bind happens, so an existing NAT mapping is preserved.
    pub fn from_udp_socket(socket: UdpSocket) -> Self {
        Self { socket }
    }

    /// Local (bypass-bound) address of the socket. The port here is the
    /// authoritative port to overlay onto local candidates in offers.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// The underlying unconnected socket, for code paths that want the raw
    /// socket (STUN discovery, tokio::select over foreign traffic).
    pub fn udp_socket(&self) -> &UdpSocket {
        &self.socket
    }

    /// Consume the punch socket and release the inner (unconnected) UDP
    /// socket, keeping its binding and port.
    ///
    /// Listen-handoff path: the hub's punch socket finishes phase A
    /// (`engine::PunchEngine::hub_prepare`) and is then handed to
    /// `tokio_quiche::listen`, which consumes the `UdpSocket` by value.
    /// Re-binding a fresh socket would create a new NAT mapping that no
    /// punch covers — the same rule as [`PunchSocket::connect_and_release`].
    pub fn into_inner(self) -> UdpSocket {
        self.socket
    }

    /// Send to `peer` in the unconnected phase.
    pub async fn send_to(
        &self, buf: &[u8], peer: SocketAddr,
    ) -> io::Result<usize> {
        self.socket.send_to(buf, peer).await
    }

    /// Receive from anyone in the unconnected phase. Callers filter with
    /// [`parse_probe`] / [`crate::p2p::stun::is_response_for`] — the socket
    /// is shared with STUN, probe and QUIC traffic by design.
    pub async fn recv_from(
        &self, buf: &mut [u8],
    ) -> io::Result<(usize, SocketAddr)> {
        self.socket.recv_from(buf).await
    }

    /// Receive a STUN Binding response for `txid`, ignoring foreign
    /// datagrams, within `window`. Convenience wrapper over the STUN
    /// client's shared-socket receive loop.
    pub async fn recv_stun(
        &self, txid: &[u8; 12], window: Duration,
    ) -> io::Result<SocketAddr> {
        crate::p2p::stun::recv_matching_response(&self.socket, txid, window).await
    }

    /// Phase 2 transition: `connect()` the socket to the winning peer and
    /// release ownership.
    ///
    /// Returns the connected socket (for `Socket::try_from` → tokio-quiche)
    /// and the socket's local address — the punched tuple's local half,
    /// useful for logging and for re-offering the address in later
    /// exchanges. The socket must not be re-bound: re-binding would create
    /// a fresh NAT mapping that no punch covers.
    pub async fn connect_and_release(
        self, peer: SocketAddr,
    ) -> io::Result<(UdpSocket, SocketAddr)> {
        let local = self.socket.local_addr()?;
        self.socket.connect(peer).await?;
        log::debug!("p2p: punch socket connected to {peer} (local {local})");
        Ok((self.socket, local))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_round_trip() {
        let tag: [u8; 8] = [0xA5, 0x5A, 1, 2, 3, 4, 5, 6];
        let pkt = build_probe(&tag);
        assert_eq!(pkt.len(), PROBE_LEN);
        assert_eq!(pkt.len(), 14);
        assert_eq!(&pkt[0..6], b"ANYP01");
        assert_eq!(parse_probe(&pkt), Some(tag));
        assert!(is_probe_echo(&pkt));
    }

    #[test]
    fn probe_rejects_foreign_datagrams() {
        let tag: [u8; 8] = [7; 8];
        let pkt = build_probe(&tag);
        // Wrong magic.
        let mut bad = pkt;
        bad[0] = b'X';
        assert_eq!(parse_probe(&bad), None);
        assert!(!is_probe_echo(&bad));
        // Truncated (e.g. a stray QUIC packet that happens to start with A).
        assert_eq!(parse_probe(&pkt[..10]), None);
        assert!(!is_probe_echo(&pkt[..10]));
        // Extended (magic + tag + trailing junk).
        let mut extended = Vec::from(pkt.as_slice());
        extended.push(0xEE);
        assert_eq!(parse_probe(&extended), None);
        assert!(!is_probe_echo(&extended));
        // Empty / all-zero datagrams.
        assert_eq!(parse_probe(&[]), None);
        assert!(!is_probe_echo(&[0u8; 14]));
    }

    #[test]
    fn probe_magic_has_no_quic_or_stun_overlap() {
        // Guards the rationale comment: the magic must not be mistakable
        // for the other protocols sharing the socket.
        assert_ne!(PROBE_MAGIC[0], 0xC0, "QUIC long header byte");
        assert_ne!(PROBE_MAGIC[0], 0xE0, "QUIC version-negotiation byte");
        assert!(
            !(0x30..=0x3F).contains(&PROBE_MAGIC[0]),
            "QUIC short header range"
        );
        assert!(!crate::p2p::stun::is_response_for(
            &build_probe(&[0; 8]),
            &[0; 12]
        ));
    }
}
