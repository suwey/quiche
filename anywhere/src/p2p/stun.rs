// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! Minimal STUN client (RFC 8489 subset) for P2P NAT discovery.
//!
//! anywhere runs on hosts where its own TUN interface swallows all outbound
//! traffic (macOS utun default route, Linux fwmark policy routing, Windows
//! unicast-if). A P2P discovery exchange must therefore run over the SAME
//! bypass socket that later carries the QUIC data plane — otherwise the
//! reflexive address we learn points at the TUN and no hole can be punched.
//! That is why every function here sends from a caller-supplied socket
//! instead of binding its own, and why the receive loop below is a strict
//! filter: the socket is shared with probe/QUIC traffic, so random foreign
//! datagrams are *expected* and must be ignored, not surfaced as errors.
//!
//! Only the Binding method is implemented — request `0x0001`, success
//! response `0x0101`, error response `0x0111` — with XOR-MAPPED-ADDRESS
//! (`0x0020`) preferred and the legacy MAPPED-ADDRESS (`0x0001`) as
//! fallback. No FINGERPRINT/MESSAGE-INTEGRITY handling: public STUN servers
//! answer unauthenticated Binding requests, and the 96-bit random
//! transaction id (system CSPRNG via `getrandom`, the same entropy source
//! the xdns/xicmp tunnels use) is enough to correlate responses on a socket
//! we own.

use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::time::Duration;

use futures_util::future::join_all;
use tokio::net::UdpSocket;

/// STUN magic cookie (RFC 8489 §5).
pub const MAGIC_COOKIE: u32 = 0x2112_A442;

/// Binding Request message type.
pub const BINDING_REQUEST: u16 = 0x0001;
/// Binding success response message type.
pub const BINDING_SUCCESS_RESPONSE: u16 = 0x0101;
/// Binding error response message type.
pub const BINDING_ERROR_RESPONSE: u16 = 0x0111;

/// XOR-MAPPED-ADDRESS attribute (preferred reflexive-address encoding).
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;
/// Legacy MAPPED-ADDRESS attribute (fallback when XOR is absent).
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
/// ERROR-CODE attribute (carried only by error responses).
const ATTR_ERROR_CODE: u16 = 0x0009;

/// STUN header length: type(2) + length(2) + cookie(4) + transaction id(12).
const HEADER_LEN: usize = 20;

/// Receive windows for the per-server retransmit schedule (3 attempts,
/// 250ms/500ms/1000ms — an RFC 8489 §7.2.1 style backoff compressed for an
/// interactive client: the whole discovery must finish well before the UI
/// gives up on "connecting").
const RECV_WINDOWS: [Duration; 3] = [
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_millis(1000),
];

/// Maximum UDP datagram we are willing to parse. STUN responses are small;
/// anything bigger on a shared socket is by definition not ours.
const MAX_DATAGRAM: usize = 2048;

/// 96-bit random transaction id from the system CSPRNG.
///
/// Same convention as `protocol::xdns`/`protocol::xicmp`: `getrandom::fill`
/// with an expect on the only failure mode (no system entropy = broken OS).
pub fn transaction_id() -> [u8; 12] {
    let mut txid = [0u8; 12];
    getrandom::fill(&mut txid).expect("getrandom: system CSPRNG failed");
    txid
}

/// Build a Binding Request (message type 0x0001, no attributes).
///
/// Wire layout: type(2) | length=0(2) | magic cookie(4) | txid(12).
pub fn build_binding_request(txid: &[u8; 12]) -> [u8; 20] {
    let mut msg = [0u8; HEADER_LEN];
    msg[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    msg[4..8].copy_from_slice(&MAGIC_COOKIE.to_be_bytes());
    msg[8..20].copy_from_slice(txid);
    msg
}

/// Whether `msg` is a STUN Binding response to OUR request.
///
/// Checks the success/error response types, the magic cookie and the
/// transaction id. Deliberately lenient about a truncated body: malformed
/// payloads are still "responses for us" and get a proper parse error, so
/// that misbehaving servers surface as diagnostics instead of hangs.
///
/// This is the shared-socket filter: probe/QUIC datagrams and responses to
/// concurrently running discoveries (each has its own txid) fail this check
/// and are dropped by the caller's recv loop.
pub fn is_response_for(msg: &[u8], txid: &[u8; 12]) -> bool {
    msg.len() >= HEADER_LEN
        && msg[4..8] == MAGIC_COOKIE.to_be_bytes()
        && matches!(
            u16::from_be_bytes([msg[0], msg[1]]),
            BINDING_SUCCESS_RESPONSE | BINDING_ERROR_RESPONSE
        )
        && msg[8..20] == txid[..]
}

/// Parse a Binding success response into the reflexive (mapped) address, or
/// fail with the server's error code for error responses.
///
/// XOR-MAPPED-ADDRESS wins over MAPPED-ADDRESS when both are present
/// (RFC 8489 §8.1 requires XOR; MAPPED exists only for legacy compat).
pub fn parse_binding_response(
    msg: &[u8], txid: &[u8; 12],
) -> io::Result<SocketAddr> {
    if msg.len() < HEADER_LEN {
        return Err(io::Error::other(format!(
            "stun: response truncated ({} bytes < {HEADER_LEN})",
            msg.len()
        )));
    }
    let msg_type = u16::from_be_bytes([msg[0], msg[1]]);
    if !matches!(msg_type, BINDING_SUCCESS_RESPONSE | BINDING_ERROR_RESPONSE) {
        return Err(io::Error::other(format!(
            "stun: not a Binding response (type {msg_type:#06x})"
        )));
    }
    if msg[4..8] != MAGIC_COOKIE.to_be_bytes() {
        return Err(io::Error::other("stun: response has wrong magic cookie"));
    }
    if msg[8..20] != txid[..] {
        return Err(io::Error::other(
            "stun: response transaction id does not match our request",
        ));
    }
    let msg_len = usize::from(u16::from_be_bytes([msg[2], msg[3]]));
    if msg_len % 4 != 0 {
        return Err(io::Error::other(
            "stun: response length is not a multiple of 4",
        ));
    }
    let end = HEADER_LEN + msg_len;
    if end > msg.len() {
        return Err(io::Error::other(format!(
            "stun: response body {} bytes declared but only {} received",
            msg_len,
            msg.len() - HEADER_LEN
        )));
    }

    let mut xor: Option<&[u8]> = None;
    let mut mapped: Option<&[u8]> = None;
    let mut server_error: Option<io::Error> = None;
    let mut offset = HEADER_LEN;
    while offset + 4 <= end {
        let attr_type = u16::from_be_bytes([msg[offset], msg[offset + 1]]);
        let attr_len =
            usize::from(u16::from_be_bytes([msg[offset + 2], msg[offset + 3]]));
        let value_start = offset + 4;
        let value_end = value_start + attr_len;
        if value_end > end {
            return Err(io::Error::other(format!(
                "stun: attribute {attr_type:#06x} overruns response body"
            )));
        }
        let value = &msg[value_start..value_end];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS if value.len() >= 8 => xor = Some(value),
            ATTR_MAPPED_ADDRESS if value.len() >= 8 => mapped = Some(value),
            ATTR_ERROR_CODE if value.len() >= 4 => {
                server_error = Some(parse_error_code(value));
            },
            _ => {},
        }
        // Attributes are padded to 32-bit boundaries (RFC 8489 §14).
        offset = value_start + attr_len.next_multiple_of(4);
    }

    if let Some(value) = xor {
        return parse_xor_mapped_address(value, txid);
    }
    if let Some(value) = mapped {
        return parse_mapped_address(value);
    }
    if let Some(e) = server_error {
        return Err(e);
    }
    Err(io::Error::other(
        "stun: response carries no address attribute",
    ))
}

/// ERROR-CODE value: 21 reserved bits, 3-bit class, 8-bit number
/// (class * 100 + number), then the UTF-8 reason phrase.
fn parse_error_code(value: &[u8]) -> io::Error {
    let class = u16::from(value[2] & 0x07);
    let number = u16::from(value[3]);
    let code = class * 100 + number;
    let reason = String::from_utf8_lossy(&value[4..]);
    io::Error::other(format!("stun: server error {code} ({reason})"))
}

/// XOR-MAPPED-ADDRESS: family(1) + xport(2) + xaddr(4 or 16), with the port
/// XORed against the cookie's high 16 bits and the address XORed against
/// `MAGIC_COOKIE ++ transaction_id` (RFC 8489 §14.4) so NATs can't rewrite
/// addresses through intermediate boxes that parse the packet. For IPv4 the
/// key is just the 4 cookie bytes; for IPv6 it is the cookie **followed by
/// the full 12-byte transaction id** — repeating the cookie instead decodes
/// the first 32 bits correctly and scrambles the rest into a value that
/// drifts with every transaction id, which looks like a real (and
/// nonsensical) address rather than a failure.
fn parse_xor_mapped_address(
    value: &[u8], txid: &[u8; 12],
) -> io::Result<SocketAddr> {
    let port = u16::from_be_bytes([value[2], value[3]])
        ^ u16::try_from(MAGIC_COOKIE >> 16).expect("cookie high half fits u16");
    match value[1] {
        0x01 if value.len() >= 8 => {
            let cookie = MAGIC_COOKIE.to_be_bytes();
            let octets: [u8; 4] = value[4..8]
                .iter()
                .zip(cookie)
                .map(|(o, c)| o ^ c)
                .collect::<Vec<u8>>()
                .try_into()
                .expect("4 bytes from a 4-byte slice");
            Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        },
        0x02 if value.len() >= 20 => {
            let cookie = MAGIC_COOKIE.to_be_bytes();
            let mut key = [0u8; 16];
            key[..4].copy_from_slice(&cookie);
            key[4..].copy_from_slice(txid);
            let octets: [u8; 16] = value[4..20]
                .iter()
                .enumerate()
                .map(|(i, o)| o ^ key[i])
                .collect::<Vec<u8>>()
                .try_into()
                .expect("16 bytes from a 16-byte slice");
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        },
        family => Err(io::Error::other(format!(
            "stun: unknown address family byte {family:#04x}"
        ))),
    }
}

/// MAPPED-ADDRESS: the same layout without the XOR obfuscation.
fn parse_mapped_address(value: &[u8]) -> io::Result<SocketAddr> {
    let port = u16::from_be_bytes([value[2], value[3]]);
    match value[1] {
        0x01 if value.len() >= 8 => Ok(SocketAddr::new(
            IpAddr::V4(Ipv4Addr::new(value[4], value[5], value[6], value[7])),
            port,
        )),
        0x02 if value.len() >= 20 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&value[4..20]);
            Ok(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        },
        family => Err(io::Error::other(format!(
            "stun: unknown address family byte {family:#04x}"
        ))),
    }
}

/// Receive on a shared, unconnected socket until a STUN response for `txid`
/// arrives or `window` closes.
///
/// Foreign datagrams (probe/QUIC traffic, responses to other concurrent
/// discoveries on this socket) are dropped silently — see the module docs
/// for why that is the contract instead of an error.
pub(crate) async fn recv_matching_response(
    socket: &UdpSocket, txid: &[u8; 12], window: Duration,
) -> io::Result<SocketAddr> {
    // One deadline for the whole loop: a flood of foreign datagrams must
    // not keep resetting the timer (each recv gets only what's left of it).
    let deadline = tokio::time::Instant::now() + window;
    let mut buf = [0u8; MAX_DATAGRAM];
    loop {
        let remaining =
            deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!("stun: no response within {window:?}"),
            ));
        }
        let n = match tokio::time::timeout(remaining, socket.recv_from(&mut buf))
            .await
        {
            Ok(Ok((n, _from))) => n,
            Ok(Err(e)) => return Err(e),
            Err(_elapsed) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("stun: no response within {window:?}"),
                ));
            },
        };
        let pkt = &buf[..n];
        if !is_response_for(pkt, txid) {
            log::debug!(
                "stun: ignoring foreign datagram ({} bytes) on shared socket",
                n
            );
            continue;
        }
        return parse_binding_response(pkt, txid);
    }
}

/// Query one STUN server: send a Binding Request and retransmit with
/// backoff until a response arrives, the schedule is exhausted, or
/// `per_server_timeout` — the hard cap over the whole exchange — fires.
///
/// `per_server_timeout` should be at least the full schedule (~1.75s) to
/// let all three attempts run; a smaller value truncates the schedule.
async fn query_server(
    socket: &UdpSocket, server: SocketAddr, per_server_timeout: Duration,
) -> io::Result<SocketAddr> {
    let txid = transaction_id();
    let request = build_binding_request(&txid);
    tokio::time::timeout(per_server_timeout, async {
        for window in RECV_WINDOWS {
            socket.send_to(&request, server).await?;
            match recv_matching_response(socket, &txid, window).await {
                Ok(addr) => return Ok(addr),
                // Window expired without our response: retransmit.
                Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                Err(e) => return Err(e),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "stun: {server} gave no response after {} attempts",
                RECV_WINDOWS.len()
            ),
        ))
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("stun: {server} discovery exceeded {per_server_timeout:?}"),
        )
    })?
}

/// Run Binding discovery against `servers`, all queried concurrently from
/// the given socket, and return the deduped reflexive addresses.
///
/// The socket must be a bypass-bound unconnected socket (it stays shared
/// with later probe/QUIC traffic). Fails only when NO server produced a
/// mapped address; partial failure logs a warning per dead server.
pub async fn binding_discovery(
    socket: &UdpSocket, servers: &[SocketAddr], per_server_timeout: Duration,
) -> io::Result<Vec<SocketAddr>> {
    if servers.is_empty() {
        return Err(io::Error::other("stun: no STUN servers configured"));
    }
    let queries = servers
        .iter()
        .map(|server| query_server(socket, *server, per_server_timeout));
    let results = join_all(queries).await;

    let mut seen = HashSet::new();
    let mut mapped = Vec::new();
    for (server, result) in servers.iter().zip(results) {
        match result {
            Ok(addr) => {
                log::debug!("stun: {server} maps us as {addr}");
                if seen.insert(addr) {
                    mapped.push(addr);
                }
            },
            Err(e) => log::warn!("stun: {server} discovery failed: {e}"),
        }
    }
    if mapped.is_empty() {
        Err(io::Error::other(format!(
            "stun: none of {} server(s) returned a mapped address",
            servers.len()
        )))
    } else {
        Ok(mapped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn txid_of(seed: u8) -> [u8; 12] {
        [seed; 12]
    }

    /// Fabricate a Binding success response with one attribute.
    fn success_response(
        txid: &[u8; 12], attr_type: u16, value: &[u8],
    ) -> Vec<u8> {
        let mut msg = Vec::with_capacity(HEADER_LEN + 4 + value.len());
        msg.extend_from_slice(&BINDING_SUCCESS_RESPONSE.to_be_bytes());
        // Attribute header (4) + value length; values here are already
        // 32-bit aligned so no padding is needed.
        msg.extend_from_slice(
            &u16::try_from(4 + value.len()).unwrap().to_be_bytes(),
        );
        msg.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        msg.extend_from_slice(txid);
        msg.extend_from_slice(&attr_type.to_be_bytes());
        msg.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
        msg.extend_from_slice(value);
        msg
    }

    #[test]
    fn binding_request_layout() {
        let txid = txid_of(0x42);
        let msg = build_binding_request(&txid);
        assert_eq!(msg.len(), 20);
        assert_eq!(&msg[0..2], &BINDING_REQUEST.to_be_bytes());
        assert_eq!(&msg[2..4], &[0, 0], "message length must be 0");
        assert_eq!(&msg[4..8], &MAGIC_COOKIE.to_be_bytes());
        assert_eq!(&msg[8..20], &txid[..]);
    }

    #[test]
    fn xor_mapped_address_parse() {
        let txid = txid_of(0x5A);
        let ip = Ipv4Addr::new(203, 0, 113, 7);
        let port = 4242u16;
        // XOR-encode per RFC 8489 §12.2.
        let xport = port ^ (MAGIC_COOKIE >> 16) as u16;
        let cookie = MAGIC_COOKIE.to_be_bytes();
        let xaddr: Vec<u8> =
            ip.octets().iter().zip(cookie).map(|(o, c)| o ^ c).collect();
        let value = [0u8, 0x01]
            .into_iter()
            .chain(xport.to_be_bytes())
            .chain(xaddr)
            .collect::<Vec<u8>>();
        let msg = success_response(&txid, ATTR_XOR_MAPPED_ADDRESS, &value);

        let parsed = parse_binding_response(&msg, &txid).expect("should parse");
        assert_eq!(parsed, SocketAddr::new(IpAddr::V4(ip), port));
    }

    #[test]
    fn mapped_address_fallback_and_xor_preference() {
        let txid = txid_of(0x33);
        let ip = Ipv4Addr::new(203, 0, 113, 9);
        let port = 9999u16;
        // Plain MAPPED-ADDRESS alone parses fine.
        let mapped_value = [0u8, 0x01]
            .into_iter()
            .chain(port.to_be_bytes())
            .chain(ip.octets())
            .collect::<Vec<u8>>();
        let msg = success_response(&txid, ATTR_MAPPED_ADDRESS, &mapped_value);
        let parsed = parse_binding_response(&msg, &txid).expect("should parse");
        assert_eq!(parsed, SocketAddr::new(IpAddr::V4(ip), port));

        // When both are present XOR-MAPPED-ADDRESS wins.
        let other_port = 1111u16;
        let xport = other_port ^ (MAGIC_COOKIE >> 16) as u16;
        let cookie = MAGIC_COOKIE.to_be_bytes();
        let xor_value = [0u8, 0x01]
            .into_iter()
            .chain(xport.to_be_bytes())
            .chain(
                ip.octets()
                    .iter()
                    .zip(cookie)
                    .map(|(o, c)| o ^ c)
                    .collect::<Vec<u8>>(),
            )
            .collect::<Vec<u8>>();
        let mut msg =
            success_response(&txid, ATTR_XOR_MAPPED_ADDRESS, &xor_value);
        msg[2..4].copy_from_slice(
            &u16::try_from(4 + xor_value.len() + 4 + mapped_value.len())
                .unwrap()
                .to_be_bytes(),
        );
        msg.extend_from_slice(&ATTR_MAPPED_ADDRESS.to_be_bytes());
        msg.extend_from_slice(
            &u16::try_from(mapped_value.len()).unwrap().to_be_bytes(),
        );
        msg.extend_from_slice(&mapped_value);
        let parsed = parse_binding_response(&msg, &txid).expect("should parse");
        assert_eq!(parsed.port(), other_port);
    }

    #[test]
    fn xor_mapped_v6_parse() {
        let txid = txid_of(0x66);
        let ip: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let port = 4242u16;
        let xport = port ^ (MAGIC_COOKIE >> 16) as u16;
        // RFC 8489 §14.4 key: cookie then the transaction id. Encoding it
        // here (rather than reusing the decoder's arithmetic) is what makes
        // this a real regression guard — a decoder that repeats the cookie
        // still passes if the test does the same.
        let cookie = MAGIC_COOKIE.to_be_bytes();
        let mut key = [0u8; 16];
        key[..4].copy_from_slice(&cookie);
        key[4..].copy_from_slice(&txid);
        let xaddr: Vec<u8> = ip
            .octets()
            .iter()
            .enumerate()
            .map(|(i, o)| o ^ key[i])
            .collect();
        let value = [0u8, 0x02]
            .into_iter()
            .chain(xport.to_be_bytes())
            .chain(xaddr)
            .collect::<Vec<u8>>();
        let msg = success_response(&txid, ATTR_XOR_MAPPED_ADDRESS, &value);
        let parsed = parse_binding_response(&msg, &txid).expect("should parse");
        assert_eq!(parsed, SocketAddr::new(IpAddr::V6(ip), port));
    }

    #[test]
    fn error_response_reports_code() {
        let txid = txid_of(0x2C);
        // ERROR-CODE value: 2 reserved bytes, class 0x04, number 38 (0x26)
        // -> code 438 "Stale Nonce".
        let mut value = vec![0u8, 0u8, 0x04, 0x26];
        value.extend_from_slice(b"Stale Nonce");
        let msg = success_response_for_error(&txid, &value);

        let err = parse_binding_response(&msg, &txid).unwrap_err();
        let text = err.to_string();
        assert!(text.contains("438"), "error must carry the code: {text}");
        assert!(text.contains("Stale Nonce"), "{text}");
    }

    fn success_response_for_error(txid: &[u8; 12], value: &[u8]) -> Vec<u8> {
        // Attributes are padded to 32-bit boundaries; the declared attribute
        // length stays unpadded (RFC 8489 §14).
        let padded_len = value.len().next_multiple_of(4);
        let mut msg = Vec::with_capacity(HEADER_LEN + 4 + padded_len);
        msg.extend_from_slice(&BINDING_ERROR_RESPONSE.to_be_bytes());
        msg.extend_from_slice(
            &u16::try_from(4 + padded_len).unwrap().to_be_bytes(),
        );
        msg.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        msg.extend_from_slice(txid);
        msg.extend_from_slice(&ATTR_ERROR_CODE.to_be_bytes());
        msg.extend_from_slice(&u16::try_from(value.len()).unwrap().to_be_bytes());
        msg.extend_from_slice(value);
        msg.resize(msg.len() + (padded_len - value.len()), 0);
        msg
    }

    #[test]
    fn foreign_traffic_is_filtered() {
        let txid = txid_of(0x11);
        // Empty, tiny and zero-filled datagrams are not responses.
        assert!(!is_response_for(&[], &txid));
        assert!(!is_response_for(&[0u8; 12], &txid));
        // A request (not a response) is not a response.
        assert!(!is_response_for(&build_binding_request(&txid), &txid));
        // Wrong magic cookie (e.g. a QUIC long header starting 0xC0..).
        let mut pkt = build_binding_request(&txid);
        pkt[0] = 0x01;
        pkt[1] = 0x01;
        pkt[4] = 0xC0;
        assert!(!is_response_for(&pkt, &txid));
        // Valid response shape but a different transaction id.
        let mut pkt = build_binding_request(&txid);
        pkt[0] = 0x01;
        pkt[1] = 0x01;
        pkt[8] ^= 0xFF;
        assert!(!is_response_for(&pkt, &txid));
        // Our own probe framing (ANYP1...) must never parse as STUN.
        let probe = crate::p2p::sock::build_probe(&[9; 8]);
        assert!(!is_response_for(&probe, &txid));
    }

    #[tokio::test]
    async fn loopback_binding_discovery() {
        // Fake STUN server on loopback: echoes a correctly-formed
        // XOR-MAPPED-ADDRESS response built from the observed source.
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let fake = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let (_n, from) = server.recv_from(&mut buf).await.unwrap();
            let txid: [u8; 12] = buf[8..20].try_into().unwrap();
            let (ip, port) = match from.ip() {
                IpAddr::V4(ip) => (IpAddr::V4(ip), from.port()),
                // The test only ever uses 127.0.0.1; v6 loopback is not
                // exercised here.
                IpAddr::V6(_) => unreachable!("test uses v4 loopback only"),
            };
            let port_xor = port ^ (MAGIC_COOKIE >> 16) as u16;
            let cookie = MAGIC_COOKIE.to_be_bytes();
            let value = [0u8, 0x01]
                .into_iter()
                .chain(port_xor.to_be_bytes())
                .chain(
                    match ip {
                        IpAddr::V4(ip) => ip
                            .octets()
                            .iter()
                            .zip(cookie)
                            .map(|(o, c)| o ^ c)
                            .collect::<Vec<u8>>(),
                        IpAddr::V6(_) => unreachable!(),
                    }
                    .into_iter(),
                )
                .collect::<Vec<u8>>();
            let resp = success_response(&txid, ATTR_XOR_MAPPED_ADDRESS, &value);
            server.send_to(&resp, from).await.unwrap();
        });

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = client.local_addr().unwrap();
        let mapped =
            binding_discovery(&client, &[server_addr], Duration::from_secs(2))
                .await
                .expect("discovery against the fake server should succeed");
        fake.await.unwrap();
        assert_eq!(mapped, vec![local]);

        // A non-STUN server (replies with garbage) must surface as failure,
        // not as a hang or a bogus address.
        let garbage = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let garbage_addr = garbage.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let (n, from) = garbage.recv_from(&mut buf).await.unwrap();
            let _ = garbage.send_to(&buf[..n], from).await;
        });
        let err =
            binding_discovery(&client, &[garbage_addr], Duration::from_secs(2))
                .await
                .unwrap_err();
        assert!(err.to_string().contains("none of 1"), "{err}");
    }
}
