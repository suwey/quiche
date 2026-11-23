//! ICMP echo wire codec: header construction, RFC 1071 checksum, and
//! cross-platform incoming-packet parsing.
//!
//! Platform quirks handled here (Xray gets the same treatment from
//! `golang.org/x/net/icmp`):
//!
//! - **IPv4 checksum**: raw sockets do NOT compute it (user space must);
//!   ping sockets (dgram mode) have the kernel overwrite type/code/
//!   checksum/id anyway. ICMPv6 raw sockets get the checksum from the
//!   kernel (RFC 3542 `IPV6_CHECKSUM` defaults on for IPPROTO_ICMPV6).
//! - **Incoming IPv4 raw reads include the IP header on macOS and
//!   Windows** but not on Linux. Rather than cfg-guessing, the parser
//!   detects an IP header by version nibble and strips it by IHL —
//!   correct on every platform.

/// ICMP message types (v4 / v6 echo pairs).
pub const ECHO_REQUEST_V4: u8 = 8;
pub const ECHO_REPLY_V4: u8 = 0;
pub const ECHO_REQUEST_V6: u8 = 128;
pub const ECHO_REPLY_V6: u8 = 129;

/// ICMP echo header length: type(1) + code(1) + checksum(2) + id(2) +
/// seq(2). The echo data section starts right after it.
pub const ECHO_HEADER_LEN: usize = 8;

/// RFC 1071 internet checksum (big-endian ones' complement sum).
pub fn checksum(b: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = b.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [hi] = chunks.remainder() {
        sum += ((*hi as u16) << 8) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build a full IPv4 ICMP echo frame: header (checksummed) + `data`.
/// `is_reply` selects Echo Reply (0) vs Echo Request (8). Used by raw
/// mode; dgram mode writes a placeholder header and lets the kernel
/// finalize it.
pub fn build_echo_v4(is_reply: bool, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(ECHO_HEADER_LEN + data.len());
    v.push(if is_reply { ECHO_REPLY_V4 } else { ECHO_REQUEST_V4 });
    v.push(0); // code
    v.extend_from_slice(&[0, 0]); // checksum placeholder
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(data);
    let ck = checksum(&v);
    v[2..4].copy_from_slice(&ck.to_be_bytes());
    v
}

/// Build an ICMPv6 echo frame. Checksum is left zero: raw ICMPv6 sockets
/// have the kernel compute it (RFC 3542).
pub fn build_echo_v6(is_reply: bool, id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(ECHO_HEADER_LEN + data.len());
    v.push(if is_reply { ECHO_REPLY_V6 } else { ECHO_REQUEST_V6 });
    v.push(0); // code
    v.extend_from_slice(&[0, 0]); // checksum (kernel)
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(data);
    v
}

/// One parsed incoming echo: which type, id, seq, and the echo data
/// section (header stripped, IP header stripped if present).
#[derive(Debug)]
pub struct ParsedEcho {
    pub is_v6: bool,
    pub is_reply: bool,
    pub id: u16,
    pub seq: u16,
    /// Echo data section (everything after the 8-byte ICMP header).
    pub data: Vec<u8>,
}

/// Parse an incoming raw-socket read. Handles both bare-ICMP buffers
/// (Linux) and IP-header-prefixed buffers (macOS/Windows raw v4): if the
/// first nibble is 4 or 6 an IP header is assumed and stripped via IHL /
/// payload-length.
pub fn parse_incoming(buf: &[u8]) -> Option<ParsedEcho> {
    if buf.is_empty() {
        return None;
    }
    let version = buf[0] >> 4;
    let (body, is_v6) = match version {
        4 => {
            // IPv4 header: IHL (low nibble of byte 0) × 4 bytes.
            let ihl = (buf[0] & 0x0F) as usize * 4;
            if buf.len() < ihl + ECHO_HEADER_LEN || ihl < 20 {
                return None;
            }
            (&buf[ihl..], false)
        },
        6 => {
            // IPv6 header: fixed 40 bytes + extension headers we do not
            // support here (raw ICMPv6 reads deliver the ICMPv6 frame
            // directly on Linux/macOS, so this path is for IPv6-in-IPv4
            // style buffers which do not occur in practice).
            if buf.len() < 40 + ECHO_HEADER_LEN {
                return None;
            }
            (&buf[40..], true)
        },
        _ => (buf, version == 6), // bare ICMP: decide family by type value
    };
    if body.len() < ECHO_HEADER_LEN {
        return None;
    }
    let is_v6 = if version == 4 || version == 6 {
        is_v6
    } else {
        // Bare ICMP: type 128/129 implies ICMPv6.
        body[0] >= 128
    };
    let icmp_type = body[0];
    let is_reply = icmp_type == ECHO_REPLY_V4 || icmp_type == ECHO_REPLY_V6;
    let valid_request = icmp_type == ECHO_REQUEST_V4 || icmp_type == ECHO_REQUEST_V6;
    if !is_reply && !valid_request {
        return None;
    }
    let id = u16::from_be_bytes([body[4], body[5]]);
    let seq = u16::from_be_bytes([body[6], body[7]]);
    Some(ParsedEcho {
        is_v6,
        is_reply,
        id,
        seq,
        data: body[ECHO_HEADER_LEN..].to_vec(),
    })
}

/// Build a ping-socket (SOCK_DGRAM + IPPROTO_ICMP) write buffer: an
/// 8-byte placeholder header the kernel will overwrite — type, code,
/// checksum and ident are forced by the kernel; only `seq` passes
/// through (Xray dgram mode, `net/ipv4/ping.c`). The echo data follows.
pub fn build_dgram_write(seq: u16, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(ECHO_HEADER_LEN + data.len());
    v.push(ECHO_REQUEST_V4); // kernel forces type/code anyway
    v.push(0);
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(&[0, 0]); // ident placeholder (kernel-assigned)
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(data);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_v4_round_trip_checksum() {
        let frame = build_echo_v4(false, 0xBEEF, 7, b"payload");
        assert_eq!(frame[0], ECHO_REQUEST_V4);
        assert_eq!(frame[1], 0);
        // Checksum must verify over the whole frame.
        assert_eq!(checksum(&frame), 0, "RFC1071 sum of a correct frame is 0");
        assert_eq!(&frame[4..6], &0xBEEFu16.to_be_bytes());
        assert_eq!(&frame[6..8], &7u16.to_be_bytes());
        assert_eq!(&frame[8..], b"payload");

        let parsed = parse_incoming(&frame).unwrap();
        assert!(!parsed.is_v6);
        assert!(!parsed.is_reply);
        assert_eq!(parsed.id, 0xBEEF);
        assert_eq!(parsed.seq, 7);
        assert_eq!(parsed.data, b"payload");
    }

    #[test]
    fn reply_frame_type() {
        let frame = build_echo_v4(true, 1, 1, b"x");
        assert_eq!(frame[0], ECHO_REPLY_V4);
        let parsed = parse_incoming(&frame).unwrap();
        assert!(parsed.is_reply);
    }

    #[test]
    fn parse_strips_ip_header() {
        // Simulate macOS/Windows raw v4 recv: 20-byte IPv4 header prefix.
        let icmp = build_echo_v4(true, 0x1234, 9, b"hello");
        let mut ip = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2];
        let total = (ip.len() + icmp.len()) as u16;
        ip[2..4].copy_from_slice(&total.to_be_bytes());
        ip.extend_from_slice(&icmp);

        let parsed = parse_incoming(&ip).unwrap();
        assert!(parsed.is_reply);
        assert_eq!(parsed.id, 0x1234);
        assert_eq!(parsed.data, b"hello");
    }

    #[test]
    fn parse_bare_icmp_v6() {
        let frame = build_echo_v6(true, 5, 6, b"v6data");
        let parsed = parse_incoming(&frame).unwrap();
        assert!(parsed.is_v6);
        assert!(parsed.is_reply);
        assert_eq!(parsed.id, 5);
        assert_eq!(parsed.data, b"v6data");
    }

    #[test]
    fn parse_rejects_non_echo() {
        // type 3 (dest unreachable) must be rejected.
        let mut buf = vec![3u8, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3];
        assert!(parse_incoming(&buf).is_none());
        // Truncated header.
        buf = vec![8u8, 0, 0, 0, 0, 0];
        assert!(parse_incoming(&buf).is_none());
    }

    #[test]
    fn dgram_write_layout() {
        let w = build_dgram_write(0x0102, b"data");
        assert_eq!(w[0], ECHO_REQUEST_V4);
        assert_eq!(&w[6..8], &0x0102u16.to_be_bytes(), "seq passes through");
        assert_eq!(&w[8..], b"data", "echo data starts after the header");
    }
}
