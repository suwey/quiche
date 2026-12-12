//! Raw IP/TCP/UDP packet parsing and in-place header rewriting.
//!
//! All functions operate on raw byte buffers as read from / written to the TUN
//! device. etherparse is used for safe header field extraction; in-place
//! modification is done via direct byte manipulation at known offsets.

use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;

use etherparse::Ipv4Header;
use etherparse::Ipv6Header;
use etherparse::TcpHeader;
use etherparse::UdpHeader;

/// Classified IP packet type with extracted metadata.
#[derive(Debug)]
pub enum IpPacket {
    Tcp(IpPacketMeta),
    Udp(IpPacketMeta),
    Icmp(IcmpMeta),
    Other,
}

/// Extracted addressing information from an IP packet.
#[derive(Debug, Clone)]
pub struct IpPacketMeta {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    /// Offset where the TCP/UDP header starts (after IP header).
    pub l4_offset: usize,
    /// Total packet length (IP header + L4 header + payload).
    pub total_len: usize,
}

/// Extracted addressing information from an ICMP/ICMPv6 packet of any type.
#[derive(Debug, Clone)]
pub struct IcmpMeta {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    /// Offset where the ICMP header starts (after IP header + options).
    pub l4_offset: usize,
    /// Total packet length (IP header + ICMP header + payload).
    pub total_len: usize,
}

/// Parse and classify a raw IP packet from TUN.
pub fn classify(buf: &[u8]) -> Option<IpPacket> {
    if buf.is_empty() {
        return None;
    }
    match buf[0] >> 4 {
        4 => classify_ipv4(buf),
        6 => classify_ipv6(buf),
        _ => None,
    }
}

fn classify_ipv4(buf: &[u8]) -> Option<IpPacket> {
    let ip_hdr = Ipv4Header::from_slice(buf).ok()?.0;
    let l4_offset = ip_hdr.header_len();
    let total_len = ip_hdr.total_len as usize;

    let src_ip = IpAddr::V4(ip_hdr.source.into());
    let dst_ip = IpAddr::V4(ip_hdr.destination.into());

    match ip_hdr.protocol.0 {
        6 /* TCP */ => {
            let tcp = TcpHeader::from_slice(&buf[l4_offset..]).ok()?.0;
            Some(IpPacket::Tcp(IpPacketMeta {
                src_ip,
                dst_ip,
                src_port: tcp.source_port,
                dst_port: tcp.destination_port,
                l4_offset,
                total_len,
            }))
        }
        17 /* UDP */ => {
            let udp = UdpHeader::from_slice(&buf[l4_offset..]).ok()?.0;
            Some(IpPacket::Udp(IpPacketMeta {
                src_ip,
                dst_ip,
                src_port: udp.source_port,
                dst_port: udp.destination_port,
                l4_offset,
                total_len,
            }))
        }
        1 /* ICMP */ => {
            if buf.len() < l4_offset + 8 {
                return Some(IpPacket::Other);
            }
            Some(IpPacket::Icmp(IcmpMeta {
                src_ip,
                dst_ip,
                l4_offset,
                total_len,
            }))
        }
        _ => Some(IpPacket::Other),
    }
}

fn classify_ipv6(buf: &[u8]) -> Option<IpPacket> {
    let ip_hdr = Ipv6Header::from_slice(buf).ok()?.0;
    let total_len = (ip_hdr.payload_length as usize) + 40;

    let src_ip = IpAddr::V6(ip_hdr.source.into());
    let dst_ip = IpAddr::V6(ip_hdr.destination.into());

    // Walk the extension-header chain to find the transport header. The
    // common case (no options) is handled on the first iteration with the
    // fixed 40-byte basic header; each recognized extension header advances
    // `offset` by its declared length. Anything we can't walk (unknown
    // header, malformed length, non-first fragment) is classified as
    // `Other` — the handler drops it — so a garbage parse can never reach
    // the NAT/relay paths.
    let bound = total_len.min(buf.len());
    let mut next_header = ip_hdr.next_header.0;
    let mut offset = 40usize; // IPv6 fixed header is 40 bytes
    loop {
        match next_header {
            6 /* TCP */ => {
                let tcp = TcpHeader::from_slice(&buf[offset..bound]).ok()?.0;
                return Some(IpPacket::Tcp(IpPacketMeta {
                    src_ip,
                    dst_ip,
                    src_port: tcp.source_port,
                    dst_port: tcp.destination_port,
                    l4_offset: offset,
                    total_len,
                }));
            }
            17 /* UDP */ => {
                let udp = UdpHeader::from_slice(&buf[offset..bound]).ok()?.0;
                return Some(IpPacket::Udp(IpPacketMeta {
                    src_ip,
                    dst_ip,
                    src_port: udp.source_port,
                    dst_port: udp.destination_port,
                    l4_offset: offset,
                    total_len,
                }));
            }
            // hop-by-hop options (0), routing (43), destination options (60):
            // NextHeader(1) + HdrExtLen(1, in 8-octet units minus the first 8).
            0 | 43 | 60 => {
                if offset + 2 > bound {
                    log::debug!("TUN packet: truncated IPv6 options header");
                    return Some(IpPacket::Other);
                }
                let ext_len = (buf[offset + 1] as usize + 1) * 8;
                next_header = buf[offset];
                offset += ext_len;
            }
            // Authentication header (51): PayloadLen is in 4-octet units
            // minus 2 for the fixed first 8 octets.
            51 => {
                if offset + 2 > bound {
                    log::debug!("TUN packet: truncated IPv6 AH header");
                    return Some(IpPacket::Other);
                }
                let ext_len = (buf[offset + 1] as usize + 2) * 4;
                next_header = buf[offset];
                offset += ext_len;
            }
            // Fragment header (44): fixed 8 bytes. Only first fragments
            // (offset 0) carry the transport header we need; later
            // fragments have no port information and are unproxyable.
            44 => {
                if offset + 8 > bound {
                    log::debug!("TUN packet: truncated IPv6 fragment header");
                    return Some(IpPacket::Other);
                }
                let frag_off =
                    u16::from_be_bytes([buf[offset + 2], buf[offset + 3]])
                        & 0xFFF8;
                if frag_off != 0 {
                    log::debug!(
                        "TUN packet: non-first IPv6 fragment dropped (no ports)"
                    );
                    return Some(IpPacket::Other);
                }
                next_header = buf[offset];
                offset += 8;
            }
            // ICMPv6 (58): a header of its own, same walk to reach it.
            58 if offset + 8 <= bound => {
                return Some(IpPacket::Icmp(IcmpMeta {
                    src_ip,
                    dst_ip,
                    l4_offset: offset,
                    total_len,
                }));
            }
            proto => {
                log::debug!(
                    "TUN packet: IPv6 next-header {proto} not proxied (unknown)"
                );
                return Some(IpPacket::Other);
            }
        }
        if offset >= bound {
            log::debug!(
                "TUN packet: IPv6 extension chain exhausted before transport header"
            );
            return Some(IpPacket::Other);
        }
    }
}

/// Check whether the TCP flags indicate a SYN (not SYN-ACK).
pub fn is_syn_only(meta: &IpPacketMeta, buf: &[u8]) -> bool {
    let flags = buf[meta.l4_offset + 13];
    (flags & 0x02) != 0 && (flags & 0x10) == 0 // SYN set, ACK not set
}

/// Rewrite source and destination IP:port of a TCP packet in-place.
///
/// Updates IP addresses at bytes 12-19 (IPv4) and TCP ports at l4_offset,
/// then recalculates both checksums.
pub fn rewrite_tcp_ipv4(
    buf: &mut [u8], meta: &IpPacketMeta, new_src_ip: Ipv4Addr, new_src_port: u16,
    new_dst_ip: Ipv4Addr, new_dst_port: u16,
) {
    // Rewrite IP addresses (bytes 12-19 in IPv4 header).
    buf[12..16].copy_from_slice(&new_src_ip.octets());
    buf[16..20].copy_from_slice(&new_dst_ip.octets());

    // Rewrite TCP ports.
    let off = meta.l4_offset;
    buf[off..off + 2].copy_from_slice(&new_src_port.to_be_bytes());
    buf[off + 2..off + 4].copy_from_slice(&new_dst_port.to_be_bytes());

    // Zero out checksums before recomputing.
    buf[10..12].copy_from_slice(&[0, 0]); // IP checksum
    buf[off + 16..off + 18].copy_from_slice(&[0, 0]); // TCP checksum

    // Compute IP header checksum.
    let ip_csum = internet_checksum(&buf[..20]);
    buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // Compute TCP checksum with IPv4 pseudo-header.
    let tcp_len = meta.total_len - meta.l4_offset;
    let tcp_csum = tcp_checksum_ipv4(
        &new_src_ip.octets(),
        &new_dst_ip.octets(),
        &buf[off..off + tcp_len],
    );
    buf[off + 16..off + 18].copy_from_slice(&tcp_csum.to_be_bytes());
}

/// Rewrite source and destination IP:port of a TCP packet in-place (IPv6).
pub fn rewrite_tcp_ipv6(
    buf: &mut [u8], meta: &IpPacketMeta, new_src_ip: Ipv6Addr, new_src_port: u16,
    new_dst_ip: Ipv6Addr, new_dst_port: u16,
) {
    // Rewrite IP addresses (bytes 8-39 in IPv6 header).
    buf[8..24].copy_from_slice(&new_src_ip.octets());
    buf[24..40].copy_from_slice(&new_dst_ip.octets());

    let off = meta.l4_offset;
    buf[off..off + 2].copy_from_slice(&new_src_port.to_be_bytes());
    buf[off + 2..off + 4].copy_from_slice(&new_dst_port.to_be_bytes());

    // Zero TCP checksum.
    buf[off + 16..off + 18].copy_from_slice(&[0, 0]);

    // IPv6 has no header checksum. Only TCP checksum needed.
    let tcp_len = meta.total_len - meta.l4_offset;
    let tcp_csum = tcp_checksum_ipv6(
        &new_src_ip.octets(),
        &new_dst_ip.octets(),
        &buf[off..off + tcp_len],
    );
    buf[off + 16..off + 18].copy_from_slice(&tcp_csum.to_be_bytes());
}

/// Build a raw IPv4 + UDP packet for sending a response back through TUN.
pub fn build_udp_response_ipv4(
    src_ip: Ipv4Addr, src_port: u16, dst_ip: Ipv4Addr, dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut buf = vec![0u8; total_len];

    // IPv4 header (20 bytes).
    buf[0] = 0x45; // Version=4, IHL=5
    buf[1] = 0; // DSCP + ECN
    buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    buf[4..8].copy_from_slice(&[0, 0, 0x40, 0]); // ID=0, flags=0x40 (DF), frag_offset=0
    buf[8] = 64; // TTL
    buf[9] = 17; // UDP protocol
    buf[10..12].copy_from_slice(&[0, 0]); // checksum (zeroed)
    buf[12..16].copy_from_slice(&src_ip.octets());
    buf[16..20].copy_from_slice(&dst_ip.octets());

    // UDP header (8 bytes).
    let udp_off = 20;
    buf[udp_off..udp_off + 2].copy_from_slice(&src_port.to_be_bytes());
    buf[udp_off + 2..udp_off + 4].copy_from_slice(&dst_port.to_be_bytes());
    buf[udp_off + 4..udp_off + 6]
        .copy_from_slice(&(udp_len as u16).to_be_bytes());
    buf[udp_off + 6..udp_off + 8].copy_from_slice(&[0, 0]); // checksum (zero, optional for IPv4)

    // Payload.
    buf[udp_off + 8..].copy_from_slice(payload);

    // IP checksum.
    let ip_csum = internet_checksum(&buf[..20]);
    buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    buf
}

/// Build a raw IPv6 + UDP packet for sending a response back through TUN.
pub fn build_udp_response_ipv6(
    src_ip: Ipv6Addr, src_port: u16, dst_ip: Ipv6Addr, dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 40 + udp_len;
    let mut buf = vec![0u8; total_len];

    // IPv6 header (40 bytes).
    buf[0..4].copy_from_slice(&[0x60, 0, 0, 0]); // Version=6, traffic class, flow label
    buf[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes()); // payload length
    buf[6..8].copy_from_slice(&[17, 64]); // next header=UDP, hop limit=64
    buf[8..24].copy_from_slice(&src_ip.octets());
    buf[24..40].copy_from_slice(&dst_ip.octets());

    // UDP header (8 bytes).
    let udp_off = 40;
    buf[udp_off..udp_off + 2].copy_from_slice(&src_port.to_be_bytes());
    buf[udp_off + 2..udp_off + 4].copy_from_slice(&dst_port.to_be_bytes());
    buf[udp_off + 4..udp_off + 6]
        .copy_from_slice(&(udp_len as u16).to_be_bytes());
    buf[udp_off + 6..udp_off + 8].copy_from_slice(&[0, 0]);

    // Payload.
    buf[udp_off + 8..].copy_from_slice(payload);

    // IPv6 has no header checksum. Compute UDP checksum with pseudo-header.
    let udp_csum =
        udp_checksum_ipv6(&src_ip.octets(), &dst_ip.octets(), &buf[udp_off..]);
    buf[udp_off + 6..udp_off + 8].copy_from_slice(&udp_csum.to_be_bytes());

    buf
}

/// Build an ICMPv4 destination-unreachable (port unreachable) packet to send
/// back through TUN, telling the client a UDP flow was rejected.
///
/// `orig_src`/`orig_dst` are the original UDP endpoints (client -> server).
/// The ICMP is sourced from `orig_dst` (the "server" that refused the port)
/// and addressed to `orig_src` (the client), embedding the original IP+UDP
/// header so the client stack can match it to the flow and fall back to TCP.
pub fn build_icmp_port_unreachable_ipv4(
    orig_src_ip: Ipv4Addr, orig_src_port: u16, orig_dst_ip: Ipv4Addr,
    orig_dst_port: u16,
) -> Vec<u8> {
    // outer IPv4(20) + ICMP(8) + embedded IPv4(20) + embedded UDP(8) = 56
    let mut buf = vec![0u8; 56];

    // Outer IPv4 header.
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&56u16.to_be_bytes());
    buf[8] = 64; // TTL
    buf[9] = 1; // protocol = ICMP
    buf[12..16].copy_from_slice(&orig_dst_ip.octets()); // src = server
    buf[16..20].copy_from_slice(&orig_src_ip.octets()); // dst = client

    // ICMP header: type=3 (dest unreachable), code=3 (port unreachable).
    let icmp_off = 20;
    buf[icmp_off] = 3;
    buf[icmp_off + 1] = 3;

    // Embedded original IPv4 header.
    let emb_off = icmp_off + 8; // 28
    buf[emb_off] = 0x45;
    buf[emb_off + 2..emb_off + 4].copy_from_slice(&28u16.to_be_bytes());
    buf[emb_off + 8] = 64;
    buf[emb_off + 9] = 17; // protocol = UDP
    buf[emb_off + 12..emb_off + 16].copy_from_slice(&orig_src_ip.octets());
    buf[emb_off + 16..emb_off + 20].copy_from_slice(&orig_dst_ip.octets());

    // Embedded original UDP header.
    let eudp_off = emb_off + 20; // 48
    buf[eudp_off..eudp_off + 2].copy_from_slice(&orig_src_port.to_be_bytes());
    buf[eudp_off + 2..eudp_off + 4].copy_from_slice(&orig_dst_port.to_be_bytes());
    buf[eudp_off + 4..eudp_off + 6].copy_from_slice(&8u16.to_be_bytes());

    // Checksums.
    let emb_csum = internet_checksum(&buf[emb_off..emb_off + 20]);
    buf[emb_off + 10..emb_off + 12].copy_from_slice(&emb_csum.to_be_bytes());
    let icmp_csum = internet_checksum(&buf[icmp_off..]);
    buf[icmp_off + 2..icmp_off + 4].copy_from_slice(&icmp_csum.to_be_bytes());
    let ip_csum = internet_checksum(&buf[..20]);
    buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    buf
}

/// Build an ICMPv6 destination-unreachable (port unreachable) packet.
/// See [`build_icmp_port_unreachable_ipv4`] for semantics.
pub fn build_icmp_port_unreachable_ipv6(
    orig_src_ip: Ipv6Addr, orig_src_port: u16, orig_dst_ip: Ipv6Addr,
    orig_dst_port: u16,
) -> Vec<u8> {
    // outer IPv6(40) + ICMPv6(8) + embedded IPv6(40) + embedded UDP(8) = 96
    let icmpv6_len: u32 = 8 + 40 + 8; // 56
    let mut buf = vec![0u8; 40 + icmpv6_len as usize];

    // Outer IPv6 header.
    buf[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
    buf[4..6].copy_from_slice(&(icmpv6_len as u16).to_be_bytes());
    buf[6] = 58; // next header = ICMPv6
    buf[7] = 64; // hop limit
    buf[8..24].copy_from_slice(&orig_dst_ip.octets()); // src = server
    buf[24..40].copy_from_slice(&orig_src_ip.octets()); // dst = client

    // ICMPv6 header: type=1 (dest unreachable), code=4 (port unreachable).
    let icmp_off = 40;
    buf[icmp_off] = 1;
    buf[icmp_off + 1] = 4;

    // Embedded original IPv6 header.
    let emb_off = icmp_off + 8; // 48
    buf[emb_off..emb_off + 4].copy_from_slice(&[0x60, 0, 0, 0]);
    buf[emb_off + 4..emb_off + 6].copy_from_slice(&8u16.to_be_bytes()); // payload len (UDP only)
    buf[emb_off + 6] = 17; // next header = UDP
    buf[emb_off + 7] = 64;
    buf[emb_off + 8..emb_off + 24].copy_from_slice(&orig_src_ip.octets());
    buf[emb_off + 24..emb_off + 40].copy_from_slice(&orig_dst_ip.octets());

    // Embedded original UDP header.
    let eudp_off = emb_off + 40; // 88
    buf[eudp_off..eudp_off + 2].copy_from_slice(&orig_src_port.to_be_bytes());
    buf[eudp_off + 2..eudp_off + 4].copy_from_slice(&orig_dst_port.to_be_bytes());
    buf[eudp_off + 4..eudp_off + 6].copy_from_slice(&8u16.to_be_bytes());

    // ICMPv6 checksum = pseudo-header + ICMPv6 message.
    let mut acc = CsumAccum::new();
    acc.feed(&orig_dst_ip.octets()); // src of outer = server
    acc.feed(&orig_src_ip.octets()); // dst of outer = client
    acc.feed(&icmpv6_len.to_be_bytes());
    acc.feed(&[0, 0, 0, 58]); // zero + next header = ICMPv6
    acc.feed(&buf[icmp_off..]);
    let icmp_csum = acc.finalize();
    buf[icmp_off + 2..icmp_off + 4].copy_from_slice(&icmp_csum.to_be_bytes());

    buf
}

/// Build an ICMPv6 destination-unreachable (type 1, code 0 — no route to
/// destination) replying to a captured packet the v4-only tunnel cannot
/// carry. The platform leak guard (Windows `::/1+8000::/1` capture routes,
/// Android `addRoute("::", 0)`) steers v6 into the TUN when `tun.addr6` is
/// unset and the physical interface has a global v6 address; those
/// platforms have no kernel reject-route equivalent (macOS/Linux reject at
/// the routing layer before packets ever arrive here), so the handler
/// answers in-band to give Happy Eyeballs clients their instant v4
/// fallback. Per RFC 4443 §2.3 the invoking packet is embedded as far as
/// it fits inside the IPv6 minimum MTU: 1280 − 40 (outer header) − 8
/// (ICMPv6 header) = 1232 bytes. `None` when `orig` is not a full IPv6
/// packet.
pub fn build_icmpv6_unreachable_ipv6(orig: &[u8]) -> Option<Vec<u8>> {
    if orig.len() < 40 || orig[0] >> 4 != 6 {
        return None;
    }
    let embed_len = orig.len().min(1232);
    let icmpv6_len: u32 = 8 + embed_len as u32;
    let mut buf = vec![0u8; 40 + icmpv6_len as usize];

    // Outer IPv6 header: endpoints swapped from the invoking packet.
    buf[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
    buf[4..6].copy_from_slice(&(icmpv6_len as u16).to_be_bytes());
    buf[6] = 58; // next header = ICMPv6
    buf[7] = 64; // hop limit
    buf[8..24].copy_from_slice(&orig[24..40]); // src = original dst
    buf[24..40].copy_from_slice(&orig[8..24]); // dst = original src

    // ICMPv6 header: type=1 (destination unreachable), code=0 (no route).
    let icmp_off = 40;
    buf[icmp_off] = 1;
    buf[icmp_off + 1] = 0;

    // Embedded invoking packet, as much of it as fits.
    let emb_off = icmp_off + 8;
    buf[emb_off..emb_off + embed_len].copy_from_slice(&orig[..embed_len]);

    // ICMPv6 checksum = pseudo-header + ICMPv6 message.
    let mut acc = CsumAccum::new();
    acc.feed(&orig[24..40]); // src of outer = original dst
    acc.feed(&orig[8..24]); // dst of outer = original src
    acc.feed(&icmpv6_len.to_be_bytes());
    acc.feed(&[0, 0, 0, 58]); // zero + next header = ICMPv6
    acc.feed(&buf[icmp_off..]); // checksum field is still zero
    let icmp_csum = acc.finalize();
    buf[icmp_off + 2..icmp_off + 4].copy_from_slice(&icmp_csum.to_be_bytes());

    Some(buf)
}

/// Build an ICMPv4 destination-unreachable (type 3, code 0 — network
/// unreachable) replying to a captured packet a v6-primary tunnel cannot
/// carry — the symmetric counterpart of [`build_icmpv6_unreachable_ipv6`]
/// for the v4 guard capture. Code 0 is what Linux kernel `unreachable`
/// routes emit for this guard shape, so all platforms report the same
/// condition. Per RFC 792 the reply embeds the original internet header
/// plus 64 bits of the data that followed it — the FULL header, options
/// included: an embedded header truncated to 20 bytes while its IHL field
/// still advertises the dropped option bytes is a malformed datagram, and
/// Windows silently discards the whole ICMP then — observed in the field
/// as clients running their complete SYN retransmit ladder (4318 dropped
/// SYNs / 6 min) instead of aborting on the first reply.
/// `None` when `orig` is not a full IPv4 packet (shorter than 20 bytes,
/// version nibble != 4, or the IHL-declared header length past the
/// buffer).
pub fn build_icmpv4_unreachable_ipv4(orig: &[u8]) -> Option<Vec<u8>> {
    if orig.len() < 20 || orig[0] >> 4 != 4 {
        return None;
    }
    let ihl = (orig[0] & 0x0F) as usize * 4;
    if orig.len() < ihl {
        return None;
    }
    // Outer IPv4(20) + ICMP(8) + embedded full header (IHL) + up to 8
    // payload bytes.
    let emb_payload_len = (orig.len() - ihl).min(8);
    let emb_len = ihl + emb_payload_len;
    let buf_len = 20 + 8 + emb_len;
    let mut buf = vec![0u8; buf_len];

    // Outer IPv4 header: endpoints swapped from the invoking packet.
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&(buf_len as u16).to_be_bytes());
    buf[8] = 64; // TTL
    buf[9] = 1; // protocol = ICMP
    buf[12..16].copy_from_slice(&orig[16..20]); // src = original dst
    buf[16..20].copy_from_slice(&orig[12..16]); // dst = original src

    // ICMP header: type=3 (destination unreachable), code=0 (network
    // unreachable); 4 unused/next-hop-MTU zero bytes follow.
    let icmp_off = 20;
    buf[icmp_off] = 3;
    buf[icmp_off + 1] = 0;

    // Embedded invoking packet: the full original header (options included,
    // keeping its IHL self-consistent) + the first 8 bytes after the header.
    let emb_off = icmp_off + 8;
    buf[emb_off..emb_off + ihl].copy_from_slice(&orig[..ihl]);
    buf[emb_off + ihl..emb_off + emb_len]
        .copy_from_slice(&orig[ihl..ihl + emb_payload_len]);

    // Checksums.
    let icmp_csum = internet_checksum(&buf[icmp_off..]);
    buf[icmp_off + 2..icmp_off + 4].copy_from_slice(&icmp_csum.to_be_bytes());
    let ip_csum = internet_checksum(&buf[..20]);
    buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    Some(buf)
}

/// Whether the packet carries an ICMP echo request (v4 type 8 / v6 type 128).
pub fn is_echo_request(orig: &[u8], icmp_off: usize) -> bool {
    match orig.first().map(|b| b >> 4) {
        Some(4) => orig.get(icmp_off..).is_some_and(|icmp| {
            icmp.len() >= 8 && icmp[0] == 8 && icmp[1] == 0
        }),
        Some(6) => orig.get(icmp_off..).is_some_and(|icmp| {
            icmp.len() >= 8 && icmp[0] == 128 && icmp[1] == 0
        }),
        _ => false,
    }
}

/// Build the echo reply for a captured echo request: a copy of the request
/// with the endpoints swapped and the type flipped to 0 (v4) / 129 (v6).
/// Identifier, sequence and payload stay byte-identical, so the sender's
/// socket matches it like a real pong. `None` for anything but an echo
/// request.
pub fn build_echo_reply(orig: &[u8], icmp_off: usize) -> Option<Vec<u8>> {
    if !is_echo_request(orig, icmp_off) {
        return None;
    }
    let mut buf = orig.to_vec();
    match orig[0] >> 4 {
        4 => {
            let ihl = (orig[0] & 0x0F) as usize * 4;
            if ihl < 20 || ihl != icmp_off || orig[9] != 1 {
                return None;
            }
            let (src, dst) = buf[12..20].split_at_mut(4);
            src.swap_with_slice(dst);
            buf[8] = 64; // TTL
            buf[icmp_off] = 0; // echo reply
            buf[icmp_off + 2..icmp_off + 4].fill(0);
            let icmp_csum = internet_checksum(&buf[icmp_off..]);
            buf[icmp_off + 2..icmp_off + 4]
                .copy_from_slice(&icmp_csum.to_be_bytes());
            buf[10..12].fill(0);
            let ip_csum = internet_checksum(&buf[..ihl]);
            buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        },
        6 => {
            let (src, dst) = buf[8..40].split_at_mut(16);
            src.swap_with_slice(dst);
            buf[7] = 64; // hop limit
            buf[icmp_off] = 129; // echo reply
            buf[icmp_off + 2..icmp_off + 4].fill(0);
            let icmp_len = buf.len() - icmp_off;
            let mut acc = CsumAccum::new();
            acc.feed(&buf[24..40]);
            acc.feed(&buf[8..24]);
            acc.feed(&(icmp_len as u32).to_be_bytes());
            acc.feed(&[0, 0, 0, 58]);
            acc.feed(&buf[icmp_off..]);
            let icmp_csum = acc.finalize();
            buf[icmp_off + 2..icmp_off + 4]
                .copy_from_slice(&icmp_csum.to_be_bytes());
        },
        _ => return None,
    }
    Some(buf)
}

/// Build a TCP RST replying to a captured TCP packet the tunnel cannot
/// carry (the v4 guard's TCP rejection). RST instead of an ICMPv4
/// unreachable because field testing showed Windows ignoring the ICMP —
/// clients ran their complete SYN retransmit ladder (4318 dropped SYNs in
/// 6 min) even with a structurally valid reply — while RST processing is
/// mandatory in every stack and aborts the connect attempt immediately.
///
/// Mirrors the kernel's own closed-port RST: `RST|ACK`, ack = the
/// offending packet's sequence + its footprint (SYN/FIN count as one
/// byte), seq = the offending packet's ack number (0 for a bare SYN, whose
/// ack field is unset — the SYN_SENT socket validates the RST by that ack).
/// The footprint is measured from the real TCP header length (data offset):
/// TCP options are not in sequence space, so a SYN carrying them still gets
/// `ack = seq + 1` — anything else is not accepted by a SYN_SENT socket.
/// `None` when `orig` is not a full IPv4+TCP packet (short/option-truncated
/// TCP header or a non-TCP protocol).
pub fn build_tcp_rst_ipv4(orig: &[u8]) -> Option<Vec<u8>> {
    if orig.len() < 40 || orig[0] >> 4 != 4 {
        return None;
    }
    let ihl = (orig[0] & 0x0F) as usize * 4;
    if orig.len() < ihl + 20 || orig[9] != 6 {
        return None; // truncated past TCP header, or not TCP
    }
    let tcp = &orig[ihl..];
    let tcp_header_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_header_len < 20 || orig.len() < ihl + tcp_header_len {
        return None; // malformed data offset, or truncated past it
    }

    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let flags = tcp[13];
    let is_syn = flags & 0x02 != 0;
    let is_fin = flags & 0x01 != 0;
    // Footprint of the offending packet in sequence space.
    let payload = (orig.len() - ihl - tcp_header_len) as u32;
    let footprint = payload + u32::from(is_syn) + u32::from(is_fin);

    // Reply: RST|ACK, seq = their ack (0 for a bare SYN), ack = their
    // sequence + footprint.
    let rst_seq = if is_syn && flags & 0x10 == 0 { 0 } else { ack };
    let rst_ack = seq.wrapping_add(footprint);

    let mut buf = vec![0u8; 40];
    // Outer IPv4 header: endpoints swapped from the invoking packet.
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&40u16.to_be_bytes());
    buf[8] = 64; // TTL
    buf[9] = 6; // protocol = TCP
    buf[12..16].copy_from_slice(&orig[16..20]); // src = original dst
    buf[16..20].copy_from_slice(&orig[12..16]); // dst = original src
    // TCP header: ports swapped, RST|ACK (0x04|0x10 = 0x14), seq/ack as
    // above, window 0.
    buf[20..22].copy_from_slice(&tcp[2..4]); // sport = original dport
    buf[22..24].copy_from_slice(&tcp[0..2]); // dport = original sport
    buf[24..28].copy_from_slice(&rst_seq.to_be_bytes());
    buf[28..32].copy_from_slice(&rst_ack.to_be_bytes());
    buf[32] = 5 << 4; // data offset = 5 words
    buf[33] = 0x14; // RST|ACK
    buf[34..36].copy_from_slice(&0u16.to_be_bytes()); // window
    // Checksums: TCP over the v4 pseudo-header, then the IP header.
    let mut acc = CsumAccum::new();
    acc.feed(&buf[12..16]); // src of outer = original dst
    acc.feed(&buf[16..20]); // dst of outer = original src
    acc.feed(&[0, 6]); // zero pad + protocol
    acc.feed(&20u16.to_be_bytes()); // TCP length
    acc.feed(&buf[20..40]);
    let tcp_csum = acc.finalize();
    buf[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
    let ip_csum = internet_checksum(&buf[..20]);
    buf[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    Some(buf)
}

/// Build a TCP RST replying to a captured IPv6 TCP packet the tunnel cannot
/// carry (the v6 guard's TCP rejection) — the counterpart of
/// [`build_tcp_rst_ipv4`].
///
/// RST rather than ICMPv6 no-route for the same reason the v4 path switched:
/// Windows ignored the ICMP and clients ran their complete SYN retransmit
/// ladder, while RST processing is mandatory and aborts the connect attempt
/// on the first reply. The 2026-12-11 Windows log shows the v6 guard still
/// on ICMPv6: 212 captured SYNs in one minute, every one of them retried.
///
/// The outer source stays the original destination so the RST matches the
/// client's connection 4-tuple — a RST from any other address is ignored by
/// the socket. The ack number is derived from the real TCP header length
/// (data offset), so a SYN carrying options still gets `ack = seq + 1`: TCP
/// options are not in sequence space. `None` when `orig` is not a full
/// IPv6+TCP packet.
pub fn build_tcp_rst_ipv6(orig: &[u8]) -> Option<Vec<u8>> {
    if orig.len() < 60 || orig[0] >> 4 != 6 || orig[6] != 6 {
        return None; // truncated past TCP header, or not TCP
    }
    let tcp = &orig[40..];
    let tcp_header_len = usize::from(tcp[12] >> 4) * 4;
    if tcp_header_len < 20 || orig.len() < 40 + tcp_header_len {
        return None; // malformed data offset, or truncated past it
    }

    let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
    let ack = u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]);
    let flags = tcp[13];
    let is_syn = flags & 0x02 != 0;
    let is_fin = flags & 0x01 != 0;
    // Footprint of the offending packet in sequence space.
    let payload = (orig.len() - 40 - tcp_header_len) as u32;
    let footprint = payload + u32::from(is_syn) + u32::from(is_fin);

    let rst_seq = if is_syn && flags & 0x10 == 0 { 0 } else { ack };
    let rst_ack = seq.wrapping_add(footprint);

    let mut buf = vec![0u8; 60];
    // Outer IPv6 header: endpoints swapped from the invoking packet.
    buf[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
    buf[4..6].copy_from_slice(&20u16.to_be_bytes()); // payload length
    buf[6] = 6; // next header = TCP
    buf[7] = 64; // hop limit
    buf[8..24].copy_from_slice(&orig[24..40]); // src = original dst
    buf[24..40].copy_from_slice(&orig[8..24]); // dst = original src
    // TCP header: ports swapped, RST|ACK, window 0.
    buf[40..42].copy_from_slice(&tcp[2..4]); // sport = original dport
    buf[42..44].copy_from_slice(&tcp[0..2]); // dport = original sport
    buf[44..48].copy_from_slice(&rst_seq.to_be_bytes());
    buf[48..52].copy_from_slice(&rst_ack.to_be_bytes());
    buf[52] = 5 << 4; // data offset = 5 words
    buf[53] = 0x14; // RST|ACK
    // TCP checksum over the v6 pseudo-header (IPv6 has no header checksum).
    let mut acc = CsumAccum::new();
    acc.feed(&buf[8..24]);
    acc.feed(&buf[24..40]);
    acc.feed(&20u32.to_be_bytes()); // TCP length
    acc.feed(&[0, 0, 0, 6]); // zero + next header = TCP
    acc.feed(&buf[40..60]);
    let tcp_csum = acc.finalize();
    buf[56..58].copy_from_slice(&tcp_csum.to_be_bytes());

    Some(buf)
}

// ---------------------------------------------------------------------------
// Checksum helpers
// ---------------------------------------------------------------------------

/// Internet checksum (RFC 1071) over the given bytes.
/// The checksum field itself (if present) must already be zeroed.
fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], 0])
        };
        sum = sum.wrapping_add(word as u32);
    }
    // Fold 32-bit → 16-bit one's complement
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Streaming checksum accumulator — avoids allocating a Vec to concatenate
/// a pseudo-header with payload. Call `feed()` for each slice in order,
/// then `finalize()` to get the result.
struct CsumAccum {
    sum: u32,
    odd: bool,
    pending: u8,
}

impl CsumAccum {
    fn new() -> Self {
        Self {
            sum: 0,
            odd: false,
            pending: 0,
        }
    }

    fn feed(&mut self, data: &[u8]) {
        if self.odd {
            // Prepend the pending byte from the previous feed.
            let word = u16::from_be_bytes([self.pending, data[0]]);
            self.sum = self.sum.wrapping_add(word as u32);
            for chunk in data[1..].chunks(2) {
                let word = if chunk.len() == 2 {
                    u16::from_be_bytes([chunk[0], chunk[1]])
                } else {
                    self.odd = true;
                    self.pending = chunk[0];
                    continue;
                };
                self.sum = self.sum.wrapping_add(word as u32);
            }
            self.odd = false;
        } else {
            for chunk in data.chunks(2) {
                let word = if chunk.len() == 2 {
                    u16::from_be_bytes([chunk[0], chunk[1]])
                } else {
                    self.odd = true;
                    self.pending = chunk[0];
                    continue;
                };
                self.sum = self.sum.wrapping_add(word as u32);
            }
        }
    }

    fn finalize(self) -> u16 {
        let mut sum = self.sum;
        if self.odd {
            let word = u16::from_be_bytes([self.pending, 0]);
            sum = sum.wrapping_add(word as u32);
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }
}

/// TCP checksum with IPv4 pseudo-header (RFC 793) — no heap allocation.
fn tcp_checksum_ipv4(
    src_ip: &[u8; 4], dst_ip: &[u8; 4], tcp_segment: &[u8],
) -> u16 {
    let tcp_len = tcp_segment.len();
    let mut acc = CsumAccum::new();
    acc.feed(src_ip);
    acc.feed(dst_ip);
    acc.feed(&[0, 6]); // zero pad + protocol = TCP
    acc.feed(&(tcp_len as u16).to_be_bytes());
    acc.feed(tcp_segment);
    acc.finalize()
}

/// TCP checksum with IPv6 pseudo-header (RFC 2460) — no heap allocation.
fn tcp_checksum_ipv6(
    src_ip: &[u8; 16], dst_ip: &[u8; 16], tcp_segment: &[u8],
) -> u16 {
    let tcp_len = tcp_segment.len();
    let mut acc = CsumAccum::new();
    acc.feed(src_ip);
    acc.feed(dst_ip);
    acc.feed(&(tcp_len as u32).to_be_bytes());
    acc.feed(&[0, 0, 0, 6]); // protocol = TCP
    acc.feed(tcp_segment);
    acc.finalize()
}

/// UDP checksum with IPv6 pseudo-header (RFC 2460) — no heap allocation.
fn udp_checksum_ipv6(
    src_ip: &[u8; 16], dst_ip: &[u8; 16], udp_datagram: &[u8],
) -> u16 {
    let udp_len = udp_datagram.len();
    let mut acc = CsumAccum::new();
    acc.feed(src_ip);
    acc.feed(dst_ip);
    acc.feed(&(udp_len as u32).to_be_bytes());
    acc.feed(&[0, 0, 0, 17]); // protocol = UDP
    acc.feed(udp_datagram);
    acc.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_internet_checksum() {
        // Known good: a zeroed 20-byte IPv4 header should produce 0xFFFF
        let data = [0u8; 20];
        assert_eq!(internet_checksum(&data), 0xFFFF);
    }

    #[test]
    fn test_classify_ipv4_tcp() {
        // Build a minimal valid IPv4 + TCP packet
        let mut pkt = vec![0u8; 54]; // 20 IP + 20 TCP + 14 padding
        pkt[0] = 0x45; // v4, IHL=5
        pkt[2..4].copy_from_slice(&(54u16).to_be_bytes()); // total length
        pkt[8] = 64; // TTL
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[192, 168, 1, 1]); // src = 192.168.1.1
        pkt[16..20].copy_from_slice(&[10, 0, 0, 1]); // dst = 10.0.0.1
        pkt[20..22].copy_from_slice(&(12345u16).to_be_bytes()); // src port
        pkt[22..24].copy_from_slice(&(80u16).to_be_bytes()); // dst port
        pkt[32] = 0x50; // data_offset=5 (20 bytes), no reserved bits
        pkt[33] = 0x02; // SYN flag

        let result = classify(&pkt);
        assert!(result.is_some());
        match result.unwrap() {
            IpPacket::Tcp(meta) => {
                assert_eq!(
                    meta.src_ip,
                    IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))
                );
                assert_eq!(meta.dst_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
                assert_eq!(meta.src_port, 12345);
                assert_eq!(meta.dst_port, 80);
                assert!(is_syn_only(&meta, &pkt));
            },
            _ => panic!("expected TCP"),
        }
    }

    #[test]
    fn test_icmp_port_unreachable_ipv4() {
        let app = Ipv4Addr::new(192, 168, 1, 100);
        let srv = Ipv4Addr::new(142, 250, 10, 46);
        let pkt = build_icmp_port_unreachable_ipv4(app, 54321, srv, 443);

        // Layout: outer IPv4(20) + ICMP(8) + embedded IPv4(20) + embedded UDP(8).
        assert_eq!(pkt.len(), 56);

        // Outer IP: src = server (reporting unreachable), dst = client, proto = ICMP.
        assert_eq!(&pkt[12..16], &srv.octets());
        assert_eq!(&pkt[16..20], &app.octets());
        assert_eq!(pkt[9], 1);

        // ICMP type=3 (dest unreachable), code=3 (port unreachable).
        assert_eq!(pkt[20], 3);
        assert_eq!(pkt[21], 3);

        // ICMP checksum is valid (recompute with field zeroed -> matches stored).
        let mut icmp = pkt[20..].to_vec();
        icmp[2..4].copy_from_slice(&[0, 0]);
        assert_eq!(
            internet_checksum(&icmp),
            u16::from_be_bytes([pkt[22], pkt[23]])
        );

        // Outer IP header checksum is valid.
        let mut ip = pkt[..20].to_vec();
        ip[10..12].copy_from_slice(&[0, 0]);
        assert_eq!(
            internet_checksum(&ip),
            u16::from_be_bytes([pkt[10], pkt[11]])
        );

        // Embedded original: src = client, dst = server, proto = UDP, ports.
        let emb = 28;
        assert_eq!(&pkt[emb + 12..emb + 16], &app.octets());
        assert_eq!(&pkt[emb + 16..emb + 20], &srv.octets());
        assert_eq!(pkt[emb + 9], 17);
        let eudp = emb + 20;
        assert_eq!(u16::from_be_bytes([pkt[eudp], pkt[eudp + 1]]), 54321);
        assert_eq!(u16::from_be_bytes([pkt[eudp + 2], pkt[eudp + 3]]), 443);
    }

    #[test]
    fn test_icmp_port_unreachable_ipv6() {
        let app = Ipv6Addr::LOCALHOST;
        let srv = "2001:4860:4860::8888".parse().unwrap();
        let pkt = build_icmp_port_unreachable_ipv6(app, 54321, srv, 443);

        // Layout: outer IPv6(40) + ICMPv6(8) + embedded IPv6(40) + embedded UDP(8).
        assert_eq!(pkt.len(), 96);
        // ICMPv6 type=1 (dest unreachable), code=4 (port unreachable).
        assert_eq!(pkt[40], 1);
        assert_eq!(pkt[41], 4);
        // Outer IPv6 src = server, dst = client.
        assert_eq!(&pkt[8..24], &srv.octets());
        assert_eq!(&pkt[24..40], &app.octets());
        // Embedded UDP ports.
        let eudp = 48 + 40;
        assert_eq!(u16::from_be_bytes([pkt[eudp], pkt[eudp + 1]]), 54321);
        assert_eq!(u16::from_be_bytes([pkt[eudp + 2], pkt[eudp + 3]]), 443);
    }

    #[test]
    fn test_icmpv6_unreachable_ipv6() {
        let mut pkt = build_v6_packet(17, 54321, 443, &[]);
        let src: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst: Ipv6Addr = "2606:4700::1111".parse().unwrap();
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());

        let reply = build_icmpv6_unreachable_ipv6(&pkt)
            .expect("full v6 packet must produce a reply");

        // Outer IPv6: endpoints swapped, next header = ICMPv6.
        assert_eq!(&reply[8..24], &dst.octets(), "outer src = original dst");
        assert_eq!(&reply[24..40], &src.octets(), "outer dst = original src");
        assert_eq!(reply[6], 58);
        // ICMPv6 type=1 (dest unreachable), code=0 (no route).
        assert_eq!(reply[40], 1);
        assert_eq!(reply[41], 0);
        // Embedded invoking packet verbatim.
        let icmp_len = u16::from_be_bytes([reply[4], reply[5]]) as usize;
        assert_eq!(icmp_len, 8 + pkt.len());
        assert_eq!(&reply[48..48 + pkt.len()], &pkt[..]);

        // Checksum verifies to zero over the pseudo-header + message.
        let mut acc = CsumAccum::new();
        acc.feed(&dst.octets());
        acc.feed(&src.octets());
        acc.feed(&(icmp_len as u32).to_be_bytes());
        acc.feed(&[0, 0, 0, 58]);
        acc.feed(&reply[40..]);
        assert_eq!(acc.finalize(), 0, "checksum must verify");
    }

    #[test]
    fn test_icmpv6_unreachable_truncates_to_min_mtu() {
        // RFC 4443 cap: outer(40) + ICMPv6(8) + 1232 embedded = 1280.
        let mut big = build_v6_packet(17, 1, 2, &[]);
        big.extend_from_slice(&[0xABu8; 2000]);

        let reply = build_icmpv6_unreachable_ipv6(&big)
            .expect("oversized v6 packet must produce a reply");
        assert_eq!(reply.len(), 1280);
        let icmp_len = u16::from_be_bytes([reply[4], reply[5]]) as usize;
        assert_eq!(icmp_len, 8 + 1232);
        assert_eq!(&reply[48..], &big[..1232]);
    }

    #[test]
    fn test_icmpv6_unreachable_rejects_non_v6() {
        // IPv4 header (version nibble 4) and a short buffer are rejected.
        let mut v4 = vec![0u8; 40];
        v4[0] = 0x45;
        assert!(build_icmpv6_unreachable_ipv6(&v4).is_none());
        assert!(build_icmpv6_unreachable_ipv6(&[0x60; 8]).is_none());
    }

    #[test]
    fn test_icmpv4_unreachable_ipv4() {
        // Synthetic IPv4+UDP packet: 20-byte IP header + 8-byte UDP header
        // + 8 bytes payload.
        let mut pkt = vec![0u8; 20 + 8 + 8];
        pkt[0] = 0x45; // v4, IHL=5
        pkt[2..4].copy_from_slice(&(36u16).to_be_bytes()); // total length
        pkt[8] = 64; // TTL
        pkt[9] = 17; // UDP
        let src: Ipv4Addr = "192.168.1.1".parse().unwrap();
        let dst: Ipv4Addr = "142.250.10.46".parse().unwrap();
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        pkt[20..22].copy_from_slice(&54321u16.to_be_bytes()); // src port
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes()); // dst port
        pkt[28..36].copy_from_slice(&[
            0xDE, 0xAD, 0xBE, 0xEF, 0x11, 0x22, 0x33, 0x44,
        ]);

        let reply = build_icmpv4_unreachable_ipv4(&pkt)
            .expect("full v4 packet must produce a reply");

        // Layout: outer IPv4(20) + ICMP(8) + embedded IPv4(20) + 8 bytes.
        assert_eq!(reply.len(), 56);

        // Outer IP: endpoints swapped, proto = ICMP, TTL = 64.
        assert_eq!(&reply[12..16], &dst.octets(), "outer src = original dst");
        assert_eq!(&reply[16..20], &src.octets(), "outer dst = original src");
        assert_eq!(reply[9], 1);
        assert_eq!(reply[8], 64);
        assert_eq!(u16::from_be_bytes([reply[2], reply[3]]), 56);

        // ICMP type=3 (dest unreachable), code=0 (network unreachable).
        assert_eq!(reply[20], 3);
        assert_eq!(reply[21], 0);

        // Embedded original: IP header verbatim + the first 8 bytes after
        // it (the UDP header here).
        assert_eq!(&reply[28..48], &pkt[..20]);
        assert_eq!(&reply[48..56], &pkt[20..28]);
        assert_eq!(u16::from_be_bytes([reply[48], reply[49]]), 54321);
        assert_eq!(u16::from_be_bytes([reply[50], reply[51]]), 443);

        // ICMP checksum is valid (recompute with field zeroed -> matches
        // stored).
        let mut icmp = reply[20..].to_vec();
        icmp[2..4].copy_from_slice(&[0, 0]);
        assert_eq!(
            internet_checksum(&icmp),
            u16::from_be_bytes([reply[22], reply[23]])
        );

        // Outer IP header checksum is valid.
        let mut ip = reply[..20].to_vec();
        ip[10..12].copy_from_slice(&[0, 0]);
        assert_eq!(
            internet_checksum(&ip),
            u16::from_be_bytes([reply[10], reply[11]])
        );
    }

    #[test]
    fn test_icmpv4_unreachable_ipv4_embeds_full_header_with_options() {
        // IP options present (IHL=6) and 40 bytes after the header: the
        // reply embeds the FULL 24-byte header (options included — the
        // embedded header's IHL must stay self-consistent or validators
        // like Windows discard the whole ICMP) + the first 8 bytes after
        // the header.
        let mut pkt = vec![0u8; 24 + 40];
        pkt[0] = 0x46; // v4, IHL=6 (24-byte header)
        pkt[2..4].copy_from_slice(&((24 + 40) as u16).to_be_bytes());
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 3]);
        pkt[20] = 0x99; // option byte — must be preserved verbatim
        pkt[24..].fill(0xAA); // L4 data; first 8 bytes embedded

        let reply = build_icmpv4_unreachable_ipv4(&pkt).unwrap();
        // 20 outer + 8 icmp + 24 embedded header + 8 payload.
        assert_eq!(reply.len(), 60);
        assert_eq!(&reply[28..52], &pkt[..24]); // full header incl. options
        assert_eq!(reply[28] & 0x0F, 6); // embedded IHL still 6
        assert_eq!(&reply[52..60], &pkt[24..32]); // first 8 bytes after hdr

        // A datagram with fewer than 8 bytes after its header embeds what
        // exists instead of padding.
        let mut short = vec![0u8; 24 + 4];
        short[0] = 0x46;
        short[9] = 17;
        let reply = build_icmpv4_unreachable_ipv4(&short).unwrap();
        assert_eq!(reply.len(), 56);
        assert_eq!(&reply[28..52], &short[..24]);
        assert_eq!(&reply[52..56], &short[24..28]);
    }

    #[test]
    fn test_tcp_rst_ipv4_answers_syn() {
        // A Windows-style SYN: IHL=6 (options), seq=1000, no ack, payload 0.
        // The reply must be RST|ACK with ack = seq+1, seq = 0, ports
        // swapped, and both checksums verifying.
        let mut pkt = vec![0u8; 24 + 20]; // 24-byte IP header + TCP header
        pkt[0] = 0x46;
        pkt[2..4].copy_from_slice(&(44u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[192, 0, 2, 1]); // src (client)
        pkt[16..20].copy_from_slice(&[23, 211, 177, 205]); // dst (server)
        pkt[20] = 0x01; // IP option byte (preserved in the capture only)
        // TCP header at 24: sport, dport, seq=1000, ack=0, SYN.
        pkt[24..26].copy_from_slice(&6515u16.to_be_bytes()); // sport
        pkt[26..28].copy_from_slice(&443u16.to_be_bytes()); // dport
        pkt[28..32].copy_from_slice(&1000u32.to_be_bytes()); // seq
        pkt[36] = 5 << 4; // TCP data offset = 5 words
        pkt[37] = 0x02; // SYN
        let reply = build_tcp_rst_ipv4(&pkt).unwrap();
        assert_eq!(reply.len(), 40);
        assert_eq!(reply[9], 6);
        assert_eq!(&reply[12..16], &[23, 211, 177, 205]); // src = server
        assert_eq!(&reply[16..20], &[192, 0, 2, 1]); // dst = client
        assert_eq!(&reply[20..22], &443u16.to_be_bytes()); // sport = dport
        assert_eq!(&reply[22..24], &6515u16.to_be_bytes()); // dport = sport
        assert_eq!(&reply[24..28], &0u32.to_be_bytes()); // seq = 0
        assert_eq!(
            &reply[28..32],
            &1001u32.to_be_bytes() // ack = seq + SYN footprint
        );
        assert_eq!(reply[33], 0x14); // RST|ACK
        // TCP checksum verifies to zero over the reply's pseudo-header.
        let mut acc = CsumAccum::new();
        acc.feed(&reply[12..16]);
        acc.feed(&reply[16..20]);
        acc.feed(&[0, 6]);
        acc.feed(&20u16.to_be_bytes());
        acc.feed(&reply[20..40]);
        assert_eq!(acc.finalize(), 0);
        // IP header checksum verifies to zero.
        let mut ip_acc = CsumAccum::new();
        ip_acc.feed(&reply[..20]);
        assert_eq!(ip_acc.finalize(), 0);
    }

    #[test]
    fn test_tcp_rst_ipv4_mirrors_ack_for_data_packet() {
        // An ACK/data packet from a half-dead flow: seq=5000, ack=9000,
        // payload 10 bytes, flags ACK(0x10). The reply RST mirrors
        // seq = their ack (9000) and ack = their seq + 10.
        let mut pkt = vec![0u8; 20 + 20 + 10];
        pkt[0] = 0x45;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[192, 0, 2, 1]);
        pkt[16..20].copy_from_slice(&[1, 2, 3, 4]);
        let tcp = &mut pkt[20..];
        tcp[0..2].copy_from_slice(&7000u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&5000u32.to_be_bytes());
        tcp[8..12].copy_from_slice(&9000u32.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = 0x10; // ACK
        let reply = build_tcp_rst_ipv4(&pkt).unwrap();
        assert_eq!(&reply[24..28], &9000u32.to_be_bytes()); // seq = their ack
        assert_eq!(&reply[28..32], &5010u32.to_be_bytes()); // ack = seq+10
        assert_eq!(reply[33], 0x14); // RST|ACK
    }

    #[test]
    fn test_tcp_rst_ipv4_syn_with_options_acks_only_the_syn() {
        // A Windows SYN carries TCP options (MSS, window scale, SACK,
        // timestamps). Options are not in sequence space, so the RST must
        // still ack seq+1 — not seq + options length, which a SYN_SENT
        // socket would not accept.
        let mut pkt = vec![0u8; 20 + 40]; // 20-byte IP + 40-byte TCP header
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&60u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&[192, 0, 2, 1]); // src (client)
        pkt[16..20].copy_from_slice(&[23, 211, 177, 205]); // dst (server)
        pkt[20..22].copy_from_slice(&6515u16.to_be_bytes()); // sport
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes()); // dport
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes()); // seq
        pkt[32] = 10 << 4; // data offset = 10 words = 40 bytes
        pkt[33] = 0x02; // SYN

        let reply = build_tcp_rst_ipv4(&pkt).unwrap();
        assert_eq!(&reply[24..28], &0u32.to_be_bytes()); // seq = 0
        assert_eq!(&reply[28..32], &1001u32.to_be_bytes()); // ack = seq + SYN
        assert_eq!(reply[33], 0x14); // RST|ACK
    }

    #[test]
    fn test_tcp_rst_ipv4_rejects_malformed() {
        // Too short to hold IPv4+TCP headers.
        assert!(build_tcp_rst_ipv4(&[0u8; 30]).is_none());
        // Not TCP (ICMP).
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[9] = 1;
        assert!(build_tcp_rst_ipv4(&pkt).is_none());
        // Wrong version nibble.
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x65;
        v6[9] = 6;
        assert!(build_tcp_rst_ipv4(&v6).is_none());
        // Data offset below the 20-byte minimum.
        let mut short_off = vec![0u8; 40];
        short_off[0] = 0x45;
        short_off[9] = 6;
        short_off[32] = 4 << 4;
        assert!(build_tcp_rst_ipv4(&short_off).is_none());
        // Data offset past the end of the buffer.
        let mut past_end = vec![0u8; 40];
        past_end[0] = 0x45;
        past_end[9] = 6;
        past_end[32] = 15 << 4; // 60-byte TCP header, only 20 present
        assert!(build_tcp_rst_ipv4(&past_end).is_none());
    }

    #[test]
    fn test_tcp_rst_ipv6_answers_syn() {
        // The v6 leak-guard capture shape: a SYN from the TUN's own
        // link-local address to a global destination. The reply must be
        // RST|ACK with ack = seq+1, seq = 0, ports swapped, and a TCP
        // checksum that verifies over the v6 pseudo-header.
        let mut pkt = vec![0u8; 60];
        pkt[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
        pkt[4..6].copy_from_slice(&20u16.to_be_bytes());
        pkt[6] = 6;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pkt[24..40]
            .copy_from_slice(&[0x24, 0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x51]);
        pkt[40..42].copy_from_slice(&6515u16.to_be_bytes()); // sport
        pkt[42..44].copy_from_slice(&443u16.to_be_bytes()); // dport
        pkt[44..48].copy_from_slice(&1000u32.to_be_bytes()); // seq
        pkt[52] = 5 << 4; // TCP data offset = 5 words
        pkt[53] = 0x02; // SYN

        let reply = build_tcp_rst_ipv6(&pkt).unwrap();
        assert_eq!(reply.len(), 60);
        assert_eq!(reply[6], 6);
        assert_eq!(&reply[8..24], &pkt[24..40]); // src = original dst
        assert_eq!(&reply[24..40], &pkt[8..24]); // dst = original src
        assert_eq!(&reply[40..42], &443u16.to_be_bytes()); // sport = dport
        assert_eq!(&reply[42..44], &6515u16.to_be_bytes()); // dport = sport
        assert_eq!(&reply[44..48], &0u32.to_be_bytes()); // seq = 0
        assert_eq!(&reply[48..52], &1001u32.to_be_bytes()); // ack = seq + SYN
        assert_eq!(reply[53], 0x14); // RST|ACK
        // TCP checksum verifies to zero over the reply's pseudo-header.
        let mut acc = CsumAccum::new();
        acc.feed(&reply[8..24]);
        acc.feed(&reply[24..40]);
        acc.feed(&20u32.to_be_bytes());
        acc.feed(&[0, 0, 0, 6]);
        acc.feed(&reply[40..60]);
        assert_eq!(acc.finalize(), 0);
    }

    #[test]
    fn test_tcp_rst_ipv6_mirrors_ack_for_data_packet() {
        // An ACK/data packet from a half-dead flow: seq=5000, ack=9000,
        // payload 10 bytes. The reply RST mirrors seq = their ack and
        // ack = their seq + 10.
        let mut pkt = vec![0u8; 70];
        pkt[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
        pkt[6] = 6;
        pkt[40..42].copy_from_slice(&7000u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&80u16.to_be_bytes());
        pkt[44..48].copy_from_slice(&5000u32.to_be_bytes());
        pkt[48..52].copy_from_slice(&9000u32.to_be_bytes());
        pkt[52] = 5 << 4;
        pkt[53] = 0x10; // ACK
        let reply = build_tcp_rst_ipv6(&pkt).unwrap();
        assert_eq!(&reply[44..48], &9000u32.to_be_bytes()); // seq = their ack
        assert_eq!(&reply[48..52], &5010u32.to_be_bytes()); // ack = seq+10
        assert_eq!(reply[53], 0x14); // RST|ACK
    }

    #[test]
    fn test_tcp_rst_ipv6_syn_with_options_acks_only_the_syn() {
        // A Windows SYN carries TCP options (MSS, window scale, SACK,
        // timestamps). Options are not in sequence space, so the RST must
        // still ack seq+1 — not seq + options length.
        let mut pkt = vec![0u8; 40 + 40]; // IPv6 header + 40-byte TCP header
        pkt[0..4].copy_from_slice(&[0x60, 0, 0, 0]);
        pkt[4..6].copy_from_slice(&40u16.to_be_bytes());
        pkt[6] = 6;
        pkt[7] = 64;
        pkt[40..42].copy_from_slice(&6515u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
        pkt[44..48].copy_from_slice(&1000u32.to_be_bytes());
        pkt[52] = 10 << 4; // data offset = 10 words = 40 bytes
        pkt[53] = 0x02; // SYN

        let reply = build_tcp_rst_ipv6(&pkt).unwrap();
        assert_eq!(&reply[48..52], &1001u32.to_be_bytes());
        assert_eq!(reply[53], 0x14); // RST|ACK
    }

    #[test]
    fn test_tcp_rst_ipv6_rejects_malformed() {
        // Too short to hold IPv6+TCP headers.
        assert!(build_tcp_rst_ipv6(&[0u8; 50]).is_none());
        // Wrong version nibble.
        let mut v4 = vec![0u8; 60];
        v4[0] = 0x45;
        v4[9] = 6;
        assert!(build_tcp_rst_ipv6(&v4).is_none());
        // Not TCP (UDP).
        let mut udp = vec![0u8; 60];
        udp[0] = 0x60;
        udp[6] = 17;
        assert!(build_tcp_rst_ipv6(&udp).is_none());
        // Data offset below the 20-byte minimum.
        let mut short_off = vec![0u8; 60];
        short_off[0] = 0x60;
        short_off[6] = 6;
        short_off[52] = 4 << 4;
        assert!(build_tcp_rst_ipv6(&short_off).is_none());
        // Data offset past the end of the buffer.
        let mut past_end = vec![0u8; 60];
        past_end[0] = 0x60;
        past_end[6] = 6;
        past_end[52] = 15 << 4; // 60-byte TCP header, only 20 present
        assert!(build_tcp_rst_ipv6(&past_end).is_none());
    }

    #[test]
    fn test_icmpv4_unreachable_ipv4_rejects_malformed() {
        // IPv6 version nibble, a short buffer, and an IHL-declared header
        // length past the buffer are all rejected.
        let mut v6 = vec![0u8; 40];
        v6[0] = 0x60;
        assert!(build_icmpv4_unreachable_ipv4(&v6).is_none());
        assert!(build_icmpv4_unreachable_ipv4(&[0x45; 8]).is_none());

        let mut opt = vec![0u8; 40];
        opt[0] = 0x4F; // v4, IHL=15 -> 60-byte header, buffer is 40
        assert!(build_icmpv4_unreachable_ipv4(&opt).is_none());
    }

    // ------------------------------------------------------------------
    // IPv6 classification
    // ------------------------------------------------------------------

    /// Build a minimal IPv6 packet: 40-byte fixed header + TCP or UDP,
    /// with an optional chain of extension headers before the transport.
    /// `ext` is the chain in order; each item is `(code, body)` where
    /// `body` is the header bytes AFTER the first (next-header) byte —
    /// that byte and the length field are patched here so the wire format
    /// is realistic:
    ///   - options (0/43/60): body.len() = full_len - 1, full_len a
    ///     multiple of 8; body[0] becomes HdrExtLen = full_len/8 - 1.
    ///   - AH (51): body.len() = full_len - 1, full_len a multiple of 4;
    ///     body[0] becomes PayloadLen = full_len/4 - 2.
    ///   - fragment (44): body.len() = 7; body[1..3] hold the fragment
    ///     offset+flags field.
    fn build_v6_packet(
        proto: u8, src_port: u16, dst_port: u16, ext: &[(u8, Vec<u8>)],
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x60; // version 6
        pkt[6] = match ext.first() {
            Some((code, _)) => *code, // first extension header, or transport
            None => proto,
        };
        pkt[8..24].copy_from_slice(&[0x20; 16]); // src (dummy 2000::)
        pkt[24..40].copy_from_slice(&[0x20; 16]); // dst (dummy)

        // Build the headers in reverse so each one's next-header byte points
        // at the header that follows it.
        let mut l4 = Vec::new();
        let mut next = proto;
        for (code, body) in ext.iter().rev() {
            let mut hdr = vec![next];
            hdr.extend_from_slice(body);
            match code {
                0 | 43 | 60 => {
                    let full_len = hdr.len() as u8;
                    hdr[1] = full_len / 8 - 1;
                },
                51 => {
                    let full_len = hdr.len() as u8;
                    hdr[1] = full_len / 4 - 2;
                },
                _ => {},
            }
            l4.splice(0..0, hdr);
            next = *code;
        }

        // Transport header.
        let mut transport = Vec::new();
        match proto {
            17 => {
                transport.extend_from_slice(&src_port.to_be_bytes());
                transport.extend_from_slice(&dst_port.to_be_bytes());
                let udp_len = 8u16;
                transport.extend_from_slice(&udp_len.to_be_bytes());
                transport.extend_from_slice(&[0, 0]); // checksum
            },
            _ => {
                transport.extend_from_slice(&src_port.to_be_bytes());
                transport.extend_from_slice(&dst_port.to_be_bytes());
                transport.extend_from_slice(&[0; 8]); // seq, ack
                transport.push(0x50); // data offset
                transport.push(0x02); // SYN
                transport.extend_from_slice(&[0; 6]);
            },
        }
        l4.extend_from_slice(&transport);

        let payload_len = l4.len() as u16;
        pkt[4..6].copy_from_slice(&payload_len.to_be_bytes());
        pkt.extend_from_slice(&l4);
        pkt
    }

    #[test]
    fn test_classify_ipv6_tcp_udp_without_extension_headers() {
        let pkt = build_v6_packet(17, 54321, 53, &[]);
        match classify(&pkt).unwrap() {
            IpPacket::Udp(meta) => {
                assert_eq!(meta.src_port, 54321);
                assert_eq!(meta.dst_port, 53);
                assert_eq!(meta.l4_offset, 40);
                assert_eq!(meta.total_len, 40 + 8);
                assert!(matches!(meta.src_ip, IpAddr::V6(_)));
            },
            _ => panic!("expected UDP"),
        }

        let tcp = build_v6_packet(6, 12345, 443, &[]);
        match classify(&tcp).unwrap() {
            IpPacket::Tcp(meta) => {
                assert_eq!(meta.dst_port, 443);
                assert!(is_syn_only(&meta, &tcp));
            },
            _ => panic!("expected TCP"),
        }
    }

    #[test]
    fn test_classify_ipv6_with_hop_by_hop_extension_header() {
        // 8-byte hop-by-hop header (next=UDP, HdrExtLen=0) before UDP.
        let pkt = build_v6_packet(17, 51000, 443, &[(0, vec![0u8; 7])]);
        match classify(&pkt).unwrap() {
            IpPacket::Udp(meta) => {
                assert_eq!(meta.dst_port, 443);
                assert_eq!(meta.l4_offset, 40 + 8);
                assert_eq!(meta.total_len, 40 + 8 + 8);
            },
            _ => panic!("expected UDP"),
        }
    }

    #[test]
    fn test_classify_ipv6_with_routing_then_dest_options_chain() {
        // routing (43): 8-byte header; destination options (60): 16-byte
        // header; then UDP.
        let pkt = build_v6_packet(
            17,
            51001,
            53,
            &[(43, vec![0u8; 7]), (60, vec![0u8; 15])],
        );
        match classify(&pkt).unwrap() {
            IpPacket::Udp(meta) => {
                assert_eq!(meta.dst_port, 53);
                assert_eq!(meta.l4_offset, 40 + 8 + 16);
            },
            _ => panic!("expected UDP"),
        }
    }

    #[test]
    fn test_classify_ipv6_with_authentication_header() {
        // AH: 12 bytes (fixed 8 + 4 ICV) → PayloadLen = 12/4 - 2 = 1.
        let pkt = build_v6_packet(6, 51002, 443, &[(51, vec![0u8; 11])]);
        match classify(&pkt).unwrap() {
            IpPacket::Tcp(meta) => {
                assert_eq!(meta.dst_port, 443);
                assert_eq!(meta.l4_offset, 40 + 12);
            },
            _ => panic!("expected TCP"),
        }
    }

    #[test]
    fn test_classify_ipv6_first_fragment_is_parsed() {
        // Fragment header (44): next=UDP patched by the helper, reserved,
        // frag offset=0, ident — body is the 7 bytes after next.
        let pkt = build_v6_packet(17, 51003, 53, &[(44, vec![0u8; 7])]);
        match classify(&pkt).unwrap() {
            IpPacket::Udp(meta) => {
                assert_eq!(meta.dst_port, 53);
                assert_eq!(meta.l4_offset, 40 + 8);
            },
            _ => panic!("expected UDP"),
        }
    }

    #[test]
    fn test_classify_ipv6_non_first_fragment_is_other() {
        // Fragment header with a non-zero offset: no ports available.
        // body = [reserved, offset_hi, offset_lo, ident×4].
        let mut frag = vec![0u8; 7];
        frag[2] = 0x08; // fragment offset field → 8 bytes (nonzero, 0xFFF8 mask)
        let pkt = build_v6_packet(17, 51004, 53, &[(44, frag)]);
        assert!(matches!(classify(&pkt), Some(IpPacket::Other)));
    }

    #[test]
    fn test_classify_ipv6_icmp_is_icmp_unknown_is_other() {
        // ICMPv6 (58) is classified on its own; the handler answers echo.
        let pkt = build_v6_packet(58, 0, 0, &[]);
        match classify(&pkt) {
            Some(IpPacket::Icmp(meta)) => {
                assert_eq!(meta.l4_offset, 40);
                assert_eq!(meta.total_len, pkt.len());
            },
            other => panic!("ICMPv6 must classify as Icmp, got {other:?}"),
        }

        // Behind a hop-by-hop header the offset skips the extension chain.
        let pkt = build_v6_packet(58, 0, 0, &[(0, vec![0u8; 7])]);
        match classify(&pkt) {
            Some(IpPacket::Icmp(meta)) => assert_eq!(meta.l4_offset, 48),
            other => panic!("ICMPv6 must classify as Icmp, got {other:?}"),
        }

        // A next-header value nobody uses is dropped too.
        let pkt = build_v6_packet(254, 0, 0, &[]);
        assert!(matches!(classify(&pkt), Some(IpPacket::Other)));
    }

    #[test]
    fn test_classify_ipv4_icmp() {
        let mut pkt = vec![0u8; 20 + 8 + 16];
        let total = pkt.len() as u16;
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        pkt[9] = 1;
        pkt[20] = 8;
        match classify(&pkt) {
            Some(IpPacket::Icmp(meta)) => {
                assert_eq!(meta.l4_offset, 20);
                assert_eq!(meta.total_len, 44);
            },
            other => panic!("ICMP must classify as Icmp, got {other:?}"),
        }

        // An ICMP header cut short is not classifiable.
        pkt.truncate(24);
        assert!(matches!(classify(&pkt), Some(IpPacket::Other)));
    }

    /// An echo request: IP header + ICMP(type, code, csum, id, seq) + payload.
    fn echo_request(v6: bool, icmp_type: u8, payload: &[u8]) -> Vec<u8> {
        let ip_len = if v6 { 40 } else { 20 };
        let mut pkt = vec![0u8; ip_len + 8];
        if v6 {
            pkt[0] = 0x60;
            pkt[6] = 58;
            pkt[7] = 255;
            pkt[8..24].copy_from_slice(&[0x20; 16]);
            pkt[24..40].copy_from_slice(&[0x30; 16]);
        } else {
            pkt[0] = 0x45;
            pkt[8] = 255;
            pkt[9] = 1;
            pkt[12..16].copy_from_slice(&[192, 168, 1, 10]);
            pkt[16..20].copy_from_slice(&[8, 8, 8, 8]);
        }
        let icmp = ip_len;
        pkt[icmp] = icmp_type;
        pkt[icmp + 4..icmp + 6].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[icmp + 6..icmp + 8].copy_from_slice(&7u16.to_be_bytes());
        pkt.extend_from_slice(payload);
        let total = pkt.len();
        if v6 {
            pkt[4..6].copy_from_slice(&((total - 40) as u16).to_be_bytes());
        } else {
            pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        }
        pkt
    }

    #[test]
    fn test_echo_reply_ipv4() {
        // Odd payload length exercises the odd-byte checksum tail.
        let req = echo_request(false, 8, &[0xDE, 0xAD, 0xBE, 0xEF, 0x42]);
        let reply = build_echo_reply(&req, 20).expect("echo request");

        assert_eq!(reply.len(), req.len());
        assert_eq!(reply[9], 1, "protocol unchanged");
        assert_eq!(reply[8], 64, "TTL");
        assert_eq!(&reply[12..16], &[8, 8, 8, 8], "src = request dst");
        assert_eq!(&reply[16..20], &[192, 168, 1, 10], "dst = request src");
        assert_eq!(reply[20], 0, "echo reply");
        assert_eq!(reply[21], 0, "code");
        assert_eq!(&reply[24..28], &req[24..28], "id + seq preserved");
        assert_eq!(&reply[28..], &req[28..], "payload preserved");

        // Both checksums verify to zero.
        assert_eq!(internet_checksum(&reply[..20]), 0, "IP checksum");
        assert_eq!(internet_checksum(&reply[20..]), 0, "ICMP checksum");
    }

    #[test]
    fn test_echo_reply_ipv4_keeps_ip_options() {
        let mut req = echo_request(false, 8, &[1, 2, 3, 4]);
        let mut with_opts = vec![0u8; 24];
        with_opts[0] = 0x46; // IHL=6
        with_opts[2..4].copy_from_slice(&((req.len() + 4) as u16).to_be_bytes());
        with_opts[8] = 255;
        with_opts[9] = 1;
        with_opts[12..20].copy_from_slice(&req[12..20]);
        with_opts[20..24].copy_from_slice(&[7, 11, 0, 0]);
        with_opts.extend_from_slice(&req[20..]);
        req = with_opts;

        let reply = build_echo_reply(&req, 24).expect("echo request");
        assert_eq!(reply[0] & 0x0F, 6);
        assert_eq!(&reply[20..24], &[7, 11, 0, 0], "options preserved");
        assert_eq!(reply[24], 0);
        assert_eq!(internet_checksum(&reply[..24]), 0, "IP checksum");
        assert_eq!(internet_checksum(&reply[24..]), 0, "ICMP checksum");

        // An ICMP offset that disagrees with IHL is not a v4 packet we know
        // how to answer.
        assert!(build_echo_reply(&req, 20).is_none());
    }

    #[test]
    fn test_echo_reply_ipv6() {
        let req = echo_request(true, 128, &[0xCA, 0xFE, 0xBA, 0xBE]);
        let reply = build_echo_reply(&req, 40).expect("echo request");

        assert_eq!(reply.len(), req.len());
        assert_eq!(reply[6], 58, "next header unchanged");
        assert_eq!(reply[7], 64, "hop limit");
        assert_eq!(&reply[8..24], &[0x30; 16], "src = request dst");
        assert_eq!(&reply[24..40], &[0x20; 16], "dst = request src");
        assert_eq!(reply[40], 129, "echo reply");
        assert_eq!(&reply[44..52], &req[44..52], "id + seq + payload");

        // Checksum verifies over the pseudo-header + message.
        let mut acc = CsumAccum::new();
        acc.feed(&reply[24..40]);
        acc.feed(&reply[8..24]);
        acc.feed(&((reply.len() - 40) as u32).to_be_bytes());
        acc.feed(&[0, 0, 0, 58]);
        acc.feed(&reply[40..]);
        assert_eq!(acc.finalize(), 0, "checksum must verify");
    }

    #[test]
    fn test_echo_reply_rejects_non_echo() {
        assert!(!is_echo_request(&echo_request(false, 0, &[1, 2, 3, 4]), 20));
        assert!(!is_echo_request(&echo_request(false, 3, &[]), 20));
        assert!(!is_echo_request(&echo_request(true, 129, &[]), 40));
        assert!(!is_echo_request(&echo_request(true, 135, &[]), 40));
        assert!(build_echo_reply(&echo_request(true, 129, &[]), 40).is_none());
        // ICMP header shorter than 8 bytes, and an offset past the packet.
        assert!(!is_echo_request(&echo_request(false, 8, &[])[..22], 20));
        assert!(!is_echo_request(&echo_request(false, 8, &[]), 999));
    }

    #[test]
    fn test_classify_ipv6_truncated_extension_chain_is_other() {
        // Hop-by-hop header present, but the packet is cut mid-header.
        let mut pkt = build_v6_packet(17, 51005, 53, &[(0, vec![0u8; 7])]);
        pkt.truncate(40 + 4);
        pkt[4..6].copy_from_slice(&(4u16).to_be_bytes()); // plausible payload len
        assert!(matches!(classify(&pkt), Some(IpPacket::Other)));
    }
}
