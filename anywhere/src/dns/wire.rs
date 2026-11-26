//! DNS wire-format helpers.
//!
//! Pure functions for parsing and building DNS messages: query parsing,
//! fake-IP A responses, hosts-table AAAA responses, empty NOERROR
//! responses, REFUSED responses, and transaction-ID patching. No state,
//! no I/O.

/// Parsed question from a DNS query.
pub struct DnsQuestion {
    pub name: String,
    pub qtype: u16,
}

/// Build an A-record response that answers `query` with `ip` (used for
/// both FakeIP allocation and the static hosts table).
pub fn build_a_response(
    query: &[u8], ip: std::net::Ipv4Addr,
) -> Option<Vec<u8>> {
    let q_end = dns_question_end(query)?;
    let mut r = Vec::with_capacity(q_end + 16);
    r.extend_from_slice(&query[..2]);
    r.extend_from_slice(&[0x81, 0x80]);
    r.extend_from_slice(&[0x00, 0x01]);
    r.extend_from_slice(&[0x00, 0x01]);
    r.extend_from_slice(&[0x00, 0x00]);
    r.extend_from_slice(&[0x00, 0x00]);
    r.extend_from_slice(&query[12..q_end]);
    r.extend_from_slice(&[0xC0, 0x0C]);
    r.extend_from_slice(&[0x00, 0x01]);
    r.extend_from_slice(&[0x00, 0x01]);
    r.extend_from_slice(&60u32.to_be_bytes());
    r.extend_from_slice(&[0x00, 0x04]);
    r.extend_from_slice(&ip.octets());
    Some(r)
}

/// Build an AAAA-record response that answers `query` with `ip` (static
/// hosts table and the fake-ip v6 ULA pool). Wire-shape identical to
/// [`build_a_response`] apart from TYPE=28 and a 16-octet RDATA — upstream
/// passthrough needs no per-record rewriting, so this is the only
/// AAAA-specific builder.
pub fn build_aaaa_response(
    query: &[u8], ip: std::net::Ipv6Addr,
) -> Option<Vec<u8>> {
    let q_end = dns_question_end(query)?;
    let mut r = Vec::with_capacity(q_end + 28);
    r.extend_from_slice(&query[..2]);
    r.extend_from_slice(&[0x81, 0x80]);
    r.extend_from_slice(&[0x00, 0x01]);
    r.extend_from_slice(&[0x00, 0x01]);
    r.extend_from_slice(&[0x00, 0x00]);
    r.extend_from_slice(&[0x00, 0x00]);
    r.extend_from_slice(&query[12..q_end]);
    r.extend_from_slice(&[0xC0, 0x0C]);
    r.extend_from_slice(&[0x00, 0x1C]);
    r.extend_from_slice(&[0x00, 0x01]);
    r.extend_from_slice(&60u32.to_be_bytes());
    r.extend_from_slice(&[0x00, 0x10]);
    r.extend_from_slice(&ip.octets());
    Some(r)
}

/// Return the byte offset just past the question section (offset 12 + name +
/// QTYPE + QCLASS). Used to know where the question ends for response
/// construction.
fn dns_question_end(buf: &[u8]) -> Option<usize> {
    if buf.len() < 12 {
        return None;
    }
    let mut pos = 12usize;
    loop {
        let len = *buf.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || pos + len > buf.len() {
            return None;
        }
        pos += len;
    }
    if pos + 4 > buf.len() {
        return None;
    }
    Some(pos + 4)
}

/// Extract the transaction ID from a DNS message.
pub fn txn_id(query: &[u8]) -> u16 {
    if query.len() < 2 {
        return 0;
    }
    u16::from_be_bytes([query[0], query[1]])
}

/// Overwrite the transaction ID of a (possibly cached) response to match
/// the caller's query ID.
pub fn apply_txn_id(response: &[u8], id: u16) -> Vec<u8> {
    let mut v = response.to_vec();
    if v.len() >= 2 {
        let b = id.to_be_bytes();
        v[0] = b[0];
        v[1] = b[1];
    }
    v
}

/// Parse the first question from a DNS query. Returns `None` on malformed
/// input or if the message is a response (QR bit set).
pub fn parse_dns_query(buf: &[u8]) -> Option<DnsQuestion> {
    if buf.len() < 12 {
        return None;
    }
    // QR bit (high bit of byte 2) must be 0 for a query.
    if buf[2] & 0x80 != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    loop {
        if pos >= buf.len() {
            return None;
        }
        let len = buf[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        // Compression pointers (top two bits set) shouldn't appear in
        // the question section of a normal query — reject.
        if len & 0xC0 != 0 {
            return None;
        }
        pos += 1;
        if pos + len > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[pos..pos + len]).to_string());
        pos += len;
    }
    if pos + 4 > buf.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    Some(DnsQuestion {
        name: labels.join("."),
        qtype,
    })
}

/// Build an empty DNS response (NOERROR, 0 answers) from a query. Used to
/// answer AAAA queries under `domain_strategy = ipv4_only`, reject plans,
/// hosts entries pinned to the other address family, and fake-ip AAAA when
/// the tunnel has no v6 data plane (see `fakeip_aaaa_response`).
pub fn build_empty_response(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut v = query.to_vec();
    // Set QR=1, RA=1; clear AA, TC, RCODE.
    v[2] = (v[2] & 0x78) | 0x80; // keep OPCODE bits 3-6, set QR
    v[3] = 0x80; // RA=1, RCODE=0
    // ANCOUNT, NSCOUNT, ARCOUNT all zero.
    v[6] = 0;
    v[7] = 0;
    v[8] = 0;
    v[9] = 0;
    v[10] = 0;
    v[11] = 0;
    // Trim anything past the question section.
    let mut pos = 12usize;
    loop {
        if pos >= v.len() {
            return None;
        }
        let len = v[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        pos += 1 + len;
        if pos > v.len() {
            return None;
        }
    }
    if pos + 4 > v.len() {
        return None;
    }
    v.truncate(pos + 4); // include QTYPE + QCLASS
    Some(v)
}

/// Build a REFUSED (RCODE=5) response from a query. Used when the matched
/// outbound doesn't exist, so the client gets an immediate error instead of
/// timing out.
pub fn build_refused_response(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut v = query.to_vec();
    v[2] = (v[2] & 0x78) | 0x80; // QR=1, keep OPCODE
    v[3] = 0x85; // AA=0, TC=0, RD=copy, RA=1, RCODE=5 (REFUSED)
    v[6..12].copy_from_slice(&[0, 0, 0, 0, 0, 0]); // ANCOUNT, NSCOUNT, ARCOUNT = 0
    let mut pos = 12usize;
    loop {
        if pos >= v.len() {
            return None;
        }
        let len = v[pos] as usize;
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        pos += 1 + len;
        if pos > v.len() {
            return None;
        }
    }
    if pos + 4 > v.len() {
        return None;
    }
    v.truncate(pos + 4);
    Some(v)
}

/// Build a minimal A-record DNS query (txn id 0, RD=1) for `name`. Used for
/// bootstrap resolution of DoH hostnames via plain UDP.
pub fn build_a_query(name: &str) -> Vec<u8> {
    build_dns_query(name, 1)
}

/// Build a minimal DNS query (txn id 0, RD=1, QDCOUNT=1) for `name`/`qtype`/
/// IN. Used by the bootstrap path (A) and by `ech` (HTTPS/type 65 for ECH
/// config bootstrap).
pub fn build_dns_query(name: &str, qtype: u16) -> Vec<u8> {
    let mut v = vec![0u8; 12];
    v[2] = 0x01;
    v[3] = 0x00; // RD=1
    v[4] = 0x00;
    v[5] = 0x01; // QDCOUNT = 1
    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        v.push(label.len() as u8);
        v.extend_from_slice(label.as_bytes());
    }
    v.push(0); // root label
    v.extend_from_slice(&qtype.to_be_bytes()); // QTYPE
    v.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    v
}

/// Extract the first A record IP from a raw DNS response.
pub fn first_a_record(resp: &[u8]) -> Option<std::net::IpAddr> {
    crate::inbound::tun::reverse_dns::parse_a_records(resp)
        .into_iter()
        .next()
        .map(|(ip, _)| std::net::IpAddr::V4(ip))
}

/// Extract the first AAAA record IP from a raw DNS response. Used by the
/// DoH bootstrap under `domain_strategy = prefer_ipv6` (AAAA first, then A).
pub fn first_aaaa_record(resp: &[u8]) -> Option<std::net::IpAddr> {
    crate::inbound::tun::reverse_dns::parse_aaaa_records(resp)
        .into_iter()
        .next()
        .map(|(ip, _)| std::net::IpAddr::V6(ip))
}

/// Skip a possibly-compressed domain name starting at `pos`; returns the
/// offset just past it. `None` on truncation or an unsupported label type.
fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *buf.get(pos)? as usize;
        if len & 0xC0 == 0xC0 {
            return pos.checked_add(2);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        pos += 1;
        if len == 0 {
            return Some(pos);
        }
        pos += len;
    }
}

/// Visit every record of one section: `visit(rtype, ttl_offset, rdata)`.
/// Returns the offset just past the section.
fn walk_records(
    buf: &[u8],
    mut pos: usize,
    count: u16,
    mut visit: impl FnMut(u16, usize, &[u8]),
) -> Option<usize> {
    for _ in 0..count {
        pos = skip_name(buf, pos)?;
        let fixed = buf.get(pos..pos + 10)?;
        let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let rdlen = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        let rdata = buf.get(pos + 10..pos + 10 + rdlen)?;
        visit(rtype, pos + 4, rdata);
        pos += 10 + rdlen;
    }
    Some(pos)
}

/// Offset of the first answer record (just past the question section).
fn answers_start(buf: &[u8]) -> Option<usize> {
    if buf.len() < 12 || buf[2] & 0x80 == 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_name(buf, pos)?;
        pos += 4;
        if pos > buf.len() {
            return None;
        }
    }
    Some(pos)
}

/// The lifetime a resolver may cache a response for (RFC 1035 §4.1.3, RFC
/// 2308 §5): the smallest TTL over the answer records, or for a negative
/// response the SOA MINIMUM field of the authority section. `None` when the
/// response has neither, or cannot be walked.
pub fn response_cache_ttl(response: &[u8]) -> Option<u32> {
    let pos = answers_start(response)?;
    let ancount = u16::from_be_bytes([response[6], response[7]]);
    let nscount = u16::from_be_bytes([response[8], response[9]]);
    let mut min: Option<u32> = None;
    let pos = walk_records(response, pos, ancount, |_, ttl_off, _| {
        let b = &response[ttl_off..ttl_off + 4];
        let ttl = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        min = Some(min.map_or(ttl, |m| m.min(ttl)));
    })?;
    if let Some(min) = min {
        return Some(min);
    }
    let mut soa = None;
    walk_records(response, pos, nscount, |rtype, _, rdata| {
        if rtype == 6 && let Some(minimum) = rdata.last_chunk::<4>() {
            soa = Some(u32::from_be_bytes(*minimum));
        }
    });
    soa
}

/// Subtract `secs` from the TTL of every answer record, saturating at zero.
/// A cached response is served with its remaining lifetime, so a client that
/// caches the answer again does not hold it roughly twice as long as the
/// upstream allowed.
pub fn age_answer_ttls(response: &mut [u8], secs: u32) {
    let Some(pos) = answers_start(response) else {
        return;
    };
    let ancount = u16::from_be_bytes([response[6], response[7]]);
    let mut offsets = Vec::new();
    if walk_records(response, pos, ancount, |_, ttl_off, _| {
        offsets.push(ttl_off)
    })
    .is_none()
    {
        return;
    }
    for ttl_off in offsets {
        let b = &mut response[ttl_off..ttl_off + 4];
        let ttl = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        b.copy_from_slice(&ttl.saturating_sub(secs).to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_query(name: &str, qtype: u16) -> Vec<u8> {
        let mut v = vec![0u8; 12];
        v[0] = 0xAB;
        v[1] = 0xCD; // txn id
        v[2] = 0x01;
        v[3] = 0x00; // standard query, RD=1
        v[4] = 0x00;
        v[5] = 0x01; // QDCOUNT = 1
        for label in name.split('.') {
            v.push(label.len() as u8);
            v.extend_from_slice(label.as_bytes());
        }
        v.push(0); // root label
        v.extend_from_slice(&qtype.to_be_bytes());
        v.extend_from_slice(&[0u8, 1u8]); // QCLASS = IN
        v
    }

    /// A response for `name` with `ttl` on each A answer, optionally
    /// followed by an authority SOA whose MINIMUM is `soa_minimum`.
    fn response(name: &str, ttls: &[u32], soa_minimum: Option<u32>) -> Vec<u8> {
        let q = make_query(name, 1);
        let mut r = q.clone();
        r[2] |= 0x80; // QR
        r[6..12].fill(0);
        r[6..8].copy_from_slice(&(ttls.len() as u16).to_be_bytes());
        for (i, ttl) in ttls.iter().enumerate() {
            r.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1]);
            r.extend_from_slice(&ttl.to_be_bytes());
            r.extend_from_slice(&[0, 4, 192, 0, 2, i as u8]);
        }
        if let Some(minimum) = soa_minimum {
            r[8..10].copy_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&[0xC0, 0x0C, 0, 6, 0, 1]);
            r.extend_from_slice(&60u32.to_be_bytes());
            r.extend_from_slice(&[0, 24]);
            // MNAME, RNAME (compressed), SERIAL, REFRESH, RETRY, EXPIRE.
            r.extend_from_slice(&[0xC0, 0x0C, 0xC0, 0x0C]);
            r.extend_from_slice(&[
                1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0,
            ]);
            r.extend_from_slice(&minimum.to_be_bytes());
        }
        r
    }

    #[test]
    fn cache_ttl_is_the_smallest_answer_ttl() {
        let r = response("cdn.example.com", &[300, 45, 120], None);
        assert_eq!(response_cache_ttl(&r), Some(45));
        assert_eq!(response_cache_ttl(&response("a.b", &[0], None)), Some(0));
    }

    #[test]
    fn negative_response_uses_soa_minimum() {
        let r = response("nx.example.com", &[], Some(1800));
        assert_eq!(response_cache_ttl(&r), Some(1800));
        // No answers and no SOA: nothing to derive a lifetime from.
        assert_eq!(response_cache_ttl(&response("a.b", &[], None)), None);
        // A query (QR=0) and a truncated message carry no cache lifetime.
        assert_eq!(response_cache_ttl(&make_query("a.b", 1)), None);
        assert_eq!(response_cache_ttl(&r[..20]), None);
    }

    #[test]
    fn aging_subtracts_from_every_answer_ttl() {
        let mut r = response("cdn.example.com", &[300, 45, 120], None);
        age_answer_ttls(&mut r, 30);
        assert_eq!(response_cache_ttl(&r), Some(15), "45 − 30");
        let ttl_off = offsets(&r)[1].1;
        assert_eq!(&r[ttl_off..ttl_off + 4], &15u32.to_be_bytes());

        // Never negative, and a no-answer response is left untouched.
        age_answer_ttls(&mut r, 999);
        assert_eq!(response_cache_ttl(&r), Some(0));
        let mut neg = response("nx.example.com", &[], Some(1800));
        age_answer_ttls(&mut neg, 10);
        assert_eq!(response_cache_ttl(&neg), Some(1800));
    }

    #[test]
    #[test]
    fn walk_reads_type_ttl_and_rdata() {
        let r = response("cdn.example.com", &[300], Some(1800));
        let pos = answers_start(&r).unwrap();
        let an = u16::from_be_bytes([r[6], r[7]]);
        let ns = u16::from_be_bytes([r[8], r[9]]);
        let mut seen = vec![];
        let after = walk_records(&r, pos, an, |t, _, d| seen.push((t, d.to_vec()))).unwrap();
        walk_records(&r, after, ns, |t, _, d| seen.push((t, d.to_vec())));
        assert_eq!(seen[0], (1, vec![192, 0, 2, 0]));
        assert_eq!(seen[1].0, 6, "SOA");
        assert_eq!(seen[1].1[20..], 1800u32.to_be_bytes());
    }

    fn offsets(r: &[u8]) -> Vec<(u16, usize, Vec<u8>)> {
        let pos = answers_start(r).unwrap();
        let an = u16::from_be_bytes([r[6], r[7]]);
        let mut out = vec![];
        walk_records(r, pos, an, |t, o, d| {
            out.push((t, o, d.to_vec()))
        });
        out
    }

    #[test]
    fn parse_a_query() {
        let q = make_query("www.google.com", 1);
        let parsed = parse_dns_query(&q).unwrap();
        assert_eq!(parsed.name, "www.google.com");
        assert_eq!(parsed.qtype, 1);
    }

    #[test]
    fn parse_aaaa_query() {
        let q = make_query("example.org", 28);
        let parsed = parse_dns_query(&q).unwrap();
        assert_eq!(parsed.name, "example.org");
        assert_eq!(parsed.qtype, 28);
    }

    #[test]
    fn parse_rejects_response_packet() {
        let mut q = make_query("a.b", 1);
        q[2] |= 0x80; // set QR=1 → not a query
        assert!(parse_dns_query(&q).is_none());
    }

    #[test]
    fn parse_rejects_truncated() {
        let q = make_query("a.b", 1);
        assert!(parse_dns_query(&q[..10]).is_none());
    }

    #[test]
    fn aaaa_response_round_trips() {
        let ip =
            std::net::Ipv6Addr::new(0x240e, 0x56, 0x400c, 0x8000, 0, 0, 0, 0x11);
        let q = make_query("example.org", 28);
        let r = build_aaaa_response(&q, ip).expect("AAAA response must build");

        // Header: txn id echoed, QR set, QD=1, AN=1.
        assert_eq!(&r[..2], &q[..2]);
        assert_eq!(r[2] & 0x80, 0x80);
        assert_eq!(u16::from_be_bytes([r[4], r[5]]), 1, "QDCOUNT");
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 1, "ANCOUNT");

        // Question section copied verbatim; one answer right after it.
        let q_end = q.len();
        assert_eq!(&r[12..q_end], &q[12..]);
        let a = &r[q_end..];
        assert_eq!(&a[..2], &[0xC0, 0x0C], "answer name must be a pointer");
        assert_eq!(&a[2..4], &[0x00, 0x1C], "TYPE must be AAAA (28)");
        assert_eq!(&a[4..6], &[0x00, 0x01], "CLASS must be IN");
        assert_eq!(&a[6..10], &60u32.to_be_bytes(), "TTL");
        assert_eq!(&a[10..12], &[0x00, 0x10], "RDLENGTH must be 16");
        assert_eq!(&a[12..28], &ip.octets(), "RDATA must carry the address");
        assert_eq!(r.len(), q_end + 28);
    }

    #[test]
    fn a_response_round_trips() {
        let ip = std::net::Ipv4Addr::new(192, 168, 50, 10);
        let q = make_query("nas.lan", 1);
        let r = build_a_response(&q, ip).expect("A response must build");

        let q_end = q.len();
        let a = &r[q_end..];
        assert_eq!(&a[2..4], &[0x00, 0x01], "TYPE must be A (1)");
        assert_eq!(&a[10..12], &[0x00, 0x04], "RDLENGTH must be 4");
        assert_eq!(&a[12..16], &ip.octets());
        assert_eq!(r.len(), q_end + 16);
    }

    #[test]
    fn empty_response_round_trips() {
        let q = make_query("foo.example", 28);
        let r = build_empty_response(&q).unwrap();
        assert_eq!(&r[..2], &[0xAB, 0xCD]);
        assert!(r[2] & 0x80 != 0);
        assert_eq!(u16::from_be_bytes([r[6], r[7]]), 0);
        let parsed = parse_dns_query(&q).unwrap();
        assert_eq!(parsed.name, "foo.example");
    }

    #[test]
    fn apply_txn_id_overwrites() {
        let cached = vec![0u8, 0, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let restored = apply_txn_id(&cached, 0x1234);
        assert_eq!(&restored[..2], &[0x12, 0x34]);
    }

    #[test]
    fn first_aaaa_record_round_trips() {
        let ip = std::net::Ipv6Addr::new(0x240e, 0x56, 0x400c, 0x8000, 0, 0, 0, 0x11);
        let q = make_query("example.org", 28);
        let r = build_aaaa_response(&q, ip).expect("AAAA response must build");
        assert_eq!(first_aaaa_record(&r), Some(std::net::IpAddr::V6(ip)));

        // An A-only response carries no AAAA record.
        let q4 = make_query("example.org", 1);
        let r4 = build_a_response(&q4, std::net::Ipv4Addr::new(1, 2, 3, 4))
            .expect("A response must build");
        assert_eq!(first_aaaa_record(&r4), None);
        // And a garbage payload yields None instead of panicking.
        assert_eq!(first_aaaa_record(&[0u8; 4]), None);
    }
}
