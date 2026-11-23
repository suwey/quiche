//! XDNS — DNS-tunnel transport (protocol layer).
//!
//! Ports the DNS-carrier semantics of Xray's `finalmask/xdns` (itself a
//! DNSTT descendant): proxy payload travels base32-encoded inside DNS
//! query names (client→server) and inside answer RDATA (server→client),
//! so the channel survives any network that still resolves DNS.
//!
//! Two deliberate departures from Xray, both because anywhere has no
//! mKCP/QUIC layer above the mask (Xray delegates reliability and
//! confidentiality to the upper layer):
//! 1. **Built-in ARQ + AEAD.** A bare DNS channel silently loses data
//!    (downlink queues live 4s; poll backoff reaches 10s), and the QNAME
//!    is readable by every resolver on the path — so this module layers
//!    selective-repeat retransmission and a PSK-AEAD record layer on top
//!    of the DNS carrier.
//! 2. **One ClientID = one relay session** (TCP stream or UDP datagram
//!    leg), not one mKCP conv carrying many streams.
//!
//! DNS-level conventions kept identical to Xray: base32 (no padding,
//! lowercased) payload in the QNAME, labels ≤ `label_limit`, full name
//! ≤ `len_limit`, qtype code OR-ed into the low 2 bits of the ClientID,
//! answers carry TTL 60 / AA=1 / NOERROR, poll answers echo the question
//! with zero answer records, and the response-capacity formulas in
//! [`resp`] are ported verbatim so replies never exceed the announced
//! EDNS0 buffer size.
//!
//! Config field names mirror Xray's JSON (`lenLimit`/`labelLimit`/
//! `extraPoll`/`edns0`/...) with snake_case spellings as the canonical
//! TOML form and Xray spellings accepted as serde aliases.
//!
//! Deployment: the configured domain's NS record must point at the server
//! running the xdns inbound (UDP 53), and the resolvers the client sends
//! queries to must forward those queries there.

pub mod resp;

use serde::Deserialize;

use crate::protocol::carrier::DownlinkBatch;
#[cfg(test)]
use crate::protocol::carrier::join_records;
#[cfg(test)]
use crate::protocol::carrier::split_records;
#[cfg(test)]
use crate::protocol::carrier::UplinkFrame;
#[cfg(test)]
use crate::protocol::carrier::FLAG_DATA;
pub use crate::protocol::carrier::encode_dest;
pub use crate::protocol::carrier::parse_dest;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Bit mask applied to the first ClientID byte: the low 2 bits carry the
/// qtype code of the query the ID travels in (Xray `client.go:406-411`).
pub const CLIENT_ID_MASK: u8 = 0xFC;

/// qtype codes carried in ClientID bits 0-1, and the DNS qtype values they
/// map to (A=1, CNAME=5, TXT=16, AAAA=28).
pub const QTYPE_CODE_A: u8 = 0;
pub const QTYPE_CODE_CNAME: u8 = 1;
pub const QTYPE_CODE_TXT: u8 = 2;
pub const QTYPE_CODE_AAAA: u8 = 3;

pub const DNS_TYPE_A: u16 = 1;
pub const DNS_TYPE_CNAME: u16 = 5;
pub const DNS_TYPE_TXT: u16 = 16;
pub const DNS_TYPE_AAAA: u16 = 28;

/// Map a wire qtype to its ClientID code. `None` for qtypes the tunnel
/// cannot use.
pub fn qtype_code(dns_type: u16) -> Option<u8> {
    match dns_type {
        DNS_TYPE_A => Some(QTYPE_CODE_A),
        DNS_TYPE_CNAME => Some(QTYPE_CODE_CNAME),
        DNS_TYPE_TXT => Some(QTYPE_CODE_TXT),
        DNS_TYPE_AAAA => Some(QTYPE_CODE_AAAA),
        _ => None,
    }
}


/// Downlink record overhead inside one answer payload chunk: the ACK block
/// (ack_cum 4 + sack_n 1 + pairs) is prepended per answer, then the AEAD
/// record inside it: seq(4) + tag(16).
///
/// The ACK block travels once per *answer* (not per record): the answer
/// stream is `[ack block][record][record]...` where each record is
/// `seq(4) || AEAD(payload)`.
pub const ANSWER_ACK_BLOCK_MAX: usize = 4 + 1 + 8 * 8;

/// Hard floor for a usable tunnel: one empty ACK query must fit.
pub const MIN_CAP: usize = 64;

/// Poll pump cadence (Xray `client.go:19-24`).
pub const INIT_POLL_DELAY: std::time::Duration =
    std::time::Duration::from_millis(500);
pub const MAX_POLL_DELAY: std::time::Duration = std::time::Duration::from_secs(10);
pub const POLL_DELAY_MULTIPLIER: f64 = 2.0;
pub const EXTRA_POLL_MAX: u8 = 3;


// ---------------------------------------------------------------------------
// Config structures (serde aliases accept Xray's JSON spellings)
// ---------------------------------------------------------------------------

/// One tunnel domain: `[[outbounds.xdns_domains]]` / `[[inbounds.xdns_domains]]`.
///
/// Mirrors Xray `XDNSDomain` (`transport_finalmask.go:864-909`). Field
/// names are snake_case; Xray's camelCase spellings are accepted via
/// serde aliases.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct XdnsDomainCfg {
    /// Tunnel domain names. Every query name is `<base32-payload>.<name>`;
    /// the name's NS must point at the xdns server. Multiple names are
    /// picked at random per query (Xray parity).
    #[serde(default)]
    pub names: Vec<String>,
    /// Maximum full QNAME length on the wire. 0 → 255; hard cap 255.
    #[serde(default, alias = "lenLimit")]
    pub len_limit: u16,
    /// Maximum single label length. 0 → 63; hard cap 63.
    #[serde(default, alias = "labelLimit")]
    pub label_limit: u16,
    /// DNS record types the tunnel may use, as Xray type codes (1=A,
    /// 5=CNAME, 16=TXT, 28=AAAA). Empty: client defaults to TXT-only,
    /// server accepts all four. Values outside the set are rejected.
    #[serde(default)]
    pub types: Vec<u16>,
    /// EDNS0 buffer size announced in queries (enables the OPT RR and
    /// raises downlink capacity per answer). 0 = disabled; otherwise
    /// 512–4096.
    #[serde(default)]
    pub edns0: u16,
}

/// One resolver: `[[outbounds.xdns_resolvers]]`. Mirrors Xray
/// `XDNSResolver` (`transport_finalmask.go:872-957`). Xray's `tlsConfig`
/// and `quicConfig` (DoH-h3 / ChromeParrot / brutal) are not supported —
/// anywhere routes `https://` resolvers through its shared `DohClient`.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct XdnsResolverCfg {
    /// Resolver addresses. Bare `host[:port]` and `udp://` mean plain UDP
    /// (default port 53), `tcp://` DNS-over-TCP, `https://` a DoH URL.
    #[serde(default)]
    pub addrs: Vec<String>,
    /// Concurrent workers for tcp/https resolvers. 0 → 32 (Xray default).
    #[serde(default)]
    pub worker: u16,
}

impl XdnsDomainCfg {
    /// Validate and fill defaults (Xray `transport_finalmask.go:885-909`).
    pub fn validated(mut self) -> Result<Self, String> {
        if self.names.is_empty() {
            return Err("xdns domain: names is required".into());
        }
        if self.len_limit == 0 {
            self.len_limit = 255;
        }
        if self.len_limit > 255 {
            return Err(format!(
                "xdns domain: len_limit must be ≤ 255, got {}",
                self.len_limit
            ));
        }
        if self.label_limit == 0 {
            self.label_limit = 63;
        }
        if self.label_limit > 63 {
            return Err(format!(
                "xdns domain: label_limit must be ≤ 63, got {}",
                self.label_limit
            ));
        }
        for t in &self.types {
            if qtype_code(*t).is_none() {
                return Err(format!(
                    "xdns domain: type {t} not supported (allowed: 1, 5, 16, 28)"
                ));
            }
        }
        if self.edns0 != 0 && !(512..=4096).contains(&self.edns0) {
            return Err(format!(
                "xdns domain: edns0 must be 0 (off) or 512–4096, got {}",
                self.edns0
            ));
        }
        Ok(self)
    }
}

// ---------------------------------------------------------------------------
// base32 (RFC 4648, no padding, lowercased on the wire)
// ---------------------------------------------------------------------------

const B32_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Raw (unpadded) base32 encode, lowercase (Xray lowercases the encoded
/// payload before placing it in the QNAME; decode accepts any case).
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    for chunk in data.chunks(5) {
        let mut buf = [0u8; 5];
        buf[..chunk.len()].copy_from_slice(chunk);
        // 40 payload bits in bits 16..56 of the 8-byte BE layout.
        let b = u64::from_be_bytes([0, buf[0], buf[1], buf[2], buf[3], buf[4], 0, 0]);
        let bits = b >> 16;
        let n = match chunk.len() {
            5 => 8,
            4 => 7,
            3 => 5,
            2 => 4,
            _ => 2,
        };
        for i in 0..n {
            let idx = ((bits >> (35 - 5 * i)) & 0x1F) as usize;
            out.push(B32_ALPHABET[idx] as char);
        }
    }
    out
}

/// Raw (unpadded) base32 decode. Case-insensitive; `None` on any
/// non-alphabet character or impossible length.
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a',
            b'2'..=b'7' => c - b'2' + 26,
            b'=' => continue, // tolerated padding
            _ => return None,
        };
        acc = (acc << 5) | v as u64;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    // Trailing bits (<8) must be zero — reject silent truncation.
    if bits > 0 && (acc & ((1u64 << bits) - 1)) != 0 {
        return None;
    }
    Some(out)
}

pub fn base32_encoded_len(n: usize) -> usize {
    (n * 8).div_ceil(5)
}

// ---------------------------------------------------------------------------
// Domain: QNAME codec + per-domain capacity
// ---------------------------------------------------------------------------

/// A validated tunnel domain: wire name, per-query payload capacity and
/// allowed qtypes. Port of Xray `xdns.Domain` (`domain.go`).
#[derive(Debug, Clone)]
pub struct XdnsDomain {
    /// Configured name split into ASCII labels (no root).
    pub labels: Vec<String>,
    /// Wire length of the configured name: `sum(1+len(label)) + 1` root.
    pub name_wire_len: usize,
    /// Max QNAME length on the wire (≤255).
    pub len_limit: usize,
    /// Max label length (≤63).
    pub label_limit: usize,
    /// Allowed wire qtypes.
    pub types: Vec<u16>,
    /// EDNS0 size (0 = off).
    pub edns0: u16,
    /// Max payload bytes one query can carry (before tunnel framing).
    pub cap: usize,
    /// Encoded length of `cap` payload bytes (base32 chars).
    pub enc_len_of_cap: usize,
}

impl XdnsDomain {
    /// Port of `NewDomain` + `NewDomainOptions` (`domain.go:86-141`).
    pub fn new(name: &str, cfg: &XdnsDomainCfg) -> Result<Self, String> {
        let name = name.trim_matches('.');
        if name.is_empty() {
            return Err("xdns domain: empty name".into());
        }
        // Defaults are filled here (not only in `validated`) so the
        // builder is safe standalone.
        let cfg_len_limit = if cfg.len_limit == 0 {
            255
        } else {
            cfg.len_limit as usize
        };
        let cfg_label_limit = if cfg.label_limit == 0 {
            63
        } else {
            cfg.label_limit as usize
        };
        let labels: Vec<String> = name
            .split('.')
            .filter(|l| !l.is_empty())
            .map(|l| l.to_ascii_lowercase())
            .collect();
        for l in &labels {
            if l.len() > cfg_label_limit {
                return Err(format!(
                    "xdns domain: label '{l}' exceeds label_limit {cfg_label_limit}"
                ));
            }
        }
        let name_wire_len: usize =
            labels.iter().map(|l| 1 + l.len()).sum::<usize>() + 1;

        let len_limit = cfg_len_limit;
        let label_limit = cfg_label_limit;
        // Capacity formula (domain.go:124-141): how many base32 chars fit
        // after the name, split into labelLimit-sized chunks.
        let budget = len_limit.saturating_sub(name_wire_len + 1);
        let n_chunks = budget / (label_limit + 1);
        let left = budget % (label_limit + 1);
        let tail = if left > 1 { left - 1 } else { 0 };
        let total_chars = n_chunks * label_limit + tail;
        let cap = total_chars * 5 / 8; // base32 DecodedLen, no padding
        if cap < MIN_CAP {
            return Err(format!(
                "xdns domain '{name}': query capacity {cap} < {MIN_CAP} \
                 (len_limit {len_limit} too small for name)"
            ));
        }
        let enc_len_of_cap = base32_encoded_len(cap);

        let types = if cfg.types.is_empty() {
            // Client default (Xray client.go:72-74): TXT only. The server
            // widens to all four in its own builder.
            vec![DNS_TYPE_TXT]
        } else {
            cfg.types.clone()
        };

        Ok(Self {
            labels,
            name_wire_len,
            len_limit,
            label_limit,
            types,
            edns0: cfg.edns0,
            cap,
            enc_len_of_cap,
        })
    }

    /// Encode `data` as a full tunnel QNAME (base32 payload + name),
    /// lowercased. Returns `None` when `data` exceeds [`Self::cap`].
    pub fn encode(&self, data: &[u8]) -> Option<String> {
        if data.len() > self.cap {
            return None;
        }
        let enc = base32_encode(data);
        let mut q = String::with_capacity(enc.len() + self.name_wire_len);
        for chunk in enc.as_bytes().chunks(self.label_limit) {
            q.push_str(std::str::from_utf8(chunk).ok()?);
            q.push('.');
        }
        q.push_str(&self.labels.join("."));
        Some(q)
    }

    /// Decode a tunnel QNAME back to raw payload bytes: strips the
    /// configured suffix (case-insensitive), joins remaining labels,
    /// base32-decodes. `None` when the name does not belong to this
    /// domain or the payload is corrupt.
    pub fn decode(&self, qname: &str) -> Option<Vec<u8>> {
        let q = qname.trim_end_matches('.').to_ascii_lowercase();
        let suffix = self.labels.join(".");
        let body = q.strip_suffix(&suffix)?;
        let body = body.trim_end_matches('.');
        if body.is_empty() {
            return None;
        }
        base32_decode(&body.replace('.', ""))
    }

    /// Whether `qname` belongs to this tunnel domain (suffix match,
    /// case-insensitive — Xray `domain.go:158-172`).
    pub fn is_domain(&self, qname: &str) -> bool {
        let q = qname.trim_end_matches('.').to_ascii_lowercase();
        let suffix = self.labels.join(".");
        q.ends_with(&suffix)
    }
}

/// Generate a fresh random ClientID with the qtype bits cleared
/// (Xray `client.go:406-411`).
pub fn new_client_id() -> [u8; 8] {
    let mut id = [0u8; 8];
    getrandom::fill(&mut id).expect("getrandom: system CSPRNG failed");
    id[0] &= CLIENT_ID_MASK;
    id
}

// ---------------------------------------------------------------------------
// Query parse + tunnel query build (server & client sides)
// ---------------------------------------------------------------------------

/// A parsed inbound DNS query, tuned for the tunnel server: opcode, the
/// question (name string + wire length + qtype), and the announced EDNS0
/// size when an OPT record is present.
#[derive(Debug)]
pub struct ParsedQuery {
    pub id: u16,
    pub opcode: u8,
    pub qdcount: u16,
    pub qname: String,
    /// Wire length of the question name (labels + lengths + root).
    pub qname_wire_len: usize,
    pub qtype: u16,
    /// Announced EDNS0 buffer size from an OPT record, if present.
    pub edns0: Option<u16>,
}

/// Parse a DNS query the tunnel server received. Stricter than
/// [`crate::dns::wire::parse_dns_query`]: also returns opcode, wire name
/// length and OPT. `None` on malformed input or if this is a response.
pub fn parse_query(buf: &[u8]) -> Option<ParsedQuery> {
    if buf.len() < 12 {
        return None;
    }
    if buf[2] & 0x80 != 0 {
        return None; // QR=1: response
    }
    let opcode = (buf[2] & 0x78) >> 3;
    let id = u16::from_be_bytes([buf[0], buf[1]]);
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    if qdcount != 1 {
        return Some(ParsedQuery {
            id,
            opcode,
            qdcount,
            qname: String::new(),
            qname_wire_len: 0,
            qtype: 0,
            edns0: None,
        });
    }
    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    let mut wire_len = 1usize; // root
    loop {
        let len = *buf.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || pos + len > buf.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&buf[pos..pos + len]).to_string());
        wire_len += 1 + len;
        pos += len;
    }
    if pos + 4 > buf.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    pos += 4;

    // Additional records: only OPT is meaningful (type 41).
    let arcount = u16::from_be_bytes([buf[10], buf[11]]) as usize;
    let mut edns0 = None;
    for _ in 0..arcount {
        loop {
            let len = *buf.get(pos)? as usize;
            pos += 1;
            if len == 0 {
                break;
            }
            if len & 0xC0 != 0 {
                return None;
            }
            pos += len;
        }
        if pos + 8 > buf.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let class = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if rtype == 41 && edns0.is_none() {
            edns0 = Some(class);
        }
        pos += rdlen;
        if pos > buf.len() {
            return None;
        }
    }

    Some(ParsedQuery {
        id,
        opcode,
        qdcount,
        qname: labels.join("."),
        qname_wire_len: wire_len,
        qtype,
        edns0,
    })
}

/// Build a DNS query for a tunnel payload with an explicit qtype. Reuses
/// anywhere's wire builder and overlays the random transaction ID
/// (Xray `client.go:152-153`) plus the optional EDNS0 OPT record.
pub fn build_tunnel_query(
    qname: &str, dns_type: u16, edns0: u16,
) -> Vec<u8> {
    let mut q = crate::dns::wire::build_dns_query(qname, dns_type);
    // Random transaction ID: every query looks unique to caches/DPI.
    let mut id = [0u8; 2];
    getrandom::fill(&mut id).expect("getrandom: system CSPRNG failed");
    q[0] = id[0];
    q[1] = id[1];
    if edns0 != 0 {
        // OPT RR: name=root(1) + type=41(2) + class=buffer size(2) +
        // ttl=0(4) + rdlen=0(2). ARCOUNT must count it, or every parser
        // (ours and real resolvers alike) skips the record.
        q[11] += 1;
        q.push(0x00);
        q.extend_from_slice(&41u16.to_be_bytes());
        q.extend_from_slice(&edns0.to_be_bytes());
        q.extend_from_slice(&0u32.to_be_bytes());
        q.extend_from_slice(&0u16.to_be_bytes());
    }
    q
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_round_trip() {
        for n in [0usize, 1, 4, 5, 6, 17, 100, 145] {
            let mut data = vec![0u8; n];
            getrandom::fill(&mut data).unwrap();
            let enc = base32_encode(&data);
            assert!(enc.chars().all(|c| c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || ('a'..='z').contains(&c)));
            assert_eq!(base32_decode(&enc).unwrap(), data, "len {n}");
        }
    }

    #[test]
    fn base32_decode_rejects_garbage() {
        assert!(base32_decode("abc1").is_none()); // '1' not in alphabet
        // 7 chars = 35 bits → 4 bytes + 3 trailing bits that must be zero;
        // 'g' = 6 = 0b00110 leaves 110 ≠ 0.
        assert!(base32_decode("abcdefg").is_none());
    }

    #[test]
    fn domain_cap_matches_xray_formula() {
        // "t.example.com" wire length 15, len_limit 255, label_limit 63:
        // budget = 255-15-1 = 239 → 3 full labels + 46-char tail →
        // 235 base32 chars → cap = 235*5/8 = 146.
        let cfg = XdnsDomainCfg {
            names: vec!["t.example.com".into()],
            len_limit: 255,
            label_limit: 63,
            types: vec![],
            edns0: 4096,
        };
        let d = XdnsDomain::new("t.example.com", &cfg).unwrap();
        assert_eq!(d.name_wire_len, 15);
        assert_eq!(d.cap, 146);
    }

    #[test]
    fn domain_encode_decode_round_trip() {
        let cfg = XdnsDomainCfg {
            names: vec!["t.Example.com".into()],
            ..Default::default()
        };
        let d = XdnsDomain::new("t.example.com", &cfg).unwrap();
        let payload: Vec<u8> = (0..d.cap as u8).collect();
        let qname = d.encode(&payload).unwrap();
        assert!(qname.len() <= d.len_limit);
        assert!(d.is_domain(&qname));
        assert_eq!(d.decode(&qname).unwrap(), payload);
        // Oversized payload rejected.
        assert!(d.encode(&vec![0u8; d.cap + 1]).is_none());
        // Foreign domain rejected on decode.
        assert!(d.decode("deadbeef.other.com").is_none());
    }

    #[test]
    fn uplink_frame_round_trip() {
        let f = UplinkFrame {
            client_id: [1, 2, 3, 4, 5, 6, 7, 8],
            qtype_code: 2,
            flags: FLAG_DATA,
            seq: 42,
            ack_cum: 17,
            sack: vec![(19, 2), (30, 1)],
            payload: b"hello tunnel".to_vec(),
        };
        let parsed = UplinkFrame::from_plaintext(&f.to_plaintext()).unwrap();
        assert_eq!(parsed.flags, FLAG_DATA);
        assert_eq!(parsed.seq, 42);
        assert_eq!(parsed.ack_cum, 17);
        assert_eq!(parsed.sack, vec![(19, 2), (30, 1)]);
        assert_eq!(parsed.payload, b"hello tunnel");
    }

    #[test]
    fn records_round_trip() {
        let records = vec![
            (0u32, vec![1u8; 40]),
            (1, vec![2u8; 200]),
            (2, vec![3u8; 1]),
        ];
        let parsed = split_records(&join_records(&records)).unwrap();
        assert_eq!(parsed, records);
    }

    #[test]
    fn tunnel_query_has_random_id_and_opt() {
        let q1 = build_tunnel_query("a.t.example.com", DNS_TYPE_TXT, 4096);
        let q2 = build_tunnel_query("a.t.example.com", DNS_TYPE_TXT, 4096);
        assert_ne!(&q1[..2], &q2[..2], "txn id must be randomized");
        // OPT RR (rdlen=0) is exactly 11 bytes at the tail: name(1) +
        // type(2) + class(2) + ttl(4) + rdlen(2).
        let opt = &q1[q1.len() - 11..];
        assert_eq!(u16::from_be_bytes([opt[1], opt[2]]), 41, "OPT type");
        // OPT class carries the EDNS0 size.
        assert_eq!(u16::from_be_bytes([opt[3], opt[4]]), 4096);
        let parsed = parse_query(&q1).unwrap();
        assert_eq!(parsed.qtype, DNS_TYPE_TXT);
        assert_eq!(parsed.edns0, Some(4096));
        assert_eq!(parsed.opcode, 0);
    }

    #[test]
    fn parse_query_rejects_response() {
        let mut q = build_tunnel_query("a.b", DNS_TYPE_TXT, 0);
        q[2] |= 0x80;
        assert!(parse_query(&q).is_none());
    }

    #[test]
    fn client_id_masks_qtype_bits() {
        for _ in 0..100 {
            let id = new_client_id();
            assert_eq!(id[0] & 0x03, 0);
        }
    }

    #[test]
    fn domain_cfg_validation() {
        let bad = XdnsDomainCfg {
            names: vec![],
            ..Default::default()
        };
        assert!(bad.clone().validated().is_err());
        let big_len = XdnsDomainCfg {
            names: vec!["a.com".into()],
            len_limit: 300,
            ..Default::default()
        };
        assert!(big_len.clone().validated().is_err());
        let bad_type = XdnsDomainCfg {
            names: vec!["a.com".into()],
            types: vec![99],
            ..Default::default()
        };
        assert!(bad_type.clone().validated().is_err());
        let bad_edns = XdnsDomainCfg {
            names: vec!["a.com".into()],
            edns0: 100,
            ..Default::default()
        };
        assert!(bad_edns.validated().is_err());
        // Defaults fill in.
        let ok = XdnsDomainCfg {
            names: vec!["a.com".into()],
            ..Default::default()
        }
        .validated()
        .unwrap();
        assert_eq!(ok.len_limit, 255);
        assert_eq!(ok.label_limit, 63);
    }
}
