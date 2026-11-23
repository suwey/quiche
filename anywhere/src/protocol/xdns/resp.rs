//! XDNS answer-side codec (port of Xray `xdns/resp.go`).
//!
//! The server packs a downlink batch ([`crate::protocol::xdns::DownlinkBatch`]
//! wire form) into one DNS response's answer records; the client reverses
//! it. Four qtypes are supported, mirroring Xray's RDATA layouts:
//!
//! - **TXT**: one RR, payload split into ≤255-byte character-strings.
//! - **A**: n RRs with 4-byte RDATA — first `[idx|total|data×2]`, rest
//!   `[idx|data×3]`.
//! - **AAAA**: n RRs with 16-byte RDATA — first `[idx|total|data×14]`,
//!   rest `[idx|data×15]`.
//! - **CNAME**: n RRs whose RDATA is a re-encoded tunnel domain name
//!   carrying `[idx|total|data]` / `[idx|data]`.
//!
//! All data records use TTL 60 and AA=1 (Xray `resp.go:120,149,162,179,
//! 211`); the OPT RR is echoed when the query carried one.
//!
//! [`RespCap`] ports the per-query capacity formulas (`resp.go:24-79`) so
//! the encoder knows how much payload fits in one answer without
//! truncation. Both ends share this crate, so consistency is guaranteed;
//! the formulas exist to keep answers inside the announced EDNS0 buffer
//! (512 without OPT — a payload larger than the announced size would be
//! dropped by caches and stubs).

#[cfg(test)]
use super::base32_encoded_len;
use super::{base32_decode, base32_encode, DownlinkBatch, DNS_TYPE_A, DNS_TYPE_AAAA, DNS_TYPE_CNAME, DNS_TYPE_TXT};

const ANSWER_TTL: u32 = 60;

// ---------------------------------------------------------------------------
// Response capacity
// ---------------------------------------------------------------------------

/// Per-answer payload capacity for one qtype. Port of `resp.go:24-79`.
#[derive(Debug, Clone, Copy)]
pub struct RespCap {
    pub cap: usize,
}

impl RespCap {
    /// `qname_wire_len` is the echoed question name's wire length;
    /// `domain_cap` / `domain_enc_len` / `domain_label_limit` describe the
    /// tunnel domain the query decoded from; `edns0` is the effective
    /// announced buffer size (0 = 512 floor).
    ///
    /// For A/AAAA the returned cap is the **blob** budget: the first
    /// fragment's data area carries the 2-byte blob length header instead
    /// of payload bytes.
    pub fn compute(
        dns_type: u16, qname_wire_len: usize, domain_cap: usize,
        domain_enc_len: usize, domain_label_limit: usize, edns0: u16,
    ) -> RespCap {
        let size = (edns0.max(512) as usize).min(4096);
        // Header(12) + question name + qtype/class(2+2) + trailing 1.
        let mut left =
            size.saturating_sub(12 + qname_wire_len + 1 + 2 + 2);
        // OPT RR overhead: name(1)+type(2)+class(2)+ttl(4)+rdlen(2)+0.
        if edns0 != 0 {
            left = left.saturating_sub(11);
        }
        let cap = match dns_type {
            DNS_TYPE_TXT => {
                // One TXT RR: fixed 12 (name+type+class+ttl+rdlen), each
                // character-string costs 1 length byte.
                let left = left.saturating_sub(12);
                let n = left / 255;
                let m = left % 255;
                let mut cap = 255 * n - n;
                if m > 1 {
                    cap += m - 1;
                }
                cap
            },
            DNS_TYPE_A => {
                // First RR's 2-byte data area carries the blob length; the
                // rest carry 3-byte chunks of (blob + zero padding).
                let n = (left / 16).min(255);
                if n <= 1 {
                    0
                } else {
                    3 * (n - 1)
                }
            },
            DNS_TYPE_AAAA => {
                // First RR's 14-byte data area carries the 2-byte blob
                // length + 12 blob bytes; the rest carry 15-byte chunks.
                let n = (left / 30).min(255);
                if n <= 1 {
                    0
                } else {
                    12 + 15 * (n - 1)
                }
            },
            DNS_TYPE_CNAME => {
                // RDATA is a re-encoded tunnel domain: base32 chars split
                // into labels.
                let labels = domain_enc_len.div_ceil(domain_label_limit);
                let single =
                    12 + domain_enc_len + labels + 1;
                let n = (left / single.max(1)).min(255);
                if n == 0 {
                    0
                } else {
                    domain_cap * n - n - 1
                }
            },
            _ => 0,
        };
        RespCap { cap }
    }
}

// ---------------------------------------------------------------------------
// Encoding (server side)
// ---------------------------------------------------------------------------

/// Encode one DNS response carrying `data` (a [`DownlinkBatch`] wire
/// form) for `dns_type`.
///
/// `question_labels` is the echoed question name (already lowercase);
/// `qname_wire_len` its wire length; `edns0` the echoed OPT size (0 = no
/// OPT). The payload is sliced per the qtype's RR layout — never exceeds
/// [`RespCap::compute`], which the caller must respect.
pub fn encode_response(
    id: u16, question_labels: &[&str], _qname_wire_len: usize, dns_type: u16,
    edns0: u16, data: &[u8],
) -> Vec<u8> {
    let mut r = Vec::with_capacity(data.len() * 2 + 64);
    r.extend_from_slice(&id.to_be_bytes());
    // QR=1 | AA=1 | opcode 0 | RCODE=0.
    r.extend_from_slice(&[0x84, 0x00]);
    r.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
    r.extend_from_slice(&[0x00, 0x00]); // ANCOUNT placeholder
    r.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // NS/AR
    // Question echoed verbatim.
    for l in question_labels {
        r.push(l.len() as u8);
        r.extend_from_slice(l.as_bytes());
    }
    r.push(0);
    r.extend_from_slice(&dns_type.to_be_bytes());
    r.extend_from_slice(&1u16.to_be_bytes()); // IN

    let mut ancount: usize = 0;
    match dns_type {
        DNS_TYPE_TXT => {
            ancount = 1;
            r.extend_from_slice(&[0xC0, 0x0C]);
            r.extend_from_slice(&DNS_TYPE_TXT.to_be_bytes());
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&ANSWER_TTL.to_be_bytes());
            // RDLENGTH placeholder patched below.
            let rdlen_pos = r.len();
            r.extend_from_slice(&[0x00, 0x00]);
            let body_start = r.len();
            for chunk in data.chunks(255) {
                r.push(chunk.len() as u8);
                r.extend_from_slice(chunk);
            }
            let rdlen = (r.len() - body_start) as u16;
            r[rdlen_pos..rdlen_pos + 2].copy_from_slice(&rdlen.to_be_bytes());
        },
        DNS_TYPE_A => {
            // Stream = blob length (2B BE) + blob + zero padding to a
            // multiple of 3. First RR carries the length (2-byte data
            // area), the rest 3-byte chunks.
            let mut stream = Vec::with_capacity(data.len() + 5);
            stream.extend_from_slice(&(data.len() as u16).to_be_bytes());
            stream.extend_from_slice(data);
            // Pad so the chunked region (everything after the 2-byte
            // length prefix) is a multiple of 3.
            let pad = (3 - stream[2..].len() % 3) % 3;
            stream.extend(std::iter::repeat_n(0u8, pad));
            let total = 1 + stream[2..].len() / 3;
            r.extend_from_slice(&[0xC0, 0x0C]);
            r.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&ANSWER_TTL.to_be_bytes());
            r.extend_from_slice(&4u16.to_be_bytes());
            r.push(0);
            r.push(total as u8);
            r.extend_from_slice(&stream[..2]);
            let mut idx = 1usize;
            let mut pos = 2usize;
            while pos < stream.len() {
                r.extend_from_slice(&[0xC0, 0x0C]);
                r.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
                r.extend_from_slice(&1u16.to_be_bytes());
                r.extend_from_slice(&ANSWER_TTL.to_be_bytes());
                r.extend_from_slice(&4u16.to_be_bytes());
                r.push(idx as u8);
                r.extend_from_slice(&stream[pos..pos + 3]);
                pos += 3;
                idx += 1;
            }
            ancount = idx;
        },
        DNS_TYPE_AAAA => {
            // Stream = blob length (2B BE) + blob + zero padding to a
            // multiple of 15. First RR carries [len(2) + 12 blob bytes],
            // the rest 15-byte chunks.
            let mut stream = Vec::with_capacity(data.len() + 16);
            stream.extend_from_slice(&(data.len() as u16).to_be_bytes());
            stream.extend_from_slice(data);
            // Pad so the chunked region (everything after the first RR's
            // 14-byte data area) is a multiple of 15.
            let pad = (15 - stream[14..].len() % 15) % 15;
            stream.extend(std::iter::repeat_n(0u8, pad));
            let total = 1 + stream[14..].len() / 15;
            r.extend_from_slice(&[0xC0, 0x0C]);
            r.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
            r.extend_from_slice(&1u16.to_be_bytes());
            r.extend_from_slice(&ANSWER_TTL.to_be_bytes());
            r.extend_from_slice(&16u16.to_be_bytes());
            r.push(0);
            r.push(total as u8);
            r.extend_from_slice(&stream[..14]);
            let mut idx = 1usize;
            let mut pos = 14usize;
            while pos < stream.len() {
                r.extend_from_slice(&[0xC0, 0x0C]);
                r.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
                r.extend_from_slice(&1u16.to_be_bytes());
                r.extend_from_slice(&ANSWER_TTL.to_be_bytes());
                r.extend_from_slice(&16u16.to_be_bytes());
                r.push(idx as u8);
                r.extend_from_slice(&stream[pos..pos + 15]);
                pos += 15;
                idx += 1;
            }
            ancount = idx;
        },
        DNS_TYPE_CNAME | _ => {
            // CNAME uses [`encode_cname_response`] (RDATA is a re-encoded
            // tunnel domain); the generic slicer does not apply.
        },
    }

    if edns0 != 0 {
        // Echo the OPT RR (ARCOUNT must count it — same rule as the
        // query side).
        r[11] += 1;
        r.push(0x00);
        r.extend_from_slice(&41u16.to_be_bytes());
        r.extend_from_slice(&edns0.to_be_bytes());
        r.extend_from_slice(&0u32.to_be_bytes());
        r.extend_from_slice(&0u16.to_be_bytes());
    }
    let an = ancount as u16;
    r[6..8].copy_from_slice(&an.to_be_bytes());
    r
}

/// Encode a CNAME-mode response: `chunks` are payload slices, each
/// re-encoded as an independent tunnel-domain name whose payload is
/// `[idx|total|data...]`. `domain_cap` bounds each chunk's data size
/// (2 fewer on the first for idx/total).
pub fn encode_cname_response(
    id: u16, question_labels: &[&str], domain: &super::XdnsDomain,
    edns0: u16, data: &[u8],
) -> Vec<u8> {
    let mut r = Vec::with_capacity(data.len() * 3 + 64);
    r.extend_from_slice(&id.to_be_bytes());
    r.extend_from_slice(&[0x84, 0x00]);
    r.extend_from_slice(&[0x00, 0x01]);
    r.extend_from_slice(&[0x00, 0x00]);
    r.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    for l in question_labels {
        r.push(l.len() as u8);
        r.extend_from_slice(l.as_bytes());
    }
    r.push(0);
    r.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
    r.extend_from_slice(&1u16.to_be_bytes());

    // Split payload into per-RR chunks: first carries [idx|total|cap-2],
    // rest [idx|cap-1].
    let cap0 = domain.cap.saturating_sub(2).max(1);
    let capn = domain.cap.saturating_sub(1).max(1);
    let mut pos = 0usize;
    let mut idx = 0usize;
    let total_estimate = {
        // Total number of RRs must be known for the first header: estimate
        // conservatively, then re-emit if wrong (we buffer and patch).
        let mut n = 1usize;
        let mut p = cap0;
        while p < data.len() {
            p += capn;
            n += 1;
        }
        n
    };
    while pos < data.len() || (data.is_empty() && idx == 0) {
        let take = if idx == 0 {
            cap0.min(data.len().saturating_sub(pos))
        } else {
            capn.min(data.len().saturating_sub(pos))
        };
        let mut payload = Vec::with_capacity(take + 2);
        payload.push(idx as u8);
        if idx == 0 {
            payload.push(total_estimate as u8);
        }
        payload.extend_from_slice(&data[pos..pos + take]);
        pos += take;
        // Re-encode payload as a domain-name RDATA: payload labels only
        // (no tunnel-domain suffix — the client's decoder concatenates
        // every label and base32-decodes, mirroring Xray resp.go).
        let enc = base32_encode(&payload);
        let mut rd = Vec::with_capacity(enc.len() + 8);
        for chunk in enc.as_bytes().chunks(domain.label_limit) {
            rd.push(chunk.len() as u8);
            rd.extend_from_slice(chunk);
        }
        rd.push(0);
        r.extend_from_slice(&[0xC0, 0x0C]);
        r.extend_from_slice(&DNS_TYPE_CNAME.to_be_bytes());
        r.extend_from_slice(&1u16.to_be_bytes());
        r.extend_from_slice(&ANSWER_TTL.to_be_bytes());
        r.extend_from_slice(&(rd.len() as u16).to_be_bytes());
        r.extend_from_slice(&rd);
        idx += 1;
        if data.is_empty() {
            break;
        }
    }
    if edns0 != 0 {
        r[11] += 1;
        r.push(0x00);
        r.extend_from_slice(&41u16.to_be_bytes());
        r.extend_from_slice(&edns0.to_be_bytes());
        r.extend_from_slice(&0u32.to_be_bytes());
        r.extend_from_slice(&0u16.to_be_bytes());
    }
    let an = idx as u16;
    r[6..8].copy_from_slice(&an.to_be_bytes());
    r
}

// ---------------------------------------------------------------------------
// Error / empty responses (server side)
// ---------------------------------------------------------------------------

/// Build an error response (NXDOMAIN=3, FORMERR=1, NOTIMPL=4) echoing only
/// the header — used when the question cannot be trusted.
pub fn build_error_response(id: u16, opcode: u8, rcode: u8) -> Vec<u8> {
    let mut r = Vec::with_capacity(12);
    r.extend_from_slice(&id.to_be_bytes());
    // QR=1 | AA=1 | opcode | rcode.
    let hi = 0x80 | 0x04 | ((opcode & 0x0F) << 3);
    r.push(hi);
    r.push(rcode & 0x0F);
    r.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    r
}

/// Build an empty NOERROR response echoing the whole query question
/// (type mismatch, unknown ClientID) — Xray `server.go:148-184`.
pub fn build_empty_noerror(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut v = query.to_vec();
    v[2] = (v[2] & 0x78) | 0x84; // QR=1, AA=1, opcode preserved
    v[3] = 0x00; // RCODE=0
    v[6] = 0;
    v[7] = 0;
    v[8] = 0;
    v[9] = 0;
    // Trim to question end (mirror dns/wire.rs::build_empty_response).
    let mut pos = 12usize;
    loop {
        let len = *v.get(pos)?;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        pos += len as usize;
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

// ---------------------------------------------------------------------------
// Decoding (client side)
// ---------------------------------------------------------------------------

/// Skip a DNS name (labels or a compression pointer) at `pos`.
fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    // A leading pointer consumes exactly 2 bytes.
    if let Some(&b) = buf.get(pos)
        && b & 0xC0 == 0xC0
    {
        return Some(pos + 2);
    }
    loop {
        let len = *buf.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            return Some(pos);
        }
        if len & 0xC0 != 0 {
            return None;
        }
        pos += len;
        if pos > buf.len() {
            return None;
        }
    }
}

/// Walk answer records of a response, invoking `f` per RR with its
/// `(rtype, rdata)`. Mirrors `parse_https_echconfig`'s walker.
fn walk_answers(
    resp: &[u8], mut f: impl FnMut(u16, &[u8]),
) -> Option<()> {
    if resp.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    let an = u16::from_be_bytes([resp[6], resp[7]]) as usize;
    let mut pos = 12usize;
    for _ in 0..qd {
        pos = skip_name(resp, pos)?;
        pos = pos.checked_add(4)?;
    }
    for _ in 0..an {
        pos = skip_name(resp, pos)?;
        if pos + 10 > resp.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
        let rdlen = u16::from_be_bytes([resp[pos + 8], resp[pos + 9]]) as usize;
        let start = pos + 10;
        let end = start.checked_add(rdlen)?;
        if end > resp.len() {
            return None;
        }
        f(rtype, &resp[start..end]);
        pos = end;
    }
    Some(())
}

/// Assemble `[idx|total|data]` fragments into the payload (A/AAAA layout).
fn assemble_fragments(frags: &[(usize, Option<u8>, Vec<u8>)]) -> Option<Vec<u8>> {
    if frags.is_empty() {
        return Some(Vec::new());
    }
    let total = frags[0].1? as usize;
    if total != frags.len() {
        return None;
    }
    let mut seen = vec![false; total];
    let mut out = vec![Vec::new(); total];
    for (idx, t, data) in frags {
        let idx = *idx;
        if idx >= total || seen[idx] {
            return None;
        }
        // The first fragment carries the total byte; the rest must not.
        if idx == 0 && t.is_none() {
            return None;
        }
        if idx != 0 && t.is_some() {
            return None;
        }
        seen[idx] = true;
        out[idx] = data.clone();
    }
    if seen.iter().any(|s| !s) {
        return None;
    }
    Some(out.concat())
}

/// Decode a tunnel answer into its payload batch. `expected_qtype` must
/// match the records found; the question-name check happens at the caller
/// (it owns the domain matcher). `None` on any malformed structure or
/// qtype mismatch.
pub fn decode_answer(
    resp: &[u8], expected_qtype: u16,
) -> Option<DownlinkBatch> {
    if resp.len() < 12 {
        return None;
    }
    // QR must be set, RCODE 0, TC clear (Xray client.go:220-286).
    if resp[2] & 0x80 == 0 || resp[3] & 0x0F != 0 || resp[2] & 0x20 != 0 {
        return None;
    }
    // Collect matching answers first (no fallible ops in the walker).
    let mut answers: Vec<Vec<u8>> = Vec::new();
    walk_answers(resp, |rtype, rdata| {
        if rtype == expected_qtype {
            answers.push(rdata.to_vec());
        }
    })?;
    if answers.is_empty() {
        return None;
    }

    let data: Vec<u8> = match expected_qtype {
        DNS_TYPE_TXT => {
            // Exactly one TXT RR (Xray client.go TXT rule); concatenate all
            // its character-strings.
            if answers.len() != 1 {
                return None;
            }
            let rdata = &answers[0];
            let mut out = Vec::with_capacity(rdata.len());
            let mut pos = 0usize;
            while pos < rdata.len() {
                let l = *rdata.get(pos)? as usize;
                pos += 1;
                if pos + l > rdata.len() {
                    return None;
                }
                out.extend_from_slice(rdata.get(pos..pos + l)?);
                pos += l;
            }
            out
        },
        DNS_TYPE_A | DNS_TYPE_AAAA => {
            let rdlen = match expected_qtype {
                DNS_TYPE_A => 4,
                _ => 16,
            };
            let mut frags: Vec<(usize, Option<u8>, Vec<u8>)> =
                Vec::with_capacity(answers.len());
            for rdata in &answers {
                if rdata.len() != rdlen {
                    return None;
                }
                let idx = rdata[0] as usize;
                if idx == 0 && rdata[1] != 0 {
                    // First fragment: [idx|total|data×(rdlen-2)].
                    frags.push((idx, Some(rdata[1]), rdata[2..rdlen].to_vec()));
                } else {
                    frags.push((idx, None, rdata[1..rdlen].to_vec()));
                }
            }
            let stream = assemble_fragments(&frags)?;
            // The stream starts with the 2-byte blob length (see
            // encode_response); zero padding beyond the blob is dropped.
            if stream.len() < 2 {
                return None;
            }
            let blob_len =
                u16::from_be_bytes([stream[0], stream[1]]) as usize;
            if 2 + blob_len > stream.len() {
                return None;
            }
            stream[2..2 + blob_len].to_vec()
        },
        DNS_TYPE_CNAME => {
            let mut frags: Vec<(usize, Option<u8>, Vec<u8>)> =
                Vec::with_capacity(answers.len());
            for rdata in &answers {
                // RDATA is a domain-encoded payload: concat labels,
                // base32-decode → [idx|total?|data].
                let mut chars = String::new();
                let mut pos = 0usize;
                loop {
                    let l = match rdata.get(pos) {
                        Some(&0) | None => break,
                        Some(&l) if l & 0xC0 == 0 => l as usize,
                        _ => return None,
                    };
                    chars.push_str(&String::from_utf8_lossy(
                        rdata.get(pos + 1..pos + 1 + l)?,
                    ));
                    pos += 1 + l;
                }
                let payload = base32_decode(&chars)?;
                if payload.len() < 2 {
                    return None;
                }
                let idx = payload[0] as usize;
                if idx == 0 && payload[1] != 0 {
                    frags.push((idx, Some(payload[1]), payload[2..].to_vec()));
                } else {
                    frags.push((idx, None, payload[1..].to_vec()));
                }
            }
            assemble_fragments(&frags)?
        },
        _ => return None,
    };
    DownlinkBatch::from_bytes(&data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::xdns::{join_records, XdnsDomain, XdnsDomainCfg};

    fn domain() -> XdnsDomain {
        let cfg = XdnsDomainCfg {
            names: vec!["t.example.com".into()],
            len_limit: 255,
            label_limit: 63,
            types: vec![],
            edns0: 4096,
        };
        XdnsDomain::new("t.example.com", &cfg).unwrap()
    }

    // Question name "t.example.com" → labels + wire length 15. Real
    // tunnel queries echo the full tunnel QNAME (~250 wire bytes); the
    // tests use the short form consistently on both encode and cap sides.
    const QLABELS: [&str; 3] = ["t", "example", "com"];
    const QWIRE: usize = 15;

    fn batch(ack: u32, records: Vec<(u32, Vec<u8>)>) -> Vec<u8> {
        DownlinkBatch {
            ack_cum: ack,
            sack: vec![],
            blob: join_records(&records),
        }
        .to_bytes()
    }

    #[test]
    fn txt_round_trip() {
        let records = vec![
            (0u32, vec![7u8; 200]),
            (1u32, vec![9u8; 100]),
        ];
        let payload = batch(3, records.clone());
        let resp = encode_response(
            0x1234, &QLABELS, QWIRE, DNS_TYPE_TXT, 4096, &payload,
        );
        let decoded = decode_answer(&resp, DNS_TYPE_TXT).unwrap();
        assert_eq!(decoded.ack_cum, 3);
        assert_eq!(decoded.blob, join_records(&records));
        // Header shape: QR|AA, QD=1, AN=1.
        assert_eq!(resp[2] & 0x84, 0x84);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
    }

    #[test]
    fn txt_payload_fits_cap() {
        let d = domain();
        let cap = RespCap::compute(
            DNS_TYPE_TXT, QWIRE, d.cap, base32_encoded_len(d.cap),
            d.label_limit, 4096,
        )
        .cap;
        let blob = vec![0x42u8; cap];
        let payload = batch(0, vec![(0, blob.clone())]);
        let resp = encode_response(
            5, &QLABELS, QWIRE, DNS_TYPE_TXT, 4096, &payload,
        );
        let decoded = decode_answer(&resp, DNS_TYPE_TXT).unwrap();
        assert_eq!(decoded.blob, join_records(&[(0, blob)]));
    }

    #[test]
    fn txt_round_trip_small_payload() {
        let payload = batch(0, vec![(0, b"hi".to_vec())]);
        let resp = encode_response(
            1, &QLABELS, QWIRE, DNS_TYPE_TXT, 0, &payload,
        );
        let decoded = decode_answer(&resp, DNS_TYPE_TXT).unwrap();
        assert_eq!(decoded.blob, join_records(&[(0, b"hi".to_vec())]));
    }

    #[test]
    fn a_fragments_round_trip() {
        let d = domain();
        let cap = RespCap::compute(
            DNS_TYPE_A, QWIRE, d.cap, base32_encoded_len(d.cap),
            d.label_limit, 4096,
        )
        .cap;
        assert!(cap > 0);
        let blob = vec![0xABu8; 700.min(cap)];
        let payload = batch(1, vec![(0, blob.clone())]);
        let resp = encode_response(
            2, &QLABELS, QWIRE, DNS_TYPE_A, 4096, &payload,
        );
        let decoded = decode_answer(&resp, DNS_TYPE_A).unwrap();
        assert_eq!(decoded.ack_cum, 1);
        assert_eq!(decoded.blob, join_records(&[(0, blob)]));
    }

    #[test]
    fn aaaa_fragments_round_trip() {
        let d = domain();
        let cap = RespCap::compute(
            DNS_TYPE_AAAA, QWIRE, d.cap, base32_encoded_len(d.cap),
            d.label_limit, 4096,
        )
        .cap;
        assert!(cap > 0);
        let blob = vec![0x11u8; 2000.min(cap)];
        let payload = batch(2, vec![(5, blob.clone())]);
        let resp = encode_response(
            3, &QLABELS, QWIRE, DNS_TYPE_AAAA, 4096, &payload,
        );
        let decoded = decode_answer(&resp, DNS_TYPE_AAAA).unwrap();
        assert_eq!(decoded.blob, join_records(&[(5, blob)]));
    }

    #[test]
    fn cname_fragments_round_trip() {
        let d = domain();
        let blob = vec![0x5Au8; 400];
        let payload = batch(0, vec![(0, blob.clone())]);
        let resp = encode_cname_response(4, &QLABELS, &d, 4096, &payload);
        let decoded = decode_answer(&resp, DNS_TYPE_CNAME).unwrap();
        assert_eq!(decoded.blob, join_records(&[(0, blob)]));
    }

    #[test]
    fn error_and_empty_responses() {
        let err = build_error_response(7, 0, 3); // NXDOMAIN
        assert_eq!(err[3] & 0x0F, 3);
        assert_eq!(err[2] & 0x80, 0x80);
        assert_eq!(u16::from_be_bytes([err[4], err[5]]), 0);

        // Proper query: header + question "t.example.com" TXT IN.
        let mut q = vec![0u8; 12];
        q[2] = 0x01;
        for l in QLABELS {
            q.push(l.len() as u8);
            q.extend_from_slice(l.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&16u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        let empty = build_empty_noerror(&q).unwrap();
        assert_eq!(empty[3] & 0x0F, 0);
        assert_eq!(u16::from_be_bytes([empty[6], empty[7]]), 0);
        assert_eq!(empty.len(), q.len());
    }

    #[test]
    fn decode_rejects_cross_type() {
        let payload = batch(0, vec![(0, b"x".to_vec())]);
        let resp = encode_response(
            6, &QLABELS, QWIRE, DNS_TYPE_TXT, 0, &payload,
        );
        // A TXT answer decoded as A must fail.
        assert!(decode_answer(&resp, DNS_TYPE_A).is_none());
        // Corrupted bytes must not panic.
        let mut bad = resp.clone();
        let last = bad.len() - 1;
        bad[last] = bad[last].wrapping_add(1);
        let _ = decode_answer(&bad, DNS_TYPE_TXT);
    }
}
