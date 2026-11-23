//! Carrier layer: the pieces shared by every disguised-datagram tunnel
//! (xdns over DNS queries, xicmp over ICMP echo, ...).
//!
//! Split from Xray's design: Xray leaves reliability/confidentiality to
//! the layer above the mask (mKCP / QUIC+VLESS). anywhere has no such
//! layer, so every tunnel carries it here:
//!
//! - **ARQ** — every direction is a chunk-indexed byte stream. Each
//!   record carries its chunk index; the receiver reports cumulative ACK
//!   plus up-to-8 selective-ACK ranges; senders retransmit on an
//!   RTT-derived RTO (mean + 4×deviation, clamped). Xray's FragManager /
//!   sendTTL-4s semantics are superseded: chunks live until ACKed.
//! - **AEAD** — PSK-derived per-session keys (blake3 over password +
//!   ClientID), AES-256-GCM. The record counter travels on the wire (8
//!   bytes before the ciphertext) and the ClientID is bound as AAD — the
//!   carrier (QNAME / echo data) is visible to every middlebox on the
//!   path, so this layer is not optional.
//! - **SOCKS address codec** — the session prelude and the UDP-leg frames
//!   carry targets in SOCKS5 wire form.
//!
//! Protocol-specific concerns (DNS QNAME encoding, echo-request framing,
//! poll/ACK pumps) live in the respective tunnel modules; this file is
//! deliberately carrier-blind.

use std::collections::BTreeMap;
use std::time::Duration;
use std::time::Instant;

use aes_gcm::aead::Aead;
use aes_gcm::aead::KeyInit;
use aes_gcm::Aes256Gcm;

use crate::inbound::Address;
use crate::inbound::Destination;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Cleartext per-frame overhead outside the AEAD plaintext: ClientID(8) +
/// wire counter(8) + AEAD tag(16) + plaintext header (flags 1 + seq 4 +
/// ack_cum 4 + sack_n 1). DATA frames carry no SACK pairs, so this is the
/// payload budget deduction per DATA frame.
pub const QUERY_OVERHEAD: usize = 8 + 8 + 16 + 10;

/// Per-record overhead on downlink batches: entry seq(4) + len(2) +
/// wire counter(8) + tag(16) + plaintext flags(1).
pub const DOWNLINK_RECORD_OVERHEAD: usize = 4 + 2 + 8 + 16 + 1;

/// Uplink window (bytes in flight client→server before writes stall).
pub const UPLINK_WINDOW_BYTES: usize = 256 * 1024;
/// Downlink window (bytes the server may have un-ACKed per session).
pub const DOWNLINK_WINDOW_BYTES: usize = 256 * 1024;

/// Retransmission bounds. RTO follows RTT (mean + 4×deviation) clamped to
/// this range.
pub const MIN_RTO: Duration = Duration::from_millis(600);
pub const MAX_RTO: Duration = Duration::from_secs(12);

/// Idle session lifetime on both ends without any traffic.
pub const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

// Uplink frame flags (encrypted region).
pub const FLAG_DATA: u8 = 0x01;
pub const FLAG_POLL: u8 = 0x02;
pub const FLAG_FIN: u8 = 0x04;

// ---------------------------------------------------------------------------
// Session keys
// ---------------------------------------------------------------------------

/// Derive the two directional session keys from the shared password and
/// the session's ClientID. `tag` domain-separates protocols ("xdns",
/// "xicmp", ...). blake3 keyed derivation — same construction family as
/// the SS2022 subkeys in `shadowsocks/cipher.rs`.
pub fn session_keys(
    tag: &str, password: &str, client_id: &[u8; 8],
) -> ([u8; 32], [u8; 32]) {
    let material = [password.as_bytes(), client_id.as_slice()].concat();
    let c2s = blake3::derive_key(&format!("anywhere {tag} v1 c2s"), &material);
    let s2c = blake3::derive_key(&format!("anywhere {tag} v1 s2c"), &material);
    (c2s, s2c)
}

// ---------------------------------------------------------------------------
// Crypto
// ---------------------------------------------------------------------------

const NONCE_LEN: usize = 12;

/// Direction tag baked into nonces so c2s/s2c counters can never collide.
pub const NONCE_C2S: [u8; 4] = *b"C2S\0";
pub const NONCE_S2C: [u8; 4] = *b"S2C\0";

/// One directional AES-256-GCM cipher. Stateless beyond its key: the
/// record counter travels on the wire, so sender and receiver only agree
/// on key + nonce tag; every record additionally binds the on-wire
/// ClientID as AAD (seal/open with explicit AAD).
pub struct SessionCipher {
    cipher: Aes256Gcm,
    nonce_tag: [u8; 4],
}

impl SessionCipher {
    pub fn new(key: &[u8; 32], nonce_tag: [u8; 4], _client_id: &[u8; 8]) -> Self {
        Self {
            cipher: Aes256Gcm::new_from_slice(key).expect("256-bit key"),
            nonce_tag,
        }
    }

    /// Encrypt `plaintext` under `counter` with `aad` binding.
    pub fn seal_with_aad(
        &self, counter: u64, plaintext: &[u8], aad: &[u8],
    ) -> Option<Vec<u8>> {
        let mut n = [0u8; NONCE_LEN];
        n[..8].copy_from_slice(&counter.to_be_bytes());
        n[8..].copy_from_slice(&self.nonce_tag);
        self.cipher
            .encrypt(
                (&n).into(),
                aes_gcm::aead::Payload { msg: plaintext, aad },
            )
            .ok()
    }

    /// Decrypt a record. `Err` on any authentication failure.
    pub fn open_with_aad(
        &self, counter: u64, ciphertext: &[u8], aad: &[u8],
    ) -> Result<Vec<u8>, String> {
        let mut n = [0u8; NONCE_LEN];
        n[..8].copy_from_slice(&counter.to_be_bytes());
        n[8..].copy_from_slice(&self.nonce_tag);
        self.cipher
            .decrypt(
                (&n).into(),
                aes_gcm::aead::Payload { msg: ciphertext, aad },
            )
            .map_err(|_| "AEAD decrypt failed".to_string())
    }
}

// ---------------------------------------------------------------------------
// Uplink frame (client → server, one per carrier datagram)
// ---------------------------------------------------------------------------

/// Parsed uplink frame. `client_id` is the session ID as the caller
/// masked it (protocols may reserve low bits of byte 0 for their own
/// dispatch); the encrypted region carries the rest.
#[derive(Debug, Clone)]
pub struct UplinkFrame {
    pub client_id: [u8; 8],
    /// Protocol-specific dispatch code carried in `client_id[0]`'s low 2
    /// bits on the wire (xdns qtype; 0 for protocols without one).
    pub qtype_code: u8,
    pub flags: u8,
    /// Chunk sequence for DATA/FIN; 0 for POLL-only.
    pub seq: u32,
    /// Cumulative ACK carried by every frame: all sender chunks with
    /// `seq < ack_cum` are received in order.
    pub ack_cum: u32,
    /// Selective-ACK ranges beyond `ack_cum`: (start, len) chunk indexes.
    pub sack: Vec<(u32, u32)>,
    /// DATA payload (post-decryption view).
    pub payload: Vec<u8>,
}

impl UplinkFrame {
    /// Serialize the encrypted-region plaintext:
    /// `flags(1) | seq(4) | ack_cum(4) | sack_n(1) | pairs | payload`.
    pub fn to_plaintext(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(10 + self.sack.len() * 8 + self.payload.len());
        v.push(self.flags);
        v.extend_from_slice(&self.seq.to_be_bytes());
        v.extend_from_slice(&self.ack_cum.to_be_bytes());
        v.push(self.sack.len().min(255) as u8);
        for (s, l) in self.sack.iter().take(255) {
            v.extend_from_slice(&s.to_be_bytes());
            v.extend_from_slice(&l.to_be_bytes());
        }
        v.extend_from_slice(&self.payload);
        v
    }

    /// Parse the encrypted-region plaintext. `None` on truncation.
    pub fn from_plaintext(buf: &[u8]) -> Option<Self> {
        if buf.len() < 10 {
            return None;
        }
        let flags = buf[0];
        let seq = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
        let ack_cum = u32::from_be_bytes([buf[5], buf[6], buf[7], buf[8]]);
        let sack_n = buf[9] as usize;
        let mut pos = 10;
        let mut sack = Vec::with_capacity(sack_n);
        for _ in 0..sack_n {
            if pos + 8 > buf.len() {
                return None;
            }
            let s = u32::from_be_bytes([
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
            ]);
            let l = u32::from_be_bytes([
                buf[pos + 4],
                buf[pos + 5],
                buf[pos + 6],
                buf[pos + 7],
            ]);
            sack.push((s, l));
            pos += 8;
        }
        Some(Self {
            client_id: [0; 8],
            qtype_code: 0,
            flags,
            seq,
            ack_cum,
            sack,
            payload: buf[pos..].to_vec(),
        })
    }
}

/// Encrypt one uplink frame. Wire layout:
/// `wire_id(8, caller applies any protocol bits) || counter(8) ||
/// AEAD(frame plaintext)`; the wire_id doubles as the AAD.
pub fn seal_frame(
    cipher: &SessionCipher, wire_id: &[u8; 8], frame: &UplinkFrame,
    counter: u64,
) -> Option<Vec<u8>> {
    let plaintext = frame.to_plaintext();
    let ct = cipher.seal_with_aad(counter, &plaintext, wire_id)?;
    let mut v = Vec::with_capacity(8 + 8 + ct.len());
    v.extend_from_slice(wire_id);
    v.extend_from_slice(&counter.to_be_bytes());
    v.extend_from_slice(&ct);
    Some(v)
}

/// Decrypt one uplink frame body (`counter(8) || ct` from the carrier
/// payload). `wire_id` must be the on-wire ClientID bytes — the AAD the
/// sender bound.
pub fn open_frame(
    cipher: &SessionCipher, wire_id: &[u8; 8], body: &[u8],
) -> Result<UplinkFrame, String> {
    if body.len() < 8 {
        return Err("uplink body too short".into());
    }
    let counter = u64::from_be_bytes(body[..8].try_into().unwrap());
    let plaintext = cipher.open_with_aad(counter, &body[8..], wire_id)?;
    UplinkFrame::from_plaintext(&plaintext)
        .ok_or_else(|| "uplink frame truncated".to_string())
}

// ---------------------------------------------------------------------------
// Downlink batches (server → client, inside one carrier datagram)
// ---------------------------------------------------------------------------

/// Downlink answer payload: one ACK block followed by an opaque record
/// blob (`seq(4) | len(2) | record` entries, see [`split_records`]).
#[derive(Debug, Clone)]
pub struct DownlinkBatch {
    pub ack_cum: u32,
    pub sack: Vec<(u32, u32)>,
    /// Record blob in [`join_records`] wire form.
    pub blob: Vec<u8>,
}

impl DownlinkBatch {
    /// Serialize: `ack_cum(4) | sack_n(1) | pairs | blob`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(5 + self.sack.len() * 8 + self.blob.len());
        v.extend_from_slice(&self.ack_cum.to_be_bytes());
        v.push(self.sack.len().min(255) as u8);
        for (s, l) in self.sack.iter().take(255) {
            v.extend_from_slice(&s.to_be_bytes());
            v.extend_from_slice(&l.to_be_bytes());
        }
        v.extend_from_slice(&self.blob);
        v
    }

    /// Parse an answer payload. `None` on truncation.
    pub fn from_bytes(buf: &[u8]) -> Option<Self> {
        if buf.len() < 5 {
            return None;
        }
        let ack_cum = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let sack_n = buf[4] as usize;
        let mut pos = 5;
        let mut sack = Vec::with_capacity(sack_n);
        for _ in 0..sack_n {
            if pos + 8 > buf.len() {
                return None;
            }
            let s = u32::from_be_bytes([
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
            ]);
            let l = u32::from_be_bytes([
                buf[pos + 4],
                buf[pos + 5],
                buf[pos + 6],
                buf[pos + 7],
            ]);
            sack.push((s, l));
            pos += 8;
        }
        Some(Self {
            ack_cum,
            sack,
            blob: buf[pos..].to_vec(),
        })
    }
}

/// Split a downlink record blob into `(seq, record)` entries. The blob is
/// a concatenation of `seq(4) || len(2) || record`, where each record is
/// `counter(8) || AEAD ciphertext`.
pub fn split_records(buf: &[u8]) -> Option<Vec<(u32, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 6 <= buf.len() {
        let seq = u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
        let len = u16::from_be_bytes([buf[pos + 4], buf[pos + 5]]) as usize;
        pos += 6;
        if pos + len > buf.len() {
            return None;
        }
        out.push((seq, buf[pos..pos + len].to_vec()));
        pos += len;
    }
    if pos != buf.len() {
        return None;
    }
    Some(out)
}

/// Inverse of [`split_records`].
pub fn join_records(records: &[(u32, Vec<u8>)]) -> Vec<u8> {
    let mut v = Vec::new();
    for (seq, rec) in records {
        v.extend_from_slice(&seq.to_be_bytes());
        v.extend_from_slice(&(rec.len() as u16).to_be_bytes());
        v.extend_from_slice(rec);
    }
    v
}

// ---------------------------------------------------------------------------
// ARQ sender
// ---------------------------------------------------------------------------

struct Outstanding {
    seq: u32,
    bytes: Vec<u8>,
    first_sent: Instant,
    last_sent: Instant,
}

/// Selective-repeat sender over chunk-indexed frames.
///
/// Owns the un-ACKed window and RTO bookkeeping. `push_write` hands frames
/// to the transport's send path; `on_ack` applies the peer's cumulative +
/// selective ACKs and refreshes RTT.
pub struct ArqSender {
    unacked: BTreeMap<u32, Outstanding>,
    next_seq: u32,
    chunk_size: usize,
    /// Bytes outstanding (un-ACKed).
    inflight: usize,
    srtt: f64,
    rttvar: f64,
    rto: Duration,
    /// Set once the app closed the stream: EOF position (next chunk idx).
    fin_seq: Option<u32>,
}

impl ArqSender {
    pub fn new(chunk_size: usize) -> Self {
        Self {
            unacked: BTreeMap::new(),
            next_seq: 0,
            chunk_size,
            inflight: 0,
            srtt: 0.0,
            rttvar: 0.0,
            rto: Duration::from_secs(2),
            fin_seq: None,
        }
    }

    /// Window check: can more app bytes be accepted right now?
    pub fn window_open(&self) -> bool {
        self.inflight < UPLINK_WINDOW_BYTES
    }

    /// Chunk one app write immediately: every write becomes floor(n/chunk)
    /// full chunks plus one partial chunk — no bytes are ever held back
    /// waiting for more writes (TCP semantics: a written byte must reach
    /// the peer without a shutdown).
    /// Returns `(seq, payload)` frames; the caller sends each and calls
    /// [`Self::on_sent`].
    pub fn push_write(&mut self, data: &[u8]) -> Vec<(u32, Vec<u8>)> {
        data.chunks(self.chunk_size)
            .map(|c| {
                let seq = self.next_seq;
                self.next_seq += 1;
                (seq, c.to_vec())
            })
            .collect()
    }

    /// Mark the stream closed: EOF lands at `next_seq`.
    pub fn mark_fin(&mut self) {
        self.fin_seq = Some(self.next_seq);
    }

    /// Register a frame as sent.
    pub fn on_sent(&mut self, seq: u32, bytes: Vec<u8>) {
        let now = Instant::now();
        self.inflight += bytes.len();
        self.unacked.insert(
            seq,
            Outstanding { seq, bytes, first_sent: now, last_sent: now },
        );
    }

    /// Apply the peer's ACK (cumulative + SACK ranges over chunk indexes).
    /// Returns true when the cumulative ACK advanced (RTT samples update).
    pub fn on_ack(&mut self, ack_cum: u32, sack: &[(u32, u32)]) -> bool {
        let mut advanced = false;
        let mut oldest: Option<Instant> = None;
        let ack_upto = ack_cum as u64;
        let cum_keys: Vec<u32> = self
            .unacked
            .keys()
            .copied()
            .take_while(|s| (*s as u64) < ack_upto)
            .collect();
        for k in cum_keys {
            if let Some(o) = self.unacked.remove(&k) {
                advanced = true;
                oldest.get_or_insert(o.first_sent);
                self.inflight -= o.bytes.len();
            }
        }
        let mut sacked: Vec<u32> = Vec::new();
        for (start, len) in sack {
            for i in 0..*len {
                let s = start.wrapping_add(i);
                if (s as u64) < ack_upto {
                    continue;
                }
                if self.unacked.contains_key(&s) {
                    sacked.push(s);
                }
            }
        }
        for s in sacked {
            if let Some(o) = self.unacked.remove(&s) {
                oldest.get_or_insert(o.first_sent);
                self.inflight -= o.bytes.len();
            }
        }
        if advanced
            && let Some(t) = oldest
        {
            let sample = t.elapsed().as_secs_f64();
            if self.srtt == 0.0 {
                self.srtt = sample;
                self.rttvar = sample / 2.0;
            } else {
                self.rttvar =
                    0.75 * self.rttvar + 0.25 * (self.srtt - sample).abs();
                self.srtt = 0.875 * self.srtt + 0.125 * sample;
            }
            let rto = self.srtt + 4.0 * self.rttvar;
            self.rto = Duration::from_secs_f64(
                rto.clamp(MIN_RTO.as_secs_f64(), MAX_RTO.as_secs_f64()),
            );
        }
        advanced
    }

    /// Frames whose RTO expired (bytes cloned, timers refreshed).
    pub fn pop_retransmits(&mut self) -> Vec<(u32, Vec<u8>)> {
        let now = Instant::now();
        let rto = self.rto;
        let mut out = Vec::new();
        for o in self.unacked.values_mut() {
            if now.duration_since(o.last_sent) >= rto {
                o.last_sent = now;
                out.push((o.seq, o.bytes.clone()));
            }
        }
        out
    }

    /// Final send: every un-ACKed frame (session teardown).
    pub fn drain_unacked(&mut self) -> Vec<(u32, Vec<u8>)> {
        self.unacked.values().map(|o| (o.seq, o.bytes.clone())).collect()
    }

    pub fn fin_seq(&self) -> Option<u32> {
        self.fin_seq
    }

    /// Everything sent and acknowledged (incl. an acknowledged FIN)?
    pub fn is_drained(&self) -> bool {
        self.unacked.is_empty()
            && self.fin_seq.map(|f| self.next_seq == f).unwrap_or(true)
    }

    pub fn next_seq(&self) -> u32 {
        self.next_seq
    }

    pub fn rto(&self) -> Duration {
        self.rto
    }
}

// ---------------------------------------------------------------------------
// ARQ receiver
// ---------------------------------------------------------------------------

/// Selective-repeat receiver: reorders chunk frames and produces the ACK
/// state (cumulative + SACK ranges) carried by every frame/answer.
pub struct ArqReceiver {
    reorder: crate::transport::seq::SeqReorderBuffer,
    /// EOF position once a FIN frame arrived.
    fin_seq: Option<u32>,
}

impl ArqReceiver {
    pub fn new() -> Self {
        Self {
            reorder: crate::transport::seq::SeqReorderBuffer::with_seq(),
            fin_seq: None,
        }
    }

    /// Feed one chunk frame. Returns every chunk that became deliverable
    /// in order (may be empty).
    pub fn feed(&mut self, seq: u32, data: Vec<u8>) -> Vec<Vec<u8>> {
        self.reorder.push_seq(seq as u64, data)
    }

    /// Record a FIN at `seq` (EOF position; delivered after all chunks
    /// before it).
    pub fn on_fin(&mut self, seq: u32) {
        self.fin_seq = Some(seq);
    }

    /// Current ACK state: cumulative (next expected seq) + up to `max`
    /// SACK ranges over buffered (out-of-order) chunks.
    pub fn ack_state(&self, max: usize) -> (u32, Vec<(u32, u32)>) {
        let cum = self.reorder.next_seq() as u32;
        let keys = self.reorder.buffered_seq_numbers();
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        for k in keys {
            if (k as u64) < cum as u64 {
                continue;
            }
            let k = k as u32;
            match ranges.last_mut() {
                Some((start, len)) if k == *start + *len => *len += 1,
                _ => {
                    if ranges.len() >= max {
                        break;
                    }
                    ranges.push((k, 1));
                },
            }
        }
        (cum, ranges)
    }

    /// EOF reached? (FIN known and everything before it delivered)
    pub fn at_eof(&self) -> bool {
        match self.fin_seq {
            Some(fin) => self.reorder.next_seq() >= fin as u64,
            None => false,
        }
    }

    pub fn fin_seq(&self) -> Option<u32> {
        self.fin_seq
    }
}

impl Default for ArqReceiver {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// SOCKS address codec (session prelude + UDP-leg targets)
// ---------------------------------------------------------------------------

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;

/// Encode `dest` in SOCKS5 address form: `ATYP | addr | port(2 BE)`.
pub fn encode_dest(dest: &Destination) -> Vec<u8> {
    let mut v = Vec::new();
    match &dest.address {
        Address::Ipv4(o) => {
            v.push(ATYP_IPV4);
            v.extend_from_slice(o);
        },
        Address::Ipv6(o) => {
            v.push(ATYP_IPV6);
            v.extend_from_slice(o);
        },
        Address::Domain(d) => {
            v.push(ATYP_DOMAIN);
            v.push(d.len().min(255) as u8);
            v.extend_from_slice(d.as_bytes());
        },
    }
    v.extend_from_slice(&dest.port.to_be_bytes());
    v
}

/// Parse a SOCKS5 address from `buf`. Returns
/// `(Destination, bytes consumed)`.
pub fn parse_dest(buf: &[u8]) -> Option<(Destination, usize)> {
    let atyp = *buf.first()?;
    let (address, consumed) = match atyp {
        ATYP_IPV4 => {
            let o: [u8; 4] = buf.get(1..5)?.try_into().ok()?;
            (Address::Ipv4(o), 5)
        },
        ATYP_IPV6 => {
            let o: [u8; 16] = buf.get(1..17)?.try_into().ok()?;
            (Address::Ipv6(o), 17)
        },
        ATYP_DOMAIN => {
            let l = *buf.get(1)? as usize;
            let d = buf.get(2..2 + l)?;
            (
                Address::Domain(String::from_utf8_lossy(d).to_string()),
                2 + l,
            )
        },
        _ => return None,
    };
    let port = u16::from_be_bytes([*buf.get(consumed)?, *buf.get(consumed + 1)?]);
    Some((Destination::new(address, port), consumed + 2))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arq_round_trip_in_order() {
        let mut sender = ArqSender::new(4);
        let chunks = sender.push_write(b"abcdefgh");
        assert_eq!(chunks.len(), 2);
        let mut rx = ArqReceiver::new();
        let mut delivered = Vec::new();
        for (seq, data) in chunks {
            sender.on_sent(seq, data.clone());
            delivered.extend(rx.feed(seq, data));
        }
        assert_eq!(delivered.concat(), b"abcdefgh");
        let (cum, sack) = rx.ack_state(8);
        assert_eq!(cum, 2);
        assert!(sack.is_empty());
        sender.on_ack(cum, &sack);
        assert!(sender.unacked.is_empty());
        assert_eq!(sender.inflight, 0);
    }

    #[test]
    fn arq_out_of_order_with_sack() {
        let mut sender = ArqSender::new(4);
        let chunks = sender.push_write(b"abcdefghijklmnop"); // 4 chunks
        let mut rx = ArqReceiver::new();
        for (seq, data) in &chunks {
            sender.on_sent(*seq, data.clone());
        }
        let mut delivered = Vec::new();
        delivered.extend(rx.feed(1, chunks[1].1.clone()));
        delivered.extend(rx.feed(3, chunks[3].1.clone()));
        assert!(delivered.is_empty());
        let (cum, sack) = rx.ack_state(8);
        assert_eq!(cum, 0);
        assert_eq!(sack, vec![(1, 1), (3, 1)]);
        // SACK must free the acked chunks.
        sender.on_ack(cum, &sack);
        assert!(sender.unacked.contains_key(&0));
        assert!(!sender.unacked.contains_key(&1));
        // Fill the holes.
        delivered.extend(rx.feed(0, chunks[0].1.clone()));
        delivered.extend(rx.feed(2, chunks[2].1.clone()));
        assert_eq!(delivered.concat(), b"abcdefghijklmnop".to_vec());
        let (cum, sack) = rx.ack_state(8);
        assert_eq!(cum, 4);
        assert!(sack.is_empty());
        sender.on_ack(cum, &sack);
        assert!(sender.unacked.is_empty());
    }

    #[test]
    fn arq_fin_eof() {
        let mut rx = ArqReceiver::new();
        rx.feed(0, b"ab".to_vec());
        // EOF position is AFTER both data chunks; only chunk 0 delivered.
        rx.on_fin(2);
        assert!(!rx.at_eof());
        rx.feed(1, b"cd".to_vec());
        assert!(rx.at_eof());
    }

    #[test]
    fn rto_clamps_to_min() {
        let mut sender = ArqSender::new(1024);
        let (seq, data) = sender.push_write(vec![0u8; 1024].as_slice()).remove(0);
        sender.on_sent(seq, data);
        sender.on_ack(1, &[]);
        assert_eq!(sender.rto(), MIN_RTO);
    }

    #[test]
    fn retransmit_after_rto() {
        let mut sender = ArqSender::new(1024);
        let (seq, data) = sender.push_write(vec![0u8; 1024].as_slice()).remove(0);
        sender.on_sent(seq, data);
        assert!(sender.pop_retransmits().is_empty());
        sender.rto = Duration::ZERO;
        let retr = sender.pop_retransmits();
        assert_eq!(retr.len(), 1);
        assert_eq!(retr[0].0, seq);
    }

    #[test]
    fn frame_seal_open_round_trip() {
        let client_id = [0x07u8; 8];
        let cipher = SessionCipher::new(&[5u8; 32], NONCE_C2S, &client_id);
        let frame = UplinkFrame {
            client_id,
            qtype_code: 0,
            flags: FLAG_DATA,
            seq: 9,
            ack_cum: 3,
            sack: vec![(5, 2)],
            payload: b"payload".to_vec(),
        };
        let wire = seal_frame(&cipher, &client_id, &frame, 1).unwrap();
        let parsed = open_frame(&cipher, &client_id, &wire[8..]).unwrap();
        assert_eq!(parsed.flags, FLAG_DATA);
        assert_eq!(parsed.seq, 9);
        assert_eq!(parsed.ack_cum, 3);
        assert_eq!(parsed.sack, vec![(5, 2)]);
        assert_eq!(parsed.payload, b"payload");
        // Tampered ciphertext must fail authentication.
        let mut bad = wire.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        assert!(open_frame(&cipher, &client_id, &bad[8..]).is_err());
        // Wrong AAD (different session id) must fail too.
        let other_id = [9u8; 8];
        assert!(open_frame(&cipher, &other_id, &wire[8..]).is_err());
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
    fn dest_codec_round_trip() {
        for s in ["127.0.0.1:443", "[2001:db8::1]:8080", "example.com:53"] {
            let d: Destination = s.parse().unwrap();
            let enc = encode_dest(&d);
            let (parsed, used) = parse_dest(&enc).unwrap();
            assert_eq!(used, enc.len());
            assert_eq!(parsed.address, d.address);
            assert_eq!(parsed.port, d.port);
        }
    }

    #[test]
    fn session_keys_domain_separated() {
        let id = [1u8; 8];
        let (a_c2s, _) = session_keys("xdns", "pw", &id);
        let (b_c2s, _) = session_keys("xicmp", "pw", &id);
        assert_ne!(a_c2s, b_c2s, "protocols must not share session keys");
    }
}
