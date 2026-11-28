// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! RFC 9297 HTTP Datagrams carried as capsules over a CONNECT-UDP
//! bidirectional H3 stream — shared between the MASQUE outbound
//! (`outbound/masque.rs`) and the QUIC inbound's connect-udp branch
//! (`inbound/quic.rs`).
//!
//! RFC 9298 tunnels UDP inside "HTTP Datagrams" (RFC 9297). Two transports
//! exist for those datagrams: native QUIC DATAGRAM frames (RFC 9221) or
//! capsules on the request's bidirectional stream. This module implements
//! the capsule transport only, deliberately: it works against any RFC 9298
//! server (no QUIC-datagram support needed) and keeps the wire shape
//! consistent with anywhere's other stream-framed UDP tunnels (UoT over
//! TCP/H3, the anytls pair). RFC 9221 datagrams remain deferred (M2+).
//!
//! Capsule framing (RFC 9297 §2.2): each capsule is
//! `[type:varint][length:varint][payload...]` on the stream. The CONNECT-UDP
//! DATAGRAM capsule (type `0x00`) payload is
//! `[quarter_stream_id:varint][udp_payload...]`, where the quarter stream id
//! is the request stream id divided by four (client-initiated bidirectional
//! streams are `4n`). Every capsule type the reader does not understand MUST
//! be skipped ([`CapsulePacketRelay::read_packet`] does), so extensions stay
//! compatible.
//!
//! The QUIC-style varints here are a local pair: `outbound/mless/frame.rs`
//! has an equivalent, but `protocol/` must not depend on `outbound/` (the
//! dependency runs the other way), and this encoding writes straight into
//! the caller's buffer without the intermediate allocation that helper
//! produces.

use std::io;

use async_trait::async_trait;

use crate::inbound::Destination;
use crate::relay::PacketRelay;
use crate::relay::StreamRelay;

// ========== Capsule types (RFC 9297 §4 / IANA registry) ==========

/// HTTP Datagram capsule — CONNECT-UDP carries every UDP datagram in one of
/// these, payload = quarter stream id varint + UDP payload.
pub const CAPSULE_DATAGRAM: u64 = 0x00;

/// CLOSE capsule (context close). Included for completeness of the reader:
/// v1 never SENDS it — a stream FIN is the session end (same convention as
/// the UoT tunnels), but a peer that does send CLOSE is honored by ending
/// the session.
pub const CAPSULE_CLOSE: u64 = 0x03;

/// Upper bound on a capsule payload we accept. The only capsule anywhere
/// consumes is the CONNECT-UDP DATAGRAM (quarter stream id varint + one UDP
/// payload, which cannot exceed 65535 bytes); anything larger is either a
/// future capsule type or hostile — reject before allocating.
pub const MAX_CAPSULE_PAYLOAD: usize = 65535 + 8;

// ========== QUIC varint (RFC 9000 §16) ==========

/// Wire length of the RFC 9000 varint encoding of `value`.
fn varint_len(value: u64) -> usize {
    if value <= 63 {
        1
    } else if value <= 16383 {
        2
    } else if value <= 1_073_741_823 {
        4
    } else {
        8
    }
}

/// Append `value` as an RFC 9000 QUIC variable-length integer.
fn encode_varint(value: u64, out: &mut Vec<u8>) {
    if value <= 63 {
        out.push(value as u8);
    } else if value <= 16383 {
        out.push(((value >> 8) as u8) | 0x40);
        out.push(value as u8);
    } else if value <= 1_073_741_823 {
        out.push(((value >> 24) as u8) | 0x80);
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
        out.push(value as u8);
    } else {
        out.push(((value >> 56) as u8) | 0xc0);
        out.push((value >> 48) as u8);
        out.push((value >> 40) as u8);
        out.push((value >> 32) as u8);
        out.push((value >> 24) as u8);
        out.push((value >> 16) as u8);
        out.push((value >> 8) as u8);
        out.push(value as u8);
    }
}

/// Decode one RFC 9000 varint starting at `offset`.
/// Returns `(value, bytes_consumed)`.
fn decode_varint(data: &[u8], offset: usize) -> io::Result<(u64, usize)> {
    let first = *data.get(offset).ok_or_else(|| {
        io::Error::new(io::ErrorKind::UnexpectedEof, "capsule varint: no data")
    })?;
    let width = varint_width(first);
    if offset + width > data.len() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "capsule varint: truncated",
        ));
    }
    let value = match width {
        1 => u64::from(first & 0x3f),
        2 => u64::from(first & 0x3f) << 8 | u64::from(data[offset + 1]),
        4 => {
            u64::from(first & 0x3f) << 24
                | u64::from(data[offset + 1]) << 16
                | u64::from(data[offset + 2]) << 8
                | u64::from(data[offset + 3])
        },
        _ => {
            u64::from(first & 0x3f) << 56
                | u64::from(data[offset + 1]) << 48
                | u64::from(data[offset + 2]) << 40
                | u64::from(data[offset + 3]) << 32
                | u64::from(data[offset + 4]) << 24
                | u64::from(data[offset + 5]) << 16
                | u64::from(data[offset + 6]) << 8
                | u64::from(data[offset + 7])
        },
    };
    Ok((value, width))
}

/// Width in bytes of the varint whose first byte is `first`
/// (top two bits = width code, RFC 9000 §16).
fn varint_width(first: u8) -> usize {
    1 << (first >> 6)
}

// ========== Capsule framing ==========

/// Append one capsule (`[type:varint][length:varint][payload]`) to `out`.
pub fn encode_capsule(capsule_type: u64, payload: &[u8], out: &mut Vec<u8>) {
    encode_varint(capsule_type, out);
    encode_varint(payload.len() as u64, out);
    out.extend_from_slice(payload);
}

/// Reads exactly `buf.len()` bytes into `buf`.
///
/// [`StreamRelay::read`] may return short reads (the H3Relay hands out one
/// H3 body chunk at a time and capsule headers routinely straddle chunk
/// boundaries), so the loop is load-bearing — a single `read` is not.
async fn read_exact<S: StreamRelay>(
    stream: &mut S, buf: &mut [u8],
) -> io::Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        let n = stream.read(&mut buf[filled..]).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "capsule: stream ended mid-capsule",
            ));
        }
        filled += n;
    }
    Ok(())
}

/// Read one capsule from a byte stream. Returns `(type, payload)`.
///
/// Stream end (before any capsule byte or mid-capsule) is reported as
/// `UnexpectedEof` — callers treat it as a clean session end (the v1 tunnel
/// never sends [`CAPSULE_CLOSE`], a FIN is the end marker, exactly like the
/// UoT tunnels).
///
/// Varint headers are read byte-at-a-time so no byte past the capsule is
/// consumed; the payload is read in chunks. Capsule boundaries therefore
/// never depend on the underlying [`StreamRelay`]'s read chunking.
pub async fn read_capsule<S: StreamRelay>(
    stream: &mut S,
) -> io::Result<(u64, Vec<u8>)> {
    let mut header = [0u8; 8];

    // Capsule type varint: 1 byte reveals the width, then the rest.
    read_exact(stream, &mut header[..1]).await?;
    let type_width = varint_width(header[0]);
    read_exact(stream, &mut header[1..type_width]).await?;
    let (capsule_type, _) = decode_varint(&header[..type_width], 0)?;

    // Capsule length varint, same pattern.
    read_exact(stream, &mut header[..1]).await?;
    let len_width = varint_width(header[0]);
    read_exact(stream, &mut header[1..len_width]).await?;
    let (length, _) = decode_varint(&header[..len_width], 0)?;

    if length as usize > MAX_CAPSULE_PAYLOAD {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "capsule payload {length} exceeds the {MAX_CAPSULE_PAYLOAD} \
                 limit"
            ),
        ));
    }

    let mut payload =
        Vec::with_capacity(std::cmp::min(length as usize, 4096));
    let mut rest = length as usize;
    let mut chunk = [0u8; 4096];
    while rest > 0 {
        let want = std::cmp::min(rest, chunk.len());
        read_exact(stream, &mut chunk[..want]).await?;
        payload.extend_from_slice(&chunk[..want]);
        rest -= want;
    }
    Ok((capsule_type, payload))
}

// ========== CONNECT-UDP DATAGRAM capsule ==========

/// Append one CONNECT-UDP DATAGRAM capsule:
/// `[0x00][len:varint][quarter_stream_id:varint][udp_payload]`.
pub fn encode_connect_udp_datagram(
    quarter_stream_id: u64, payload: &[u8], out: &mut Vec<u8>,
) {
    encode_varint(CAPSULE_DATAGRAM, out);
    encode_varint(
        (varint_len(quarter_stream_id) + payload.len()) as u64,
        out,
    );
    encode_varint(quarter_stream_id, out);
    out.extend_from_slice(payload);
}

/// Parse the payload of a CONNECT-UDP DATAGRAM capsule.
/// Returns `(quarter_stream_id, udp_payload)`; strict v1 — the payload must
/// carry a quarter stream id (an empty capsule is a protocol violation).
pub fn decode_connect_udp_datagram(
    capsule_payload: &[u8],
) -> io::Result<(u64, Vec<u8>)> {
    let (qsid, used) = decode_varint(capsule_payload, 0)?;
    Ok((qsid, capsule_payload[used..].to_vec()))
}

// ========== CapsulePacketRelay ==========

/// `PacketRelay` over a byte stream (`StreamRelay`) running CONNECT-UDP
/// capsule framing (RFC 9297 + RFC 9298).
///
/// Generic over the underlying stream so the MASQUE outbound (client side)
/// and the QUIC inbound's connect-udp branch (server side) share one
/// implementation, mirroring [`crate::protocol::uot::UotPacketRelay`].
///
/// The session is PATH-BOUND: both halves fix the target at request time
/// (the CONNECT-UDP `:path` on the server, `initial_dest` on the client),
/// so `read_packet` always reports that fixed destination and
/// `write_packet` ignores its `dest` argument (warn once on a mismatch).
/// The server enforces its own path target per RFC 9298 §3.2 — the client
/// cannot re-target mid-session.
pub struct CapsulePacketRelay<S: StreamRelay> {
    stream: S,
    /// Quarter stream id of this session's request stream (stream_id / 4);
    /// DATAGRAM capsules carry it and it must match in both directions.
    quarter_stream_id: u64,
    /// Fixed destination reported by `read_packet`.
    dest: Destination,
    /// Set after the first write to a destination other than [`Self::dest`],
    /// so the path-bound warning logs once per session, not per datagram.
    warned_misdirected: bool,
}

impl<S: StreamRelay> CapsulePacketRelay<S> {
    pub fn new(stream: S, quarter_stream_id: u64, dest: Destination) -> Self {
        Self {
            stream,
            quarter_stream_id,
            dest,
            warned_misdirected: false,
        }
    }
}

#[async_trait]
impl<S: StreamRelay> PacketRelay for CapsulePacketRelay<S> {
    async fn read_packet(
        &mut self, buf: &mut [u8],
    ) -> io::Result<(usize, Destination)> {
        loop {
            let (capsule_type, payload) =
                match read_capsule(&mut self.stream).await {
                    Ok(capsule) => capsule,
                    // Stream FIN = session end (v1 never sends CLOSE).
                    Err(e)
                        if e.kind() == io::ErrorKind::UnexpectedEof =>
                    {
                        return Ok((0, self.dest.clone()));
                    },
                    Err(e) => return Err(e),
                };

            match capsule_type {
                CAPSULE_DATAGRAM => {
                    let (qsid, data) =
                        decode_connect_udp_datagram(&payload)?;
                    if qsid != self.quarter_stream_id {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "capsule datagram quarter stream id {qsid} \
                                 != expected {}",
                                self.quarter_stream_id
                            ),
                        ));
                    }
                    if buf.len() < data.len() {
                        return Err(io::Error::other(
                            "capsule read buffer too small",
                        ));
                    }
                    let n = data.len();
                    buf[..n].copy_from_slice(&data);
                    return Ok((n, self.dest.clone()));
                },
                CAPSULE_CLOSE => {
                    log::info!(
                        "capsule session: peer sent CLOSE — ending session"
                    );
                    return Ok((0, self.dest.clone()));
                },
                other => {
                    // RFC 9297 §2.2: unknown capsule types MUST be skipped.
                    log::debug!(
                        "capsule session: skipping unknown capsule {other:#x}"
                    );
                    continue;
                },
            }
        }
    }

    async fn write_packet(
        &mut self, buf: &[u8], dest: &Destination,
    ) -> io::Result<()> {
        // Path-bound session: warn once when the caller aims elsewhere; the
        // server enforces its own path target regardless.
        if (dest.address != self.dest.address || dest.port != self.dest.port)
            && !self.warned_misdirected
        {
            self.warned_misdirected = true;
            log::warn!(
                "capsule session is path-bound to {} — ignoring write to {} \
                 (server enforces its own path target)",
                self.dest, dest
            );
        }
        if buf.len() > 65535 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "capsule datagram too large for UDP",
            ));
        }
        let mut frame = Vec::with_capacity(16 + buf.len());
        encode_connect_udp_datagram(self.quarter_stream_id, buf, &mut frame);
        self.stream.write(&frame).await
    }

    async fn close(&mut self) -> io::Result<()> {
        let _ = self.stream.shutdown().await;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbound::Address;
    use io::ErrorKind;

    /// A [`StreamRelay`] serving a fixed byte buffer (test input for
    /// [`read_capsule`]).
    struct SliceStream {
        data: Vec<u8>,
        pos: usize,
    }

    impl SliceStream {
        fn new(data: &[u8]) -> Self {
            Self { data: data.to_vec(), pos: 0 }
        }
    }

    #[async_trait]
    impl StreamRelay for SliceStream {
        async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.pos >= self.data.len() {
                return Ok(0);
            }
            // Deliberately short reads: half the remaining bytes, so the
            // exact-read loops are exercised (capsule headers straddling
            // chunk boundaries).
            let n = std::cmp::max(
                1,
                std::cmp::min(buf.len(), (self.data.len() - self.pos) / 2),
            );
            buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
            self.pos += n;
            Ok(n)
        }

        async fn write(&mut self, _buf: &[u8]) -> io::Result<()> {
            Ok(())
        }

        async fn shutdown(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn varint_bytes(value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        encode_varint(value, &mut out);
        out
    }

    #[test]
    fn varint_edge_values_round_trip() {
        // One value at each 1/2/4/8-byte encoding boundary, plus the max.
        for v in [
            0u64,
            63,
            64,
            16383,
            16384,
            1_073_741_823,
            1_073_741_824,
            (1u64 << 62) - 1,
        ] {
            let enc = varint_bytes(v);
            assert_eq!(enc.len(), varint_len(v), "width of {v}");
            let (dec, consumed) = decode_varint(&enc, 0).unwrap();
            assert_eq!(dec, v, "value {v}");
            assert_eq!(consumed, enc.len(), "consumed all of {v}");
        }
    }

    #[test]
    fn varint_wire_shapes_match_rfc_9000() {
        // RFC 9000 §16 examples: 63 → 0x3f, 16383 → 0x7f 0xff,
        // 1073741823 → 0xbf 0xff 0xff 0xff.
        assert_eq!(varint_bytes(63), vec![0x3f]);
        assert_eq!(varint_bytes(16383), vec![0x7f, 0xff]);
        assert_eq!(varint_bytes(1_073_741_823), vec![0xbf, 0xff, 0xff, 0xff]);
    }

    #[test]
    fn varint_truncated_rejected() {
        assert_eq!(
            decode_varint(&[0x7f], 0).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
        assert_eq!(
            decode_varint(&[], 0).unwrap_err().kind(),
            ErrorKind::UnexpectedEof
        );
    }

    #[tokio::test]
    async fn capsule_round_trip() {
        let mut buf = Vec::new();
        encode_capsule(CAPSULE_DATAGRAM, b"hello", &mut buf);
        encode_capsule(0x1f, b"", &mut buf);
        assert_eq!(
            buf,
            [&[0x00u8, 0x05][..], b"hello", &[0x1f, 0x00][..]].concat()
        );

        let mut stream = SliceStream::new(&buf);
        let (t1, p1) = read_capsule(&mut stream).await.unwrap();
        assert_eq!(t1, CAPSULE_DATAGRAM);
        assert_eq!(p1, b"hello");
        let (t2, p2) = read_capsule(&mut stream).await.unwrap();
        assert_eq!(t2, 0x1f);
        assert!(p2.is_empty());
        // EOF after both capsules.
        let err = read_capsule(&mut stream).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn capsule_large_payload_round_trip() {
        // A payload larger than one read chunk (4 KB), exercising the
        // chunked payload loop.
        let payload: Vec<u8> = (0..10_000u32).map(|i| i as u8).collect();
        let mut buf = Vec::new();
        encode_capsule(0x42, &payload, &mut buf);
        let mut stream = SliceStream::new(&buf);
        let (t, p) = read_capsule(&mut stream).await.unwrap();
        assert_eq!(t, 0x42);
        assert_eq!(p, payload);
    }

    #[tokio::test]
    async fn capsule_malformed_length_rejected() {
        // Length varint claims more than MAX_CAPSULE_PAYLOAD → rejected
        // before any allocation.
        let mut buf = Vec::new();
        encode_varint(CAPSULE_DATAGRAM, &mut buf);
        encode_varint(MAX_CAPSULE_PAYLOAD as u64 + 1, &mut buf);
        let mut stream = SliceStream::new(&buf);
        let err = read_capsule(&mut stream).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);

        // Truncated payload: header says 10 bytes, stream carries 3.
        let mut buf = Vec::new();
        encode_capsule(0x01, &[1, 2, 3], &mut buf);
        buf.truncate(4);
        let mut stream = SliceStream::new(&buf);
        let err = read_capsule(&mut stream).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn connect_udp_datagram_round_trip() {
        let mut buf = Vec::new();
        encode_connect_udp_datagram(7, b"hello udp", &mut buf);
        // Wire shape: DATAGRAM capsule, length 1 + 9 (qsid varint + payload).
        assert_eq!(buf[0], 0x00);
        assert_eq!(buf[1], 0x0a);

        let mut stream = SliceStream::new(&buf);
        let (ctype, payload) = read_capsule(&mut stream).await.unwrap();
        assert_eq!(ctype, CAPSULE_DATAGRAM);
        let (qsid, data) = decode_connect_udp_datagram(&payload).unwrap();
        assert_eq!(qsid, 7);
        assert_eq!(data, b"hello udp");
    }

    #[tokio::test]
    async fn connect_udp_datagram_edge_varints() {
        // Quarter stream ids spanning every varint width decode intact.
        for qsid in [0u64, 1, 63, 16383, 1_073_741_823] {
            let mut buf = Vec::new();
            encode_connect_udp_datagram(qsid, b"x", &mut buf);
            let mut stream = SliceStream::new(&buf);
            let (t, payload) = read_capsule(&mut stream).await.unwrap();
            assert_eq!(t, CAPSULE_DATAGRAM);
            let (got, data) = decode_connect_udp_datagram(&payload).unwrap();
            assert_eq!(got, qsid);
            assert_eq!(data, b"x");
        }
    }

    #[test]
    fn connect_udp_datagram_empty_payload_rejected() {
        // Strict v1: a DATAGRAM capsule without a quarter stream id is a
        // protocol violation.
        assert!(decode_connect_udp_datagram(&[]).is_err());
    }

    #[tokio::test]
    async fn capsule_relay_round_trip() {
        // Both directions through CapsulePacketRelay over an in-memory
        // stream pair, mirroring how the client and server halves wrap the
        // same H3 stream.
        struct LoopStream {
            rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
            tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
            pending: Vec<u8>,
            pos: usize,
        }

        #[async_trait]
        impl StreamRelay for LoopStream {
            async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                while self.pos >= self.pending.len() {
                    self.pending = self
                        .rx
                        .recv()
                        .await
                        .ok_or(io::ErrorKind::BrokenPipe)?;
                    self.pos = 0;
                }
                let n =
                    std::cmp::min(buf.len(), self.pending.len() - self.pos);
                buf[..n]
                    .copy_from_slice(&self.pending[self.pos..self.pos + n]);
                self.pos += n;
                Ok(n)
            }

            async fn write(&mut self, buf: &[u8]) -> io::Result<()> {
                self.tx
                    .send(buf.to_vec())
                    .map_err(|_| io::ErrorKind::BrokenPipe)?;
                Ok(())
            }

            async fn shutdown(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        fn dest() -> Destination {
            Destination::new(Address::Ipv4([127, 0, 0, 1]), 443)
        }

        let (a_to_b_tx, a_to_b_rx) =
            tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let (b_to_a_tx, b_to_a_rx) =
            tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let mut client = CapsulePacketRelay::new(
            LoopStream {
                rx: b_to_a_rx,
                tx: a_to_b_tx,
                pending: Vec::new(),
                pos: 0,
            },
            3,
            dest(),
        );
        let mut server = CapsulePacketRelay::new(
            LoopStream {
                rx: a_to_b_rx,
                tx: b_to_a_tx,
                pending: Vec::new(),
                pos: 0,
            },
            3,
            dest(),
        );

        client.write_packet(b"ping", &dest()).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, got_dest) = server.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(got_dest, dest());

        server.write_packet(b"pong", &dest()).await.unwrap();
        let (n, got_dest) = client.read_packet(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"pong");
        assert_eq!(got_dest, dest());

        // Qsid mismatch is a protocol error, not a skipped capsule: a stray
        // DATAGRAM capsule sent by the client poisons the SERVER's session.
        let mut stray = Vec::new();
        encode_connect_udp_datagram(4, b"stray", &mut stray);
        client.stream.write(&stray).await.unwrap();
        let err = server.read_packet(&mut [0u8; 64]).await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
    }
}
