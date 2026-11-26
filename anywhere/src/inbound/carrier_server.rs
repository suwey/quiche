//! Carrier-blind tunnel server session: the half of the xdns/xicmp server
//! behind the listener. A listener parses one uplink message into a
//! [`Request`] and gets back the reply payload (`DownlinkBatch` bytes);
//! everything between — password discovery, the ARQ receiver, the stream
//! prelude, UoT reassembly, downlink queuing and RTO retransmission — is
//! identical for both carriers.

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use async_trait::async_trait;
use tokio::sync::mpsc;
use tokio::sync::Mutex;

use crate::inbound::Address;
use crate::inbound::Destination;
use crate::inbound::InboundConn;
use crate::protocol::carrier::join_records;
use crate::protocol::carrier::open_frame;
use crate::protocol::carrier::parse_dest;
use crate::protocol::carrier::session_keys;
use crate::protocol::carrier::ArqReceiver;
use crate::protocol::carrier::DownlinkBatch;
use crate::protocol::carrier::SessionCipher;
use crate::protocol::carrier::FLAG_DATA;
use crate::protocol::carrier::FLAG_FIN;
use crate::protocol::carrier::NONCE_C2S;
use crate::protocol::carrier::NONCE_S2C;
use crate::protocol::carrier::SESSION_IDLE_TIMEOUT;
use crate::protocol::uot::uot_encode_associate_packet;
use crate::protocol::uot::uot_try_parse_associate_packet;
use crate::relay::PacketRelay;
use crate::relay::StreamRelay;

/// Session stream prelude version byte (must match the client).
const STREAM_VERSION: u8 = 0x01;
/// Uplink session mode: TCP stream with a SOCKS target prelude.
const MODE_TCP: u8 = 0x01;
/// Uplink session mode: UoT associate frames follow.
const MODE_UDP: u8 = 0x02;

/// Downlink record plaintext chunk size: chosen so one record plus the
/// ACK block always fits the smallest possible response (TXT cap ≈232
/// bytes even without EDNS0).
const DOWNLINK_CHUNK: usize = 192;

/// Downlink retransmission timeout: an un-ACKed record older than this is
/// re-packed into the next reply.
const DOWNLINK_RTO: Duration = Duration::from_millis(1200);

/// Reply bytes held back for the `DownlinkBatch` header and 8 SACK ranges.
const ACK_BLOCK_RESERVE: usize = 5 + 8 * 8;

/// Session GC cadence; a session is dropped once idle for
/// [`SESSION_IDLE_TIMEOUT`] — never before the client, whose own idle
/// timer that constant sets, gives up on it.
const GC_INTERVAL: Duration = Duration::from_secs(10);

/// On-the-wire size of one record: blob seq(4) + len(2) + counter(8) +
/// ciphertext(plaintext + tag 16).
fn wire_len_of(plaintext_len: usize) -> usize {
    4 + 2 + 8 + plaintext_len + 16
}

pub(crate) type SessionMap = Arc<Mutex<HashMap<[u8; 8], SessionRef>>>;
pub(crate) type SessionRef = Arc<Mutex<ServerSession>>;

pub(crate) fn new_session_map() -> SessionMap {
    Arc::new(Mutex::new(HashMap::new()))
}

/// One uplink message, as a listener parsed it.
pub(crate) struct Request<'a> {
    /// Key-derivation domain and the `InboundConn` type tag.
    pub kind: &'static str,
    /// ClientID the frame is sealed with (xdns: low bits carry the qtype).
    pub wire_id: [u8; 8],
    /// Session key: `wire_id` with those bits cleared.
    pub client_id: [u8; 8],
    /// `counter(8) | AEAD(frame)`.
    pub body: &'a [u8],
    /// Payload bytes the reply may carry.
    pub budget: usize,
    pub passwords: &'a [String],
    pub sessions: &'a SessionMap,
    pub conn_tx: &'a mpsc::Sender<InboundConn>,
}

/// Drop sessions idle past [`SESSION_IDLE_TIMEOUT`].
pub(crate) fn spawn_gc(sessions: SessionMap) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(GC_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            let expired: Vec<[u8; 8]> = {
                let map = sessions.lock().await;
                map.iter()
                    .filter(|(_, s)| {
                        s.try_lock()
                            .map(|st| {
                                st.last_seen.elapsed() > SESSION_IDLE_TIMEOUT
                            })
                            .unwrap_or(false) // locked = active
                    })
                    .map(|(k, _)| *k)
                    .collect()
            };
            for k in expired {
                sessions.lock().await.remove(&k);
            }
        }
    });
}

pub(crate) struct ServerSession {
    client_id: [u8; 8],
    /// `InboundConn` type tag.
    kind: &'static str,
    /// Uplink receiver (client → server stream).
    rx: ArqReceiver,
    /// Uplink decryptor.
    rx_cipher: SessionCipher,
    /// Downlink encryptor.
    tx_cipher: SessionCipher,
    tx_counter: u64,
    /// New downlink records not yet packed into a reply:
    /// (seq, plaintext `[flags | data]`).
    outgoing: VecDeque<(u32, Vec<u8>)>,
    /// Packed-but-un-ACKed records: seq → (plaintext, last packed at).
    /// The client ACKs these through its uplink frames' ack_cum/SACK; they
    /// are re-packed (fresh nonce, same seq) on an RTO timer — downlink
    /// records live until ACKed, superseding Xray's 4s send-TTL.
    sent: BTreeMap<u32, (Vec<u8>, Instant)>,
    tx_next_seq: u32,
    /// Downlink closed (FIN record queued).
    tx_fin_set: bool,
    /// Stream assembly buffer: prelude + unconsumed bytes.
    pending: Vec<u8>,
    header_done: bool,
    mode: Option<u8>,
    /// TCP/UDP delivery channel into the relay front-end.
    delivery: Option<mpsc::Sender<Delivery>>,
    /// UoT frame reassembly for UDP mode.
    uot_buf: Vec<u8>,
    client_fin: bool,
    last_seen: Instant,
}

/// Bytes surfaced to a relay front-end.
enum Delivery {
    Data(Vec<u8>),
    UotFrame(Destination, Vec<u8>),
    Eof,
}

impl ServerSession {
    fn new(
        client_id: [u8; 8], kind: &'static str, rx_cipher: SessionCipher,
        tx_cipher: SessionCipher,
    ) -> Self {
        Self {
            client_id,
            kind,
            rx: ArqReceiver::new(),
            rx_cipher,
            tx_cipher,
            tx_counter: 0,
            outgoing: VecDeque::new(),
            sent: BTreeMap::new(),
            tx_next_seq: 0,
            tx_fin_set: false,
            pending: Vec::new(),
            header_done: false,
            mode: None,
            delivery: None,
            uot_buf: Vec::new(),
            client_fin: false,
            last_seen: Instant::now(),
        }
    }

    /// Get or create the session for `req`, apply its uplink frame, and
    /// pack a downlink batch. `Err` = the frame belongs to no session we
    /// hold a password for: the caller must answer as if no tunnel exists.
    pub(crate) async fn handle(req: Request<'_>) -> Result<Vec<u8>, ()> {
        let Request { kind, wire_id, client_id, body, .. } = req;

        // Get or create the session; the password is discovered by
        // attempting decryption of the first record (multi-user inbound,
        // anytls style). NOTE: the lookup guard must be dropped before the
        // create-path re-locks — a match-scrutinee guard would deadlock
        // the same task on tokio's non-reentrant async Mutex.
        let existing = req.sessions.lock().await.get(&client_id).cloned();
        let session = match existing {
            Some(s) => s,
            None => {
                let mut created: Option<SessionRef> = None;
                for pw in req.passwords {
                    let (c2s_key, s2c_key) =
                        session_keys(kind, pw, &client_id);
                    let rx_cipher =
                        SessionCipher::new(&c2s_key, NONCE_C2S, &client_id);
                    // A correct password authenticates the first record
                    // (the counter rides on the wire after the ClientID).
                    if body.len() >= 8 {
                        let counter = u64::from_be_bytes(
                            body[..8].try_into().unwrap(),
                        );
                        if rx_cipher
                            .open_with_aad(counter, &body[8..], &wire_id)
                            .is_ok()
                        {
                            created = Some(Arc::new(Mutex::new(Self::new(
                                client_id,
                                kind,
                                rx_cipher,
                                SessionCipher::new(
                                    &s2c_key, NONCE_S2C, &client_id,
                                ),
                            ))));
                            break;
                        }
                    }
                }
                let Some(s) = created else {
                    log::debug!(
                        "{kind} inbound: frame from unknown client \
                         (password mismatch)"
                    );
                    return Err(());
                };
                req.sessions.lock().await.insert(client_id, Arc::clone(&s));
                s
            },
        };

        let mut st = session.lock().await;
        st.last_seen = Instant::now();

        let frame = open_frame(&st.rx_cipher, &wire_id, body).map_err(|_| ())?;
        // Apply the client's ACK of our downlink: drop covered records.
        st.apply_client_ack(frame.ack_cum, &frame.sack);

        // Feed the receiver; deliver in-order stream bytes.
        if frame.flags & FLAG_DATA != 0 {
            st.deliver(frame.seq, frame.payload, req.conn_tx, &session)
                .await;
        }
        if frame.flags & FLAG_FIN != 0 {
            st.rx.on_fin(frame.seq);
            st.client_fin = true;
        }

        // Downlink packing: retransmit pass (RTO-expired un-ACKed records)
        // then new records, within the reply budget.
        let mut budget = req.budget.saturating_sub(ACK_BLOCK_RESERVE);
        let mut records: Vec<(u32, Vec<u8>)> = Vec::new();
        let rto_expired: Vec<u32> = st
            .sent
            .iter()
            .filter(|(_, (_, at))| at.elapsed() >= DOWNLINK_RTO)
            .map(|(seq, _)| *seq)
            .collect();
        for seq in rto_expired {
            let Some((plaintext, at)) = st.sent.get_mut(&seq) else {
                continue;
            };
            if wire_len_of(plaintext.len()) > budget {
                break;
            }
            *at = Instant::now();
            let plaintext = plaintext.clone();
            budget -= wire_len_of(plaintext.len());
            if let Some(rec) = st.seal(&plaintext, &wire_id) {
                records.push((seq, rec));
            }
        }
        // New-record pass: fresh records leave `outgoing` but stay tracked
        // in `sent` until the client ACKs them.
        while let Some((_, plaintext)) = st.outgoing.front() {
            let wire_len = wire_len_of(plaintext.len());
            if wire_len > budget {
                break;
            }
            let (seq, plaintext) = st.outgoing.pop_front().unwrap();
            budget -= wire_len;
            if let Some(rec) = st.seal(&plaintext, &wire_id) {
                st.sent.insert(seq, (plaintext, Instant::now()));
                records.push((seq, rec));
            }
        }
        let (ack_cum, sack) = st.rx.ack_state(8);
        Ok(DownlinkBatch {
            ack_cum,
            sack,
            blob: join_records(&records),
        }
        .to_bytes())
    }

    /// Seal one downlink record: `counter(8) | AEAD(plaintext)`.
    fn seal(&mut self, plaintext: &[u8], wire_id: &[u8; 8]) -> Option<Vec<u8>> {
        self.tx_counter = self.tx_counter.wrapping_add(1);
        let ct = self
            .tx_cipher
            .seal_with_aad(self.tx_counter, plaintext, wire_id)?;
        let mut rec = self.tx_counter.to_be_bytes().to_vec();
        rec.extend_from_slice(&ct);
        Some(rec)
    }

    /// Feed one decrypted uplink chunk into the stream assembler; emit
    /// InboundConn once the prelude completes.
    async fn deliver(
        &mut self, seq: u32, data: Vec<u8>,
        conn_tx: &mpsc::Sender<InboundConn>, session: &SessionRef,
    ) {
        for chunk in self.rx.feed(seq, data) {
            self.pending.extend_from_slice(&chunk);

            // Prelude: version(1) + mode(1) + (TCP: SOCKS target).
            if !self.header_done {
                if self.pending.len() < 2 {
                    continue;
                }
                if self.pending[0] != STREAM_VERSION {
                    log::debug!(
                        "{} inbound: session {} bad stream version {}",
                        self.kind,
                        hex_id(&self.client_id),
                        self.pending[0]
                    );
                    self.pending.clear();
                    continue;
                }
                match self.pending[1] {
                    MODE_TCP => {
                        let Some((dest, used)) = parse_dest(&self.pending[2..])
                        else {
                            continue; // need more bytes
                        };
                        self.header_done = true;
                        self.mode = Some(MODE_TCP);
                        self.pending = self.pending[2 + used..].to_vec();
                        let (tx, rx) = mpsc::channel(64);
                        self.delivery = Some(tx);
                        let _ = conn_tx
                            .send(InboundConn::Tcp {
                                destination: dest,
                                stream: Box::new(ServerStream {
                                    delivery: rx,
                                    session: Arc::clone(session),
                                }),
                                source: fake_source(&self.client_id),
                                type_: self.kind.to_string(),
                                sniff: false,
                            })
                            .await;
                    },
                    MODE_UDP => {
                        self.header_done = true;
                        self.mode = Some(MODE_UDP);
                        self.uot_buf = self.pending[2..].to_vec();
                        self.pending.clear();
                        let (tx, rx) = mpsc::channel(64);
                        // Parse the first complete UoT frame (if present)
                        // to learn the initial destination. Send it before
                        // moving `tx` into the session state.
                        let mut initial =
                            Destination::new(Address::Ipv4([0; 4]), 0);
                        match uot_try_parse_associate_packet(&self.uot_buf) {
                            Ok(Some((dest, range, consumed))) => {
                                initial = dest;
                                let payload = self.uot_buf[range].to_vec();
                                self.uot_buf.drain(..consumed);
                                let _ = tx
                                    .send(Delivery::UotFrame(
                                        initial.clone(),
                                        payload,
                                    ))
                                    .await;
                            },
                            Ok(None) => {}, // need more bytes
                            Err(e) => {
                                log::debug!(
                                    "{} inbound: uot parse error: {e}",
                                    self.kind
                                );
                                self.uot_buf.clear();
                            },
                        }
                        self.delivery = Some(tx);
                        let _ = conn_tx
                            .send(InboundConn::Udp {
                                initial_destination: initial,
                                packet: Box::new(ServerUdpRelay {
                                    delivery: rx,
                                    session: Arc::clone(session),
                                }),
                                source: fake_source(&self.client_id),
                                type_: self.kind.to_string(),
                            })
                            .await;
                    },
                    m => {
                        log::debug!(
                            "{} inbound: unknown session mode {m}",
                            self.kind
                        );
                        self.pending.clear();
                        continue;
                    },
                }
            }

            // Post-header bytes.
            match self.mode {
                Some(MODE_TCP) => {
                    if !self.pending.is_empty()
                        && let Some(tx) = &self.delivery
                    {
                        let data = std::mem::take(&mut self.pending);
                        // Relay gone (client half-closed earlier) is fine;
                        // keep consuming to finish the ACK stream.
                        let _ = tx.send(Delivery::Data(data)).await;
                    }
                },
                Some(MODE_UDP) => {
                    self.uot_buf.extend_from_slice(&self.pending);
                    self.pending.clear();
                    loop {
                        match uot_try_parse_associate_packet(&self.uot_buf) {
                            Ok(Some((dest, range, consumed))) => {
                                let payload = self.uot_buf[range].to_vec();
                                self.uot_buf.drain(..consumed);
                                if let Some(tx) = &self.delivery
                                    && tx
                                        .send(Delivery::UotFrame(
                                            dest, payload,
                                        ))
                                        .await
                                        .is_err()
                                {
                                    break;
                                }
                            },
                            Ok(None) => break, // need more bytes
                            Err(e) => {
                                log::debug!(
                                    "{} inbound: uot parse error: {e}",
                                    self.kind
                                );
                                self.uot_buf.clear();
                                break;
                            },
                        }
                    }
                },
                _ => {},
            }
        }
        // EOF: client FIN and everything before it delivered.
        if self.client_fin
            && self.rx.at_eof()
            && let Some(tx) = &self.delivery
        {
            let _ = tx.send(Delivery::Eof).await;
        }
    }

    /// Apply the client's downlink ACK (cumulative + SACK ranges): drop
    /// covered records from the retransmission set.
    fn apply_client_ack(&mut self, ack_cum: u32, sack: &[(u32, u32)]) {
        let upto = ack_cum as u64;
        let covered: Vec<u32> = self
            .sent
            .keys()
            .copied()
            .take_while(|s| (*s as u64) < upto)
            .collect();
        for seq in covered {
            self.sent.remove(&seq);
        }
        for (start, len) in sack {
            for i in 0..*len {
                let s = start.wrapping_add(i);
                if (s as u64) < upto {
                    continue;
                }
                self.sent.remove(&s);
            }
        }
    }

    /// Queue downlink bytes (called by the relay front-ends' writes).
    ///
    /// Write-call chunking, mirroring the client: every write becomes
    /// records immediately — the final partial record must not wait for a
    /// FIN, or a reader would stall one chunk short of the stream end.
    fn queue_downlink(&mut self, data: &[u8]) -> std::io::Result<()> {
        if self.tx_fin_set {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "downlink already closed",
            ));
        }
        for chunk in data.chunks(DOWNLINK_CHUNK) {
            self.queue_record(chunk.to_vec());
        }
        Ok(())
    }

    /// Server stream half-closed: FIN record.
    fn close_downlink(&mut self) {
        self.queue_record_fin();
        self.tx_fin_set = true;
    }

    fn queue_record(&mut self, data: Vec<u8>) {
        let seq = self.tx_next_seq;
        self.tx_next_seq += 1;
        let mut plaintext = vec![FLAG_DATA];
        plaintext.extend_from_slice(&data);
        self.outgoing.push_back((seq, plaintext));
    }

    fn queue_record_fin(&mut self) {
        let seq = self.tx_next_seq;
        self.tx_next_seq += 1;
        self.outgoing.push_back((seq, vec![FLAG_FIN]));
    }
}

/// The 8-byte ClientID as a short hex string (logging helper).
fn hex_id(id: &[u8; 8]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// Virtual source address for sessions: `fd00::<clientID>` — mirrors
/// Xray's ClientID-to-ULA mapping (`client.go:418-427`).
fn fake_source(client_id: &[u8; 8]) -> SocketAddr {
    let mut octets = [0u8; 16];
    octets[0] = 0xFD;
    octets[8..].copy_from_slice(client_id);
    SocketAddr::new(std::net::IpAddr::V6(octets.into()), 0)
}

// ---------------------------------------------------------------------------
// Relay front-ends
// ---------------------------------------------------------------------------

/// TCP relay surface: reads delivered bytes, writes queue downlink.
pub(crate) struct ServerStream {
    delivery: mpsc::Receiver<Delivery>,
    session: SessionRef,
}

#[async_trait]
impl StreamRelay for ServerStream {
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self.delivery.recv().await {
            Some(Delivery::Data(data)) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok(n)
            },
            Some(Delivery::Eof) | None => Ok(0),
            Some(Delivery::UotFrame(..)) => {
                Err(std::io::Error::other("tcp stream got uot frame"))
            },
        }
    }

    async fn write(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.session.lock().await.queue_downlink(buf)
    }

    async fn shutdown(&mut self) -> std::io::Result<()> {
        self.session.lock().await.close_downlink();
        Ok(())
    }
}

/// UDP relay surface over UoT associate frames.
pub(crate) struct ServerUdpRelay {
    delivery: mpsc::Receiver<Delivery>,
    session: SessionRef,
}

#[async_trait]
impl PacketRelay for ServerUdpRelay {
    async fn read_packet(
        &mut self, buf: &mut [u8],
    ) -> std::io::Result<(usize, Destination)> {
        match self.delivery.recv().await {
            Some(Delivery::UotFrame(dest, data)) => {
                let n = data.len().min(buf.len());
                buf[..n].copy_from_slice(&data[..n]);
                Ok((n, dest))
            },
            Some(Delivery::Eof) | None => {
                Ok((0, Destination::new(Address::Ipv4([0; 4]), 0)))
            },
            Some(Delivery::Data(..)) => {
                Err(std::io::Error::other("udp relay got raw data"))
            },
        }
    }

    async fn write_packet(
        &mut self, buf: &[u8], dest: &Destination,
    ) -> std::io::Result<()> {
        let frame = uot_encode_associate_packet(dest, buf)?;
        self.session.lock().await.queue_downlink(&frame)
    }

    async fn close(&mut self) -> std::io::Result<()> {
        self.session.lock().await.close_downlink();
        Ok(())
    }
}
