//! XDNS inbound: the DNS-tunnel server.
//!
//! Listens on one UDP socket (the tunnel domain's authoritative NS
//! address, typically UDP 53) and answers tunnel-domain queries exactly
//! like a real DNS server would: NXDOMAIN for foreign names, empty
//! NOERROR for wrong types, NOTIMPL/FORMERR for protocol violations —
//! active-probing traffic sees a plausible resolver, tunnel traffic sees
//! the ARQ channel (see [`crate::outbound::xdns::session`]).
//!
//! Downlink data moves only when the client polls: every query is
//! answered with an ACK block plus as many queued records as fit the
//! response capacity ([`crate::protocol::xdns::resp::RespCap`]); records
//! that don't fit stay queued until ACKed (there is no Xray-style 4s
//! send-TTL — our ARQ retransmits from the server side too).
//!
//! Session teardown mirrors the client: idle timeout, EOF once the
//! client's FIN position is fully delivered. TCP sessions surface as
//! [`InboundConn::Tcp`] after the stream prelude (`version | mode |
//! SOCKS dest`); UDP sessions parse UoT associate frames and surface as
//! [`InboundConn::Udp`].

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

use crate::config::InboundConfig;
use crate::inbound::Destination;
use crate::inbound::Inbound;
use crate::inbound::InboundConn;
use crate::protocol::carrier::parse_dest;
use crate::protocol::carrier::{open_frame, ArqReceiver, SessionCipher, NONCE_C2S, NONCE_S2C};
use crate::protocol::xdns::resp::{build_empty_noerror, build_error_response};
use crate::protocol::uot::uot_encode_associate_packet;
use crate::protocol::uot::uot_try_parse_associate_packet;
use crate::protocol::xdns::parse_query;
use crate::protocol::xdns::qtype_code;
use crate::protocol::carrier::session_keys;
use crate::protocol::carrier::DownlinkBatch;
use crate::protocol::xdns::DNS_TYPE_A;
use crate::protocol::xdns::DNS_TYPE_AAAA;
use crate::protocol::xdns::DNS_TYPE_CNAME;
use crate::protocol::xdns::DNS_TYPE_TXT;
use crate::protocol::carrier::FLAG_DATA;
use crate::protocol::carrier::FLAG_FIN;
use crate::protocol::carrier::SESSION_IDLE_TIMEOUT;
use crate::protocol::xdns::XdnsDomain;
use crate::relay::PacketRelay;
use crate::relay::StreamRelay;

/// Downlink record plaintext chunk size: chosen so one record plus the
/// ACK block always fits the smallest possible response (TXT cap ≈232
/// bytes even without EDNS0).
const DOWNLINK_CHUNK: usize = 192;

/// Downlink retransmission timeout: an un-ACKed record older than this is
/// re-packed into the next answer.
const DOWNLINK_RTO: Duration = Duration::from_millis(1200);

/// On-the-wire size of one record: blob seq(4) + len(2) + counter(8) +
/// ciphertext(plaintext + tag 16).
fn wire_len_of(plaintext_len: usize) -> usize {
    4 + 2 + 8 + plaintext_len + 16
}

/// Session stream prelude version byte (must match the client).
const STREAM_VERSION: u8 = 0x01;
/// Uplink session mode: TCP stream with a SOCKS target prelude.
const MODE_TCP: u8 = 0x01;
/// Uplink session mode: UoT associate frames follow.
const MODE_UDP: u8 = 0x02;

/// Server-side qtypes when the config omits `types` (Xray `server.go:55`).
fn server_types(cfg_types: &[u16]) -> Vec<u16> {
    if cfg_types.is_empty() {
        vec![DNS_TYPE_A, DNS_TYPE_CNAME, DNS_TYPE_TXT, DNS_TYPE_AAAA]
    } else {
        cfg_types.to_vec()
    }
}

type SessionMap = Arc<Mutex<HashMap<[u8; 8], SessionRef>>>;
type SessionRef = Arc<Mutex<ServerSession>>;

pub struct XdnsInbound {
    conn_rx: mpsc::Receiver<InboundConn>,
}

impl XdnsInbound {
    /// Create the inbound from config. Requires `listen` and at least one
    /// `[[xdns_domains]]` entry; session passwords come from the global
    /// `[[users]]` section. Returns `None` (runner logs a warning) when
    /// required fields are missing.
    pub fn from_config(
        config: &InboundConfig, passwords: Vec<String>,
    ) -> Option<Self> {
        let listen = config.listen.as_ref()?;
        if passwords.is_empty() {
            log::warn!("xdns inbound: no [[users]] passwords configured");
            return None;
        }
        let mut domains = Vec::new();
        for cfg in &config.xdns_domains {
            let cfg = cfg.clone().validated().ok()?;
            let types = server_types(&cfg.types);
            for name in &cfg.names {
                // The server accepts the configured types (defaulting to
                // all four) — build the domain with them so `decode`
                // matches queries of every allowed qtype.
                let mut full = cfg.clone();
                full.types = types.clone();
                domains.push(XdnsDomain::new(name, &full).ok()?);
            }
        }
        if domains.is_empty() {
            log::warn!("xdns inbound: no [[xdns_domains]] configured");
            return None;
        }

        let addr: SocketAddr = listen.parse().ok()?;
        let (conn_tx, conn_rx) = mpsc::channel(256);

        tokio::spawn(async move {
            Self::run(addr, domains, passwords, conn_tx).await;
        });

        Some(Self { conn_rx })
    }

    async fn run(
        listen: SocketAddr, domains: Vec<XdnsDomain>, passwords: Vec<String>,
        conn_tx: mpsc::Sender<InboundConn>,
    ) {
        // Plain bind — deliberately NOT bind_udp_bypass: the bypass pins
        // the socket to the physical interface (TUN loop guard), which is
        // for OUTBOUND carrier sockets. A listening server must accept
        // queries from any interface and reply along each query's return
        // path.
        let socket = match tokio::net::UdpSocket::bind(listen).await {
            Ok(s) => Arc::new(s),
            Err(e) => {
                log::error!("xdns inbound: failed to bind {listen}: {e}");
                return;
            },
        };
        log::info!("xdns inbound listening on UDP {listen}");

        let sessions: SessionMap = Arc::new(Mutex::new(HashMap::new()));
        let passwords = Arc::new(passwords);
        let domains = Arc::new(domains);

        // Session GC: drop sessions idle past SESSION_IDLE_TIMEOUT.
        {
            let sessions = Arc::clone(&sessions);
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(10));
                tick.set_missed_tick_behavior(
                    tokio::time::MissedTickBehavior::Delay,
                );
                loop {
                    tick.tick().await;
                    let expired: Vec<[u8; 8]> = {
                        let map = sessions.lock().await;
                        map.iter()
                            .filter(|(_, s)| {
                                s.try_lock()
                                    .map(|st| {
                                        st.last_seen.elapsed()
                                            > SESSION_IDLE_TIMEOUT
                                    })
                                    .unwrap_or(false) // locked = active
                            })
                            .map(|(k, _)| *k)
                            .collect()
                    };
                    if !expired.is_empty() {
                        let mut map = sessions.lock().await;
                        for k in expired {
                            map.remove(&k);
                        }
                    }
                }
            });
        }

        let mut buf = vec![0u8; 4096];
        loop {
            let (n, src) = match socket.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    log::warn!("xdns inbound: recv error: {e}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                },
            };
            let query = &buf[..n];
            let Some(reply) = Self::process(
                query, &domains, &passwords, &sessions, &conn_tx,
            )
            .await
            else {
                continue;
            };
            match socket.send_to(&reply, src).await {
                Ok(_) => {},
                Err(e) => {
                    log::debug!("xdns inbound: send_to {src} failed: {e}");
                },
            }
        }
    }

    /// Process one query and build the response bytes (None = no reply).
    async fn process(
        query: &[u8], domains: &[XdnsDomain], passwords: &[String],
        sessions: &SessionMap, conn_tx: &mpsc::Sender<InboundConn>,
    ) -> Option<Vec<u8>> {
        let Some(q) = parse_query(query) else {
            return None; // malformed / response: silently drop
        };
        // Protocol violations (Xray server.go:101-117).
        if q.opcode != 0 {
            return Some(build_error_response(q.id, q.opcode, 4)); // NOTIMPL
        }
        if q.qdcount != 1 {
            return Some(build_error_response(q.id, q.opcode, 1)); // FORMERR
        }
        let Some(domain) = domains.iter().find(|d| d.is_domain(&q.qname)) else {
            return Some(build_error_response(q.id, q.opcode, 3)); // NXDOMAIN
        };
        // Echo the FULL tunnel QNAME (payload labels + domain), not just
        // the domain suffix — the client extracts its ClientID from the
        // echoed question name (Xray resp.go echoes the question
        // verbatim).
        let labels: Vec<&str> = q.qname.split('.').collect();
        let edns0 = q.edns0.unwrap_or(0).min(4096);
        if qtype_code(q.qtype).is_none() || !domain.types.contains(&q.qtype) {
            return build_empty_noerror(query); // type mismatch: empty NOERROR
        }
        let Some(payload) = domain.decode(&q.qname) else {
            return build_empty_noerror(query);
        };
        if payload.len() < 8 {
            return build_empty_noerror(query);
        }
        let mut wire_id = [0u8; 8];
        wire_id.copy_from_slice(&payload[..8]);
        let qcode = wire_id[0] & 0x03;
        if qtype_code(q.qtype) != Some(qcode) {
            return build_empty_noerror(query);
        }
        let client_id = {
            let mut id = wire_id;
            id[0] &= crate::protocol::xdns::CLIENT_ID_MASK;
            id
        };

        // Get or create the session; the password is discovered by
        // attempting decryption of the first record (multi-user inbound,
        // anytls style). NOTE: the lookup guard must be dropped before the
        // create-path re-locks — a match-scrutinee guard would deadlock
        // the same task on tokio's non-reentrant async Mutex.
        let existing = sessions.lock().await.get(&client_id).cloned();
        let session = match existing {
            Some(s) => s,
            None => {
                let mut created: Option<SessionRef> = None;
                for pw in passwords {
                    let (c2s_key, s2c_key) = session_keys("xdns", pw, &client_id);
                    let rx_cipher =
                        SessionCipher::new(&c2s_key, NONCE_C2S, &client_id);
                    // A correct password authenticates the first record
                    // (the counter rides on the wire after the ClientID).
                    if payload.len() >= 16 {
                        let counter = u64::from_be_bytes(
                            payload[8..16].try_into().unwrap(),
                        );
                        if rx_cipher
                            .open_with_aad(counter, &payload[16..], &wire_id)
                            .is_ok()
                        {
                            created = Some(Arc::new(Mutex::new(
                                ServerSession::new(
                                    client_id,
                                    rx_cipher,
                                    SessionCipher::new(
                                        &s2c_key, NONCE_S2C, &client_id,
                                    ),
                                ),
                            )));
                            break;
                        }
                    }
                }
                let Some(s) = created else {
                    log::debug!(
                        "xdns inbound: query from unknown client \
                         (password mismatch)"
                    );
                    return build_empty_noerror(query);
                };
                sessions.lock().await.insert(client_id, Arc::clone(&s));
                s
            },
        };

        let mut st = session.lock().await;
        st.last_seen = Instant::now();

        // Decrypt the uplink frame.
        let frame = match open_frame(&st.rx_cipher, &wire_id, &payload[8..])
        {
            Ok(f) => f,
            Err(_) => return build_empty_noerror(query),
        };

        // Apply the client's ACK of our downlink: drop covered records.
        st.apply_client_ack(frame.ack_cum, &frame.sack);

        // Feed the receiver; deliver in-order stream bytes.
        if frame.flags & FLAG_DATA != 0 {
            st.deliver(frame.seq, frame.payload, conn_tx, &session).await;
        }
        if frame.flags & FLAG_FIN != 0 {
            st.rx.on_fin(frame.seq);
            st.client_fin = true;
        }

        // Downlink packing: as many queued records as fit the response
        // capacity for THIS query's qtype/domain/edns0.
        let cap = crate::protocol::xdns::resp::RespCap::compute(
            q.qtype,
            q.qname_wire_len,
            domain.cap,
            domain.cap.div_ceil(5) * 8,
            domain.label_limit,
            edns0,
        )
        .cap;
        let mut budget = cap.saturating_sub(5 + 8 * 8); // ACK block reserve
        let mut records: Vec<(u32, Vec<u8>)> = Vec::new();
        // Retransmit pass: packed records the client hasn't ACKed (per its
        // query frames' ack_cum/SACK) older than the RTO are re-sealed with
        // a fresh nonce at the SAME seq — the client's reorder buffer
        // dedups, so a lost answer is recovered on the next poll. This
        // supersedes Xray's FragManager/send-TTL: records live until ACKed.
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
            st.tx_counter = st.tx_counter.wrapping_add(1);
            let Some(ct) =
                st.tx_cipher.seal_with_aad(st.tx_counter, &plaintext, &wire_id)
            else {
                continue;
            };
            let mut rec = st.tx_counter.to_be_bytes().to_vec();
            rec.extend_from_slice(&ct);
            records.push((seq, rec));
        }
        // New-record pass: fresh records leave `outgoing` but stay tracked
        // in `sent` until the client ACKs them.
        while let Some((_seq, plaintext)) = st.outgoing.front() {
            let wire_len = wire_len_of(plaintext.len());
            if wire_len > budget {
                break;
            }
            let (seq, plaintext) = st.outgoing.pop_front().unwrap();
            budget -= wire_len;
            st.tx_counter = st.tx_counter.wrapping_add(1);
            let Some(ct) = st.tx_cipher.seal_with_aad(
                st.tx_counter, &plaintext, &wire_id,
            ) else {
                continue;
            };
            st.sent
                .insert(seq, (plaintext.clone(), Instant::now()));
            let mut rec = st.tx_counter.to_be_bytes().to_vec();
            rec.extend_from_slice(&ct);
            records.push((seq, rec));
        }
        let (ack_cum, sack) = st.rx.ack_state(8);
        let batch = DownlinkBatch {
            ack_cum,
            sack,
            blob: crate::protocol::carrier::join_records(&records),
        };
        let data = batch.to_bytes();

        Some(match q.qtype {
            DNS_TYPE_CNAME => {
                crate::protocol::xdns::resp::encode_cname_response(
                    q.id, &labels, domain, edns0, &data,
                )
            },
            t => crate::protocol::xdns::resp::encode_response(
                q.id, &labels, q.qname_wire_len, t, edns0, &data,
            ),
        })
    }
}

#[async_trait]
impl Inbound for XdnsInbound {
    async fn accept(&mut self) -> Option<InboundConn> {
        self.conn_rx.recv().await
    }
}

// ---------------------------------------------------------------------------
// Server session state
// ---------------------------------------------------------------------------

struct ServerSession {
    client_id: [u8; 8],
    /// Uplink receiver (client → server stream).
    rx: ArqReceiver,
    /// Uplink decryptor.
    rx_cipher: SessionCipher,
    /// Downlink encryptor.
    tx_cipher: SessionCipher,
    tx_counter: u64,
    /// New downlink records not yet packed into an answer:
    /// (seq, plaintext `[flags | data]`).
    outgoing: VecDeque<(u32, Vec<u8>)>,
    /// Packed-but-un-ACKed records: seq → (plaintext, last packed at).
    /// The client ACKs these through its query frames' ack_cum/SACK; they
    /// are re-packed (fresh nonce, same seq) on an RTO timer — downlink
    /// records live until ACKed, superseding Xray's 4s send-TTL.
    sent: BTreeMap<u32, (Vec<u8>, Instant)>,
    client_ack: u32,
    tx_next_seq: u32,
    /// Downlink EOF position once `close_downlink` ran.
    tx_fin: Option<u32>,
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
        client_id: [u8; 8], rx_cipher: SessionCipher, tx_cipher: SessionCipher,
    ) -> Self {
        Self {
            client_id,
            rx: ArqReceiver::new(),
            rx_cipher,
            tx_cipher,
            tx_counter: 0,
            outgoing: VecDeque::new(),
            sent: BTreeMap::new(),
            client_ack: 0,
            tx_next_seq: 0,
            tx_fin: None,
            pending: Vec::new(),
            header_done: false,
            mode: None,
            delivery: None,
            uot_buf: Vec::new(),
            client_fin: false,
            last_seen: Instant::now(),
        }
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
                        "xdns inbound: session {} bad stream version {}",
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
                                type_: "xdns".to_string(),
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
                        let mut initial = Destination::new(
                            crate::inbound::Address::Ipv4([0; 4]),
                            0,
                        );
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
                                    "xdns inbound: uot parse error: {e}"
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
                                type_: "xdns".to_string(),
                            })
                            .await;
                    },
                    m => {
                        log::debug!("xdns inbound: unknown session mode {m}");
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
                                    "xdns inbound: uot parse error: {e}"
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
    /// fully-covered records from the retransmission set.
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
        self.client_ack = ack_cum;
    }

    /// Queue downlink bytes (called by the relay front-end's writes).
    ///
    /// Write-call chunking, mirroring the client: every write becomes
    /// records immediately — the final partial record must not wait for a
    /// FIN, or a reader would stall one chunk short of the stream end.
    fn queue_downlink(&mut self, data: &[u8]) -> std::io::Result<()> {
        if self.tx_fin.is_some() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "xdns downlink already closed",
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
pub struct ServerStream {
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
                Err(std::io::Error::other("xdns tcp stream got uot frame"))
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
pub struct ServerUdpRelay {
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
            Some(Delivery::Eof) | None => Ok((
                0,
                Destination::new(crate::inbound::Address::Ipv4([0; 4]), 0),
            )),
            Some(Delivery::Data(..)) => {
                Err(std::io::Error::other("xdns udp relay got raw data"))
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
