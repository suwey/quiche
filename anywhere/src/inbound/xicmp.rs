//! XICMP inbound: the ICMP-echo tunnel server.
//!
//! Listens on a raw ICMP socket and answers tunnel echo requests exactly
//! like the host kernel would answer pings — except the reply data
//! carries the tunnel's ACK block and downlink records instead of
//! echoing the request (which is precisely how the client tells tunnel
//! replies from kernel auto-replies apart).
//!
//! Downlink records live until the client ACKs them (retransmission on
//! the next request, RTO 1.2s), superseding Xray's record-expiry drop:
//! an expired record still drops queued data, but ACKed state survives
//! via the ARQ bookkeeping.
//!
//! Sessions surface as [`InboundConn::Tcp`] after the stream prelude
//! (`version | mode | SOCKS dest`); UDP sessions parse UoT associate
//! frames and surface as [`InboundConn::Udp`]. Virtual source address:
//! `fd00:0000:0000:0000:<clientID>` (Xray `server_oob.go:22-31`).

use std::collections::BTreeMap;
use std::collections::HashMap;
use std::collections::VecDeque;
use std::net::IpAddr;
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
use crate::outbound::xicmp::carrier::EchoCarrier;
use crate::outbound::xicmp::carrier::IcmpCarrier;
use crate::protocol::carrier::join_records;
use crate::protocol::carrier::parse_dest;
use crate::protocol::carrier::open_frame;
use crate::protocol::carrier::ArqReceiver;
use crate::protocol::carrier::DownlinkBatch;
use crate::protocol::carrier::FLAG_DATA;
use crate::protocol::carrier::FLAG_FIN;
use crate::protocol::uot::uot_encode_associate_packet;
use crate::protocol::uot::uot_try_parse_associate_packet;
use crate::protocol::xicmp::RECORD_EXPIRY;
use crate::protocol::xicmp::RECORD_GC_INTERVAL;
use crate::relay::PacketRelay;
use crate::relay::StreamRelay;

/// Downlink record plaintext chunk size (xdns parity).
const DOWNLINK_CHUNK: usize = 192;
/// Downlink retransmission timeout.
const DOWNLINK_RTO: Duration = Duration::from_millis(1200);
/// Reply data budget: keep one echo comfortably under 1500 MTU.
const REPLY_DATA_MAX: usize = 1200;

/// Session stream prelude version byte (must match the client).
const STREAM_VERSION: u8 = 0x01;
/// Uplink session mode: TCP stream with a SOCKS target prelude.
const MODE_TCP: u8 = 0x01;
/// Uplink session mode: UoT associate frames follow.
const MODE_UDP: u8 = 0x02;

type SessionMap = Arc<Mutex<HashMap<[u8; 8], SessionRef>>>;
type SessionRef = Arc<Mutex<ServerSession>>;

pub struct XicmpInbound {
    conn_rx: mpsc::Receiver<InboundConn>,
}

impl XicmpInbound {
    /// Create the inbound from config. Requires `listen` (a literal IP —
    /// ICMP has no ports; the port component is syntactically required by
    /// the shared field but ignored) and `[[users]]` passwords. Optional
    /// `xicmp_ips` = client source-IP whitelist (exact match, Xray
    /// `server_oob.go:163-172`).
    pub fn from_config(
        config: &InboundConfig, passwords: Vec<String>,
    ) -> Option<Self> {
        let listen = config.listen.as_ref()?;
        if passwords.is_empty() {
            log::warn!("xicmp inbound: no [[users]] passwords configured");
            return None;
        }
        let bind: IpAddr = listen
            .rsplit_once(':')
            .map(|(host, _)| host.to_string())
            .unwrap_or_else(|| listen.clone())
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .ok()?;
        let whitelist: Vec<IpAddr> = config
            .xicmp_ips
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();

        let (conn_tx, conn_rx) = mpsc::channel(256);

        tokio::spawn(async move {
            let carrier: Arc<dyn EchoCarrier> = match IcmpCarrier::new_server(&[bind]) {
                Ok(c) => Arc::new(c),
                Err(e) => {
                    log::error!(
                        "xicmp inbound: failed to bind ICMP {bind} (raw sockets \
                         require root/CAP_NET_RAW): {e}"
                    );
                    return;
                },
            };
            log::info!("xicmp inbound listening on ICMP {bind}");
            Self::run(carrier, whitelist, passwords, conn_tx).await;
        });

        Some(Self { conn_rx })
    }

    /// Test seam: run the server over an injected carrier (e.g. a UDP
    /// echo shim) instead of a privileged raw ICMP socket.
    #[doc(hidden)]
    pub fn from_carrier(
        carrier: Arc<dyn EchoCarrier>, whitelist: Vec<IpAddr>,
        passwords: Vec<String>,
    ) -> Self {
        let (conn_tx, conn_rx) = mpsc::channel(256);
        tokio::spawn(Self::run(carrier, whitelist, passwords, conn_tx));
        Self { conn_rx }
    }

    async fn run(
        carrier: Arc<dyn EchoCarrier>, whitelist: Vec<IpAddr>,
        passwords: Vec<String>, conn_tx: mpsc::Sender<InboundConn>,
    ) {

        let sessions: SessionMap = Arc::new(Mutex::new(HashMap::new()));
        let passwords = Arc::new(passwords);
        let whitelist = Arc::new(whitelist);

        // Record + session GC.
        {
            let sessions = Arc::clone(&sessions);
            tokio::spawn(async move {
                let mut tick = tokio::time::interval(RECORD_GC_INTERVAL);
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
                                        st.last_seen.elapsed() > RECORD_EXPIRY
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

        let mut buf = vec![0u8; 8192];
        loop {
            let (id, seq, n, src) = match carrier.recv(&mut buf).await {
                Ok(v) => v,
                Err(e) => {
                    log::warn!("xicmp inbound: recv error: {e}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                },
            };
            let data = &buf[..n];
            // Minimum frame: ClientID(8) + counter(8) + tag(16) — anything
            // shorter cannot carry a record (Xray `server_oob.go:159-161`
            // requires ≥1 payload byte).
            if data.len() < 32 {
                continue;
            }
            // Source whitelist (exact match, Xray parity).
            if !whitelist.is_empty() && !whitelist.contains(&src) {
                log::debug!("xicmp inbound: dropped non-whitelisted {src}");
                continue;
            }

            if let Err(e) = Self::process(
                id, seq, data, src, &passwords, &sessions, &carrier, &conn_tx,
            )
            .await
            {
                log::debug!("xicmp inbound: query rejected: {e}");
            }
        }
    }

    /// Process one echo request and build the echo reply data (None = no
    /// reply — e.g. password mismatch, which must look like no tunnel).
    #[allow(clippy::too_many_arguments)]
    async fn process(
        id: u16, seq: u16, data: &[u8], src: IpAddr, passwords: &[String],
        sessions: &SessionMap, carrier: &Arc<dyn EchoCarrier>,
        conn_tx: &mpsc::Sender<InboundConn>,
    ) -> Result<(), String> {
        let wire_id: [u8; 8] = data[..8].try_into().unwrap();
        let client_id = wire_id;
        let body = &data[8..];

        // Get or create the session; the password is discovered by
        // attempting decryption of the first record. The lookup guard
        // must drop before the create path re-locks the map.
        let existing = sessions.lock().await.get(&client_id).cloned();
        let session = match existing {
            Some(s) => s,
            None => {
                let mut created: Option<SessionRef> = None;
                for pw in passwords {
                    let (c2s_key, s2c_key) =
                        crate::protocol::carrier::session_keys("xicmp", pw, &client_id);
                    let rx_cipher = crate::protocol::carrier::SessionCipher::new(
                        &c2s_key, crate::protocol::carrier::NONCE_C2S, &client_id,
                    );
                    if body.len() >= 8 {
                        let counter =
                            u64::from_be_bytes(body[..8].try_into().unwrap());
                        if rx_cipher
                            .open_with_aad(counter, &body[8..], &wire_id)
                            .is_ok()
                        {
                            created = Some(Arc::new(Mutex::new(
                                ServerSession::new(
                                    client_id,
                                    rx_cipher,
                                    crate::protocol::carrier::SessionCipher::new(
                                        &s2c_key,
                                        crate::protocol::carrier::NONCE_S2C,
                                        &client_id,
                                    ),
                                ),
                            )));
                            break;
                        }
                    }
                }
                let Some(s) = created else {
                    return Err("unknown client (password mismatch)".into());
                };
                sessions.lock().await.insert(client_id, Arc::clone(&s));
                s
            },
        };

        let mut st = session.lock().await;
        st.last_seen = Instant::now();

        // Decrypt the uplink frame.
        let frame = open_frame(&st.rx_cipher, &wire_id, body)?;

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

        // Downlink packing: retransmit pass (RTO-expired un-ACKed records)
        // then new records, within the reply data budget.
        let mut budget = REPLY_DATA_MAX.saturating_sub(5 + 8 * 8);
        let mut records: Vec<(u32, Vec<u8>)> = Vec::new();
        let rto_expired: Vec<u32> = st
            .sent
            .iter()
            .filter(|(_, (_, at))| at.elapsed() >= DOWNLINK_RTO)
            .map(|(s, _)| *s)
            .collect();
        for s in rto_expired {
            let Some((plaintext, at)) = st.sent.get_mut(&s) else {
                continue;
            };
            if wire_len_of(plaintext.len()) > budget {
                break;
            }
            *at = Instant::now();
            let plaintext = plaintext.clone();
            budget -= wire_len_of(plaintext.len());
            st.tx_counter = st.tx_counter.wrapping_add(1);
            let Some(ct) = st
                .tx_cipher
                .seal_with_aad(st.tx_counter, &plaintext, &wire_id)
            else {
                continue;
            };
            let mut rec = st.tx_counter.to_be_bytes().to_vec();
            rec.extend_from_slice(&ct);
            records.push((s, rec));
        }
        while let Some((_, plaintext)) = st.outgoing.front() {
            let wl = wire_len_of(plaintext.len());
            if wl > budget {
                break;
            }
            let (s, plaintext) = st.outgoing.pop_front().unwrap();
            budget -= wl;
            st.tx_counter = st.tx_counter.wrapping_add(1);
            let Some(ct) = st
                .tx_cipher
                .seal_with_aad(st.tx_counter, &plaintext, &wire_id)
            else {
                continue;
            };
            st.sent.insert(s, (plaintext.clone(), Instant::now()));
            let mut rec = st.tx_counter.to_be_bytes().to_vec();
            rec.extend_from_slice(&ct);
            records.push((s, rec));
        }
        let (ack_cum, sack) = st.rx.ack_state(8);
        let batch = DownlinkBatch {
            ack_cum,
            sack,
            blob: join_records(&records),
        };
        let reply_data = batch.to_bytes();

        // Reply through the carrier, reusing the request's id/seq (NAT
        // translates them back; multiple replies may share the same
        // id/seq — Xray parity, `server_oob.go:319`).
        carrier
            .send_to(src, id, seq, &reply_data)
            .await
            .map_err(|e| e.to_string())
    }
}

/// On-the-wire size of one record: blob seq(4) + len(2) + counter(8) +
/// ciphertext(plaintext + tag 16).
fn wire_len_of(plaintext_len: usize) -> usize {
    4 + 2 + 8 + plaintext_len + 16
}

#[async_trait]
impl Inbound for XicmpInbound {
    async fn accept(&mut self) -> Option<InboundConn> {
        self.conn_rx.recv().await
    }
}

// ---------------------------------------------------------------------------
// Server session state (xdns parity)
// ---------------------------------------------------------------------------

struct ServerSession {
    client_id: [u8; 8],
    rx: ArqReceiver,
    rx_cipher: crate::protocol::carrier::SessionCipher,
    tx_cipher: crate::protocol::carrier::SessionCipher,
    tx_counter: u64,
    outgoing: VecDeque<(u32, Vec<u8>)>,
    /// Packed-but-un-ACKed records: seq → (plaintext, last packed at).
    sent: BTreeMap<u32, (Vec<u8>, Instant)>,
    /// Downlink closed flag (FIN record queued).
    tx_fin_set: bool,
    tx_next_seq: u32,
    pending: Vec<u8>,
    header_done: bool,
    mode: Option<u8>,
    delivery: Option<mpsc::Sender<Delivery>>,
    uot_buf: Vec<u8>,
    client_fin: bool,
    last_seen: Instant,
}

enum Delivery {
    Data(Vec<u8>),
    UotFrame(Destination, Vec<u8>),
    Eof,
}

impl ServerSession {
    fn new(
        client_id: [u8; 8],
        rx_cipher: crate::protocol::carrier::SessionCipher,
        tx_cipher: crate::protocol::carrier::SessionCipher,
    ) -> Self {
        Self {
            client_id,
            rx: ArqReceiver::new(),
            rx_cipher,
            tx_cipher,
            tx_counter: 0,
            outgoing: VecDeque::new(),
            sent: BTreeMap::new(),
            tx_fin_set: false,
            tx_next_seq: 0,
            pending: Vec::new(),
            header_done: false,
            mode: None,
            delivery: None,
            uot_buf: Vec::new(),
            client_fin: false,
            last_seen: Instant::now(),
        }
    }

    async fn deliver(
        &mut self, seq: u32, data: Vec<u8>,
        conn_tx: &mpsc::Sender<InboundConn>, session: &SessionRef,
    ) {
        for chunk in self.rx.feed(seq, data) {
            self.pending.extend_from_slice(&chunk);

            if !self.header_done {
                if self.pending.len() < 2 {
                    continue;
                }
                if self.pending[0] != STREAM_VERSION {
                    log::debug!(
                        "xicmp inbound: session {} bad stream version {}",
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
                            continue;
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
                                type_: "xicmp".to_string(),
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
                        let mut initial = Destination::new(
                            crate::inbound::Address::Ipv4([0; 4]),
                            0,
                        );
                        match uot_try_parse_associate_packet(&self.uot_buf) {
                            Ok(Some((dest, range, consumed))) => {
                                initial = dest;
                                let payload = self.uot_buf[range].to_vec();
                                self.uot_buf.drain(..consumed);
                                // Send before moving `tx` into the session.
                                let _ = tx
                                    .send(Delivery::UotFrame(
                                        initial.clone(),
                                        payload,
                                    ))
                                    .await;
                            },
                            Ok(None) => {},
                            Err(e) => {
                                log::debug!(
                                    "xicmp inbound: uot parse error: {e}"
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
                                type_: "xicmp".to_string(),
                            })
                            .await;
                    },
                    m => {
                        log::debug!("xicmp inbound: unknown session mode {m}");
                        self.pending.clear();
                        continue;
                    },
                }
            }

            match self.mode {
                Some(MODE_TCP) => {
                    if !self.pending.is_empty()
                        && let Some(tx) = &self.delivery
                    {
                        let data = std::mem::take(&mut self.pending);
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
                                    && tx.send(Delivery::UotFrame(dest, payload)).await.is_err()
                                {
                                    break;
                                }
                            },
                            Ok(None) => break,
                            Err(e) => {
                                log::debug!(
                                    "xicmp inbound: uot parse error: {e}"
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
        if self.client_fin
            && self.rx.at_eof()
            && let Some(tx) = &self.delivery
        {
            let _ = tx.send(Delivery::Eof).await;
        }
    }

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

    fn queue_downlink(&mut self, data: &[u8]) -> std::io::Result<()> {
        if self.tx_fin_set {
            return Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "xicmp downlink already closed",
            ));
        }
        for chunk in data.chunks(DOWNLINK_CHUNK) {
            let s = self.tx_next_seq;
            self.tx_next_seq += 1;
            let mut plaintext = vec![FLAG_DATA];
            plaintext.extend_from_slice(chunk);
            self.outgoing.push_back((s, plaintext));
        }
        Ok(())
    }

    fn close_downlink(&mut self) {
        let s = self.tx_next_seq;
        self.tx_next_seq += 1;
        self.outgoing.push_back((s, vec![FLAG_FIN]));
        self.tx_fin_set = true;
    }
}

/// The 8-byte ClientID as a short hex string (logging helper).
fn hex_id(id: &[u8; 8]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// Virtual source address: `fd00:0000:0000:0000:<clientID>` (Xray
/// `server_oob.go:22-31`).
fn fake_source(client_id: &[u8; 8]) -> SocketAddr {
    let mut octets = [0u8; 16];
    octets[0] = 0xFD;
    octets[8..].copy_from_slice(client_id);
    SocketAddr::new(std::net::IpAddr::V6(octets.into()), 0)
}

// ---------------------------------------------------------------------------
// Relay front-ends
// ---------------------------------------------------------------------------

/// TCP relay surface.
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
                Err(std::io::Error::other("xicmp tcp stream got uot frame"))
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
                Err(std::io::Error::other("xicmp udp relay got raw data"))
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
