//! XDNS outbound: DNS-tunnel client sessions.
//!
//! One `dial()` spawns one session (one ClientID, one ARQ stream) and
//! returns a [`StreamRelay`] front-end; `dial_udp` returns a
//! [`UotPacketRelay`](crate::protocol::uot::UotPacketRelay) over the same
//! stream shape. All sessions of this client share one resolver pool and
//! one response dispatcher that routes answers to sessions by ClientID.
//!
//! The session loop (see [`session`]) owns the ARQ sender/receiver, the
//! AEAD ciphers, and Xray's poll pump (500ms → ×2 → 10s, `extra_poll`
//! after writes); uplink DATA queries carry cumulative ACKs, POLL queries
//! add up-to-8 SACK ranges. Responses are routed to sessions by the
//! dispatcher (spawned in [`XdnsOutboundClient::from_config`]) after
//! suffix-matching the question name against the tunnel domains.

pub mod resolver;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use async_trait::async_trait;
use tokio::sync::mpsc;
use tokio::sync::Mutex;

use crate::inbound::Destination;
use crate::config::OutboundConfig;
use crate::outbound::registry::ConfigError;
use crate::protocol::carrier::encode_dest;
use crate::protocol::carrier::seal_frame;
use crate::protocol::carrier::SessionCipher;
use crate::protocol::carrier::session_keys;
use crate::protocol::carrier::split_records;
use crate::protocol::carrier::FLAG_DATA;
use crate::protocol::carrier::FLAG_FIN;
use crate::protocol::carrier::FLAG_POLL;
use crate::protocol::carrier::NONCE_C2S;
use crate::protocol::carrier::NONCE_S2C;
use crate::protocol::carrier::QUERY_OVERHEAD;
use crate::protocol::carrier::SESSION_IDLE_TIMEOUT;
use crate::protocol::carrier::UplinkFrame;
use crate::protocol::uot::UotPacketRelay;
use crate::protocol::xdns::build_tunnel_query;
use crate::protocol::xdns::new_client_id;
use crate::protocol::xdns::qtype_code;
use crate::protocol::xdns::INIT_POLL_DELAY;
use crate::protocol::xdns::XdnsDomain;
use crate::relay::PacketRelay;
use crate::relay::StreamRelay;

use resolver::ResolverPool;

/// Session stream prelude: version, mode, and (TCP only) the SOCKS-encoded
/// target; UDP sessions carry UoT frames with per-packet targets.
const STREAM_VERSION: u8 = 0x01;
const MODE_TCP: u8 = 0x01;
const MODE_UDP: u8 = 0x02;

/// Control messages from the relay front-end to the session task.
#[derive(Debug)]
enum Ctrl {
    /// App closed the write side ([`StreamRelay::shutdown`]).
    Fin,
}

type SessionsMap = Arc<Mutex<HashMap<[u8; 8], mpsc::Sender<Vec<u8>>>>>;

/// Shared client state: resolver pool + the dispatcher's routing table.
struct ClientShared {
    domains: Vec<XdnsDomain>,
    password: String,
    pool: ResolverPool,
    sessions: SessionsMap,
    /// Abort handle for the response dispatcher.
    dispatcher: tokio::task::AbortHandle,
}

pub struct XdnsOutboundClient {
    shared: Arc<ClientShared>,
    extra_poll: u8,
}

impl XdnsOutboundClient {
    /// Build from one or more xdns outbound configs. The FIRST config is
    /// the primary (its domains + password bind the session keys);
    /// resolvers from all configs are merged into one pool.
    pub fn from_config(
        configs: Vec<&OutboundConfig>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let Some(primary) = configs.first() else {
            return Err("xdns: no outbound config".into());
        };
        if configs.len() > 1 {
            log::warn!(
                "xdns: multiple xdns outbounds found; using the first ('{:?}') as primary",
                primary.tag
            );
        }

        let password = primary.password.clone().ok_or_else(|| {
            Box::new(ConfigError {
                key: "outbound.xdns.password_required",
                detail: "xdns outbound requires `password`".to_string(),
            }) as Box<dyn std::error::Error>
        })?;

        let mut domains = Vec::new();
        for cfg in &primary.xdns_domains {
            let cfg = cfg.clone().validated()?;
            for name in &cfg.names {
                domains.push(XdnsDomain::new(name, &cfg)?);
            }
        }
        if domains.is_empty() {
            return Err(Box::new(ConfigError {
                key: "outbound.xdns.domains_required",
                detail: "xdns outbound requires at least one [[xdns_domains]] entry"
                    .to_string(),
            }));
        }

        // Merge resolvers from every config. Workers publish answers on
        // the pool's shared response stream; the dispatcher routes them to
        // sessions by ClientID.
        let mut resolver_cfgs = Vec::new();
        for cfg in &configs {
            resolver_cfgs.extend(cfg.xdns_resolvers.iter().cloned());
        }
        let (pool, mut resp_rx) = ResolverPool::new(&resolver_cfgs)?;
        let sessions: SessionsMap = Arc::new(Mutex::new(HashMap::new()));

        // Dispatcher task: suffix-match the question name against the
        // tunnel domains, decode the QNAME payload, and hand the raw
        // response to the owning session. Also marks resolver successes
        // (pending-count reset) and drops responses for unknown sessions.
        let domains_for_dispatcher = domains.clone();
        let sessions_for_dispatcher = Arc::clone(&sessions);
        let pool_for_dispatcher = pool.clone();
        let dispatcher = tokio::spawn(async move {
            while let Some((idx, raw)) = resp_rx.recv().await {
                let Some((name, _qtype)) = response_question(&raw) else {
                    continue;
                };
                let Some(domain) =
                    domains_for_dispatcher.iter().find(|d| d.is_domain(&name))
                else {
                    continue;
                };
                let Some(payload) = domain.decode(&name) else {
                    continue;
                };
                if payload.len() < 8 {
                    continue;
                }
                let mut cid = [0u8; 8];
                cid.copy_from_slice(&payload[..8]);
                cid[0] &= crate::protocol::xdns::CLIENT_ID_MASK;
                pool_for_dispatcher.mark_success(idx);
                let tx =
                    sessions_for_dispatcher.lock().await.get(&cid).cloned();
                if let Some(tx) = tx
                    && tx.send(raw).await.is_err()
                {
                    sessions_for_dispatcher.lock().await.remove(&cid);
                }
            }
        });

        let extra_poll =
            primary.xdns_extra_poll.min(crate::protocol::xdns::EXTRA_POLL_MAX);

        Ok(Self {
            shared: Arc::new(ClientShared {
                domains,
                password,
                pool,
                sessions,
                dispatcher: dispatcher.abort_handle(),
            }),
            extra_poll,
        })
    }

    /// Spawn one session; returns the stream front-end.
    fn spawn_session(
        &self, mode: u8, dest: Option<&Destination>,
    ) -> ClientStreamRelay {
        let client_id = new_client_id();
        let (c2s_key, s2c_key) =
            session_keys("xdns", &self.shared.password, &client_id);
        let c2s = SessionCipher::new(&c2s_key, NONCE_C2S, &client_id);
        let s2c = SessionCipher::new(&s2c_key, NONCE_S2C, &client_id);

        let (app_tx, app_rx) = mpsc::channel::<Vec<u8>>(64);
        let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(64);
        let (ctrl_tx, ctrl_rx) = mpsc::channel::<Ctrl>(8);
        let (resp_tx, resp_rx) = mpsc::channel::<Vec<u8>>(64);
        let error = Arc::new(std::sync::Mutex::new(None::<String>));

        // Register for dispatcher routing.
        let shared = Arc::clone(&self.shared);
        let client_id_reg = client_id;
        tokio::spawn(async move {
            shared
                .sessions
                .lock()
                .await
                .insert(client_id_reg, resp_tx);
        });

        let min_cap = self
            .shared
            .domains
            .iter()
            .map(|d| d.cap)
            .min()
            .unwrap_or(0);
        let chunk_size = min_cap.saturating_sub(QUERY_OVERHEAD).max(1);

        let mut task = ClientSessionTask {
            client_id,
            domains: self.shared.domains.clone(),
            pool: self.shared.pool.clone(),
            sessions: Arc::clone(&self.shared.sessions),
            c2s,
            s2c,
            tx_counter: 0,
            sender: crate::protocol::carrier::ArqSender::new(chunk_size),
            receiver: crate::protocol::carrier::ArqReceiver::new(),
            resp_rx,
            app_rx,
            ctrl_rx,
            data_tx,
            error: Arc::clone(&error),
            extra_poll: self.extra_poll,
            poll_delay: INIT_POLL_DELAY,
            last_activity: Instant::now(),
            closed_writing: false,
            prelude: Some(prelude(mode, dest)),
        };
        tokio::spawn(async move {
            task.run().await;
        });

        ClientStreamRelay {
            app_tx,
            data_rx,
            ctrl_tx,
            error,
        }
    }
}

/// First bytes of the session stream: version, mode, and (TCP only) the
/// SOCKS-encoded target.
fn prelude(mode: u8, dest: Option<&Destination>) -> Vec<u8> {
    let mut v = vec![STREAM_VERSION, mode];
    if let Some(d) = dest {
        v.extend_from_slice(&encode_dest(d));
    }
    v
}

// ---------------------------------------------------------------------------
// Session task
// ---------------------------------------------------------------------------

struct ClientSessionTask {
    client_id: [u8; 8],
    domains: Vec<XdnsDomain>,
    pool: ResolverPool,
    sessions: SessionsMap,
    c2s: SessionCipher,
    s2c: SessionCipher,
    tx_counter: u64,
    sender: crate::protocol::carrier::ArqSender,
    receiver: crate::protocol::carrier::ArqReceiver,
    resp_rx: mpsc::Receiver<Vec<u8>>,
    app_rx: mpsc::Receiver<Vec<u8>>,
    ctrl_rx: mpsc::Receiver<Ctrl>,
    data_tx: mpsc::Sender<Vec<u8>>,
    error: Arc<std::sync::Mutex<Option<String>>>,
    extra_poll: u8,
    poll_delay: Duration,
    last_activity: Instant,
    closed_writing: bool,
    prelude: Option<Vec<u8>>,
}

impl ClientSessionTask {
    fn set_error(&self, e: String) {
        *self.error.lock().unwrap() = Some(e);
    }

    /// Send one frame through a random domain/qtype (Xray client.go:120).
    async fn send_frame(&mut self, frame: UplinkFrame) {
        let d_idx = rand_index(self.domains.len());
        let domain = &self.domains[d_idx];
        let dns_type = *domain
            .types
            .get(rand_index(domain.types.len()))
            .unwrap_or(&crate::protocol::xdns::DNS_TYPE_TXT);
        let Some(qcode) = qtype_code(dns_type) else {
            return;
        };
        self.tx_counter = self.tx_counter.wrapping_add(1);
        let mut wire_id = self.client_id;
        wire_id[0] |= qcode & 0x03;
        let Some(wire) =
            seal_frame(&self.c2s, &wire_id, &frame, self.tx_counter) else {
            return;
        };
        let Some(qname) = domain.encode(&wire) else {
            log::debug!("xdns session: query payload exceeds domain capacity");
            return;
        };
        let query = build_tunnel_query(&qname, dns_type, domain.edns0);
        self.pool.send(query).await;
    }

    async fn run(&mut self) {
        // The stream prelude (version/mode/dest) goes out as the very
        // first DATA chunk, before any app bytes.
        if let Some(prelude) = self.prelude.take() {
            for (seq, chunk) in self.sender.push_write(&prelude) {
                self.sender.on_sent(seq, chunk.clone());
                self.send_data_frame(seq, chunk).await;
            }
        }

        let mut next_poll = Instant::now() + self.poll_delay;
        let mut next_rto = Instant::now() + Duration::from_millis(200);

        loop {
            if self.closed_writing
                && self.sender.is_drained()
                && self.receiver.at_eof()
            {
                break;
            }
            if self.last_activity.elapsed() > SESSION_IDLE_TIMEOUT {
                self.set_error("session idle timeout".into());
                break;
            }

            tokio::select! {
                biased;

                ctrl = self.ctrl_rx.recv(), if !self.closed_writing => {
                    match ctrl {
                        Some(Ctrl::Fin) | None => {
                            self.closed_writing = true;
                            self.sender.mark_fin();
                            if let Some(fin) = self.sender.fin_seq() {
                                self.sender.on_sent(fin, Vec::new());
                                self.send_fin_frame(fin).await;
                            }
                        },
                    }
                },

                data = self.app_rx.recv(), if self.sender.window_open() && !self.closed_writing => {
                    match data {
                        Some(bytes) => {
                            self.last_activity = Instant::now();
                            for (seq, chunk) in self.sender.push_write(&bytes)
                            {
                                self.sender.on_sent(seq, chunk.clone());
                                self.send_data_frame(seq, chunk).await;
                            }
                            // extraPoll: additional pulls right after a
                            // write (Xray client.go:377-379).
                            for _ in 0..self.extra_poll {
                                self.send_poll().await;
                            }
                        },
                        None => {
                            // Front-end dropped without shutdown — treat
                            // as Fin so the peer sees a clean EOF.
                            self.closed_writing = true;
                            self.sender.mark_fin();
                            if let Some(fin) = self.sender.fin_seq() {
                                self.sender.on_sent(fin, Vec::new());
                                self.send_fin_frame(fin).await;
                            }
                        },
                    }
                },

                resp = self.resp_rx.recv() => {
                    match resp {
                        Some(raw) => {
                            self.last_activity = Instant::now();
                            if self.process_response(&raw).await > 0 {
                                self.poll_delay = INIT_POLL_DELAY;
                                next_poll = Instant::now() + self.poll_delay;
                            }
                        },
                        None => break, // dispatcher gone: client dropped
                    }
                },

                _ = tokio::time::sleep_until(next_poll.into()) => {
                    self.send_poll().await;
                    next_poll = Instant::now() + self.poll_delay;
                    self.poll_delay = Duration::from_secs_f64(
                        (self.poll_delay.as_secs_f64() * crate::protocol::xdns::POLL_DELAY_MULTIPLIER)
                            .min(crate::protocol::xdns::MAX_POLL_DELAY.as_secs_f64()),
                    );
                },

                _ = tokio::time::sleep_until(next_rto.into()) => {
                    next_rto = Instant::now() + Duration::from_millis(200);
                    for (seq, bytes) in self.sender.pop_retransmits() {
                        self.send_data_frame(seq, bytes).await;
                    }
                },
            }
        }

        // Unregister from the dispatcher; dropping data_tx signals EOF to
        // the relay front-end.
        self.sessions.lock().await.remove(&self.client_id);
    }

    async fn send_data_frame(&mut self, seq: u32, payload: Vec<u8>) {
        let (ack, sack) = self.receiver.ack_state(0);
        let frame = UplinkFrame {
            client_id: self.client_id,
            qtype_code: 0,
            flags: FLAG_DATA,
            seq,
            ack_cum: ack,
            sack,
            payload,
        };
        self.send_frame(frame).await;
    }

    async fn send_fin_frame(&mut self, fin_seq: u32) {
        let (ack, sack) = self.receiver.ack_state(0);
        let frame = UplinkFrame {
            client_id: self.client_id,
            qtype_code: 0,
            flags: FLAG_FIN,
            seq: fin_seq,
            ack_cum: ack,
            sack,
            payload: Vec::new(),
        };
        self.send_frame(frame).await;
    }

    async fn send_poll(&mut self) {
        let (ack, sack) = self.receiver.ack_state(8);
        let frame = UplinkFrame {
            client_id: self.client_id,
            qtype_code: 0,
            flags: FLAG_POLL,
            seq: 0,
            ack_cum: ack,
            sack,
            payload: Vec::new(),
        };
        self.send_frame(frame).await;
    }

    /// Validate + decrypt a raw response. Returns the number of downlink
    /// records carried (drives the poll-backoff reset).
    async fn process_response(&mut self, raw: &[u8]) -> usize {
        // Header validation (Xray client.go:220-286): QR=1, RCODE=0,
        // TC clear.
        if raw.len() < 12 || raw[2] & 0x80 == 0 || raw[3] & 0x0F != 0 {
            return 0;
        }
        let Some((name, qtype)) = response_question(raw) else {
            return 0;
        };
        let Some(domain) = self.domains.iter().find(|d| d.is_domain(&name))
        else {
            return 0;
        };
        let Some(payload) = domain.decode(&name) else {
            return 0;
        };
        if payload.len() < 8 {
            return 0;
        }
        let mut wire_id = [0u8; 8];
        wire_id.copy_from_slice(&payload[..8]);
        let qcode = wire_id[0] & 0x03;
        if qtype_code(qtype) != Some(qcode) {
            return 0;
        }
        let Some(batch) = crate::protocol::xdns::resp::decode_answer(raw, qtype)
        else {
            return 0;
        };
        // Apply the server's ACK of our uplink.
        self.sender.on_ack(batch.ack_cum, &batch.sack);
        // Decrypt + feed downlink records.
        let Some(records) = split_records(&batch.blob) else {
            return 0;
        };
        let mut count = 0usize;
        for (seq, record) in records {
            if record.len() < 8 {
                return count;
            }
            let counter = u64::from_be_bytes(record[..8].try_into().unwrap());
            let Ok(plaintext) =
                self.s2c.open_with_aad(counter, &record[8..], &wire_id)
            else {
                return count;
            };
            if plaintext.is_empty() {
                continue;
            }
            let flags = plaintext[0];
            let data = plaintext[1..].to_vec();
            if flags & FLAG_FIN != 0 {
                self.receiver.on_fin(seq);
            }
            if flags & FLAG_DATA != 0 {
                for chunk in self.receiver.feed(seq, data) {
                    if self.data_tx.send(chunk).await.is_err() {
                        return count;
                    }
                }
            }
            count += 1;
        }
        count
    }
}

/// Extract `(question name, qtype)` from a raw DNS response.
fn response_question(resp: &[u8]) -> Option<(String, u16)> {
    if resp.len() < 12 {
        return None;
    }
    let qd = u16::from_be_bytes([resp[4], resp[5]]) as usize;
    if qd != 1 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels: Vec<String> = Vec::new();
    loop {
        let len = *resp.get(pos)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 {
            return None;
        }
        labels
            .push(String::from_utf8_lossy(resp.get(pos..pos + len)?).to_string());
        pos += len;
    }
    if pos + 4 > resp.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([resp[pos], resp[pos + 1]]);
    Some((labels.join("."), qtype))
}

/// Random index in `0..n`.
fn rand_index(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).expect("getrandom: system CSPRNG failed");
    (u32::from_be_bytes(b) as usize) % n
}

// ---------------------------------------------------------------------------
// StreamRelay front-end
// ---------------------------------------------------------------------------

pub struct ClientStreamRelay {
    app_tx: mpsc::Sender<Vec<u8>>,
    data_rx: mpsc::Receiver<Vec<u8>>,
    ctrl_tx: mpsc::Sender<Ctrl>,
    error: Arc<std::sync::Mutex<Option<String>>>,
}

impl ClientStreamRelay {
    fn take_error(&self) -> Option<String> {
        self.error.lock().unwrap().take()
    }
}

#[async_trait]
impl StreamRelay for ClientStreamRelay {
    async fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if let Some(e) = self.take_error() {
            return Err(std::io::Error::other(e));
        }
        match self.data_rx.recv().await {
            Some(chunk) => {
                // Session chunks are capped at min-domain-cap minus
                // overhead (~112B), far below the 16 KiB relay buffers.
                let n = chunk.len().min(buf.len());
                buf[..n].copy_from_slice(&chunk[..n]);
                Ok(n)
            },
            None => Ok(0), // session ended: EOF
        }
    }

    async fn write(&mut self, buf: &[u8]) -> std::io::Result<()> {
        if let Some(e) = self.take_error() {
            return Err(std::io::Error::other(e));
        }
        self.app_tx
            .send(buf.to_vec())
            .await
            .map_err(|_| std::io::Error::other("xdns session ended"))
    }

    async fn shutdown(&mut self) -> std::io::Result<()> {
        let _ = self.ctrl_tx.send(Ctrl::Fin).await;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// OutboundClient impl
// ---------------------------------------------------------------------------

#[async_trait]
impl crate::outbound::OutboundClient for XdnsOutboundClient {
    fn background_abort_handles(&self) -> Vec<tokio::task::AbortHandle> {
        vec![self.shared.dispatcher.clone()]
    }

    async fn dial(
        &self, dest: &Destination,
    ) -> Result<Box<dyn StreamRelay>, Box<dyn std::error::Error>> {
        let relay = self.spawn_session(MODE_TCP, Some(dest));
        Ok(Box::new(relay))
    }

    async fn dial_udp(
        &self, _initial_dest: &Destination,
    ) -> Result<Box<dyn PacketRelay>, Box<dyn std::error::Error>> {
        let relay = self.spawn_session(MODE_UDP, None);
        Ok(Box::new(UotPacketRelay::new(relay)))
    }

    async fn test_latency(&self, _url: &str) -> Option<u64> {
        // A DNS tunnel answers on poll cadence; a TLS-ClientHello probe
        // would measure poll backoff, not latency. Opt out (like
        // direct/quic/ssh).
        None
    }
}
