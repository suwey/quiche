//! XDNS outbound: DNS-tunnel client sessions.
//!
//! One `dial()` spawns one session (one ClientID, one ARQ stream) and
//! returns a [`StreamRelay`] front-end; `dial_udp` returns a
//! [`UotPacketRelay`](crate::protocol::uot::UotPacketRelay) over the same
//! stream shape. All sessions of this client share one resolver pool and
//! one response dispatcher that routes answers to sessions by ClientID.
//!
//! The session loop itself lives in
//! [`crate::outbound::carrier_session`]; this module is its DNS carrier:
//! uplink frames are sealed, encoded into the question name and sent as
//! queries; responses are routed to sessions by the dispatcher (spawned in
//! [`XdnsOutboundClient::from_config`]) after suffix-matching the question
//! name against the tunnel domains. Downlink is pulled on Xray's poll
//! cadence (500ms → ×2 → 10s, `extra_poll` after writes); DATA queries carry
//! the cumulative ACK, POLL queries add up-to-8 SACK ranges.

pub mod resolver;

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::mpsc;
use tokio::sync::Mutex;

use crate::inbound::Destination;
use crate::config::OutboundConfig;
use crate::outbound::registry::ConfigError;
use crate::protocol::carrier::seal_frame;
use crate::protocol::carrier::session_keys;
use crate::protocol::carrier::SessionCipher;
use crate::protocol::carrier::UplinkFrame;
use crate::protocol::carrier::NONCE_C2S;
use crate::protocol::carrier::NONCE_S2C;
use crate::protocol::carrier::QUERY_OVERHEAD;
use crate::protocol::uot::UotPacketRelay;
use crate::protocol::xdns::build_tunnel_query;
use crate::protocol::xdns::new_client_id;
use crate::protocol::xdns::qtype_code;
use crate::protocol::xdns::INIT_POLL_DELAY;
use crate::protocol::xdns::MAX_POLL_DELAY;
use crate::protocol::xdns::POLL_DELAY_MULTIPLIER;
use crate::protocol::xdns::XdnsDomain;
use crate::relay::PacketRelay;
use crate::relay::StreamRelay;
use crate::outbound::carrier_session::spawn_session;
use crate::outbound::carrier_session::ClientStreamRelay;
use crate::outbound::carrier_session::MODE_TCP;
use crate::outbound::carrier_session::MODE_UDP;
use crate::outbound::carrier_session::Downlink;
use crate::outbound::carrier_session::Recv;
use crate::outbound::carrier_session::SessionCarrier;

use resolver::ResolverPool;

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
        let min_cap = self
            .shared
            .domains
            .iter()
            .map(|d| d.cap)
            .min()
            .unwrap_or(0);
        let chunk_size = min_cap.saturating_sub(QUERY_OVERHEAD).max(1);
        let (resp_tx, resp_rx) = mpsc::channel::<Vec<u8>>(64);

        spawn_session(
            client_id,
            XdnsCarrier {
                domains: self.shared.domains.clone(),
                pool: self.shared.pool.clone(),
                sessions: Arc::clone(&self.shared.sessions),
                client_id,
                c2s: SessionCipher::new(&c2s_key, NONCE_C2S, &client_id),
                s2c: SessionCipher::new(&s2c_key, NONCE_S2C, &client_id),
                resp_tx,
                resp_rx,
                tx_counter: 0,
                extra_poll: self.extra_poll,
                poll_delay: INIT_POLL_DELAY,
            },
            chunk_size,
            mode,
            dest,
        )
    }
}

/// The DNS half of a session: turns uplink frames into tunnel queries and
/// tunnel answers into downlink batches.
struct XdnsCarrier {
    domains: Vec<XdnsDomain>,
    pool: ResolverPool,
    sessions: SessionsMap,
    client_id: [u8; 8],
    c2s: SessionCipher,
    s2c: SessionCipher,
    /// Registered with the dispatcher while the session runs.
    resp_tx: mpsc::Sender<Vec<u8>>,
    /// Answers routed here by the dispatcher.
    resp_rx: mpsc::Receiver<Vec<u8>>,
    tx_counter: u64,
    extra_poll: u8,
    /// Current poll cadence; doubles per silent poll, reset by downlink.
    poll_delay: Duration,
}

#[async_trait]
impl SessionCarrier for XdnsCarrier {
    /// DATA/FIN carry only the cumulative ACK; POLL adds SACK ranges.
    fn ack_window(&self, pull: bool) -> u8 {
        if pull {
            8
        } else {
            0
        }
    }

    /// Send one frame through a random domain/qtype (Xray client.go:120).
    async fn send_frame(&mut self, frame: &UplinkFrame) {
        let domain = &self.domains[rand_index(self.domains.len())];
        let dns_type = *domain
            .types
            .get(rand_index(domain.types.len()))
            .unwrap_or(&crate::protocol::xdns::DNS_TYPE_TXT);
        let Some(qcode) = qtype_code(dns_type) else {
            return;
        };
        self.tx_counter = self.tx_counter.wrapping_add(1);
        // The low two bits of the wire ClientID carry the query type; the
        // server's records are sealed with that same wire ID as AAD.
        let mut wire_id = self.client_id;
        wire_id[0] |= qcode & 0x03;
        let Some(wire) =
            seal_frame(&self.c2s, &wire_id, frame, self.tx_counter)
        else {
            return;
        };
        let Some(qname) = domain.encode(&wire) else {
            log::debug!("xdns session: query payload exceeds domain capacity");
            return;
        };
        let query = build_tunnel_query(&qname, dns_type, domain.edns0);
        self.pool.send(query).await;
    }

    async fn recv(&mut self) -> Recv {
        match self.resp_rx.recv().await {
            Some(raw) => match self.decode(&raw) {
                Some(downlink) => Recv::Batch(downlink),
                None => Recv::Ignored,
            },
            None => Recv::Closed, // dispatcher gone: client dropped
        }
    }

    fn open_record(
        &self, aad: &[u8; 8], counter: u64, ciphertext: &[u8],
    ) -> Result<Vec<u8>, ()> {
        self.s2c
            .open_with_aad(counter, ciphertext, aad)
            .map_err(|_| ())
    }

    fn first_pull_after(&self) -> Duration {
        self.poll_delay
    }

    fn on_pull_due(&mut self) -> Duration {
        let delay = self.poll_delay;
        self.poll_delay = Duration::from_secs_f64(
            (self.poll_delay.as_secs_f64() * POLL_DELAY_MULTIPLIER)
                .min(MAX_POLL_DELAY.as_secs_f64()),
        );
        delay
    }

    /// extraPoll: additional pulls right after a write (Xray client.go:377-379).
    fn extra_pulls(&self) -> usize {
        self.extra_poll as usize
    }

    fn after_downlink(&mut self) -> Option<Duration> {
        self.poll_delay = INIT_POLL_DELAY;
        Some(INIT_POLL_DELAY)
    }

    async fn started(&mut self) {
        // Registered before the first query goes out, so no answer can
        // arrive for a session the dispatcher does not know.
        self.sessions
            .lock()
            .await
            .insert(self.client_id, self.resp_tx.clone());
    }

    async fn finished(&mut self) {
        self.sessions.lock().await.remove(&self.client_id);
    }
}

impl XdnsCarrier {
    /// Validate a routed DNS answer and decode its payload (Xray
    /// client.go:220-286): QR=1, RCODE=0, question under a tunnel domain,
    /// type bits matching the wire ClientID.
    fn decode(&self, raw: &[u8]) -> Option<Downlink> {
        if raw.len() < 12 || raw[2] & 0x80 == 0 || raw[3] & 0x0F != 0 {
            return None;
        }
        let (name, qtype) = response_question(raw)?;
        let domain = self.domains.iter().find(|d| d.is_domain(&name))?;
        let payload = domain.decode(&name)?;
        if payload.len() < 8 {
            return None;
        }
        let mut wire_id = [0u8; 8];
        wire_id.copy_from_slice(&payload[..8]);
        if qtype_code(qtype) != Some(wire_id[0] & 0x03) {
            return None;
        }
        let batch = crate::protocol::xdns::resp::decode_answer(raw, qtype)?;
        Some(Downlink { batch, aad: wire_id })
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
