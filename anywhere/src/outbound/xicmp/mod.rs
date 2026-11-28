//! XICMP outbound: ICMP-echo tunnel client.
//!
//! One `dial()` spawns one session (one ClientID, one ARQ stream) and
//! returns a `StreamRelay` front-end; `dial_udp` returns a
//! `UotPacketRelay` over the same stream shape. All sessions of this client
//! share one echo carrier and one reply router ([`EchoHub`]) — the same
//! shape as the xdns resolver pool, and unlike Xray's per-dial ICMP
//! sockets. A server reply carries no ClientID (its data starts with the
//! ACK block), so the router demultiplexes by echo sequence number.
//!
//! The session loop itself lives in
//! [`crate::outbound::carrier_session`]; this module is its echo carrier.
//!
//! Frame flow (all crypto/framing in `crate::protocol::carrier`):
//! - uplink: app write → DATA frames → echo request data
//!   `clientID(8)|counter(8)|AEAD(frame)`, every frame carrying the
//!   cumulative ACK of the server's downlink records;
//! - downlink: the server packs ACK block + records into the echo reply;
//!   the client filters kernel auto-replies (data prefix == own ClientID)
//!   and pulls further batches with the activity-coupled ACK pump
//!   (300ms → ×2 → 5s cap, pulling for as long as the session lives).

pub mod carrier;

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::AtomicU16;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::mpsc;

use crate::config::OutboundConfig;
use crate::inbound::Destination;
use crate::outbound::registry::ConfigError;
use crate::outbound::carrier_session::spawn_session;
use crate::outbound::carrier_session::ClientStreamRelay;
use crate::outbound::carrier_session::MODE_TCP;
use crate::outbound::carrier_session::MODE_UDP;
use crate::outbound::carrier_session::Downlink;
use crate::outbound::carrier_session::Recv;
use crate::outbound::carrier_session::SessionCarrier;
use crate::protocol::carrier::seal_frame;
use crate::protocol::carrier::session_keys;
use crate::protocol::carrier::DownlinkBatch;
use crate::protocol::carrier::UplinkFrame;
use crate::protocol::carrier::NONCE_C2S;
use crate::protocol::carrier::NONCE_S2C;
use crate::protocol::carrier::SessionCipher;
use crate::protocol::uot::UotPacketRelay;
use crate::protocol::xicmp::new_client_id;
use crate::protocol::xicmp::ACK_PUMP_INIT;
use crate::protocol::xicmp::ACK_PUMP_MAX;
use crate::protocol::xicmp::ACK_PUMP_MULTIPLIER;
use crate::protocol::xicmp::CHUNK_SIZE;
use crate::protocol::xicmp::ECHO_DATA_MAX;
use crate::relay::PacketRelay;
use crate::relay::StreamRelay;

use carrier::EchoCarrier;

/// Opens one ICMP carrier per session (raw vs dgram sockets are decided
/// inside the factory — tests inject a loopback shim through it).
pub(crate) type CarrierFactory =
    Arc<dyn Fn() -> std::io::Result<Arc<dyn EchoCarrier>> + Send + Sync>;

pub struct XicmpOutboundClient {
    ips: Vec<IpAddr>,
    dgram: bool,
    password: String,
    carrier_factory: Option<CarrierFactory>,
    /// Built on the first dial, then shared by every session.
    hub: Mutex<Option<Arc<EchoHub>>>,
}

impl XicmpOutboundClient {
    /// Build from one or more xicmp outbound configs. The FIRST config is
    /// the primary (its ips + password bind the session).
    pub fn from_config(
        configs: Vec<&OutboundConfig>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let Some(primary) = configs.first() else {
            return Err("xicmp: no outbound config".into());
        };
        if configs.len() > 1 {
            log::warn!(
                "xicmp: multiple xicmp outbounds found; using the first ('{:?}') as primary",
                primary.tag
            );
        }
        let cfg = crate::protocol::xicmp::XicmpCfg {
            dgram: primary.xicmp_dgram,
            ips: primary.xicmp_ips.clone(),
        };
        let ips = cfg.validated_client().map_err(|detail| {
            Box::new(ConfigError {
                key: "outbound.xicmp.ips_required",
                detail,
            }) as Box<dyn std::error::Error>
        })?;
        let password = primary.password.clone().ok_or_else(|| {
            Box::new(ConfigError {
                key: "outbound.xicmp.password_required",
                detail: "xicmp outbound requires `password`".to_string(),
            }) as Box<dyn std::error::Error>
        })?;
        Ok(Self {
            ips,
            dgram: cfg.dgram,
            password,
            carrier_factory: None,
            hub: Mutex::new(None),
        })
    }

    /// Test seam: replace the shared ICMP carrier (e.g. a UDP echo shim) so
    /// the session stack is testable without raw-socket privileges. Called
    /// once, on the first dial — the sessions above it share the result.
    #[doc(hidden)]
    pub fn with_carrier_factory(
        mut self,
        f: Arc<dyn Fn() -> std::io::Result<Arc<dyn EchoCarrier>> + Send + Sync>,
    ) -> Self {
        self.carrier_factory = Some(f);
        self
    }

    /// Spawn one session; returns the stream front-end.
    fn spawn_session(
        &self, mode: u8, dest: Option<&Destination>,
    ) -> Result<ClientStreamRelay, Box<dyn std::error::Error>> {
        let client_id = new_client_id();
        let (c2s_key, s2c_key) =
            session_keys("xicmp", &self.password, &client_id);
        let hub = self.shared_hub()?;
        let (resp_tx, resp_rx) = mpsc::channel::<Vec<u8>>(64);

        Ok(spawn_session(
            client_id,
            XicmpCarrier {
                ips: self.ips.clone(),
                hub,
                client_id,
                c2s: SessionCipher::new(&c2s_key, NONCE_C2S, &client_id),
                s2c: SessionCipher::new(&s2c_key, NONCE_S2C, &client_id),
                tx_counter: 0,
                resp_tx,
                resp_rx,
                poll_delay: ACK_PUMP_INIT,
                pump_active: false,
            },
            CHUNK_SIZE,
            mode,
            dest,
        ))
    }

    /// The shared carrier, built on first use.
    fn shared_hub(&self) -> Result<Arc<EchoHub>, Box<dyn std::error::Error>> {
        let mut guard = self.hub.lock().unwrap();
        if let Some(hub) = guard.as_ref() {
            return Ok(Arc::clone(hub));
        }
        let mut ident_b = [0u8; 2];
        getrandom::fill(&mut ident_b).expect("getrandom: system CSPRNG failed");
        let ident = u16::from_be_bytes(ident_b);
        // The carrier needs physical-path routing: under TUN the tunnel's
        // own echoes must leave on the physical path (SO_MARK bypass).
        // dgram mode: the kernel assigns the ident and demultiplexes by it,
        // so a raw-mode own_id filter would drop every legitimate reply.
        let inner: Arc<dyn EchoCarrier> = match &self.carrier_factory {
            Some(f) => f()?,
            None => Arc::new(carrier::IcmpCarrier::new_client(
                &self.ips,
                self.dgram,
                true,
                if self.dgram { None } else { Some(ident) },
            )?),
        };
        let hub = Arc::new(EchoHub::spawn(inner, ident));
        *guard = Some(Arc::clone(&hub));
        Ok(hub)
    }
}

/// One echo carrier shared by every session of this client, plus the reply
/// router. One socket set per process instead of one per dial: a raw socket
/// per session costs an fd each, and a ping socket per session costs a
/// kernel port each.
struct EchoHub {
    inner: Arc<dyn EchoCarrier>,
    /// Echo ident for every session — one process looks like one `ping`.
    ident: u16,
    /// seq → session channel. The echo sequence number is the only routing
    /// key a reply offers: NAT rewrites ident but not seq, and ping sockets
    /// pass seq through (net/ipv4/ping.c).
    routes: Arc<Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>>,
    next_seq: AtomicU16,
    dispatcher: tokio::task::AbortHandle,
}

impl EchoHub {
    fn spawn(inner: Arc<dyn EchoCarrier>, ident: u16) -> Self {
        let routes: Arc<Mutex<HashMap<u16, mpsc::Sender<Vec<u8>>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let dispatcher = {
            let routes = Arc::clone(&routes);
            let inner = Arc::clone(&inner);
            tokio::spawn(async move {
                let mut buf = vec![0u8; ECHO_DATA_MAX + 64];
                loop {
                    let (_id, seq, n, _src) = match inner.recv(&mut buf).await {
                        Ok(v) => v,
                        Err(e) => {
                            // The transport is gone for every session:
                            // dropping the routes closes their channels.
                            log::debug!("xicmp hub: carrier recv failed: {e}");
                            routes.lock().unwrap().clear();
                            return;
                        },
                    };
                    let tx = routes.lock().unwrap().get(&seq).cloned();
                    let Some(tx) = tx else {
                        continue; // stale seq, or a reply to nothing we sent
                    };
                    // try_send: a session that stopped reading must not
                    // stall the others — the server retransmits unACKed
                    // records, so a dropped reply is recoverable.
                    if tx.try_send(buf[..n].to_vec()).is_err() {
                        let mut routes = routes.lock().unwrap();
                        if let Some(t) = routes.get(&seq)
                            && t.is_closed()
                        {
                            routes.remove(&seq);
                        }
                    }
                }
            })
        };
        Self {
            inner,
            ident,
            routes,
            next_seq: AtomicU16::new(1),
            dispatcher: dispatcher.abort_handle(),
        }
    }

    /// Send one echo request, registering its seq so the reply routes back
    /// to `tx`. Registration precedes the send: a reply can arrive before
    /// `send_to` returns.
    async fn send(
        &self, dst: IpAddr, data: &[u8], tx: &mpsc::Sender<Vec<u8>>,
    ) -> io::Result<()> {
        // Starts at 1, wraps mod 65536 (Xray client.go:265-269). A wrap
        // overwrites the stale route; a late reply for the old session then
        // fails the new session's AEAD check and is ignored.
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed).max(1);
        self.routes.lock().unwrap().insert(seq, tx.clone());
        self.inner.send_to(dst, self.ident, seq, data).await
    }
}

impl Drop for EchoHub {
    fn drop(&mut self) {
        // Last session gone and client dropped: stop the router and release
        // the sockets. Dropping `routes` then closes every session channel.
        self.dispatcher.abort();
    }
}

/// The echo half of a session: turns uplink frames into echo requests and
/// echo replies into downlink batches, and runs the activity-coupled ACK
/// pump (300ms → ×2 → 5s cap, pulling for as long as the session lives).
struct XicmpCarrier {
    ips: Vec<IpAddr>,
    hub: Arc<EchoHub>,
    client_id: [u8; 8],
    c2s: SessionCipher,
    s2c: SessionCipher,
    tx_counter: u64,
    /// Registered with the router under every seq this session sends.
    resp_tx: mpsc::Sender<Vec<u8>>,
    /// Replies routed here by the hub dispatcher.
    resp_rx: mpsc::Receiver<Vec<u8>>,
    poll_delay: Duration,
    pump_active: bool,
}

#[async_trait]
impl SessionCarrier for XicmpCarrier {
    fn ack_window(&self, _pull: bool) -> u8 {
        8
    }

    /// Send one frame as an echo request through a random server IP.
    async fn send_frame(&mut self, frame: &UplinkFrame) {
        self.tx_counter = self.tx_counter.wrapping_add(1);
        let Some(wire) =
            seal_frame(&self.c2s, &self.client_id, frame, self.tx_counter)
        else {
            return;
        };
        let ip = self
            .ips
            .get(rand_index(self.ips.len()))
            .copied()
            .unwrap_or_else(|| IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        if let Err(e) = self.hub.send(ip, &wire, &self.resp_tx).await {
            log::debug!("xicmp session: echo send failed: {e}");
        }
    }

    async fn recv(&mut self) -> Recv {
        match self.resp_rx.recv().await {
            Some(data) => match self.decode(&data) {
                Some(downlink) => Recv::Batch(downlink),
                None => Recv::Ignored,
            },
            None => Recv::Closed, // dispatcher gone: carrier dropped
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
        ACK_PUMP_INIT
    }

    fn pull_armed(&self) -> bool {
        self.pump_active
    }

    /// Pull with an ACK-only frame and back off to the cap. Never stops:
    /// the server can only speak inside a reply, so a silent client is a
    /// deaf one — server-initiated data would wait for the next app write.
    fn on_pull_due(&mut self) -> Duration {
        self.poll_delay = Duration::from_secs_f64(
            (self.poll_delay.as_secs_f64() * ACK_PUMP_MULTIPLIER)
                .min(ACK_PUMP_MAX.as_secs_f64()),
        );
        self.poll_delay
    }

    /// A reply is expected: (re)start the pump at the initial cadence.
    fn after_uplink(&mut self) -> Option<Duration> {
        self.kick()
    }

    /// Activity-coupled pull: keep drawing downlink while it flows.
    fn after_downlink(&mut self) -> Option<Duration> {
        self.kick()
    }
}

impl XicmpCarrier {
    fn kick(&mut self) -> Option<Duration> {
        self.pump_active = true;
        self.poll_delay = ACK_PUMP_INIT;
        Some(ACK_PUMP_INIT)
    }

    /// Validate one echo reply's data section.
    fn decode(&self, data: &[u8]) -> Option<Downlink> {
        // Kernel auto-reply filter: the Linux kernel echoes every request
        // verbatim — including our ClientID prefix. The xicmp server's
        // reply starts with the ACK block instead (Xray client.go:156-158).
        // A record-less reply is just the 5-byte ACK block: too short to
        // carry a ClientID, and it must still be applied.
        if data.len() >= 8 && data[..8] == self.client_id {
            return None;
        }
        let batch = DownlinkBatch::from_bytes(data)?;
        Some(Downlink { batch, aad: self.client_id })
    }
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
impl crate::outbound::OutboundClient for XicmpOutboundClient {
    fn background_abort_handles(&self) -> Vec<tokio::task::AbortHandle> {
        // The hub is built on the first dial, after the registry collected
        // handles — its dispatcher is aborted by `EchoHub::drop` instead.
        Vec::new()
    }

    async fn dial(
        &self, dest: &Destination,
    ) -> Result<Box<dyn StreamRelay>, Box<dyn std::error::Error>> {
        let relay = self.spawn_session(MODE_TCP, Some(dest))?;
        Ok(Box::new(relay))
    }

    async fn dial_udp(
        &self, _initial_dest: &Destination,
    ) -> Result<Box<dyn PacketRelay>, Box<dyn std::error::Error>> {
        let relay = self.spawn_session(MODE_UDP, None)?;
        Ok(Box::new(UotPacketRelay::new(relay)))
    }

    async fn test_latency(&self, _url: &str) -> Option<u64> {
        // An ICMP tunnel answers on its own cadence; a TLS-ClientHello
        // probe would measure the ACK pump, not latency. Opt out.
        None
    }
}
