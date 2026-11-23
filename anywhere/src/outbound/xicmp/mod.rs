//! XICMP outbound: ICMP-echo tunnel client.
//!
//! One `dial()` spawns one session (one ClientID, one ARQ stream over one
//! dedicated echo carrier) and returns a `StreamRelay` front-end;
//! `dial_udp` returns a `UotPacketRelay` over the same stream shape. The
//! carrier is per-session (like Xray's per-dial ICMP sockets): every echo
//! carries the ClientID, so replies route themselves.
//!
//! Frame flow (all crypto/framing in `crate::protocol::carrier`):
//! - uplink: app write → DATA frames → echo request data
//!   `clientID(8)|counter(8)|AEAD(frame)`, every frame carrying the
//!   cumulative ACK of the server's downlink records;
//! - downlink: the server packs ACK block + records into the echo reply;
//!   the client filters kernel auto-replies (data prefix == own ClientID)
//!   and pulls further batches with the activity-coupled ACK pump
//!   (300ms → ×2 → 5s while downlink flows, fully silent when idle).

pub mod carrier;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use async_trait::async_trait;
use tokio::sync::mpsc;

use crate::config::OutboundConfig;
use crate::inbound::Destination;
use crate::outbound::registry::ConfigError;
use crate::protocol::carrier::seal_frame;
use crate::protocol::carrier::split_records;
use crate::protocol::carrier::ArqReceiver;
use crate::protocol::carrier::ArqSender;
use crate::protocol::carrier::DownlinkBatch;
use crate::protocol::carrier::FLAG_DATA;
use crate::protocol::carrier::FLAG_FIN;
use crate::protocol::carrier::FLAG_POLL;
use crate::protocol::carrier::NONCE_C2S;
use crate::protocol::carrier::NONCE_S2C;
use crate::protocol::carrier::SESSION_IDLE_TIMEOUT;
use crate::protocol::carrier::SessionCipher;
use crate::protocol::carrier::UplinkFrame;
use crate::protocol::uot::UotPacketRelay;
use crate::protocol::xicmp::new_client_id;
use crate::protocol::xicmp::ACK_PUMP_IDLE_CUTOFF;
use crate::protocol::xicmp::ACK_PUMP_INIT;
use crate::protocol::xicmp::ACK_PUMP_MAX;
use crate::protocol::xicmp::ACK_PUMP_MULTIPLIER;
use crate::protocol::xicmp::CHUNK_SIZE;
use crate::protocol::xicmp::ECHO_DATA_MAX;
use crate::relay::PacketRelay;
use crate::relay::StreamRelay;

use carrier::EchoCarrier;

/// Session stream prelude: version, mode, and (TCP only) the SOCKS-encoded
/// target; UDP sessions carry UoT frames with per-packet targets.
const STREAM_VERSION: u8 = 0x01;
const MODE_TCP: u8 = 0x01;
const MODE_UDP: u8 = 0x02;

/// Control messages from the relay front-end to the session task.
#[derive(Debug)]
enum Ctrl {
    /// App closed the write side (`StreamRelay::shutdown`).
    Fin,
}

pub struct XicmpOutboundClient {
    ips: Vec<IpAddr>,
    dgram: bool,
    password: String,
    carrier_factory:
        Option<Arc<dyn Fn() -> std::io::Result<Arc<dyn EchoCarrier>> + Send + Sync>>,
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
        })
    }

    /// Test seam: replace the per-session ICMP carrier (e.g. a UDP echo
    /// shim) so the session stack is testable without raw-socket privileges.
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
        // The carrier needs physical-path routing: under TUN the tunnel's
        // own echoes must leave on the physical path (SO_MARK bypass).
        let client_id = new_client_id();
        // Echo ident for the raw-mode reply filter (dgram mode: the kernel
        // demultiplexes by its own ident, no filter needed).
        let mut echo_id_b = [0u8; 2];
        getrandom::fill(&mut echo_id_b).expect("getrandom: system CSPRNG failed");
        let echo_id = u16::from_be_bytes(echo_id_b);
        let (c2s_key, s2c_key) =
            crate::protocol::carrier::session_keys("xicmp", &self.password, &client_id);
        let c2s = SessionCipher::new(&c2s_key, NONCE_C2S, &client_id);
        let s2c = SessionCipher::new(&s2c_key, NONCE_S2C, &client_id);

        // dgram mode: the kernel assigns the ident and demultiplexes by
        // it — a random own_id would filter out every legitimate reply.
        let carrier: Arc<dyn EchoCarrier> = match &self.carrier_factory {
            Some(f) => f()?,
            None => Arc::new(carrier::IcmpCarrier::new_client(
                &self.ips,
                self.dgram,
                true,
                if self.dgram { None } else { Some(echo_id) },
            )?),
        };

        let (app_tx, app_rx) = mpsc::channel::<Vec<u8>>(64);
        let (data_tx, data_rx) = mpsc::channel::<Vec<u8>>(64);
        let (ctrl_tx, ctrl_rx) = mpsc::channel::<Ctrl>(8);
        let error = Arc::new(std::sync::Mutex::new(None::<String>));

        let mut task = ClientSessionTask {
            client_id,
            echo_id,
            ips: self.ips.clone(),
            carrier,
            c2s,
            s2c,
            tx_counter: 0,
            seq_echo: 1, // starts at 1 (Xray client.go:265-269)
            sender: ArqSender::new(CHUNK_SIZE),
            receiver: ArqReceiver::new(),
            app_rx,
            ctrl_rx,
            data_tx,
            error: Arc::clone(&error),
            poll_delay: ACK_PUMP_INIT,
            pump_active: false,
            last_pump_activity: Instant::now(),
            last_activity: Instant::now(),
            closed_writing: false,
            prelude: Some(prelude(mode, dest)),
        };
        tokio::spawn(async move {
            task.run().await;
        });

        Ok(ClientStreamRelay {
            app_tx,
            data_rx,
            ctrl_tx,
            error,
        })
    }
}

/// First bytes of the session stream: version, mode, and (TCP only) the
/// SOCKS-encoded target.
fn prelude(mode: u8, dest: Option<&Destination>) -> Vec<u8> {
    let mut v = vec![STREAM_VERSION, mode];
    if let Some(d) = dest {
        v.extend_from_slice(&crate::protocol::carrier::encode_dest(d));
    }
    v
}

// ---------------------------------------------------------------------------
// Session task
// ---------------------------------------------------------------------------

struct ClientSessionTask {
    client_id: [u8; 8],
    /// Echo ident for the carrier header (cosmetic — NAT may rewrite it;
    /// the session key lives in the data section).
    echo_id: u16,
    ips: Vec<IpAddr>,
    carrier: Arc<dyn EchoCarrier>,
    c2s: SessionCipher,
    s2c: SessionCipher,
    tx_counter: u64,
    /// Echo sequence: starts at 1, increments per packet mod 65536
    /// (Xray client.go:265-269).
    seq_echo: u16,
    sender: ArqSender,
    receiver: ArqReceiver,
    app_rx: mpsc::Receiver<Vec<u8>>,
    ctrl_rx: mpsc::Receiver<Ctrl>,
    data_tx: mpsc::Sender<Vec<u8>>,
    error: Arc<std::sync::Mutex<Option<String>>>,
    poll_delay: Duration,
    pump_active: bool,
    /// Pump activity anchor: refreshed by downlink records AND by our own
    /// DATA/FIN sends (a reply is expected). Without the uplink anchor a
    /// lost first downlink batch would strand the client: uplink fully
    /// ACKed, no records ever seen, pump never starts.
    last_pump_activity: Instant,
    last_activity: Instant,
    closed_writing: bool,
    prelude: Option<Vec<u8>>,
}

impl ClientSessionTask {
    fn set_error(&self, e: String) {
        *self.error.lock().unwrap() = Some(e);
    }

    /// (Re)start the activity-coupled ACK pump at the initial cadence.
    fn kick_pump(&mut self, next_ack: &mut Instant) {
        self.pump_active = true;
        self.poll_delay = ACK_PUMP_INIT;
        self.last_pump_activity = Instant::now();
        *next_ack = Instant::now() + self.poll_delay;
    }

    /// Send one frame as an echo request through a random server IP.
    async fn send_frame(&mut self, frame: UplinkFrame) {
        self.tx_counter = self.tx_counter.wrapping_add(1);
        let Some(wire) =
            seal_frame(&self.c2s, &self.client_id, &frame, self.tx_counter)
        else {
            return;
        };
        let ip = self
            .ips
            .get(rand_index(self.ips.len()))
            .copied()
            .unwrap_or_else(|| IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        if let Err(e) = self
            .carrier
            .send_to(ip, self.echo_id, self.seq_echo, &wire)
            .await
        {
            log::debug!("xicmp session: echo send failed: {e}");
        }
        // Echo seq increments per packet, mod 65536, starting at 1 — a
        // cosmetic ping-shape detail (Xray client.go:265-269).
        self.seq_echo = self.seq_echo.wrapping_add(1).max(1);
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

        let mut reply_buf = vec![0u8; ECHO_DATA_MAX + 64];
        let mut next_ack = Instant::now() + ACK_PUMP_INIT;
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
                            self.kick_pump(&mut next_ack);
                        },
                    }
                },

                data = self.app_rx.recv(), if self.sender.window_open() && !self.closed_writing => {
                    match data {
                        Some(bytes) => {
                            self.last_activity = Instant::now();
                            for (seq, chunk) in self.sender.push_write(&bytes) {
                                self.sender.on_sent(seq, chunk.clone());
                                self.send_data_frame(seq, chunk).await;
                            }
                            self.kick_pump(&mut next_ack);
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
                            self.kick_pump(&mut next_ack);
                        },
                    }
                },

                reply = self.carrier.recv(&mut reply_buf) => {
                    match reply {
                        Ok((_id, _seq, n, _src)) => {
                            self.last_activity = Instant::now();
                            if self.process_reply(&reply_buf[..n]).await > 0 {
                                // Activity-coupled pull: keep drawing
                                // downlink while it flows.
                                self.kick_pump(&mut next_ack);
                            }
                        },
                        Err(e) => {
                            self.set_error(format!("carrier recv failed: {e}"));
                            break;
                        },
                    }
                },

                _ = tokio::time::sleep_until(next_ack.into()), if self.pump_active => {
                    // Pull with an ACK-only frame; back off and stop when
                    // the downlink goes quiet.
                    if self.last_pump_activity.elapsed() > ACK_PUMP_IDLE_CUTOFF {
                        self.pump_active = false;
                    } else {
                        self.send_ack_frame().await;
                        self.poll_delay = Duration::from_secs_f64(
                            (self.poll_delay.as_secs_f64() * ACK_PUMP_MULTIPLIER)
                                .min(ACK_PUMP_MAX.as_secs_f64()),
                        );
                        next_ack = Instant::now() + self.poll_delay;
                    }
                },

                _ = tokio::time::sleep_until(next_rto.into()) => {
                    next_rto = Instant::now() + Duration::from_millis(200);
                    for (seq, bytes) in self.sender.pop_retransmits() {
                        self.send_data_frame(seq, bytes).await;
                    }
                },
            }
        }

        // Dropping data_tx signals EOF to the relay front-end.
    }

    async fn send_data_frame(&mut self, seq: u32, payload: Vec<u8>) {
        let (ack, sack) = self.receiver.ack_state(8);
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
        let (ack, sack) = self.receiver.ack_state(8);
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

    async fn send_ack_frame(&mut self) {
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

    /// Validate + decrypt one echo reply's data section. Returns the
    /// number of downlink records carried (drives the ACK pump).
    async fn process_reply(&mut self, data: &[u8]) -> usize {
        // Kernel auto-reply filter: the Linux kernel echoes every request
        // verbatim — including our ClientID prefix. The xicmp server's
        // reply starts with the ACK block instead (Xray client.go:156-158).
        if data.len() < 8 || data[..8] == self.client_id {
            return 0;
        }
        let Some(batch) = DownlinkBatch::from_bytes(data) else {
            return 0;
        };
        // Apply the server's ACK of our uplink.
        self.sender.on_ack(batch.ack_cum, &batch.sack);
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
                self.s2c.open_with_aad(counter, &record[8..], &self.client_id)
            else {
                log::debug!("xicmp session: downlink record failed to decrypt");
                return count;
            };
            if plaintext.is_empty() {
                continue;
            }
            let flags = plaintext[0];
            let payload = plaintext[1..].to_vec();
            if flags & FLAG_FIN != 0 {
                self.receiver.on_fin(seq);
            }
            if flags & FLAG_DATA != 0 {
                for chunk in self.receiver.feed(seq, payload) {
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
            .map_err(|_| std::io::Error::other("xicmp session ended"))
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
impl crate::outbound::OutboundClient for XicmpOutboundClient {
    fn background_abort_handles(&self) -> Vec<tokio::task::AbortHandle> {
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
