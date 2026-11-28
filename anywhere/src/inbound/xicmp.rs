//! XICMP inbound: the ICMP-echo tunnel server.
//!
//! Listens on a raw ICMP socket and answers tunnel echo requests exactly
//! like the host kernel would answer pings — except the reply data
//! carries the tunnel's ACK block and downlink records instead of
//! echoing the request (which is precisely how the client tells tunnel
//! replies from kernel auto-replies apart).
//!
//! Downlink records live until the client ACKs them (retransmission on
//! the next request, RTO 1.2s). The session behind the listener is
//! carrier-blind and lives in [`crate::inbound::carrier_server`].
//!
//! Sessions surface as [`InboundConn::Tcp`] after the stream prelude
//! (`version | mode | SOCKS dest`); UDP sessions parse UoT associate
//! frames and surface as [`InboundConn::Udp`]. Virtual source address:
//! `fd00:0000:0000:0000:<clientID>` (Xray `server_oob.go:22-31`).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::mpsc;

use crate::config::InboundConfig;
use crate::inbound::Inbound;
use crate::inbound::InboundConn;

use crate::inbound::carrier_server::{
    Request, ServerSession, SessionMap, new_session_map, spawn_gc,
};
use crate::outbound::xicmp::carrier::EchoCarrier;
use crate::outbound::xicmp::carrier::IcmpCarrier;

/// Reply data budget: keep one echo comfortably under 1500 MTU.
const REPLY_DATA_MAX: usize = 1200;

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
        let sessions = new_session_map();
        let passwords = Arc::new(passwords);
        let whitelist = Arc::new(whitelist);

        // Session GC.
        spawn_gc(Arc::clone(&sessions));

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

    /// Process one echo request. `Err` = no reply — e.g. password
    /// mismatch, which must look like no tunnel.
    #[allow(clippy::too_many_arguments)]
    async fn process(
        id: u16, seq: u16, data: &[u8], src: IpAddr, passwords: &[String],
        sessions: &SessionMap, carrier: &Arc<dyn EchoCarrier>,
        conn_tx: &mpsc::Sender<InboundConn>,
    ) -> Result<(), String> {
        let wire_id: [u8; 8] = data[..8].try_into().unwrap();
        let reply_data = ServerSession::handle(Request {
            kind: "xicmp",
            wire_id,
            client_id: wire_id,
            body: &data[8..],
            budget: REPLY_DATA_MAX,
            passwords,
            sessions,
            conn_tx,
        })
        .await
        .map_err(|_| "unknown client or undecryptable frame".to_string())?;

        // Reply through the carrier, reusing the request's id/seq (NAT
        // translates them back; multiple replies may share the same
        // id/seq — Xray parity, `server_oob.go:319`).
        carrier
            .send_to(src, id, seq, &reply_data)
            .await
            .map_err(|e| e.to_string())
    }
}

#[async_trait]
impl Inbound for XicmpInbound {
    async fn accept(&mut self) -> Option<InboundConn> {
        self.conn_rx.recv().await
    }
}
