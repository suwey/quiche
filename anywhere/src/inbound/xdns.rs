//! XDNS inbound: the DNS-tunnel server.
//!
//! Listens on one UDP socket (the tunnel domain's authoritative NS
//! address, typically UDP 53) and answers tunnel-domain queries exactly
//! like a real DNS server would: NXDOMAIN for foreign names, empty
//! NOERROR for wrong types, NOTIMPL/FORMERR for protocol violations —
//! active-probing traffic sees a plausible resolver, tunnel traffic sees
//! the ARQ channel. The session behind the listener is carrier-blind and
//! lives in [`crate::inbound::carrier_server`].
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

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::config::InboundConfig;
use crate::inbound::Inbound;
use crate::inbound::InboundConn;

use crate::inbound::carrier_server::{
    Request, ServerSession, SessionMap, new_session_map, spawn_gc,
};
use crate::protocol::xdns::DNS_TYPE_A;
use crate::protocol::xdns::DNS_TYPE_AAAA;
use crate::protocol::xdns::DNS_TYPE_CNAME;
use crate::protocol::xdns::DNS_TYPE_TXT;
use crate::protocol::xdns::CLIENT_ID_MASK;
use crate::protocol::xdns::XdnsDomain;
use crate::protocol::xdns::parse_query;
use crate::protocol::xdns::qtype_code;
use crate::protocol::xdns::resp::{build_empty_noerror, build_error_response};
use async_trait::async_trait;
use tokio::sync::mpsc;

/// Server-side qtypes when the config omits `types` (Xray `server.go:55`).
fn server_types(cfg_types: &[u16]) -> Vec<u16> {
    if cfg_types.is_empty() {
        vec![DNS_TYPE_A, DNS_TYPE_CNAME, DNS_TYPE_TXT, DNS_TYPE_AAAA]
    } else {
        cfg_types.to_vec()
    }
}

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

        let sessions = new_session_map();
        let passwords = Arc::new(passwords);
        let domains = Arc::new(domains);

        // Session GC.
        spawn_gc(Arc::clone(&sessions));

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
        use crate::protocol::xdns::resp::{
            encode_cname_response, encode_response, RespCap,
        };
        // Reply budget: the response capacity for THIS query's
        // qtype/domain/edns0 (the server reserves the batch header).
        let cap = RespCap::compute(
            q.qtype,
            q.qname_wire_len,
            domain.cap,
            domain.cap.div_ceil(5) * 8,
            domain.label_limit,
            edns0,
        )
        .cap;
        let client_id = {
            let mut id = wire_id;
            id[0] &= CLIENT_ID_MASK;
            id
        };
        let data = ServerSession::handle(Request {
            kind: "xdns",
            wire_id,
            client_id,
            body: &payload[8..],
            budget: cap,
            passwords,
            sessions,
            conn_tx,
        })
        .await
        .ok()?;

        Some(match q.qtype {
            DNS_TYPE_CNAME => encode_cname_response(
                q.id, &labels, domain, edns0, &data,
            ),
            t => encode_response(q.id, &labels, q.qname_wire_len, t, edns0, &data),
        })
    }
}

#[async_trait]
impl Inbound for XdnsInbound {
    async fn accept(&mut self) -> Option<InboundConn> {
        self.conn_rx.recv().await
    }
}
