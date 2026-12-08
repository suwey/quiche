use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use futures_util::sink::SinkExt;
use futures_util::stream::StreamExt;
use quiche::h3::NameValue;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_quiche::ConnectionParams;
use tokio_quiche::ServerH3Driver;
use tokio_quiche::http3::driver::H3Event;
use tokio_quiche::http3::driver::IncomingH3Headers;
use tokio_quiche::http3::driver::OutboundFrame;
use tokio_quiche::http3::driver::OutboundFrameSender;
use tokio_quiche::http3::driver::InboundFrameStream;
use tokio_quiche::http3::driver::ServerEventStream;
use tokio_quiche::http3::driver::ServerH3Event;
use tokio_quiche::http3::settings::Http3Settings;
use tokio_quiche::listen;
use tokio_quiche::metrics::DefaultMetrics;
use tokio_quiche::settings::CertificateKind;
use tokio_quiche::settings::Hooks;
use tokio_quiche::settings::QuicSettings;
use tokio_quiche::settings::TlsCertificatePaths;

use crate::config::InboundConfig;
use crate::config::P2pHubConfig;
use crate::inbound::Destination;
use crate::inbound::Inbound;
use crate::inbound::InboundConn;
use crate::outbound::common::bind_udp_bypass;
use crate::outbound::masque::parse_udp_path_target;
use crate::p2p::EngineConfig;
use crate::p2p::EngineRole;
use crate::p2p::PunchEngine;
use crate::p2p::PunchError;
use crate::p2p::PunchSocket;
use crate::p2p::signal::AnySignal;
use crate::p2p::signal::SignalConfig;
use crate::protocol::capsule::CapsulePacketRelay;
use crate::protocol::uot::UOT_MAGIC_ADDRESS;
use crate::protocol::uot::UotPacketRelay;
use crate::protocol::uot::read_uot_request;
use crate::relay::H3Relay;

/// How long a UoT-signalled stream may take to deliver its request frame
/// ([`read_uot_request`]) before the stream is dropped. A UDP-capable
/// client writes it immediately after the CONNECT 200, so this only ever
/// fires on a broken client.
const UOT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Send a `status` error response and FIN, ending the request stream
/// (connect-udp rejection path — the plain CONNECT reject below predates
/// this helper and keeps its inline shape).
async fn reject_stream(
    frame_sender: &mut OutboundFrameSender, stream_id: u64, status: &[u8],
    reason: &str,
) {
    log::warn!("stream {stream_id} rejected: {reason}");
    let err_headers = vec![quiche::h3::Header::new(b":status", status)];
    let _ = frame_sender
        .send(OutboundFrame::Headers(err_headers, None))
        .await;
    let _ = frame_sender
        .send(OutboundFrame::Body(Bytes::new(), true))
        .await;
}

/// Background-listener task parameters, bundled because the p2p additions
/// (`bypass`, `p2p_hub`) would otherwise push `run` to nine loose args.
struct RunParams {
    listen_addr: String,
    cert: String,
    key: String,
    /// UoT v2 UDP session acceptance (magic-authority CONNECT).
    udp: bool,
    /// Bind the listener through `bind_udp_bypass` (macOS source-bind +
    /// `IP_BOUND_IF`, Linux SO_MARK, ...) instead of a plain bind — needed
    /// when this box also runs a TUN inbound, so the listener's traffic
    /// escapes our own TUN.
    bypass: bool,
    /// Hub phase-A punch engine settings; `None` (or a section without
    /// `signal_url`) = plain listener, no punch engine.
    p2p_hub: Option<P2pHubConfig>,
}

/// Server-side QUIC/H3 CONNECT inbound.
///
/// Listens for QUIC connections on a UDP socket, accepts H3 CONNECT requests,
/// and yields [`InboundConn`] values (wrapping an [`H3Relay`]) via the
/// [`Inbound`] trait.
pub struct QuicInbound {
    conn_rx: mpsc::Receiver<InboundConn>,
}

impl QuicInbound {
    /// Creates a new [`QuicInbound`] from the first QUIC-type [`InboundConfig`]
    /// and the global [`UserConfig`](crate::config::UserConfig) passwords.
    ///
    /// Starts background tasks for QUIC connection acceptance and H3 event
    /// processing. Returns `None` when the config list is empty or missing
    /// required fields (`listen`, `cert`, `key`).
    pub fn from_config(
        config: &InboundConfig, passwords: Vec<String>,
    ) -> Option<Self> {
        let listen = config.listen.as_ref()?;
        let cert = config.cert.as_ref()?;
        let key = config.key.as_ref()?;

        let params = RunParams {
            listen_addr: listen.clone(),
            cert: cert.clone(),
            key: key.clone(),
            udp: config.udp,
            bypass: config.bypass,
            p2p_hub: config.p2p_hub.clone(),
        };

        let (conn_tx, conn_rx) = mpsc::channel(64);

        tokio::spawn(async move {
            Self::run(params, passwords, conn_tx).await;
        });

        Some(Self { conn_rx })
    }

    /// Background task: bind UDP socket (plain, or bypass per `bypass`),
    /// optionally run hub phase A (`p2p_hub`), then listen for QUIC
    /// connections and spawn per-connection H3 event loops.
    ///
    /// `udp` gates UoT v2 (UDP-over-H3) session acceptance; when false the
    /// stream handling is byte-identical to the plain TCP CONNECT path.
    async fn run(
        params: RunParams, passwords: Vec<String>,
        conn_tx: mpsc::Sender<InboundConn>,
    ) {
        let RunParams { listen_addr, cert, key, udp, bypass, p2p_hub } =
            params;

        let socket = if bypass {
            match listen_addr.parse::<std::net::SocketAddr>() {
                Ok(addr) => match bind_udp_bypass(addr).await {
                    Ok(s) => {
                        log::info!(
                            "QuicInbound: bypass-bound UDP listener on \
                             {listen_addr}"
                        );
                        s
                    },
                    Err(e) => {
                        log::error!(
                            "QuicInbound: failed to bypass-bind UDP socket on \
                             {listen_addr}: {e}"
                        );
                        return;
                    },
                },
                Err(e) => {
                    log::warn!(
                        "QuicInbound: bypass listen addr {listen_addr} \
                         unparsable ({e}) — falling back to plain bind"
                    );
                    match UdpSocket::bind(&listen_addr).await {
                        Ok(s) => s,
                        Err(e) => {
                            log::error!(
                                "QuicInbound: failed to bind UDP socket on \
                                 {listen_addr}: {e}"
                            );
                            return;
                        },
                    }
                },
            }
        } else {
            match UdpSocket::bind(&listen_addr).await {
                Ok(s) => s,
                Err(e) => {
                    log::error!(
                        "QuicInbound: failed to bind UDP socket on \
                         {listen_addr}: {e}"
                    );
                    return;
                },
            }
        };
        log::info!("QuicInbound listening on {listen_addr}");

        // P2P hub mode: run the punch engine's hub phase A on the listener
        // socket BEFORE the `listen` handoff, so leaf probes open the NAT /
        // firewall path before the leaf's QUIC Initials arrive. Plain
        // (non-punched) QUIC clients keep working either way — phase A only
        // adds probe traffic on the same socket.
        let socket = match p2p_hub {
            Some(hub)
                if hub
                    .signal_url
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_some() =>
            {
                match Self::prepare_p2p_hub(hub, socket).await {
                    Ok(prepared) => prepared.into_inner(),
                    Err(e) => {
                        // Phase-A failure modes: "no leaf within the window"
                        // is NOT an error (best-effort handoff happens
                        // inside hub_prepare); the only Err is socket-level,
                        // and hub_prepare consumed the socket — nothing to
                        // listen on.
                        log::error!(
                            "QuicInbound: p2p hub phase A failed: {e}"
                        );
                        return;
                    },
                }
            },
            Some(_) => {
                log::warn!(
                    "QuicInbound: p2p_hub set without signal_url — serving \
                     plain QUIC (no punch engine)"
                );
                socket
            },
            None => socket,
        };

        let mut quic_settings = QuicSettings::default();
        quic_settings.max_idle_timeout = Some(std::time::Duration::from_secs(30));

        let mut listeners = match listen(
            [socket],
            ConnectionParams::new_server(
                quic_settings,
                TlsCertificatePaths {
                    cert: &cert,
                    private_key: &key,
                    kind: CertificateKind::X509,
                },
                // PQ-first curve list + warn-only post-handshake PQ
                // detection. The server has no `pq_tls` config knob (the
                // negotiated group follows the client's offer; see
                // docs/pq-tls-audit.md §7).
                Hooks {
                    connection_hook: Some(
                        crate::fingerprint::quic_server_connection_hook(),
                    ),
                },
            ),
            DefaultMetrics,
        ) {
            Ok(l) => l,
            Err(e) => {
                log::error!("QuicInbound: listen failed: {e}");
                return;
            },
        };

        let accept_stream = &mut listeners[0];

        while let Some(conn_res) = accept_stream.next().await {
            match conn_res {
                Ok(conn) => {
                    let (driver, mut controller) =
                        ServerH3Driver::new(Http3Settings::default());
                    conn.start(driver);

                    let pws = passwords.clone();
                    let tx = conn_tx.clone();
                    tokio::spawn(async move {
                        Self::handle_connection(
                            controller.take_event_receiver(),
                            udp,
                            pws,
                            tx,
                        )
                        .await;
                    });
                },
                Err(e) => {
                    log::error!("QuicInbound: connection accept error: {e:?}");
                },
            }
        }
    }

    /// Build the hub punch engine from `[inbounds.p2p_hub]`, spawn its
    /// monitor, and run phase A on the listener socket. Returns the
    /// (unchanged) socket for the `tokio_quiche::listen` handoff.
    ///
    /// The monitor task is spawned on the ambient runtime and never joined:
    /// runtime teardown reaps it together with this listener task (inbounds
    /// have no separate shutdown path). Signaling failure during phase A is
    /// tolerated by the engine itself (publish/poll retry on their own
    /// cadence) — the hub must serve even if signaling is down, since a
    /// leaf with static candidates can still reach it directly.
    async fn prepare_p2p_hub(
        hub: P2pHubConfig, socket: UdpSocket,
    ) -> Result<PunchSocket, PunchError> {
        let signal_url = hub.signal_url.clone().unwrap_or_default();
        let punch_token = hub.punch_token.unwrap_or_default();
        if punch_token.is_empty() {
            log::warn!(
                "p2p hub: punch_token missing — signaling calls will be \
                 rejected (missing config field)"
            );
        }
        let device = hub
            .device
            .filter(|d| !d.is_empty())
            .unwrap_or_else(|| "anywhere-hub".to_string());
        let stun_servers = crate::p2p::resolve_stun_servers(
            hub.stun_servers.as_deref().unwrap_or_default(),
        )
        .await;
        let mut engine_config = EngineConfig::new(EngineRole::Hub);
        engine_config.stun_servers = stun_servers;
        engine_config.exclude_ifaces = hub.exclude_ifaces.unwrap_or_default();
        // User-asserted external candidates (manual DNAT + DDNS): resolved
        // and merged into the published offer by the engine, re-resolved
        // every keepalive cycle for DDNS freshness.
        engine_config.static_candidates =
            hub.candidates.clone().unwrap_or_default();
        // Opt-in automatic UPnP/NAT-PMP/PCP port mapping: the engine asks
        // the default gateway concurrently with phase A and republishes
        // the offer with the assigned external address. natmap clamps the
        // requested lease to [30s, 86400s].
        engine_config.upnp = hub.upnp;
        engine_config.upnp_lease_secs = Duration::from_secs(
            hub.upnp_lease_secs
                .unwrap_or(crate::p2p::natmap::DEFAULT_UPNP_LEASE_SECS),
        );
        let signal = AnySignal::hermes(SignalConfig {
            signal_url,
            punch_token,
            device,
            stun_servers: hub.stun_servers.clone().unwrap_or_default(),
        });
        let engine = std::sync::Arc::new(PunchEngine::new(engine_config, signal));
        PunchEngine::spawn_monitor(&engine);
        log::info!("QuicInbound: p2p hub phase A starting on the listener");
        engine
            .hub_prepare(PunchSocket::from_udp_socket(socket))
            .await
    }

    /// Per-connection H3 event loop. Processes incoming headers and forwards
    /// valid CONNECT requests as [`InboundConn`] values.
    async fn handle_connection(
        mut event_stream: ServerEventStream, udp: bool,
        passwords: Vec<String>, conn_tx: mpsc::Sender<InboundConn>,
    ) {
        loop {
            let event = match event_stream.recv().await {
                Some(e) => e,
                None => return,
            };

            match event {
                ServerH3Event::Headers {
                    incoming_headers, ..
                } => {
                    Self::handle_headers(
                        incoming_headers,
                        udp,
                        &passwords,
                        &conn_tx,
                    )
                    .await;
                },
                ServerH3Event::Core(H3Event::ConnectionError(_))
                | ServerH3Event::Core(H3Event::ConnectionShutdown(_)) => return,
                _ => {},
            }
        }
    }

    /// Inspect a single incoming H3 request. If it is a valid CONNECT with a
    /// matching auth token, send 200 and forward an [`InboundConn`] over the
    /// channel.
    ///
    /// UDP sessions are signalled two ways, both gated by the `udp` flag:
    ///
    /// - RFC 9298 CONNECT-UDP: `:method: CONNECT` + `:protocol: connect-udp`.
    ///   The target comes from the `:path` (parsed as the RFC 9298 default
    ///   template shape, see [`parse_udp_path_target`]); the stream then
    ///   carries RFC 9297 capsule framing
    ///   ([`CapsulePacketRelay`], DATAGRAM capsules with the request's
    ///   quarter stream id) instead of TCP bytes. The anywhere-auth check is
    ///   the same gate as plain CONNECT. With `udp = false` such requests
    ///   are rejected with 400 (the plain TCP path has no capsule decoder,
    ///   so answering 200 would strand the client in a broken byte stream).
    /// - UoT v2: a CONNECT whose authority is the UoT magic address
    ///   (`sp.v2.udp-over-tcp.arpa`) — the exact convention the anytls
    ///   server half uses (`inbound/anytls.rs` magic-address check +
    ///   request-frame read).
    ///
    /// Everything else keeps the plain TCP CONNECT behavior unchanged: no
    /// first-frame sniffing, so a TCP client that stalls before its first
    /// byte is never delayed.
    async fn handle_headers(
        headers: IncomingH3Headers, udp: bool, passwords: &[String],
        conn_tx: &mpsc::Sender<InboundConn>,
    ) {
        let IncomingH3Headers {
            stream_id,
            headers: list,
            send: mut frame_sender,
            recv: frame_receiver,
            ..
        } = headers;

        let mut method = None;
        let mut authority = None;
        let mut auth_header = None;
        let mut protocol = None;
        let mut path = None;

        for h in &list {
            match h.name() {
                b":method" => {
                    method = Some(String::from_utf8_lossy(h.value()).to_string());
                },
                b":authority" => {
                    authority =
                        Some(String::from_utf8_lossy(h.value()).to_string());
                },
                b"anywhere-auth" => {
                    auth_header =
                        Some(String::from_utf8_lossy(h.value()).to_string());
                },
                b":protocol" => {
                    protocol =
                        Some(String::from_utf8_lossy(h.value()).to_string());
                },
                b":path" => {
                    path = Some(String::from_utf8_lossy(h.value()).to_string());
                },
                _ => {},
            }
        }

        log::info!(
            "stream {stream_id} method={method:?} authority={authority:?} \
             auth={auth_header:?} protocol={protocol:?}"
        );

        let is_connect = method.as_deref() == Some("CONNECT");
        let is_connect_udp =
            is_connect && protocol.as_deref() == Some("connect-udp");
        let auth_ok = auth_header.is_some()
            && passwords
                .iter()
                .any(|p| auth_header.as_deref() == Some(p.as_str()));

        if !is_connect || !auth_ok || authority.is_none() {
            log::warn!(
                "stream {stream_id} rejected: \
                 is_connect={is_connect} auth_ok={auth_ok} has_authority={}",
                authority.is_some()
            );

            // Send an error response so the client doesn't hang waiting,
            // and close the stream with FIN.
            let status = if !auth_ok { b"403" } else { b"400" };
            let err_headers = vec![quiche::h3::Header::new(b":status", status)];
            let _ = frame_sender
                .send(OutboundFrame::Headers(err_headers, None))
                .await;
            let _ = frame_sender
                .send(OutboundFrame::Body(Bytes::new(), true))
                .await;
            return;
        }

        // RFC 9298 CONNECT-UDP branch. Auth was already checked above —
        // the exact same anywhere-auth gate as plain CONNECT. Handled
        // before the authority-parses-as-destination step below: the
        // CONNECT-UDP authority names the MASQUE server, not the proxied
        // target (that lives in :path), so it need not parse as one.
        if is_connect_udp {
            Self::handle_connect_udp(
                stream_id,
                path.as_deref(),
                udp,
                frame_sender,
                frame_receiver,
                conn_tx,
            )
            .await;
            return;
        }

        let target = authority.unwrap();

        let destination: Destination = match target.parse() {
            Ok(d) => d,
            Err(e) => {
                log::warn!("stream {stream_id} bad authority {target:?}: {e}");
                let err_headers =
                    vec![quiche::h3::Header::new(b":status", b"400")];
                let _ = frame_sender
                    .send(OutboundFrame::Headers(err_headers, None))
                    .await;
                let _ = frame_sender
                    .send(OutboundFrame::Body(Bytes::new(), true))
                    .await;
                return;
            },
        };

        // Send 200 response before handing off the stream to the relay.
        let ok_headers = vec![quiche::h3::Header::new(b":status", b"200")];
        if frame_sender
            .send(OutboundFrame::Headers(ok_headers, None))
            .await
            .is_err()
        {
            log::error!("stream {stream_id} send_response 200 failed");
            return;
        }

        log::info!("stream {stream_id} accepted CONNECT to {destination}");

        // UoT v2 UDP session (mirrors the anytls server half): the client
        // signalled UDP by CONNECTing to the magic address, and its first
        // stream bytes are the UoT request frame carrying the real initial
        // destination. Every following frame is an associate-mode UoT
        // datagram, so the shared [`UotPacketRelay`] drives the rest of the
        // stream. The consumed request-frame bytes are protocol overhead,
        // not payload — they are not replayed to the relay (same as anytls).
        if udp && target.starts_with(UOT_MAGIC_ADDRESS) {
            let mut relay = H3Relay::new(frame_sender, frame_receiver);

            // Bound the request-frame read: a client that signalled UoT but
            // then stalls must not wedge this stream's task forever. On
            // timeout or a malformed frame the stream is dropped — the
            // client already saw the 200, so its relay simply hits EOF.
            let initial_dest = match tokio::time::timeout(
                UOT_REQUEST_TIMEOUT,
                read_uot_request(&mut relay),
            )
            .await
            {
                Ok(Ok(dest)) => dest,
                Ok(Err(e)) => {
                    log::warn!(
                        "stream {stream_id} UoT request parse failed: {e}"
                    );
                    return;
                },
                Err(_) => {
                    log::warn!("stream {stream_id} UoT request timed out");
                    return;
                },
            };

            log::info!("stream {stream_id} UoT UDP session to {initial_dest}");

            let inbound_conn = InboundConn::Udp {
                initial_destination: initial_dest,
                packet: Box::new(UotPacketRelay::new(relay)),
                source: "0.0.0.0:0".parse().unwrap(),
                type_: "quic".to_string(),
            };

            if conn_tx.send(inbound_conn).await.is_err() {
                log::error!(
                    "stream {stream_id} failed to send InboundConn (receiver dropped)"
                );
            }
            return;
        }

        let relay = H3Relay::new(frame_sender, frame_receiver);
        let inbound_conn = InboundConn::Tcp {
            destination,
            stream: Box::new(relay),
            source: "0.0.0.0:0".parse().unwrap(),
            type_: "quic".to_string(),
            sniff: false,
        };

        if conn_tx.send(inbound_conn).await.is_err() {
            log::error!(
                "stream {stream_id} failed to send InboundConn (receiver dropped)"
            );
        }
    }

    /// RFC 9298 CONNECT-UDP request handler (see [`Self::handle_headers`]
    /// for the dispatch context).
    ///
    /// Parses the proxied target from `:path`, answers 200 + `capsule-protocol:
    /// ?1`, and hands the stream to the shared [`CapsulePacketRelay`] as an
    /// [`InboundConn::Udp`] — the server half of the MASQUE outbound's
    /// `dial_udp`. DATAGRAM capsules carry the request stream's quarter
    /// stream id (stream_id / 4); the same stream id is seen on both
    /// connection halves, so one value serves both directions.
    async fn handle_connect_udp(
        stream_id: u64, path: Option<&str>, udp: bool,
        mut frame_sender: OutboundFrameSender,
        frame_receiver: InboundFrameStream,
        conn_tx: &mpsc::Sender<InboundConn>,
    ) {
        // udp = false → the plain TCP path below would answer 200 and relay
        // raw bytes, stranding the capsule client in a broken byte stream.
        // Reject instead (same 400 + FIN shape as the plain CONNECT rejects).
        if !udp {
            reject_stream(
                &mut frame_sender,
                stream_id,
                b"400",
                "connect-udp requested but inbound udp is disabled",
            )
            .await;
            return;
        }

        let Some(req_path) = path else {
            reject_stream(
                &mut frame_sender,
                stream_id,
                b"400",
                "connect-udp request missing :path",
            )
            .await;
            return;
        };

        let initial_dest = match parse_udp_path_target(req_path) {
            Ok(d) => d,
            Err(e) => {
                reject_stream(
                    &mut frame_sender,
                    stream_id,
                    b"400",
                    &format!("connect-udp bad path {req_path:?}: {e}"),
                )
                .await;
                return;
            },
        };

        // 200 + capsule-protocol: ?1 (RFC 9298 §3.2 — the server includes
        // the header when the tunnel carries capsules; the client-side check
        // is deliberately lenient about servers that omit it, but ours does
        // send it).
        let ok_headers = vec![
            quiche::h3::Header::new(b":status", b"200"),
            quiche::h3::Header::new(b"capsule-protocol", b"?1"),
        ];
        if frame_sender
            .send(OutboundFrame::Headers(ok_headers, None))
            .await
            .is_err()
        {
            log::error!("stream {stream_id} connect-udp 200 failed");
            return;
        }

        let qsid = stream_id / 4;
        log::info!(
            "stream {stream_id} CONNECT-UDP capsule session to {initial_dest} \
             (qsid {qsid})"
        );

        let relay = H3Relay::new(frame_sender, frame_receiver);
        let inbound_conn = InboundConn::Udp {
            initial_destination: initial_dest.clone(),
            packet: Box::new(CapsulePacketRelay::new(
                relay,
                qsid,
                initial_dest,
            )),
            source: "0.0.0.0:0".parse().unwrap(),
            type_: "quic".to_string(),
        };

        if conn_tx.send(inbound_conn).await.is_err() {
            log::error!(
                "stream {stream_id} failed to send InboundConn \
                 (receiver dropped)"
            );
        }
    }
}

#[async_trait]
impl Inbound for QuicInbound {
    async fn accept(&mut self) -> Option<InboundConn> {
        self.conn_rx.recv().await
    }
}
