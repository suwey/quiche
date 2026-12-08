use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;

use async_trait::async_trait;
use quiche::h3::NameValue;
use tokio::sync::Mutex;
use tokio::sync::oneshot;
use tokio_quiche::http3::driver::ClientEventStream;
use tokio_quiche::http3::driver::ClientH3Event;
use tokio_quiche::http3::driver::ClientRequestSender;
use tokio_quiche::http3::driver::H3Event;
use tokio_quiche::http3::driver::IncomingH3Headers;
use tokio_quiche::http3::driver::NewClientRequest;
use tokio_quiche::http3::driver::OutboundFrameSender;
use tokio_quiche::http3::settings::Http3Settings;
use tokio_quiche::quic::connect_with_config;
use tokio_quiche::settings::Hooks;
use tokio_quiche::settings::QuicSettings;

use crate::certpin::TrustConfig;
use crate::fingerprint::quic_connection_hook;
use tokio_quiche::ClientH3Driver;
use tokio_quiche::ConnectionParams;
use tokio_quiche::socket::Socket;

use crate::config::OutboundConfig;
use crate::inbound::Destination;
use crate::outbound::OutboundClient;
use crate::outbound::common::bind_udp_bypass;
use crate::protocol::uot::UotPacketRelay;
use crate::protocol::uot::encode_request;
use crate::protocol::uot::uot_magic_address_with_port;
use crate::relay::H3Relay;
use crate::relay::PacketRelay;
use crate::relay::StreamRelay;

type PendingMap = Arc<
    Mutex<
        HashMap<u64, oneshot::Sender<Result<IncomingH3Headers, String>>>,
    >,
>;

/// Everything the QUIC + H3 client handshake needs beyond the UDP socket
/// itself. Shared by the config-driven path ([`QuicOutboundClient::from_config`])
/// and the p2p punched path (`outbound::p2p::P2pOutboundClient` via
/// [`QuicOutboundClient::from_connected`]).
pub struct QuicClientParams {
    /// anywhere-auth password sent in CONNECT headers.
    pub password: String,
    /// Server hostname: the SNI / certificate-verification input to the
    /// handshake hooks. An IP literal sends no SNI (mirrors `from_config`).
    pub server_host: String,
    /// Chrome TLS fingerprint on the ClientHello.
    pub fp: bool,
    /// Explicit ECH config (base64) for the handshake.
    pub ech_config: Option<String>,
    /// Offer a GREASE ECH extension when no real config is published.
    pub ech: bool,
    /// Require post-quantum key exchange on the QUIC TLS handshake
    /// (`OutboundConfig::pq_tls`): non-PQ negotiated groups fail the
    /// handshake (see `crypto::pq::check_negotiated_group`).
    pub pq_tls: bool,
    /// Skip peer certificate verification.
    pub insecure: bool,
    /// Extra CA anchors and leaf pins for the handshake.
    pub trust: Option<Arc<TrustConfig>>,
}

/// Maintains a QUIC connection to a remote proxy server, sends H3 CONNECT
/// requests, and returns [`H3Relay`] streams.
///
/// ## Architecture
/// 1. `from_config()` connects to the first QUIC outbound server and spawns a
///    background event-loop task.
/// 2. `dial()` sends an H3 CONNECT request and waits for a 200 response via a
///    oneshot channel.
/// 3. The background event loop receives H3 events and resolves pending
///    oneshots.
///
/// Internal mutable state for QuicOutboundClient.
struct QuicInner {
    request_sender: ClientRequestSender,
    pending: PendingMap,
}

pub struct QuicOutboundClient {
    inner: tokio::sync::Mutex<QuicInner>,
    /// Monotonically increasing request ID counter.
    next_req_id: AtomicU64,
    /// Authentication password sent in CONNECT headers.
    password: String,
    /// Server address for reconnection.
    server_addr: std::net::SocketAddr,
    /// Server hostname for reconnection.
    server_host: String,
    /// Whether to use Chrome TLS fingerprint on reconnect.
    fp: bool,
    /// Optional ECH config (base64) for reconnect.
    ech_config: Option<String>,
    /// Offer a GREASE ECH extension when no real config is published.
    ech: bool,
    /// Extra CA anchors and leaf pins for reconnects.
    trust: Option<Arc<TrustConfig>>,
    /// Enforce post-quantum key exchange on (re)connects.
    pq_tls: bool,
    /// Skip peer certificate verification when explicitly configured.
    insecure: bool,
}

impl QuicOutboundClient {
    /// Creates a new [`QuicOutboundClient`] by connecting to the first QUIC
    /// outbound server in `configs`.
    pub async fn from_config(
        configs: Vec<&OutboundConfig>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let config = configs.first().ok_or("no quic outbound config")?;
        let server = config
            .server
            .as_ref()
            .ok_or("quic outbound missing server")?;
        let password = config.password.clone().unwrap_or_default();
        let trust = TrustConfig::from_config(
            config.certificate.as_deref(),
            config.certificate_pin.as_deref(),
        )
        .map_err(|e| format!("quic: {e}"))?
        .map(Arc::new);
        if trust.is_some() && config.insecure {
            log::warn!(
                "quic: certificate/certificate_pin ignored (insecure = true)"
            );
        }

        // Parse server address (supports hostname:port and ip:port).
        let server_addr: std::net::SocketAddr =
            server.parse().unwrap_or_else(|_| {
                std::net::ToSocketAddrs::to_socket_addrs(server)
                    .expect("invalid server address")
                    .next()
                    .expect("no address found")
            });
        let server_host = if let Some(rest) = server.strip_prefix('[') {
            rest.split_once(']').map(|(host, _)| host).unwrap_or(rest)
        } else if server.matches(':').count() == 1 {
            server.rsplit_once(':').map(|(host, _)| host).unwrap_or(server)
        } else {
            server
        };

        // Bind a local UDP socket and connect to the remote server.
        let bind_addr = match server_addr {
            std::net::SocketAddr::V4(_) => "0.0.0.0:0",
            std::net::SocketAddr::V6(_) => "[::]:0",
        };
        let socket = bind_udp_bypass(bind_addr.parse().unwrap()).await?;
        socket.connect(server_addr).await?;

        Self::from_connected(
            socket,
            server_addr,
            QuicClientParams {
                password,
                server_host: server_host.to_string(),
                fp: config.fp,
                ech_config: config.ech_config.clone(),
                ech: config.ech,
                pq_tls: config.pq_tls,
                insecure: config.insecure,
                trust,
            },
        )
        .await
    }

    /// Establish the QUIC + H3 client session over an ALREADY-CONNECTED UDP
    /// socket: `Socket::try_from` → `connect_with_config` → background event
    /// loop — everything from the socket down, exactly what `from_config`
    /// does after its own bind/connect.
    ///
    /// The p2p outbound (`outbound::p2p`) uses this to run the handshake on
    /// a punched UDP path: that socket's NAT mapping was created by the
    /// punch probes, so it must never be re-bound — the connected socket is
    /// taken by value and consumed by tokio-quiche.
    pub async fn from_connected(
        socket: tokio::net::UdpSocket,
        server_addr: std::net::SocketAddr, params: QuicClientParams,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let server_host = params.server_host.as_str();
        let quic_host = (!server_host.parse::<std::net::IpAddr>().is_ok())
            .then_some(server_host);

        // Configure QUIC settings.
        let mut quic_settings = QuicSettings::default();
        quic_settings.max_idle_timeout = Some(Duration::from_secs(30));
        quic_settings.verify_peer = !params.insecure;

        // Create the H3 driver pair (driver + controller).
        let (h3_driver, mut controller) =
            ClientH3Driver::new(Http3Settings::default());

        // Convert the connected UDP socket into a tokio-quiche Socket.
        let quic_socket: Socket<_, _> = socket.try_into()?;

        // Connect and start the QUIC + H3 I/O loop in the background.
        let hooks = Hooks {
            connection_hook: quic_connection_hook(
                params.fp,
                params.ech_config.clone(),
                params.ech,
                params.pq_tls,
                params.insecure,
                params.trust.as_deref(),
                server_host,
            ),
        };
        let params_conn =
            ConnectionParams::new_client(quic_settings, None, hooks);
        let _quic_conn = connect_with_config(
            quic_socket,
            quic_host,
            &params_conn,
            h3_driver,
        )
        .await
        .map_err(|e| -> Box<dyn std::error::Error> { e })?;

        // Extract the request sender and event stream from the controller.
        let request_sender = controller.request_sender();
        let event_stream = controller.take_event_receiver();

        // Shared state for routing CONNECT responses back to dial() callers.
        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_clone = Arc::clone(&pending);

        // Spawn the background H3 event loop.
        tokio::spawn(async move {
            Self::event_loop(event_stream, pending_clone).await;
        });

        Ok(Self {
            inner: tokio::sync::Mutex::new(QuicInner {
                request_sender,
                pending,
            }),
            next_req_id: AtomicU64::new(0),
            password: params.password,
            server_addr,
            server_host: params.server_host,
            fp: params.fp,
            ech_config: params.ech_config,
            ech: params.ech,
            trust: params.trust,
            pq_tls: params.pq_tls,
            insecure: params.insecure,
        })
    }

    /// Background event loop that processes [`ClientH3Event`]s from the H3
    /// driver and resolves pending CONNECT oneshots.
    async fn event_loop(
        mut event_stream: ClientEventStream, pending: PendingMap,
    ) {
        let mut stream_map: HashMap<u64, u64> = HashMap::new(); // stream_id -> request_id

        while let Some(event) = event_stream.recv().await {
            match event {
                ClientH3Event::NewOutboundRequest {
                    stream_id,
                    request_id,
                } => {
                    stream_map.insert(stream_id, request_id);
                },

                ClientH3Event::Core(H3Event::IncomingHeaders(headers)) => {
                    let stream_id = headers.stream_id;
                    if let Some(req_id) = stream_map.remove(&stream_id) {
                        let status = headers
                            .headers
                            .iter()
                            .find(|h| h.name() == b":status")
                            .map(|h| {
                                String::from_utf8_lossy(h.value()).to_string()
                            });

                        let mut pending = pending.lock().await;
                        if let Some(sender) = pending.remove(&req_id) {
                            if status.as_deref() == Some("200") {
                                // Hand the whole headers frame over: the
                                // caller needs the stream id (RFC 9297
                                // quarter stream id) and the response
                                // headers (capsule-protocol check) besides
                                // the frame halves.
                                let _ = sender.send(Ok(headers));
                            } else {
                                let _ = sender
                                    .send(Err(format!("rejected: {:?}", status)));
                            }
                        }
                    }
                },

                ClientH3Event::Core(H3Event::ConnectionError(e)) => {
                    fail_all_pending(&pending, format!("conn err: {e:?}")).await;
                    break;
                },

                ClientH3Event::Core(H3Event::ConnectionShutdown(e)) => {
                    fail_all_pending(&pending, format!("shutdown: {e:?}")).await;
                    break;
                },

                // Clean up stream_map entries for terminated streams.
                ClientH3Event::Core(H3Event::ResetStream { stream_id }) => {
                    stream_map.remove(&stream_id);
                },

                ClientH3Event::Core(H3Event::StreamClosed { stream_id }) => {
                    stream_map.remove(&stream_id);
                },

                _ => {},
            }
        }
    }

    /// Reconnects the QUIC connection to the remote server.
    ///
    /// Creates a fresh UDP socket, QUIC connection, H3 driver, and event-loop
    /// task, replacing the current `request_sender` and `pending` map.
    async fn reconnect(&self) -> Result<(), Box<dyn std::error::Error>> {
        let bind_addr = match self.server_addr {
            std::net::SocketAddr::V4(_) => "0.0.0.0:0",
            std::net::SocketAddr::V6(_) => "[::]:0",
        };
        let socket = bind_udp_bypass(bind_addr.parse().unwrap()).await?;
        socket.connect(self.server_addr).await?;

        let (h3_driver, mut controller) =
            ClientH3Driver::new(Http3Settings::default());
        let request_sender = controller.request_sender();
        let event_stream = controller.take_event_receiver();

        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let pending_for_spawn = Arc::clone(&pending);

        let mut quic_settings = QuicSettings::default();
        quic_settings.max_idle_timeout = Some(Duration::from_secs(30));
        quic_settings.verify_peer = !self.insecure;

        let hooks = Hooks {
            connection_hook: quic_connection_hook(
                self.fp,
                self.ech_config.clone(),
                self.ech,
                self.pq_tls,
                self.insecure,
                self.trust.as_deref(),
                &self.server_host,
            ),
        };
        let params = ConnectionParams::new_client(quic_settings, None, hooks);
        let quic_socket: Socket<_, _> = socket.try_into()?;
        let quic_host = (!self.server_host.parse::<std::net::IpAddr>().is_ok())
            .then_some(self.server_host.as_str());
        let _quic_conn = connect_with_config(
            quic_socket,
            quic_host,
            &params,
            h3_driver,
        )
        .await
        .map_err(|e| -> Box<dyn std::error::Error> { e })?;

        tokio::spawn(async move {
            Self::event_loop(event_stream, pending_for_spawn).await;
        });

        let mut inner = self.inner.lock().await;
        inner.request_sender = request_sender;
        inner.pending = pending;

        Ok(())
    }

    /// Opens an H3 request stream with a caller-provided header list and
    /// returns an [`H3Relay`] once the server answers 200.
    ///
    /// Generalization of `connect_stream`: the caller owns the full header
    /// list (pseudo-headers included), so the MASQUE outbound
    /// (`outbound/masque.rs`) can issue RFC 9298 CONNECT-UDP requests
    /// (`:protocol: connect-udp` + `:path`) through the same connection,
    /// event loop, reconnect-once retry, and response timeout as plain
    /// CONNECT. Wire behavior for the existing quic/p2p paths is unchanged —
    /// `connect_stream` feeds this its historical header list verbatim.
    ///
    /// The returned relay carries the request stream id (the MASQUE client
    /// derives the RFC 9297 quarter stream id from it) and the response
    /// headers (its `capsule-protocol` check).
    pub async fn connect_extended(
        &self, headers: Vec<quiche::h3::Header>,
    ) -> Result<H3Relay, Box<dyn std::error::Error>> {
        // Loop to retry once after reconnection on channel failure. The
        // header list is consumed by each send attempt, so every iteration
        // clones it.
        let base_headers = headers;
        loop {
            let headers = base_headers.clone();
            let req_id = self.next_req_id.fetch_add(1, Ordering::SeqCst);

            let (tx, rx) = oneshot::channel();
            let (body_tx, body_rx) = oneshot::channel::<OutboundFrameSender>();

            // Brief locked section: insert into pending map and clone the
            // request sender, then drop the lock before any .await so that
            // concurrent dial() calls on the same QUIC connection are not
            // serialized.
            let request_sender = {
                let inner = self.inner.lock().await;
                inner.pending.lock().await.insert(req_id, tx);
                inner.request_sender.clone()
            }; // <-- Mutex lock dropped here

            if request_sender
                .send(NewClientRequest {
                    request_id: req_id,
                    headers,
                    body_writer: Some(body_tx),
                })
                .is_err()
            {
                // Channel closed — the QUIC connection is dead (idle timeout,
                // server restart, etc.). Reconnect and retry once.
                log::warn!("QUIC outbound connection dead, reconnecting...");
                self.reconnect().await?;
                continue;
            }

            // Wait for the body_writer to confirm the request was dispatched.
            let _body_sender =
                body_rx.await.map_err(|_| "body_writer channel closed")?;

            // Wait for the response (200 or error) with a 10-second timeout.
            let response =
                tokio::time::timeout(Duration::from_secs(10), rx)
                    .await
                    .map_err(|_| "dial timeout")?
                    .map_err(|_| "dial cancelled")?
                    .map_err(|_| "outbound connect rejected")?;

            let IncomingH3Headers {
                stream_id,
                headers: response_headers,
                send,
                recv,
                ..
            } = response;

            log::debug!(
                "QUIC outbound request established (stream {stream_id})"
            );

            return Ok(H3Relay::with_response(
                send,
                recv,
                Some(stream_id),
                response_headers,
            ));
        }
    }

    /// Opens a new H3 CONNECT stream to `authority` and returns the relay
    /// once the server answers 200.
    ///
    /// Shared by [`OutboundClient::dial`] (plain TCP byte streams) and
    /// [`OutboundClient::dial_udp`] (UoT v2 UDP sessions): identical
    /// CONNECT/anywhere-auth header contract, identical reconnect-once
    /// loop, identical response timeout. The caller decides what the
    /// stream carries after the 200 — raw bytes or the UoT request frame.
    async fn connect_stream(
        &self, authority: &str,
    ) -> Result<H3Relay, Box<dyn std::error::Error>> {
        let target = authority.to_string();
        let mut headers = vec![
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":authority", target.as_bytes()),
        ];
        if !self.password.is_empty() {
            headers.push(quiche::h3::Header::new(
                b"anywhere-auth",
                self.password.as_bytes(),
            ));
        }

        let relay = self.connect_extended(headers).await?;
        log::info!("QUIC outbound CONNECT {target} established");
        Ok(relay)
    }
}

/// Resolves all pending oneshots with the given error message.
async fn fail_all_pending(pending: &PendingMap, msg: String) {
    let mut map = pending.lock().await;
    for (_id, sender) in map.drain() {
        let _ = sender.send(Err(msg.clone()));
    }
}

#[async_trait]
impl OutboundClient for QuicOutboundClient {
    async fn dial(
        &self, dest: &Destination,
    ) -> Result<Box<dyn StreamRelay>, Box<dyn std::error::Error>> {
        let relay = self.connect_stream(&dest.to_string()).await?;
        Ok(Box::new(relay))
    }

    /// Opens a UDP session tunnelled over an H3 stream with UoT v2,
    /// byte-identical to the anytls pair's convention
    /// (`outbound/anytls/mod.rs::dial_udp` + `inbound/anytls.rs` server
    /// half):
    ///
    /// 1. CONNECT to the magic UoT address (`sp.v2.udp-over-tcp.arpa`) —
    ///    the server-side `udp` flag + magic-authority check, not the
    ///    destination, decides that this stream is a UDP session.
    /// 2. First stream bytes: the UoT request frame
    ///    ([`encode_request`] with `is_connect = false`) carrying the
    ///    initial destination.
    /// 3. Every datagram afterwards: an associate-mode UoT frame
    ///    ([`UotPacketRelay`]).
    async fn dial_udp(
        &self, initial_dest: &Destination,
    ) -> Result<Box<dyn PacketRelay>, Box<dyn std::error::Error>> {
        let magic = uot_magic_address_with_port();
        let mut relay = self.connect_stream(&magic).await?;

        let req = encode_request(false, initial_dest)?;
        relay.write(&req).await?;
        Ok(Box::new(UotPacketRelay::new(relay)))
    }

    async fn test_latency(&self, _url: &str) -> Option<u64> {
        None
    }
}
