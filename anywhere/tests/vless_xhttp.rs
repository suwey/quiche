// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! End-to-end loopback test: vless outbound over the XHTTP transport →
//! minimal vless-over-XHTTP test server → echo.
//!
//! The server is a TLS'd H2 endpoint implementing the xray splithttp
//! stream-one wire shape the client speaks: the VLESS request header rides
//! a POST body, the response streams [version, status] + payload back in
//! the same request's response body. No [`VlessInbound`] involvement — the
//! server hand-parses the VLESS header (the inbound has no xhttp transport
//! yet), so this exercises the client wiring end-to-end: xhttp dial →
//! xmux pool → TransportSession uplink/downlink → VLESS handshake → relay.
//!
//! UDP rides the same byte stream framed as [2-byte BE length]+[packet] —
//! echoing the post-header bytes verbatim round-trips it.

use std::pin::Pin;
use std::str::FromStr;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anywhere::inbound::Destination;
use anywhere::inbound::Inbound;
use anywhere::inbound::InboundConn;
use anywhere::inbound::vless::VlessInbound;
use anywhere::outbound::OutboundClient;
use anywhere::outbound::vless::VlessOutboundClient;
use anywhere::relay::StreamRelay;
use anywhere::relay::TcpRelay;
use anywhere::relay::bidirectional_relay;

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

/// Self-signed end-entity cert (webpki/rustls reject CA:TRUE leaves).
fn generate_cert(dir: &std::path::Path) -> (String, String) {
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let out = std::process::Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-addext",
            "basicConstraints=CA:FALSE",
            "-days",
            "2",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            cert.to_str().unwrap(),
        ])
        .output()
        .expect("spawn openssl");
    assert!(
        out.status.success(),
        "openssl failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (
        cert.to_string_lossy().into_owned(),
        key.to_string_lossy().into_owned(),
    )
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn fresh_dir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "anywhere-vless-xhttp-{tag}-{}-{}",
        std::process::id(),
        free_port()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Extract the DER from a single-block PEM file.
fn pem_to_der(pem: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(pem);
    let body: String = text
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(body.trim())
        .unwrap()
}

/// Total length of the VLESS request header, or `None` when more bytes are
/// needed. Wire: version(1) uuid(16) addon_len(1) addon(N) command(1)
/// port(2) addr_type(1) [4B ipv4 | 1+len domain | 16B ipv6].
fn parse_vless_header_len(b: &[u8]) -> Option<usize> {
    if b.len() < 18 {
        return None;
    }
    let after_addon = 18 + b[17] as usize;
    if b.len() < after_addon + 4 {
        return None;
    }
    let addr_at = after_addon + 3;
    let hdr_len = match b[addr_at] {
        1 => addr_at + 1 + 4,
        3 => {
            if b.len() < addr_at + 2 {
                return None;
            }
            addr_at + 1 + 1 + b[addr_at + 1] as usize
        },
        4 => addr_at + 1 + 16,
        // Unknown address type — treat the rest as payload so the echo
        // still answers instead of wedging the stream.
        _ => return Some(after_addon + 4),
    };
    if b.len() < hdr_len {
        None
    } else {
        Some(hdr_len)
    }
}

/// A hyper response body fed from a channel.
struct ChanBody {
    rx: tokio::sync::mpsc::Receiver<Result<hyper::body::Frame<bytes::Bytes>, std::convert::Infallible>>,
}

impl http_body::Body for ChanBody {
    type Data = bytes::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>, cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.rx).poll_recv(cx)
    }
}

/// Boot the TLS'd H2 vless-over-xhttp test server. Responds to every POST:
/// parses the VLESS header out of the request body, streams
/// `[0x00, 0x00]` (version + ok status) back, then echoes the remaining
/// bytes as they arrive.
async fn spawn_xhttp_vless_server(
    cert: &str, key: &str,
) -> std::net::SocketAddr {
    use http_body_util::BodyExt;
    use hyper::Request;
    use hyper::body::{Frame, Incoming};
    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio_rustls::rustls;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let cert_der = pem_to_der(&std::fs::read(cert).unwrap());
    let key_der = pem_to_der(&std::fs::read(key).unwrap());
    // Same provider the client path uses (aws-lc-rs, PQ-first): the server
    // half of the loopback must offer the hybrid group too.
    let provider = anywhere::crypto::rustls_provider::provider();
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der)],
            PrivateKeyDer::Pkcs8(
                rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
            ),
        )
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let io = TokioIo::new(tls);
                let exec = TokioExecutor::new();
                let _ = hyper::server::conn::http2::Builder::new(exec)
                    .serve_connection(
                        io,
                        service_fn(|req: Request<Incoming>| async move {
                            let (tx, rx) =
                                tokio::sync::mpsc::channel::<
                                    Result<Frame<bytes::Bytes>,
                                        std::convert::Infallible>,
                                >(16);
                            tokio::spawn(async move {
                                let mut body = req.into_body();
                                let mut pending: Vec<u8> = Vec::new();
                                let mut header_sent = false;
                                while let Some(Ok(frame)) =
                                    body.frame().await
                                {
                                    let Ok(data) = frame.into_data() else {
                                        continue;
                                    };
                                    pending.extend_from_slice(&data);
                                    if !header_sent {
                                        let Some(hdr_len) =
                                            parse_vless_header_len(&pending)
                                        else {
                                            log::debug!(
                                                "test server: need more bytes ({})",
                                                pending.len()
                                            );
                                            continue;
                                        };
                                        log::debug!(
                                            "test server: hdr_len={hdr_len} pending={}",
                                            pending.len()
                                        );
                                        let _ = tx
                                            .send(Ok(Frame::data(
                                                bytes::Bytes::from_static(
                                                    &[0x00, 0x00],
                                                ),
                                            )))
                                            .await;
                                        let rest =
                                            pending.split_off(hdr_len);
                                        // split_off leaves the header
                                        // prefix in `pending` — drop it so
                                        // the next frame's echo doesn't
                                        // replay it.
                                        pending.clear();
                                        if !rest.is_empty() {
                                            let _ = tx
                                                .send(Ok(Frame::data(
                                                    rest.into(),
                                                )))
                                                .await;
                                        }
                                        header_sent = true;
                                    } else if !pending.is_empty() {
                                        let chunk =
                                            std::mem::take(&mut pending);
                                        let _ = tx
                                            .send(Ok(Frame::data(
                                                chunk.into(),
                                            )))
                                            .await;
                                    }
                                }
                            });
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(200)
                                    .body(ChanBody { rx })
                                    .unwrap(),
                            )
                        }),
                    )
                    .await;
            });
        }
    });
    addr
}

/// TCP echo (for the relay loop's upstream).
async fn spawn_echo_server() -> u16 {
    use tokio::io::AsyncReadExt;
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        },
                    }
                }
            });
        }
    });
    port
}

/// Relay loop: forwards inbound conns to the TCP/UDP echo upstreams
/// (UDP dest :53 NATs to the echo socket like the real harness).
async fn run_relay_loop(
    mut inbound: VlessInbound, echo_port: u16, udp_echo: Option<Arc<tokio::net::UdpSocket>>,
) {
    while let Some(conn) = inbound.accept().await {
        match conn {
            InboundConn::Tcp { mut stream, .. } => {
                tokio::spawn(async move {
                    let dest = format!("127.0.0.1:{echo_port}");
                    match tokio::net::TcpStream::connect(dest).await {
                        Ok(sock) => {
                            let mut up = TcpRelay::new(sock);
                            bidirectional_relay(&mut *stream, &mut up).await;
                        },
                        Err(e) => {
                            let _ = stream.shutdown().await;
                            log::warn!("relay: connect failed: {e}");
                        },
                    }
                });
            },
            InboundConn::Udp { mut packet, .. } => {
                let Some(udp) = udp_echo.clone() else {
                    let _ = packet.close().await;
                    continue;
                };
                tokio::spawn(async move {
                    let mut up_buf = vec![0u8; 65535];
                    let mut down_buf = vec![0u8; 65535];
                    loop {
                        tokio::select! {
                            r = packet.read_packet(&mut up_buf) => match r {
                                Ok((0, _)) | Err(_) => break,
                                Ok((n, dest)) => {
                                    if udp
                                        .send_to(&up_buf[..n], dest.to_string())
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                },
                            },
                            r = udp.recv_from(&mut down_buf) => match r {
                                Ok((n, from)) => {
                                    let dest = Destination::from_str(&from.to_string()).unwrap();
                                    if packet
                                        .write_packet(&down_buf[..n], &dest)
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                },
                                Err(_) => break,
                            },
                        }
                    }
                    let _ = packet.close().await;
                });
            },
        }
    }
}

/// Boot the server stack and return the client + the relay loop's TCP
/// echo port.
async fn setup() -> (VlessOutboundClient, u16) {
    let _ = env_logger::try_init();
    let tmp = fresh_dir("setup");
    let (cert, key) = generate_cert(&tmp);
    // The inbound (harness relay entry) and the xhttp test server the
    // outbound dials are two different endpoints.
    let inbound_port = free_port();
    let server_addr = spawn_xhttp_vless_server(&cert, &key).await;
    let server_port = server_addr.port();
    let echo_port = spawn_echo_server().await;

    let udp_echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_echo.local_addr().unwrap().to_string();
    let udp_echo = Arc::new(udp_echo);
    // Self-echo task: the relay loop forwards :53 datagrams here and this
    // bounces them back (mirrors vless_loopback's udp_upstream harness).
    tokio::spawn({
        let udp_echo = udp_echo.clone();
        async move {
            let mut buf = [0u8; 65535];
            loop {
                let Ok((n, from)) = udp_echo.recv_from(&mut buf).await else {
                    break;
                };
                let _ = udp_echo.send_to(&buf[..n], from).await;
            }
        }
    });

    let config: anywhere::config::Config = toml::from_str(&format!(
        r#"
[[users]]
name = "tester"
password = "{TEST_UUID}"

[[inbounds]]
type = "vless"
listen = "127.0.0.1:{inbound_port}"

[[outbounds]]
type = "vless"
server = "127.0.0.1:{server_port}"
password = "{TEST_UUID}"
sni = "127.0.0.1"
insecure = true
tls_fragment = false

[outbounds.transport]
type = "xhttp"

[outbounds.transport.xhttp]
path = "/xhttp"
mode = "stream-one"
"#
    ))
    .unwrap();

    let inbound =
        VlessInbound::from_config(&config.inbounds[0], config.passwords())
            .expect("vless inbound from config");
    tokio::spawn(run_relay_loop(
        inbound,
        echo_port,
        Some(udp_echo),
    ));
    wait_listening(inbound_port).await;

    let _ = udp_addr; // kept for the self-echo task's logging symmetry
    let client = VlessOutboundClient::from_config(vec![&config.outbounds[0]])
        .await
        .expect("vless outbound from config");
    (client, echo_port)
}

/// The inbounds bind lazily inside their accept() loop — probe by
/// connecting (a bind probe can steal the bind window from the accept
/// loop, whose bind then fails and the listener never comes up).
async fn wait_listening(port: u16) {
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("listener on {port} never came up");
}

/// Write `payload` in 16 KB chunks and verify the echo.
async fn transfer_roundtrip(relay: &mut dyn StreamRelay, payload: Vec<u8>) {
    let expected = payload.len();
    for (i, chunk) in payload.chunks(16 * 1024).enumerate() {
        if let Err(e) = relay.write(chunk).await {
            panic!("write chunk {i} failed: {e}");
        }
    }
    let mut received = 0usize;
    let mut buf = vec![0u8; 16 * 1024];
    while received < expected {
        let n = relay
            .read(&mut buf)
            .await
            .unwrap_or_else(|e| panic!("read echo after {received}/{expected}: {e}"));
        if n == 0 {
            break;
        }
        received += n;
    }
    assert_eq!(
        received, expected,
        "echo roundtrip transferred {received}/{expected} bytes"
    );
    relay.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn xhttp_tcp_roundtrip() {
    let guard = tokio::time::timeout(Duration::from_secs(60), async {
        let (client, _echo) = setup().await;
        let dest = Destination::from_str("127.0.0.1:9").unwrap();
        let mut relay = client.dial(&dest).await.expect("dial");
        let payload: Vec<u8> =
            (0..64 * 1024u32).map(|i| (i * 7 % 251) as u8).collect();
        transfer_roundtrip(relay.as_mut(), payload).await;
    });
    guard.await.expect("xhttp_tcp_roundtrip timed out");
}

#[tokio::test(flavor = "multi_thread")]
async fn xhttp_udp_roundtrip() {
    let guard = tokio::time::timeout(Duration::from_secs(60), async {
        let (client, _echo) = setup().await;
        // The vless outbound only allows udp/53; the harness relay loop
        // NATs :53 datagrams to the self-echo socket.
        let dest = Destination::from_str("127.0.0.1:53").unwrap();
        let mut relay = client.dial_udp(&dest).await.expect("dial_udp");

        for k in 0..8u32 {
            let msg = format!("datagram-{k}").into_bytes();
            relay.write_packet(&msg, &dest).await.expect("write_packet");
            let mut buf = vec![0u8; 4096];
            let (n, _got) = relay.read_packet(&mut buf).await.expect("read_packet");
            assert!(n > 0, "empty datagram");
            assert_eq!(
                &buf[..n],
                &msg,
                "datagram {k} echoed back verbatim"
            );
        }
    });
    guard.await.expect("xhttp_udp_roundtrip timed out");
}
