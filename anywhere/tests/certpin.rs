// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! Certificate pinning loopback tests: `certificate` (trust anchor) and
//! `certificate_pin` (SHA-256 leaf pins) across the three TLS client paths.
//!
//! - vless ws (boring async path): anchor / anchor+pin / pin mismatch /
//!   pin without anchor / insecure-ignores-pin.
//! - anytls (boring sync path — the path that historically never enabled
//!   PEER verification): anchor / pin mismatch.
//! - xhttp h2 (rustls path): TLS'd H2 echo server + `XhttpSession` with
//!   anchor and pin variants.
//!
//! A self-signed server certificate doubles as the trust anchor, so the
//! "pin without anchor" case documents the semantics: pins never bypass
//! chain validation.

use std::io;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anywhere::inbound::Destination;
use anywhere::inbound::Inbound;
use anywhere::inbound::InboundConn;
use anywhere::inbound::anytls::AnytlsInbound;
use anywhere::inbound::vless::VlessInbound;
use anywhere::outbound::OutboundClient;
use anywhere::outbound::anytls::AnyTlsOutboundClient;
use anywhere::outbound::vless::VlessOutboundClient;
use anywhere::relay::StreamRelay;
use anywhere::relay::TcpRelay;
use anywhere::relay::bidirectional_relay;
use anywhere::transport::TransportSession;

const TEST_UUID: &str = "b831381d-6324-4d53-ad4f-8cda48b30811";

/// Generate a self-signed cert with proper SANs (webpki/rustls require
/// SANs for hostname verification; boring's CN fallback is not relied on).
/// Returns (cert path, key path).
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
            // webpki/rustls refuse a CA:TRUE cert as an end-entity leaf
            // (CaUsedAsEndEntity); openssl req -x509 defaults to CA:TRUE.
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

/// SHA-256 of the certificate DER, hex (the pin format
/// `openssl x509 -fingerprint -sha256` emits).
fn cert_pin_hex(cert_path: &str) -> String {
    let out = std::process::Command::new("openssl")
        .args(["x509", "-in", cert_path, "-noout", "-fingerprint", "-sha256"])
        .output()
        .expect("spawn openssl");
    assert!(
        out.status.success(),
        "openssl fingerprint failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let s = String::from_utf8_lossy(&out.stdout);
    let hex: String = s
        .split('=')
        .nth(1)
        .expect("fingerprint= output")
        .trim()
        .replace(':', "");
    assert_eq!(hex.len(), 64, "sha256 fingerprint hex: {s:?}");
    hex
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
        "anywhere-certpin-{tag}-{}-{}",
        std::process::id(),
        free_port()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Sequential echo server: read a chunk, write it back, until EOF.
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

/// Minimal proxy loop for the vless inbound.
async fn run_vless_relay_loop(mut inbound: VlessInbound, echo_port: u16) {
    while let Some(conn) = inbound.accept().await {
        match conn {
            InboundConn::Tcp {
                mut stream,
                ..
            } => {
                tokio::spawn(async move {
                    let dest = format!("127.0.0.1:{echo_port}");
                    match tokio::net::TcpStream::connect(dest).await {
                        Ok(sock) => {
                            let mut up = TcpRelay::new(sock);
                            bidirectional_relay(&mut *stream, &mut up).await;
                        },
                        Err(e) => {
                            let _ = stream.shutdown().await;
                            log::warn!("loopback relay: connect failed: {e}");
                        },
                    }
                });
            },
            InboundConn::Udp { mut packet, .. } => {
                let _ = packet.close().await;
            },
        }
    }
}

/// Minimal proxy loop for the anytls inbound.
async fn run_anytls_relay_loop(mut inbound: AnytlsInbound, echo_port: u16) {
    while let Some(conn) = inbound.accept().await {
        match conn {
            InboundConn::Tcp {
                mut stream,
                ..
            } => {
                tokio::spawn(async move {
                    let dest = format!("127.0.0.1:{echo_port}");
                    match tokio::net::TcpStream::connect(dest).await {
                        Ok(sock) => {
                            let mut up = TcpRelay::new(sock);
                            bidirectional_relay(&mut *stream, &mut up).await;
                        },
                        Err(e) => {
                            let _ = stream.shutdown().await;
                            log::warn!("loopback relay: connect failed: {e}");
                        },
                    }
                });
            },
            InboundConn::Udp { mut packet, .. } => {
                let _ = packet.close().await;
            },
        }
    }
}

/// Write `payload` in 16 KB chunks and verify the echo.
async fn transfer_roundtrip(relay: &mut dyn StreamRelay, payload: Vec<u8>) {
    let expected = payload.len();
    for (i, chunk) in payload.chunks(16 * 1024).enumerate() {
        if let Err(e) = relay.write(chunk).await {
            panic!("write chunk {i} failed: {e}");
        }
    }
    // Read the echo BEFORE shutting the write side down — some transports
    // (anytls) tear the stream down on shutdown, killing the echo.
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

// ---------------------------------------------------------------------------
// vless ws (boring async path)
// ---------------------------------------------------------------------------

/// Boot a TLS vless inbound + echo relay; return an outbound client built
/// from `tls_extra(&server_cert)` (certificate/certificate_pin/insecure
/// lines referencing the SAME cert the inbound presents).
async fn setup_vless(
    tls_extra: impl FnOnce(&str) -> String,
) -> VlessOutboundClient {
    let _ = env_logger::try_init();
    let tmp = fresh_dir("vless");
    let (cert, key) = generate_cert(&tmp);
    let tls_extra = tls_extra(&cert);
    let echo_port = spawn_echo_server().await;
    let listen_port = free_port();

    let config: anywhere::config::Config = toml::from_str(&format!(
        r#"
[[users]]
name = "tester"
password = "{TEST_UUID}"

[[inbounds]]
type = "vless"
listen = "127.0.0.1:{listen_port}"
cert = "{cert}"
key = "{key}"

[inbounds.transport]
type = "ws"

[inbounds.transport.ws]
path = "/ws"
headers = {{ Host = "localhost" }}

[[outbounds]]
type = "vless"
server = "127.0.0.1:{listen_port}"
password = "{TEST_UUID}"
sni = "localhost"
tls_fragment = false
{tls_extra}

[outbounds.transport]
type = "ws"

[outbounds.transport.ws]
path = "/ws"

[outbounds.xmux]
pool_size = 1
"#
    ))
    .unwrap();

    let inbound = VlessInbound::from_config(
        &config.inbounds[0],
        config.passwords(),
    )
    .expect("vless inbound from config");
    tokio::spawn(run_vless_relay_loop(inbound, echo_port));
    wait_listening(listen_port).await;

    VlessOutboundClient::from_config(vec![&config.outbounds[0]])
        .await
        .expect("vless outbound from config")
}

async fn wait_listening(port: u16) {
    // Probe by CONNECTING, not by bind: the inbounds bind lazily inside
    // their accept() loop, and a bind probe can steal the bind window from
    // the accept loop (its bind then fails and the listener never comes up).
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

async fn vless_roundtrip(client: &VlessOutboundClient) {
    let dest = Destination::from_str("127.0.0.1:9").unwrap();
    let mut relay = client.dial(&dest).await.expect("dial");
    transfer_roundtrip(relay.as_mut(), vec![0x5au8; 64 * 1024]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn vless_certificate_anchor_connects() {
    let client =
        setup_vless(|c| format!("certificate = \"{c}\"")).await;
    vless_roundtrip(&client).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn vless_certificate_and_pin_match_connects() {
    let client = setup_vless(|c| {
        let pin = cert_pin_hex(c);
        format!("certificate = \"{c}\"\ncertificate_pin = \"{pin}\"")
    })
    .await;
    vless_roundtrip(&client).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn vless_pin_mismatch_fails() {
    let client = setup_vless(|c| {
        format!("certificate = \"{c}\"\ncertificate_pin = \"{}\"", "ee".repeat(32))
    })
    .await;
    let dest = Destination::from_str("127.0.0.1:9").unwrap();
    let result =
        tokio::time::timeout(Duration::from_secs(10), client.dial(&dest)).await;
    assert!(
        matches!(result, Ok(Err(_))),
        "pin mismatch must fail the handshake (dial ok = {})",
        matches!(result, Ok(Ok(_)))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn vless_pin_without_anchor_fails_on_self_signed() {
    // Pins never bypass chain validation: a self-signed server with only a
    // pin configured still fails (the leaf has no trusted chain).
    let client =
        setup_vless(|c| format!("certificate_pin = \"{}\"", cert_pin_hex(c)))
            .await;
    let dest = Destination::from_str("127.0.0.1:9").unwrap();
    let result =
        tokio::time::timeout(Duration::from_secs(10), client.dial(&dest)).await;
    assert!(
        matches!(result, Ok(Err(_))),
        "pin without a trust anchor must fail chain validation (dial ok = {})",
        matches!(result, Ok(Ok(_)))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn vless_insecure_ignores_pin() {
    let client = setup_vless(|c| {
        format!(
            "insecure = true\ncertificate = \"{c}\"\ncertificate_pin = \"{}\"",
            "ee".repeat(32)
        )
    })
    .await;
    vless_roundtrip(&client).await;
}

// ---------------------------------------------------------------------------
// anytls (boring sync path)
// ---------------------------------------------------------------------------

async fn setup_anytls(
    tls_extra: impl FnOnce(&str) -> String,
) -> AnyTlsOutboundClient {
    let _ = env_logger::try_init();
    let tmp = fresh_dir("anytls");
    let (cert, key) = generate_cert(&tmp);
    let tls_extra = tls_extra(&cert);
    let echo_port = spawn_echo_server().await;
    let listen_port = free_port();

    let config: anywhere::config::Config = toml::from_str(&format!(
        r#"
[[users]]
name = "tester"
password = "hunter2"

[[inbounds]]
type = "anytls"
listen = "127.0.0.1:{listen_port}"
cert = "{cert}"
key = "{key}"

[[outbounds]]
type = "anytls"
server = "127.0.0.1:{listen_port}"
password = "hunter2"
sni = "localhost"
tls_fragment = false
{tls_extra}
"#
    ))
    .unwrap();

    let inbound = AnytlsInbound::from_config(
        &config.inbounds[0],
        vec!["hunter2".to_string()],
    )
    .expect("anytls inbound from config");
    tokio::spawn(run_anytls_relay_loop(inbound, echo_port));
    wait_listening(listen_port).await;

    AnyTlsOutboundClient::from_config(vec![&config.outbounds[0]])
        .await
        .expect("anytls outbound from config")
}

#[tokio::test(flavor = "multi_thread")]
async fn anytls_certificate_anchor_connects() {
    let client =
        setup_anytls(|c| format!("certificate = \"{c}\"")).await;
    let dest = Destination::from_str("127.0.0.1:9").unwrap();
    let mut relay = client.dial(&dest).await.expect("dial");
    transfer_roundtrip(relay.as_mut(), vec![0x5au8; 64 * 1024]).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn anytls_pin_mismatch_fails() {
    let client = setup_anytls(|c| {
        format!("certificate = \"{c}\"\ncertificate_pin = \"{}\"", "ee".repeat(32))
    })
    .await;
    let dest = Destination::from_str("127.0.0.1:9").unwrap();
    // anytls dials are async-connection: acquire() hands out a session in
    // its CONNECT_GRACE window before the TLS handshake finishes, so the
    // pin failure surfaces on the stream, not from dial().
    let dial_result =
        tokio::time::timeout(Duration::from_secs(10), client.dial(&dest)).await;
    match dial_result {
        Ok(Err(_)) => return, // synchronous failure — also acceptable
        Ok(Ok(mut relay)) => {
            let payload = vec![0x5au8; 1024];
            let _ = relay.write(&payload).await;
            let mut buf = vec![0u8; 1024];
            let read = tokio::time::timeout(
                Duration::from_secs(5),
                relay.read(&mut buf),
            )
            .await;
            let failed = match read {
                Err(_) => true,                       // timed out waiting
                Ok(Err(_)) => true,                   // stream errored
                Ok(Ok(0)) => true,                    // EOF, no echo
                Ok(Ok(n)) => n != payload.len(),      // partial/garbage echo
            };
            assert!(
                failed,
                "pin mismatch must kill the stream before any echo"
            );
        },
        Err(_) => panic!("dial hung"),
    }
}

// ---------------------------------------------------------------------------
// xhttp h2 (rustls path)
// ---------------------------------------------------------------------------

/// Boot an HTTPS H2 echo server with the self-signed cert; return its addr.
async fn spawn_tls_h2_echo_server(
    cert: &str, key: &str,
) -> std::net::SocketAddr {
    use http_body_util::BodyExt;
    use hyper::service::service_fn;
    use hyper::Request;
    use hyper::body::Incoming;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio_rustls::rustls;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};

    let cert_pem = std::fs::read(cert).unwrap();
    let key_pem = std::fs::read(key).unwrap();
    let cert = CertificateDer::from(pem_to_der(&cert_pem));
    let key_der = pem_to_der(&key_pem);
    let key = PrivateKeyDer::Pkcs8(
        tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(key_der),
    );
    // Same provider the client path uses (aws-lc-rs, PQ-first): the server
    // half of the loopback must offer the hybrid group too.
    let provider = anywhere::crypto::rustls_provider::provider();
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

    let listener =
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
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
                        service_fn(
                            |req: Request<Incoming>| async move {
                                let bytes = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .unwrap()
                                    .to_bytes();
                                Ok::<_, std::convert::Infallible>(
                                    hyper::Response::builder()
                                        .status(200)
                                        .body(
                                            http_body_util::Full::new(bytes),
                                        )
                                        .unwrap(),
                                )
                            },
                        ),
                    )
                    .await;
            });
        }
    });
    addr
}

/// Extract the DER from a PEM file (single block).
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

/// Drive an `XhttpSession` (stream-one) roundtrip against the TLS echo
/// server with the given trust config.
async fn xhttp_roundtrip(
    addr: std::net::SocketAddr, trust: Option<anywhere::certpin::TrustConfig>,
) -> io::Result<()> {
    use anywhere::transport::xhttp::XhttpSession;
    use anywhere::transport::xhttp::config::{XhttpConfig, XhttpMode};

    let mut config = XhttpConfig {
        // The cert carries an IP SAN; "localhost" would risk resolving to
        // ::1 while the test server binds v4 only.
        host: "127.0.0.1".to_string(),
        port: addr.port(),
        path: "/xhttp".to_string(),
        mode: XhttpMode::StreamOne,
        ..Default::default()
    };
    config.trust = trust.map(Arc::new);
    let mut session = XhttpSession::connect(Arc::new(config)).await?;

    let mut up = session.uplink().await?;
    up.write(b"certpin-rustls").await?;
    up.shutdown().await?;
    let mut down = session.downlink().await?;
    let mut buf = vec![0u8; 64];
    let mut got = Vec::new();
    while got.len() < b"certpin-rustls".len() {
        let n = down.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, b"certpin-rustls", "xhttp echo roundtrip");
    session.close().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread")]
async fn xhttp_h2_certificate_and_pin_roundtrip() {
    let _ = env_logger::try_init();
    let tmp = fresh_dir("xhttp");
    let (cert, key) = generate_cert(&tmp);
    let addr = spawn_tls_h2_echo_server(&cert, &key).await;
    let pin = cert_pin_hex(&cert);

    // Anchor only.
    let trust = anywhere::certpin::TrustConfig::from_config(
        Some(&cert),
        None,
    )
    .unwrap()
    .unwrap();
    xhttp_roundtrip(addr, Some(trust))
        .await
        .expect("anchor-only roundtrip");

    // Anchor + matching pin.
    let trust = anywhere::certpin::TrustConfig::from_config(
        Some(&cert),
        Some(std::slice::from_ref(&pin)),
    )
    .unwrap()
    .unwrap();
    xhttp_roundtrip(addr, Some(trust))
        .await
        .expect("anchor+pin roundtrip");

    // Anchor + mismatching pin → the session must fail to establish.
    let trust = anywhere::certpin::TrustConfig::from_config(
        Some(&cert),
        Some(&["ee".repeat(32)]),
    )
    .unwrap()
    .unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        xhttp_roundtrip(addr, Some(trust)),
    )
    .await;
    assert!(
        result.is_err() || result.as_ref().unwrap().is_err(),
        "pin mismatch must fail the session"
    );
}

