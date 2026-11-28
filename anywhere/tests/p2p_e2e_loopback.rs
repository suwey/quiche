// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! End-to-end loopback test for the p2p outbound (T5) through the REAL
//! config → registry path: `Config::from_string` + `OutboundRegistry::from_config`,
//! a real [`QuicInbound`] hub, and a real [`P2pOutboundClient`].
//!
//! Path A (`p2p_outbound_registry_roundtrip`) exercises the full failure
//! ladder on a filterless loopback "NAT": the hub is a plain QUIC inbound
//! with NO p2p_hub section, so the leaf's race gets no confirmation and
//! burns its budget → `leaf_punch` reports `Timeout` → the outbound resumes
//! via `try_next` → the unconfirmed ladder connects the static candidate →
//! the QUIC handshake itself is the arbiter → the hub listener accepts the
//! punched path like any other client. Asserted: TCP CONNECT echo and UoT
//! UDP echo both round-trip through the p2p outbound.
//!
//! Path B (`p2p_fallback_dials_direct_when_punch_fails`) proves the
//! fallback: the static candidate points at a dead port, the punch (race +
//! resume + unconfirmed handshake, every stage bounded) fails, and the
//! configured `fallback = "direct"` outbound carries the dial instead.
//!
//! Loopback specifics: the production punch binds are used as-is — on
//! macOS the bypass socket is source-bound to the physical interface with
//! `IP_BOUND_IF`, and loopback destinations still route (verified: the
//! source-bound socket reaches 127.0.0.1 and the 127.0.0.1-bound hub's
//! replies come back addressed to the physical source). Punch sockets
//! therefore need no test-only bind here — that IS the point of this test
//! (the T4 engine test exercises the same flows with `bind_at` plain
//! sockets instead).
//!
//! The signaling is [`StaticSignal`] via the `candidates` config field:
//! no signaling server is needed, and the hub never registers anything.

use std::str::FromStr;
use std::time::Duration;

use anywhere::config::Config;
use anywhere::inbound::Destination;
use anywhere::inbound::Inbound;
use anywhere::inbound::InboundConn;
use anywhere::inbound::quic::QuicInbound;
use anywhere::outbound::registry::ConfigError;
use anywhere::outbound::registry::OutboundRegistry;
use anywhere::relay::StreamRelay;
use anywhere::relay::TcpRelay;
use anywhere::relay::bidirectional_relay;

/// The test user's password — shared by the hub's auth check and the p2p
/// outbound's `anywhere-auth` header.
const TEST_PASSWORD: &str = "p2p-e2e-loopback-password";

/// Generate a self-signed cert; the leaf connects with `insecure = true`.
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

/// Grab a free UDP port (bind-drop-reuse; small race, acceptable in tests
/// — the same trick `quic_udp_loopback` uses).
fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Sequential TCP echo server: read a chunk, write it back, until EOF.
async fn spawn_tcp_echo_server() -> u16 {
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

/// UDP echo server: `recv_from` → `send_to` back on the same socket.
async fn spawn_udp_echo_server() -> u16 {
    let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 65535];
        loop {
            let Ok((n, from)) = echo.recv_from(&mut buf).await else {
                break;
            };
            let _ = echo.send_to(&buf[..n], from).await;
        }
    });
    port
}

/// Minimal proxy loop: accept `InboundConn`s and dial a plain TCP/UDP
/// upstream, mirroring what the runner's relay loop does (same shape as
/// `quic_udp_loopback`).
async fn run_relay_loop(mut inbound: impl Inbound + 'static) {
    while let Some(conn) = inbound.accept().await {
        match conn {
            InboundConn::Tcp {
                destination,
                mut stream,
                ..
            } => {
                tokio::spawn(async move {
                    match tokio::net::TcpStream::connect(destination.to_string())
                        .await
                    {
                        Ok(sock) => {
                            let mut up = TcpRelay::new(sock);
                            bidirectional_relay(&mut *stream, &mut up).await;
                        },
                        Err(e) => {
                            log::warn!(
                                "loopback relay: connect {destination} \
                                 failed: {e}"
                            );
                            let _ = stream.shutdown().await;
                        },
                    }
                });
            },
            InboundConn::Udp {
                initial_destination,
                mut packet,
                ..
            } => {
                tokio::spawn(async move {
                    let Ok(upstream) =
                        tokio::net::UdpSocket::bind("127.0.0.1:0").await
                    else {
                        let _ = packet.close().await;
                        return;
                    };
                    let Ok(up_addr): Result<std::net::SocketAddr, _> =
                        initial_destination.to_string().parse()
                    else {
                        let _ = packet.close().await;
                        return;
                    };
                    let mut up_buf = vec![0u8; 65535];
                    let mut down_buf = vec![0u8; 65535];
                    loop {
                        tokio::select! {
                            r = packet.read_packet(&mut up_buf) => match r {
                                Ok((0, _)) | Err(_) => break,
                                Ok((n, _dest)) => {
                                    if upstream
                                        .send_to(&up_buf[..n], up_addr)
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                },
                            },
                            r = upstream.recv_from(&mut down_buf) => match r {
                                Ok((n, from)) => {
                                    let Ok(dest): Result<Destination, _> =
                                        from.to_string().parse()
                                    else {
                                        break;
                                    };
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

/// Write `payload` in 16 KB chunks and verify the echo (same shape as
/// `quic_udp_loopback`'s transfer_roundtrip).
async fn transfer_roundtrip(
    relay: &mut dyn StreamRelay, payload: Vec<u8>,
) {
    let expected = payload.len();
    for (i, chunk) in payload.chunks(16 * 1024).enumerate() {
        if let Err(e) = relay.write(chunk).await {
            panic!("write chunk {i}: {e}");
        }
    }
    let mut received = vec![0u8; expected];
    let mut got = 0usize;
    while got < expected {
        let n = tokio::time::timeout(
            Duration::from_secs(10),
            relay.read(&mut received[got..]),
        )
        .await
        .unwrap_or_else(|_| panic!("read echo after {got}/{expected}: timeout"))
        .unwrap_or_else(|e| panic!("read echo after {got}/{expected}: {e}"));
        assert!(n > 0, "echo EOF after {got}/{expected} bytes");
        got += n;
    }
    assert_eq!(received, payload);
    relay.shutdown().await.expect("shutdown");
}

/// Path A: the full config → registry path, punch ladder (timeout → resume
/// → unconfirmed connect), QUIC handshake over the punched socket, and both
/// dial modes through the hub.
#[tokio::test(flavor = "multi_thread")]
async fn p2p_outbound_registry_roundtrip() {
    let _ = env_logger::try_init();
    let started = std::time::Instant::now();
    let guard = tokio::time::timeout(Duration::from_secs(60), async {
        let tmp = std::env::temp_dir().join(format!(
            "anywhere-p2p-e2e-loopback-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        let (cert, key) = generate_cert(&tmp);

        let listen_port = free_udp_port();
        let config = Config::from_string(&format!(
            r#"
[[users]]
name = "tester"
password = "{TEST_PASSWORD}"

[[inbounds]]
type = "quic"
listen = "127.0.0.1:{listen_port}"
cert = "{cert}"
key = "{key}"
udp = true

[[outbounds]]
type = "p2p"
tag = "p2p"
password = "{TEST_PASSWORD}"
candidates = ["127.0.0.1:{listen_port}"]
peer_device = "hub"
punch_timeout_secs = 3
insecure = true
"#
        ))
        .unwrap();

        // The REAL registry construction: p2p outbound + implicit direct +
        // GLOBAL group, with the p2p client wired for background handles
        // and late-bound fallback resolution.
        let registry = OutboundRegistry::from_config(&config).await.unwrap();

        let inbound = QuicInbound::from_config(
            &config.inbounds[0],
            config.passwords(),
        )
        .expect("quic inbound from config");
        tokio::spawn(run_relay_loop(inbound));

        let tcp_echo_port = spawn_tcp_echo_server().await;
        let udp_echo_port = spawn_udp_echo_server().await;

        let client = registry
            .get("p2p")
            .expect("p2p outbound must be registered under its tag");

        // TCP: the race burns its budget (the hub never echoes probes — no
        // p2p_hub section), leaf_punch reports Timeout, the outbound
        // resumes via try_next, and the unconfirmed ladder's connect makes
        // the QUIC handshake the arbiter. The dial rides the punched path
        // into the hub's CONNECT relay.
        let dest = Destination::from_str(&format!("127.0.0.1:{tcp_echo_port}"))
            .unwrap();
        let mut relay = tokio::time::timeout(
            Duration::from_secs(30),
            client.dial(&dest),
        )
        .await
        .expect("dial budget (punch 2×3s + handshake)")
        .expect("dial through the punched path must succeed");
        let payload: Vec<u8> =
            (0..4096u32).map(|i| (i * 7 % 251) as u8).collect();
        transfer_roundtrip(relay.as_mut(), payload).await;

        // UDP: UoT v2 session over the same punched QUIC path — the hub's
        // `udp` flag + magic-authority CONNECT convention.
        let dest = Destination::from_str(&format!("127.0.0.1:{udp_echo_port}"))
            .unwrap();
        let mut packet = tokio::time::timeout(
            Duration::from_secs(15),
            client.dial_udp(&dest),
        )
        .await
        .expect("dial_udp budget")
        .expect("dial_udp through the punched path must succeed");
        let datagrams: Vec<Vec<u8>> = vec![
            b"hello p2p udp".to_vec(),
            (0..2048).map(|i| (i * 13 % 251) as u8).collect(),
            b"third".to_vec(),
        ];
        for (k, msg) in datagrams.iter().enumerate() {
            packet
                .write_packet(msg, &dest)
                .await
                .unwrap_or_else(|e| panic!("write_packet datagram {k}: {e}"));
            let mut buf = vec![0u8; 4096];
            let (n, got_dest) = tokio::time::timeout(
                Duration::from_secs(10),
                packet.read_packet(&mut buf),
            )
            .await
            .unwrap_or_else(|_| panic!("read_packet datagram {k} timed out"))
            .unwrap_or_else(|e| panic!("read_packet datagram {k}: {e}"));
            assert!(n > 0, "empty datagram {k}");
            assert_eq!(&buf[..n], msg.as_slice(), "datagram {k} payload");
            assert_eq!(got_dest, dest, "datagram {k} destination");
        }
        let _ = packet.close().await;
    });
    guard.await.expect("p2p_outbound_registry_roundtrip timed out");
    println!(
        "p2p_outbound_registry_roundtrip completed in {:?}",
        started.elapsed()
    );
}

/// Path B: the punch fails bounded (dead candidate, timeout → resume →
/// unconfirmed handshake failure) and the configured `fallback` outbound
/// carries the dial.
#[tokio::test(flavor = "multi_thread")]
async fn p2p_fallback_dials_direct_when_punch_fails() {
    let _ = env_logger::try_init();
    let started = std::time::Instant::now();
    let guard = tokio::time::timeout(Duration::from_secs(45), async {
        let config = Config::from_string(&format!(
            r#"
[[outbounds]]
type = "p2p"
tag = "p2p-fb"
password = "{TEST_PASSWORD}"
candidates = ["127.0.0.1:1"]
peer_device = "ghost"
punch_timeout_secs = 2
insecure = true
fallback = "direct"

[[outbounds]]
type = "direct"
tag = "direct"
"#
        ))
        .unwrap();

        let registry = OutboundRegistry::from_config(&config).await.unwrap();
        let client = registry
            .get("p2p-fb")
            .expect("p2p-fb outbound must be registered");

        let echo_port = spawn_tcp_echo_server().await;
        let dest =
            Destination::from_str(&format!("127.0.0.1:{echo_port}")).unwrap();

        // Punch (2s) + resume (2s) + unconfirmed handshake to the dead
        // candidate — every stage bounded — then the direct fallback dial.
        let mut relay = tokio::time::timeout(
            Duration::from_secs(30),
            client.dial(&dest),
        )
        .await
        .expect("fallback dial budget")
        .expect("fallback dial must succeed after the punch fails");
        transfer_roundtrip(
            relay.as_mut(),
            b"carried by the direct fallback".to_vec(),
        )
        .await;
    });
    guard
        .await
        .expect("p2p_fallback_dials_direct_when_punch_fails timed out");
    println!(
        "p2p_fallback_dials_direct_when_punch_fails completed in {:?}",
        started.elapsed()
    );
}

/// `anywhere -t`-style gate through the same registry construction: a p2p
/// `fallback` pointing at a missing tag must fail construction with the
/// stable key (the unit-level assertions for the other keys live in
/// `outbound::registry::tests`).
#[tokio::test]
async fn registry_rejects_p2p_fallback_to_missing_tag() {
    let config = Config::from_string(
        r#"
[[outbounds]]
type = "p2p"
tag = "p2p"
password = "pw"
candidates = ["127.0.0.1:9000"]
peer_device = "hub"
fallback = "nowhere"
"#,
    )
    .unwrap();

    let err = OutboundRegistry::from_config(&config)
        .await
        .err()
        .expect("a fallback tag referencing nothing must fail construction");
    // The stable machine-readable key survives the Box<dyn Error> wrap.
    let config_err = err
        .downcast_ref::<ConfigError>()
        .expect("the gate must surface a ConfigError");
    assert_eq!(config_err.key, "p2p_fallback_not_found", "{config_err}");
    assert!(
        config_err.detail.contains("'nowhere'"),
        "error should name the missing fallback tag: {config_err}"
    );
}
