// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! End-to-end loopback test: MASQUE outbound (RFC 9298 CONNECT-UDP) →
//! QUIC inbound → echo.
//!
//! Boots a real [`QuicInbound`] (QUIC listener + per-connection H3 event
//! loop) and drives it with a real [`MasqueOutboundClient`], so the QUIC
//! handshake, the RFC 9298 extended-CONNECT contract, the `capsule-protocol`
//! negotiation, and RFC 9297 capsule framing are exercised over an actual
//! QUIC connection:
//!
//! - TCP: plain CONNECT streams (delegated to the inner quic client)
//!   round-trip through the byte relay.
//! - UDP: CONNECT-UDP (`:protocol: connect-udp`, default path template) —
//!   the server answers 200 + `capsule-protocol: ?1` and the stream carries
//!   RFC 9297 DATAGRAM capsules instead of TCP bytes.
//! - Negative: with the inbound's `udp` flag disabled, a connect-udp request
//!   is rejected with 400 (the TCP path keeps working unchanged), and TCP
//!   dials still work.

use std::str::FromStr;
use std::time::Duration;

use anywhere::config::Config;
use anywhere::inbound::Destination;
use anywhere::inbound::Inbound;
use anywhere::inbound::InboundConn;
use anywhere::inbound::quic::QuicInbound;
use anywhere::outbound::masque::MasqueOutboundClient;
use anywhere::outbound::OutboundClient;
use anywhere::relay::StreamRelay;
use anywhere::relay::TcpRelay;
use anywhere::relay::bidirectional_relay;

/// The test user's password — shared by the inbound's auth check and the
/// masque outbound's `anywhere-auth` header.
const TEST_PASSWORD: &str = "masque-loopback-password";

/// Generate a self-signed cert; the outbound connects with `insecure = true`.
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

/// Grab a free UDP port (small bind race, acceptable in tests).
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

/// UDP echo server: `recv_from` → `send_to` back on the same socket, so
/// every reply is sent from the echo socket's own (ephemeral) address.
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
/// upstream, mirroring what the runner's relay loop does. The UDP branch
/// forwards datagrams to the session's initial destination and sends
/// replies back addressed to the upstream's source address (the echo
/// socket), which is what the client then sees in `read_packet`.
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

/// Boot a QUIC inbound (`udp` gates the connect-udp branch) + relay loop and
/// return a matching masque outbound client.
///
/// `MasqueOutboundClient::from_config` performs the QUIC handshake eagerly,
/// while the inbound binds its UDP listener asynchronously — so each attempt
/// is time-bounded and retried until the server is listening.
async fn setup(udp: bool) -> MasqueOutboundClient {
    let _ = env_logger::try_init();
    let tmp = std::env::temp_dir().join(format!(
        "anywhere-masque-loopback-{}-{}",
        std::process::id(),
        free_udp_port()
    ));
    std::fs::create_dir_all(&tmp).unwrap();
    let (cert, key) = generate_cert(&tmp);

    let listen_port = free_udp_port();
    let config: Config = toml::from_str(&format!(
        r#"
[[users]]
name = "tester"
password = "{TEST_PASSWORD}"

[[inbounds]]
type = "quic"
listen = "127.0.0.1:{listen_port}"
cert = "{cert}"
key = "{key}"
udp = {udp}

[[outbounds]]
type = "masque"
server = "127.0.0.1:{listen_port}"
password = "{TEST_PASSWORD}"
insecure = true
"#
    ))
    .unwrap();

    let inbound =
        QuicInbound::from_config(&config.inbounds[0], config.passwords())
            .expect("quic inbound from config");
    tokio::spawn(run_relay_loop(inbound));

    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        assert!(
            tokio::time::Instant::now() < deadline,
            "masque outbound never connected (udp = {udp})"
        );
        match tokio::time::timeout(
            Duration::from_secs(2),
            MasqueOutboundClient::from_config(vec![&config.outbounds[0]]),
        )
        .await
        {
            Ok(Ok(client)) => return client,
            Ok(Err(e)) => log::debug!("masque connect retry: {e}"),
            Err(_) => {},
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Write `payload` in 16 KB chunks (the real relay's chunk size) and verify
/// the echo, then close the write side like the real relay loop does.
async fn transfer_roundtrip(relay: &mut dyn StreamRelay, payload: Vec<u8>) {
    let expected = payload.len();
    for (i, chunk) in payload.chunks(16 * 1024).enumerate() {
        if let Err(e) = relay.write(chunk).await {
            panic!("write chunk {i}: {e}");
        }
    }
    let mut received = vec![0u8; expected];
    let mut got = 0usize;
    while got < expected {
        let n = relay
            .read(&mut received[got..])
            .await
            .unwrap_or_else(|e| panic!("read echo after {got}/{expected}: {e}"));
        assert!(n > 0, "echo EOF after {got}/{expected} bytes");
        got += n;
    }
    assert_eq!(received, payload);
    relay.shutdown().await.expect("shutdown");
}

#[tokio::test(flavor = "multi_thread")]
async fn masque_tcp_roundtrip() {
    let guard = tokio::time::timeout(Duration::from_secs(120), async {
        let client = setup(true).await;
        let echo_port = spawn_tcp_echo_server().await;
        let dest =
            Destination::from_str(&format!("127.0.0.1:{echo_port}")).unwrap();

        // Fresh stream per size — exercises both single-frame and
        // multi-frame H3 body boundaries.
        for size in [64usize, 4096] {
            let mut relay = client.dial(&dest).await.expect("dial");
            let payload: Vec<u8> =
                (0..size).map(|i| (i * 7 % 251) as u8).collect();
            transfer_roundtrip(relay.as_mut(), payload).await;
        }
    });
    guard.await.expect("masque_tcp_roundtrip timed out");
}

#[tokio::test(flavor = "multi_thread")]
async fn masque_udp_roundtrip() {
    let guard = tokio::time::timeout(Duration::from_secs(60), async {
        let echo_port = spawn_udp_echo_server().await;
        let client = setup(true).await;

        let dest =
            Destination::from_str(&format!("127.0.0.1:{echo_port}")).unwrap();

        let mut relay = client.dial_udp(&dest).await.expect("dial_udp");

        // Multiple datagrams on the same capsule session — the DATAGRAM
        // capsule framing must stay in sync across writes, including one
        // larger than a typical single datagram (2048 B). The reported
        // destination is the session's path-bound target (the echo socket):
        // the relay loop sends replies addressed to the upstream source,
        // and the client reports the fixed initial destination.
        let datagrams: Vec<Vec<u8>> = vec![
            b"hello udp".to_vec(),
            (0..2048).map(|i| (i * 13 % 251) as u8).collect(),
            b"third".to_vec(),
        ];
        for (k, msg) in datagrams.iter().enumerate() {
            relay
                .write_packet(msg, &dest)
                .await
                .unwrap_or_else(|e| panic!("write_packet datagram {k}: {e}"));
            let mut buf = vec![0u8; 4096];
            let (n, got_dest) = tokio::time::timeout(
                Duration::from_secs(10),
                relay.read_packet(&mut buf),
            )
            .await
            .unwrap_or_else(|_| panic!("read_packet datagram {k} timed out"))
            .unwrap_or_else(|e| panic!("read_packet datagram {k}: {e}"));
            assert!(n > 0, "empty datagram {k}");
            assert_eq!(&buf[..n], msg.as_slice(), "datagram {k} payload");
            assert_eq!(got_dest, dest, "datagram {k} destination");
        }
        let _ = relay.close().await;
    });
    guard.await.expect("masque_udp_roundtrip timed out");
}

#[tokio::test(flavor = "multi_thread")]
async fn masque_udp_disabled_rejects_connect_udp() {
    let guard = tokio::time::timeout(Duration::from_secs(120), async {
        let client = setup(false).await;

        // The TCP path must be unchanged with udp = false.
        let echo_port = spawn_tcp_echo_server().await;
        let tcp_dest =
            Destination::from_str(&format!("127.0.0.1:{echo_port}")).unwrap();
        let mut relay = client.dial(&tcp_dest).await.expect("dial");
        transfer_roundtrip(relay.as_mut(), b"tcp with udp disabled".to_vec())
            .await;

        // A connect-udp request against a udp = false inbound is rejected
        // with 400 (the plain TCP path has no capsule decoder) — the masque
        // client surfaces that as a dial_udp error, and no UDP session ever
        // exists.
        let dest = Destination::from_str("127.0.0.1:53").unwrap();
        match client.dial_udp(&dest).await {
            Err(e) => {
                log::info!("connect-udp rejected as expected: {e}");
            },
            Ok(mut relay) => {
                // Defensive: if a quirky server ever accepted, no echo may
                // come back.
                let _ = relay.write_packet(b"hello", &dest).await;
                let mut buf = vec![0u8; 4096];
                match tokio::time::timeout(
                    Duration::from_secs(10),
                    relay.read_packet(&mut buf),
                )
                .await
                {
                    Err(_) => {
                        panic!(
                            "udp session answered even though inbound udp = false"
                        )
                    },
                    Ok(Ok((0, _))) => {
                        // Closed without a reply — expected fall-through.
                    },
                    Ok(Ok((n, _))) => {
                        panic!("unexpected {n}-byte datagram with udp disabled")
                    },
                    Ok(Err(_)) => {
                        // Transport tore the session down — also acceptable.
                    },
                }
                let _ = relay.close().await;
            },
        }
    });
    guard.await.expect("masque_udp_disabled_rejects_connect_udp timed out");
}
