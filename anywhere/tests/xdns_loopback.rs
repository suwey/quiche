// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! End-to-end loopback test: xdns outbound → xdns inbound → echo.
//!
//! Boots a real [`XdnsInbound`] (UDP DNS server + ARQ sessions) and
//! drives it with a real [`XdnsOutboundClient`], exercising the full
//! DNS-carrier path: QNAME encoding, resolver exchange, poll pumping,
//! selective-repeat retransmission (via a lossy UDP forwarder) and the
//! UoT (UDP-over-DNS) leg — over actual UDP DNS exchanges.

use std::time::Duration;

use anywhere::config::Config;
use anywhere::config::OutboundConfig;
use anywhere::inbound::Destination;
use anywhere::inbound::Inbound;
use anywhere::inbound::InboundConn;
use anywhere::inbound::xdns::XdnsInbound;
use anywhere::outbound::OutboundClient;
use anywhere::outbound::xdns::XdnsOutboundClient;
use anywhere::relay::StreamRelay;
use anywhere::relay::TcpRelay;
use anywhere::relay::bidirectional_relay;

/// Grab a free UDP port (small bind race, acceptable in tests).
fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Sequential echo server: read a chunk, write it back, until EOF.
async fn spawn_echo_server() -> u16 {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

/// UDP echo server: every datagram echoed to its source.
async fn spawn_udp_echo_server() -> u16 {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = sock.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            match sock.recv_from(&mut buf).await {
                Ok((n, src)) => {
                    if sock.send_to(&buf[..n], src).await.is_err() {
                        break;
                    }
                },
                Err(_) => break,
            }
        }
    });
    port
}

fn random_f64() -> f64 {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("getrandom: system CSPRNG failed");
    // 53 random bits → [0, 1)
    (u64::from_be_bytes(b) >> 11) as f64 / (1u64 << 53) as f64
}

/// A lossy one-client UDP forwarder: `listen_port` → `forward_port` with
/// each datagram dropped at probability `drop_rate` (both directions).
/// Used to prove the ARQ retransmission loop actually recovers losses.
async fn spawn_lossy_forwarder(listen_port: u16, forward_port: u16, drop_rate: f64) {
    let listen = tokio::net::UdpSocket::bind(("127.0.0.1", listen_port))
        .await
        .unwrap();
    let out = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    tokio::spawn(async move {
        let mut client_addr: Option<std::net::SocketAddr> = None;
        let mut up_buf = vec![0u8; 4096];
        let mut down_buf = vec![0u8; 4096];
        loop {
            tokio::select! {
                r = listen.recv_from(&mut up_buf) => match r {
                    Ok((n, src)) => {
                        client_addr = Some(src);
                        if random_f64() < drop_rate {
                            continue; // simulated carrier loss
                        }
                        let _ = out
                            .send_to(&up_buf[..n], ("127.0.0.1", forward_port))
                            .await;
                    },
                    Err(_) => break,
                },
                r = out.recv_from(&mut down_buf) => match r {
                    Ok((n, _)) => {
                        if random_f64() < drop_rate {
                            continue;
                        }
                        if let Some(src) = client_addr {
                            let _ = listen.send_to(&down_buf[..n], src).await;
                        }
                    },
                    Err(_) => break,
                },
            }
        }
    });
}

/// Minimal proxy loop mirroring what the runner's relay loop does.
async fn run_relay_loop(mut inbound: XdnsInbound) {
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
                                "loopback relay: connect {destination} failed: {e}"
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
                    let Ok(sock) =
                        tokio::net::UdpSocket::bind("127.0.0.1:0").await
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
                                Ok((n, dest)) => {
                                    if sock
                                        .send_to(&up_buf[..n], dest.to_string())
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                },
                            },
                            r = sock.recv_from(&mut down_buf) => match r {
                                Ok((n, _from)) => {
                                    if packet
                                        .write_packet(
                                            &down_buf[..n],
                                            &initial_destination,
                                        )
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

const TUNNEL_DOMAIN: &str = "t.example.com";

async fn spawn_server(password: &str) -> u16 {
    let _ = env_logger::try_init();
    let port = free_udp_port();
    let toml = format!(
        r#"
[[inbounds]]
type = "xdns"
listen = "127.0.0.1:{port}"

[[inbounds.xdns_domains]]
names = ["{TUNNEL_DOMAIN}"]
edns0 = 4096
"#
    );
    let config: Config = toml::from_str(&toml).unwrap();
    let inbound = XdnsInbound::from_config(
        &config.inbounds[0],
        vec![password.to_string()],
    )
    .expect("xdns inbound must build");
    tokio::spawn(run_relay_loop(inbound));
    port
}

fn client_config(resolver_port: u16, password: &str) -> OutboundConfig {
    let toml = format!(
        r#"
type = "xdns"
tag = "xdns-1"
password = "{password}"
xdns_extra_poll = 2

[[xdns_domains]]
names = ["{TUNNEL_DOMAIN}"]
edns0 = 4096

[[xdns_resolvers]]
addrs = ["127.0.0.1:{resolver_port}"]
"#
    );
    toml::from_str(&toml).unwrap()
}

async fn setup() -> (XdnsOutboundClient, u16, u16) {
    let _ = env_logger::try_init();
    let password = "loopback-pw";
    let server_port = spawn_server(password).await;
    let echo_port = spawn_echo_server().await;
    let cfg = client_config(server_port, password);
    let client = XdnsOutboundClient::from_config(vec![&cfg])
        .expect("xdns client must build");
    (client, server_port, echo_port)
}

async fn setup_lossy(drop_rate: f64) -> (XdnsOutboundClient, u16) {
    let _ = env_logger::try_init();
    let password = "lossy-pw";
    let server_port = spawn_server(password).await;
    let proxy_port = free_udp_port();
    spawn_lossy_forwarder(proxy_port, server_port, drop_rate).await;
    let echo_port = spawn_echo_server().await;
    let cfg = client_config(proxy_port, password);
    let client = XdnsOutboundClient::from_config(vec![&cfg])
        .expect("xdns client must build");
    (client, echo_port)
}

/// Write `payload` to the echo server and read it back in full.
async fn transfer_roundtrip(
    relay: &mut dyn StreamRelay, payload: &[u8],
) {

    let mut received = Vec::with_capacity(payload.len());
    // Interleave: write everything (the session chunks + pipelines), then
    // read until the echo returns the full payload.
    let mut written = 0usize;
    let mut buf = vec![0u8; 16384];
    while received.len() < payload.len() {
        if written < payload.len() {
            relay.write(&payload[written..]).await.unwrap();
            written = payload.len();
        }
        let n = tokio::time::timeout(Duration::from_secs(60), relay.read(&mut buf))
            .await
            .expect("read timed out")
            .expect("read failed");
        assert!(n > 0, "echo closed early at {}", received.len());
        received.extend_from_slice(&buf[..n]);
    }
    assert_eq!(received, payload);
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_roundtrip() {
    let (client, _server, echo) = setup().await;
    let dest: Destination = format!("127.0.0.1:{echo}").parse().unwrap();
    let mut relay = tokio::time::timeout(Duration::from_secs(30), client.dial(&dest))
        .await
        .expect("dial timed out")
        .expect("dial failed");

    let payload: Vec<u8> = (0..2048u32).map(|i| (i % 251) as u8).collect();
    tokio::time::timeout(
        Duration::from_secs(90),
        transfer_roundtrip(relay.as_mut(), &payload),
    )
    .await
    .expect("roundtrip timed out");
    let _ = relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_large_payload_fragments() {
    let (client, _server, echo) = setup().await;
    let dest: Destination = format!("127.0.0.1:{echo}").parse().unwrap();
    let mut relay = tokio::time::timeout(Duration::from_secs(30), client.dial(&dest))
        .await
        .expect("dial timed out")
        .expect("dial failed");

    // 16 KB: far above the per-query capacity (~112B), so this rides
    // through ~150 DNS queries and the answer-side chunking.
    let mut payload = vec![0u8; 16 * 1024];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = (i * 7 % 253) as u8;
    }
    tokio::time::timeout(
        Duration::from_secs(180),
        transfer_roundtrip(relay.as_mut(), &payload),
    )
    .await
    .expect("large roundtrip timed out");
    let _ = relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn udp_roundtrip() {

    let password = "udp-pw";
    let server_port = spawn_server(password).await;
    let udp_echo = spawn_udp_echo_server().await;
    let cfg = client_config(server_port, password);
    let client = XdnsOutboundClient::from_config(vec![&cfg]).unwrap();
    // The relay loop forwards packets to the frame's destination — point
    // it at the UDP echo server.
    let target: Destination = format!("127.0.0.1:{udp_echo}").parse().unwrap();
    let mut relay = tokio::time::timeout(
        Duration::from_secs(30),
        client.dial_udp(&target),
    )
    .await
    .expect("dial_udp timed out")
    .expect("dial_udp failed");

    let payload = b"hello over dns-udp";
    relay.write_packet(payload, &target).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let (n, _d) = tokio::time::timeout(Duration::from_secs(90), relay.read_packet(&mut buf))
        .await
        .expect("udp read timed out")
        .expect("udp read failed");
    assert_eq!(&buf[..n], payload);
    relay.close().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn loss_recovers_via_retransmission() {
    // 30% datagram loss in both directions: the ARQ loop must recover.
    let (client, echo) = setup_lossy(0.30).await;
    let dest: Destination = format!("127.0.0.1:{echo}").parse().unwrap();
    let mut relay = tokio::time::timeout(Duration::from_secs(30), client.dial(&dest))
        .await
        .expect("dial timed out (lossy)")
        .expect("dial failed (lossy)");

    let payload: Vec<u8> = (0..1024u32).map(|i| (i % 249) as u8).collect();
    tokio::time::timeout(
        Duration::from_secs(120),
        transfer_roundtrip(relay.as_mut(), &payload),
    )
    .await
    .expect("lossy roundtrip timed out — retransmission failed");
    let _ = relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn probes_see_a_plausible_dns_server() {
    // The inbound must behave like a resolver for non-tunnel names.

    let password = "probe-pw";
    let server_port = spawn_server(password).await;
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

    // Foreign domain → NXDOMAIN (rcode 3).
    let q = anywhere::dns::wire::build_dns_query("www.example.org", 1);
    sock.send_to(&q, ("127.0.0.1", server_port)).await.unwrap();
    let mut buf = vec![0u8; 512];
    let (_n, _) = tokio::time::timeout(
        Duration::from_secs(5),
        sock.recv_from(&mut buf),
    )
    .await
    .expect("probe timed out")
    .expect("probe recv failed");
    assert_eq!(buf[3] & 0x0F, 3, "foreign domain must get NXDOMAIN");

    // Tunnel domain, foreign qtype (MX) → empty NOERROR, AA=1.
    let q = anywhere::dns::wire::build_dns_query(TUNNEL_DOMAIN, 15);
    sock.send_to(&q, ("127.0.0.1", server_port)).await.unwrap();
    let (_n, _) = tokio::time::timeout(
        Duration::from_secs(5),
        sock.recv_from(&mut buf),
    )
    .await
    .expect("probe timed out")
    .expect("probe recv failed");
    assert_eq!(buf[3] & 0x0F, 0, "type mismatch must be empty NOERROR");
    assert_eq!(u16::from_be_bytes([buf[6], buf[7]]), 0, "no answers");
}
