// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! End-to-end loopback test: xicmp outbound → xicmp inbound → echo,
//! over a UDP echo shim ([`UdpCarrier`]) so the full session stack runs
//! without raw-socket privileges.
//!
//! The shim speaks the same echo-data framing as real ICMP and emulates
//! the Linux kernel's automatic echo reply: every uplink frame is also
//! echoed verbatim back to the client (clientID prefix included). The
//! client must discard those doubles and keep only the server's replies.
//! Configurable drop rates exercise both ARQ directions.

use std::io;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;
use std::time::Instant;

use async_trait::async_trait;

use anywhere::config::OutboundConfig;
use anywhere::inbound::Destination;
use anywhere::inbound::Inbound;
use anywhere::inbound::InboundConn;
use anywhere::inbound::xicmp::XicmpInbound;
use anywhere::outbound::xicmp::carrier::EchoCarrier;
use anywhere::outbound::xicmp::XicmpOutboundClient;
use anywhere::outbound::OutboundClient;
use anywhere::relay::StreamRelay;
use anywhere::relay::TcpRelay;
use anywhere::relay::bidirectional_relay;

// ---------------------------------------------------------------------------
// UdpCarrier: the echo-data framing over UDP (test shim)
// ---------------------------------------------------------------------------

/// Wire envelope: `id(2) | seq(2) | echo data` — stands in for the ICMP
/// header fields the real carrier reads off the wire.
fn envelope(id: u16, seq: u16, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + data.len());
    v.extend_from_slice(&id.to_be_bytes());
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(data);
    v
}

fn random_f64() -> f64 {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("getrandom: system CSPRNG failed");
    (u64::from_be_bytes(b) >> 11) as f64 / (1u64 << 53) as f64
}

/// Observable side-channel handles shared with the test body.
#[derive(Clone, Default)]
struct Handles {
    /// Every real uplink send: (time, echo-data len). ACK-only frames are
    /// exactly 42 bytes (clientID 8 + counter 8 + tag 16 + plaintext 10).
    uplink_log: Arc<Mutex<Vec<(Instant, usize)>>>,
    /// Count of simulated kernel auto-replies fed back to the client.
    auto_echoes: Arc<AtomicUsize>,
}

struct UdpCarrier {
    sock: tokio::net::UdpSocket,
    /// Client: the server's UDP address. None = server role.
    peer: Option<SocketAddr>,
    /// Server: where the last request came from (replies go back there).
    last_src: Mutex<Option<SocketAddr>>,
    up_drop: f64,
    down_drop: f64,
    /// Server: unconditionally drop the first N record-carrying replies
    /// (ACK-only replies are exactly 5 bytes; the tests that use this
    /// keep the uplink lossless, so no SACK pairs ever inflate them).
    drop_first_batches: AtomicUsize,
    auto_echo: bool,
    handles: Handles,
}

fn bind_shim() -> io::Result<tokio::net::UdpSocket> {
    let s = std::net::UdpSocket::bind("127.0.0.1:0")?;
    s.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(s)
}

impl UdpCarrier {
    fn client(
        peer: SocketAddr, up_drop: f64, handles: Handles,
    ) -> io::Result<Self> {
        Ok(Self {
            sock: bind_shim()?,
            peer: Some(peer),
            last_src: Mutex::new(None),
            up_drop,
            down_drop: 0.0,
            drop_first_batches: AtomicUsize::new(0),
            auto_echo: true,
            handles,
        })
    }

    fn server(down_drop: f64, drop_first_batches: usize) -> io::Result<Self> {
        Ok(Self {
            sock: bind_shim()?,
            peer: None,
            last_src: Mutex::new(None),
            up_drop: 0.0,
            down_drop,
            drop_first_batches: AtomicUsize::new(drop_first_batches),
            auto_echo: false,
            handles: Handles::default(),
        })
    }
}

#[async_trait]
impl EchoCarrier for UdpCarrier {
    async fn send_to(
        &self, _dst: IpAddr, id: u16, seq: u16, data: &[u8],
    ) -> io::Result<()> {
        let env = envelope(id, seq, data);
        match self.peer {
            Some(peer) => {
                if random_f64() < self.up_drop {
                    return Ok(()); // simulated carrier loss
                }
                self.sock.send_to(&env, peer).await?;
                self.handles
                    .uplink_log
                    .lock()
                    .unwrap()
                    .push((Instant::now(), data.len()));
                if self.auto_echo {
                    // The kernel answers every echo request verbatim —
                    // double packet, clientID prefix included.
                    let own = self.sock.local_addr()?;
                    self.sock.send_to(&env, own).await?;
                    self.handles.auto_echoes.fetch_add(1, Ordering::Relaxed);
                }
                Ok(())
            },
            None => {
                if data.len() > 5
                    && self.drop_first_batches.load(Ordering::Relaxed) > 0
                {
                    self.drop_first_batches.fetch_sub(1, Ordering::Relaxed);
                    return Ok(());
                }
                if random_f64() < self.down_drop {
                    return Ok(());
                }
                let target = self
                    .last_src
                    .lock()
                    .unwrap()
                    .ok_or_else(|| io::Error::other("no client request seen"))?;
                self.sock.send_to(&env, target).await?;
                Ok(())
            },
        }
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<(u16, u16, usize, IpAddr)> {
        let mut tmp = vec![0u8; 65535];
        loop {
            let (n, src) = self.sock.recv_from(&mut tmp).await?;
            if n < 4 {
                continue;
            }
            if self.peer.is_none() {
                *self.last_src.lock().unwrap() = Some(src);
            }
            let id = u16::from_be_bytes([tmp[0], tmp[1]]);
            let seq = u16::from_be_bytes([tmp[2], tmp[3]]);
            let data = &tmp[4..n];
            let k = data.len().min(buf.len());
            buf[..k].copy_from_slice(&data[..k]);
            return Ok((id, seq, k, src.ip()));
        }
    }
}

// ---------------------------------------------------------------------------
// Loopback scaffolding (mirrors tests/xdns_loopback.rs)
// ---------------------------------------------------------------------------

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

async fn run_relay_loop(mut inbound: XicmpInbound) {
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

async fn spawn_server(
    password: &str, down_drop: f64, drop_first: usize,
) -> SocketAddr {
    let _ = env_logger::try_init();
    let carrier = Arc::new(UdpCarrier::server(down_drop, drop_first).unwrap());
    let addr = carrier.sock.local_addr().unwrap();
    let inbound = XicmpInbound::from_carrier(
        carrier,
        vec!["127.0.0.1".parse().unwrap()],
        vec![password.to_string()],
    );
    tokio::spawn(run_relay_loop(inbound));
    addr
}

fn client(
    server: SocketAddr, password: &str, up_drop: f64, handles: &Handles,
) -> XicmpOutboundClient {
    client_counted(server, password, up_drop, handles, &Arc::new(AtomicUsize::new(0)))
}

/// `builds` counts carrier constructions: every session of one client must
/// share a single carrier.
fn client_counted(
    server: SocketAddr, password: &str, up_drop: f64, handles: &Handles,
    builds: &Arc<AtomicUsize>,
) -> XicmpOutboundClient {
    let toml = format!(
        r#"
type = "xicmp"
tag = "xicmp-1"
password = "{password}"
xicmp_ips = ["127.0.0.1"]
"#
    );
    let cfg: OutboundConfig = toml::from_str(&toml).unwrap();
    let handles = handles.clone();
    let builds = Arc::clone(builds);
    XicmpOutboundClient::from_config(vec![&cfg])
        .expect("xicmp client must build")
        .with_carrier_factory(Arc::new(move || {
            builds.fetch_add(1, Ordering::Relaxed);
            Ok(Arc::new(UdpCarrier::client(
                server,
                up_drop,
                handles.clone(),
            )?))
        }))
}

async fn transfer_roundtrip(relay: &mut dyn StreamRelay, payload: &[u8]) {
    let mut received = Vec::with_capacity(payload.len());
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

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn tcp_roundtrip_filters_kernel_auto_replies() {
    let handles = Handles::default();
    let server = spawn_server("loopback-pw", 0.0, 0).await;
    let echo = spawn_echo_server().await;
    let client = client(server, "loopback-pw", 0.0, &handles);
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

    // Every uplink frame produced a kernel-style verbatim double; the
    // roundtrip above only completes if the client discarded all of them.
    assert!(
        handles.auto_echoes.load(Ordering::Relaxed) > 0,
        "shim must have simulated kernel auto-replies"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn tcp_large_payload_fragments() {
    let handles = Handles::default();
    let server = spawn_server("large-pw", 0.0, 0).await;
    let echo = spawn_echo_server().await;
    let client = client(server, "large-pw", 0.0, &handles);
    let dest: Destination = format!("127.0.0.1:{echo}").parse().unwrap();
    let mut relay = tokio::time::timeout(Duration::from_secs(30), client.dial(&dest))
        .await
        .expect("dial timed out")
        .expect("dial failed");

    // 16 KB ≫ the 1152 B uplink chunk and the 192 B downlink chunk:
    // both directions must fragment and reassemble.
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
    let handles = Handles::default();
    let server = spawn_server("udp-pw", 0.0, 0).await;
    let udp_echo = spawn_udp_echo_server().await;
    let client = client(server, "udp-pw", 0.0, &handles);
    let target: Destination = format!("127.0.0.1:{udp_echo}").parse().unwrap();
    let mut relay = tokio::time::timeout(
        Duration::from_secs(30),
        client.dial_udp(&target),
    )
    .await
    .expect("dial_udp timed out")
    .expect("dial_udp failed");

    let payload = b"hello over icmp-udp";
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
    // 30% loss in both directions: the ARQ loop must recover.
    let handles = Handles::default();
    let server = spawn_server("lossy-pw", 0.30, 0).await;
    let echo = spawn_echo_server().await;
    let client = client(server, "lossy-pw", 0.30, &handles);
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
async fn downlink_retransmit_on_dropped_replies() {
    // Uplink is lossless; the first three record-carrying replies vanish
    // deterministically. Recovery must come from the server-side RTO
    // repack (fresh nonce) driven by the client's ACK pump — including
    // the bootstrap case where the client has seen NO downlink yet.
    let handles = Handles::default();
    let server = spawn_server("downloss-pw", 0.0, 3).await;
    let echo = spawn_echo_server().await;
    let client = client(server, "downloss-pw", 0.0, &handles);
    let dest: Destination = format!("127.0.0.1:{echo}").parse().unwrap();
    let mut relay = tokio::time::timeout(Duration::from_secs(30), client.dial(&dest))
        .await
        .expect("dial timed out")
        .expect("dial failed");

    let payload: Vec<u8> = (0..4096u32).map(|i| (i % 241) as u8).collect();
    tokio::time::timeout(
        Duration::from_secs(180),
        transfer_roundtrip(relay.as_mut(), &payload),
    )
    .await
    .expect("downlink-loss roundtrip timed out — server repack failed");
    let _ = relay.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn ack_pump_backs_off_to_cap_and_keeps_pulling() {
    let handles = Handles::default();
    let server = spawn_server("pump-pw", 0.0, 0).await;
    let echo = spawn_echo_server().await;
    let client = client(server, "pump-pw", 0.0, &handles);
    let dest: Destination = format!("127.0.0.1:{echo}").parse().unwrap();
    let mut relay = client.dial(&dest).await.expect("dial failed");

    // One small echo: downlink flows once, activating the ACK pump.
    transfer_roundtrip(relay.as_mut(), b"pump").await;
    let t_done = Instant::now();

    // Nothing more happens — let the pump run out its backoff.
    tokio::time::sleep(Duration::from_secs(30)).await;

    let log = handles.uplink_log.lock().unwrap().clone();
    // ACK-only frames are exactly 42 bytes on the wire.
    let acks: Vec<Instant> = log
        .iter()
        .filter(|(t, len)| *len == 42 && *t >= t_done)
        .map(|(t, _)| *t)
        .collect();
    // 300ms → ×2 → 5s cap: ~0.3/0.9/2.1/4.5/9.3/14.3/19.3/24.3/29.3s
    // ⇒ 9 pulls (paused-time I/O waits can auto-advance the clock a little).
    assert!(
        acks.len() >= 7,
        "pump must keep pulling at the cap, got {}: {:?}",
        acks.len(),
        log.iter().map(|(t, l)| (t.duration_since(t_done), l)).collect::<Vec<_>>()
    );
    let gaps: Vec<f64> = acks
        .windows(2)
        .map(|w| (w[1] - w[0]).as_secs_f64())
        .collect();
    // Exponential backoff until the cap, then a steady 5s heartbeat.
    // Tolerances absorb paused-clock auto-advance during real UDP I/O.
    for w in gaps.windows(2) {
        if w[0] < 4.0 {
            assert!(
                w[1] > w[0] * 1.4,
                "pump must back off exponentially, gaps: {gaps:?}"
            );
        }
    }
    assert!(
        gaps.iter().all(|g| *g <= 5.5),
        "pump interval must cap at 5s, gaps: {gaps:?}"
    );
    // A silent client is a deaf one: the server can only speak inside a
    // reply, so pulls must continue for as long as the session is open.
    let late = acks
        .iter()
        .filter(|t| t.duration_since(t_done) > Duration::from_secs(12))
        .count();
    assert!(late >= 3, "pump stopped while the session was still open");
    drop(relay);
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_sessions_share_one_carrier() {
    let handles = Handles::default();
    let server = spawn_server("share-pw", 0.0, 0).await;
    let echo = spawn_echo_server().await;
    let builds = Arc::new(AtomicUsize::new(0));
    let client = client_counted(server, "share-pw", 0.0, &handles, &builds);
    let dest: Destination = format!("127.0.0.1:{echo}").parse().unwrap();
    let mut a = client.dial(&dest).await.expect("dial a failed");
    let mut b = client.dial(&dest).await.expect("dial b failed");
    assert_eq!(
        builds.load(Ordering::Relaxed),
        1,
        "two sessions must share one echo carrier"
    );

    // Distinct payloads: a reply routed to the wrong session fails that
    // session's AEAD check and stalls the transfer instead of corrupting it.
    let pa: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
    let pb: Vec<u8> = (0..4096u32).map(|i| ((i * 3) % 197) as u8 ^ 0x5a).collect();
    tokio::time::timeout(Duration::from_secs(180), async {
        tokio::join!(
            transfer_roundtrip(a.as_mut(), &pa),
            transfer_roundtrip(b.as_mut(), &pb),
        )
    })
    .await
    .expect("concurrent roundtrips timed out — reply routing failed");
    let _ = a.shutdown().await;
    let _ = b.shutdown().await;

    // The carrier outlives its sessions: a later dial reuses it.
    let mut c = client.dial(&dest).await.expect("dial c failed");
    tokio::time::timeout(
        Duration::from_secs(60),
        transfer_roundtrip(c.as_mut(), b"still the same socket"),
    )
    .await
    .expect("post-reuse roundtrip timed out");
    let _ = c.shutdown().await;
    assert_eq!(builds.load(Ordering::Relaxed), 1);
}
#[tokio::test(flavor = "multi_thread")]
async fn server_push_arrives_while_idle() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // A TCP peer that reads once, then pushes unsolicited data 12s later —
    // past the point where the ACK pump used to go silent.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf).await;
        tokio::time::sleep(Duration::from_secs(12)).await;
        let _ = sock.write_all(b"server-initiated data").await;
        tokio::time::sleep(Duration::from_secs(30)).await;
    });

    let handles = Handles::default();
    let server = spawn_server("push-pw", 0.0, 0).await;
    let client = client(server, "push-pw", 0.0, &handles);
    let dest: Destination = format!("127.0.0.1:{port}").parse().unwrap();
    let mut relay = client.dial(&dest).await.expect("dial failed");
    let t_write = Instant::now();
    relay.write(b"hi").await.unwrap();

    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(30), relay.read(&mut buf))
        .await
        .expect("server-initiated data never arrived — the client went deaf")
        .expect("read failed");
    assert_eq!(&buf[..n], b"server-initiated data");

    // The uplink must have been ACKed by the server's record-less (5-byte)
    // replies: no DATA retransmits after the write.
    let log = handles.uplink_log.lock().unwrap().clone();
    let retransmits = log
        .iter()
        .filter(|(t, len)| *t > t_write + Duration::from_secs(1) && *len != 42)
        .count();
    assert_eq!(
        retransmits, 0,
        "record-less ACK replies must be applied, uplink log: {:?}",
        log.iter().map(|(t, l)| (t.duration_since(t_write).as_millis(), l)).collect::<Vec<_>>()
    );
    let _ = relay.shutdown().await;
}
