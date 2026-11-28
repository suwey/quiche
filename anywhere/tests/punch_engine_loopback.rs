// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! End-to-end loopback test for the punch engine (T4): leaf punch → hub
//! phase-A handoff → QUIC handshake over the punched socket → H3 CONNECT
//! echo.
//!
//! The signaling is cross-wired [`StaticSignal`]s: both punch sockets are
//! bound first, and each side's static peer list carries the other side's
//! real address, so no signaling server is needed. Sockets use
//! [`PunchSocket::bind_at`] (plain bind) because the production bind pins
//! the macOS physical interface — loopback peers are unreachable through it
//! (see the bind_at docs).
//!
//! Asserted:
//! - the leaf confirms on the hub's probe, and `PunchedPath.peer` equals the
//!   hub's actual local address (probe-source ground truth);
//! - the hub's phase A hands the socket off on the leaf's QUIC Initials;
//! - the full QUIC handshake + CONNECT (anywhere-auth) + echo round-trip
//!   works over the punched socket, within a ~20s budget;
//! - negative: an unreachable static peer fails bounded (no hang), the race
//!   resumes via `try_next`, and the unconfirmed ladder exhausts.

use std::net::SocketAddr;
use std::time::Duration;

use anywhere::p2p::Candidate;
use anywhere::p2p::CandidateKind;
use anywhere::p2p::PunchEngine;
use anywhere::p2p::PunchError;
use anywhere::p2p::PunchSocket;
use anywhere::p2p::engine::EngineConfig;
use anywhere::p2p::engine::EngineRole;
use anywhere::p2p::signal::AnySignal;
use anywhere::p2p::signal::SignalConfig;
use anywhere::relay::H3Relay;
use anywhere::relay::StreamRelay;
use futures_util::SinkExt;
use futures_util::StreamExt;
use quiche::h3::NameValue;
use tokio_quiche::ConnectionParams;
use tokio_quiche::ServerH3Driver;
use tokio_quiche::http3::driver::ClientH3Event;
use tokio_quiche::http3::driver::H3Event;
use tokio_quiche::http3::driver::IncomingH3Headers;
use tokio_quiche::http3::driver::NewClientRequest;
use tokio_quiche::http3::driver::OutboundFrame;
use tokio_quiche::http3::driver::ServerEventStream;
use tokio_quiche::http3::driver::ServerH3Event;
use tokio_quiche::http3::settings::Http3Settings;
use tokio_quiche::metrics::DefaultMetrics;
use tokio_quiche::quic::connect_with_config;
use tokio_quiche::settings::CertificateKind;
use tokio_quiche::settings::Hooks;
use tokio_quiche::settings::QuicSettings;
use tokio_quiche::settings::TlsCertificatePaths;
use tokio_quiche::socket::Socket;

/// The test user's password — shared by the hub's auth check and the leaf's
/// `anywhere-auth` header.
const TEST_PASSWORD: &str = "punch-engine-loopback-password";

/// Generate a self-signed cert; the leaf connects with `verify_peer = false`.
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

fn signal_config(device: &str) -> SignalConfig {
    SignalConfig {
        signal_url: "http://unused.invalid".to_string(),
        punch_token: "unused".to_string(),
        device: device.to_string(),
        stun_servers: Vec::new(),
    }
}

/// Hub-side per-connection loop: verify the CONNECT + `anywhere-auth`
/// contract (mirroring `inbound/quic.rs`), answer 200, and echo every byte
/// back until the stream closes.
async fn echo_connection(mut events: ServerEventStream, password: &str) {
    while let Some(event) = events.recv().await {
        match event {
            ServerH3Event::Headers { incoming_headers, .. } => {
                handle_connect(incoming_headers, password).await;
                return;
            },
            ServerH3Event::Core(H3Event::ConnectionError(_))
            | ServerH3Event::Core(H3Event::ConnectionShutdown(_)) => return,
            _ => {},
        }
    }
}

async fn handle_connect(headers: IncomingH3Headers, password: &str) {
    let IncomingH3Headers {
        stream_id,
        headers: list,
        send: mut frame_sender,
        recv: frame_receiver,
        ..
    } = headers;

    let mut method = None;
    let mut authority = None;
    let mut auth = None;
    for h in &list {
        match h.name() {
            b":method" => {
                method = Some(String::from_utf8_lossy(h.value()).to_string())
            },
            b":authority" => {
                authority = Some(String::from_utf8_lossy(h.value()).to_string())
            },
            b"anywhere-auth" => {
                auth = Some(String::from_utf8_lossy(h.value()).to_string())
            },
            _ => {},
        }
    }
    log::info!(
        "hub: stream {stream_id} method={method:?} authority={authority:?} \
         auth={auth:?}"
    );

    let ok = method.as_deref() == Some("CONNECT")
        && auth.as_deref() == Some(password)
        && authority.is_some();
    let status: &[u8] = if ok { b"200" } else { b"403" };
    if frame_sender
        .send(OutboundFrame::Headers(
            vec![quiche::h3::Header::new(b":status", status)],
            None,
        ))
        .await
        .is_err()
    {
        return;
    }
    if !ok {
        log::warn!("hub: stream {stream_id} rejected (not ok)");
        return;
    }
    log::info!("hub: CONNECT {authority:?} accepted on stream {stream_id}");

    let mut relay = H3Relay::new(frame_sender, frame_receiver);
    let mut buf = [0u8; 8192];
    loop {
        match relay.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => relay.write(&buf[..n]).await.expect("echo write"),
        }
    }
    let _ = relay.shutdown().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn punch_quic_roundtrip() {
    let _ = env_logger::try_init();
    let started = std::time::Instant::now();
    let guard = tokio::time::timeout(Duration::from_secs(20), async {
        let tmp = std::env::temp_dir().join(format!(
            "anywhere-punch-engine-loopback-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&tmp).unwrap();
        let (cert, key) = generate_cert(&tmp);

        // Both punch sockets first, so each side's StaticSignal can carry
        // the other side's real address (no signaling server needed).
        let hub_socket =
            PunchSocket::bind_at("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let hub_addr = hub_socket.local_addr().unwrap();
        let leaf_socket =
            PunchSocket::bind_at("127.0.0.1:0".parse().unwrap()).await.unwrap();
        let leaf_addr = leaf_socket.local_addr().unwrap();

        // Hub engine: short phase-A window + fast probes for the test.
        let hub_engine = std::sync::Arc::new(PunchEngine::new(
            EngineConfig {
                role: EngineRole::Hub,
                hub_probe_window: Duration::from_secs(3),
                hub_probe_interval: Duration::from_millis(100),
                ..EngineConfig::new(EngineRole::Hub)
            },
            AnySignal::static_(
                &signal_config("hub"),
                "leaf",
                vec![Candidate { addr: leaf_addr, kind: CandidateKind::V4Lan }],
            ),
        ));

        // Hub task: phase A, then the listen handoff + minimal accept loop.
        let hub_task = tokio::spawn(async move {
            let prepared = hub_engine
                .hub_prepare(hub_socket)
                .await
                .expect("hub_prepare");
            let udp = prepared.into_inner();
            log::info!("hub: socket handed off, listening");

            let mut quic_settings = QuicSettings::default();
            quic_settings.max_idle_timeout = Some(Duration::from_secs(30));
            let mut listeners = tokio_quiche::listen(
                [udp],
                ConnectionParams::new_server(
                    quic_settings,
                    TlsCertificatePaths {
                        cert: &cert,
                        private_key: &key,
                        kind: CertificateKind::X509,
                    },
                    Hooks::default(),
                ),
                DefaultMetrics,
            )
            .expect("quic listen on the punched socket");
            let accept_stream = &mut listeners[0];
            while let Some(conn_res) = accept_stream.next().await {
                let conn = conn_res.expect("quic accept");
                let (driver, mut controller) =
                    ServerH3Driver::new(Http3Settings::default());
                conn.start(driver);
                let events = controller.take_event_receiver();
                tokio::spawn(echo_connection(events, TEST_PASSWORD));
            }
        });

        // Leaf engine over the pre-bound socket.
        let leaf_engine = PunchEngine::with_sockets(
            EngineConfig {
                role: EngineRole::Leaf,
                punch_timeout: Duration::from_secs(5),
                probe_interval: Duration::from_millis(100),
                ..EngineConfig::new(EngineRole::Leaf)
            },
            AnySignal::static_(
                &signal_config("leaf"),
                "hub",
                vec![Candidate { addr: hub_addr, kind: CandidateKind::V4Lan }],
            ),
            vec![leaf_socket],
        );
        let path = leaf_engine
            .leaf_punch()
            .await
            .expect("leaf_punch must confirm the hub's probe");
        log::info!(
            "leaf: punched {local} → {peer} (confirmed = {confirmed})",
            local = path.local,
            peer = path.peer,
            confirmed = path.confirmed
        );
        assert!(path.confirmed, "loopback path must be probe-confirmed");
        assert_eq!(
            path.peer, hub_addr,
            "probe source is ground truth for the hub's mapped address"
        );
        assert_eq!(path.local, leaf_addr, "local half of the punched tuple");
        assert_eq!(path.family, anywhere::p2p::AddressFamily::V4);

        // QUIC client handshake over the punched socket, exactly like
        // outbound/quic.rs builds one over a connected bypass socket.
        let (h3_driver, mut controller) =
            tokio_quiche::ClientH3Driver::new(Http3Settings::default());
        let mut quic_settings = QuicSettings::default();
        quic_settings.max_idle_timeout = Some(Duration::from_secs(30));
        // Self-signed test cert: QuicSettings defaults to verify_peer =
        // false; spelled out for clarity.
        quic_settings.verify_peer = false;
        let quic_socket: Socket<_, _> =
            path.socket.try_into().expect("socket convert");
        let params = ConnectionParams::new_client(
            quic_settings,
            None,
            Hooks::default(),
        );
        tokio::time::timeout(
            Duration::from_secs(10),
            connect_with_config(quic_socket, None, &params, h3_driver),
        )
        .await
        .expect("handshake budget")
        .expect("quic handshake over the punched socket");
        log::info!("leaf: QUIC handshake complete");

        let request_sender = controller.request_sender();
        let mut events = controller.take_event_receiver();

        let (body_tx, body_rx) = tokio::sync::oneshot::channel();
        let authority = hub_addr.to_string();
        let headers = vec![
            quiche::h3::Header::new(b":method", b"CONNECT"),
            quiche::h3::Header::new(b":authority", authority.as_bytes()),
            quiche::h3::Header::new(b"anywhere-auth", TEST_PASSWORD.as_bytes()),
        ];
        request_sender
            .send(NewClientRequest {
                request_id: 1,
                headers,
                body_writer: Some(body_tx),
            })
            .expect("send CONNECT");
        let _body_writer = tokio::time::timeout(Duration::from_secs(5), body_rx)
            .await
            .expect("body writer dispatch budget")
            .expect("body writer channel");

        // Wait for the CONNECT 200 on our stream, then round-trip a payload.
        let mut stream_id = None;
        let event_deadline =
            tokio::time::Instant::now() + Duration::from_secs(10);
        let mut relay = loop {
            let event = tokio::time::timeout_at(event_deadline, events.recv())
                .await
                .expect("event budget")
                .expect("event stream ended");
            match event {
                ClientH3Event::NewOutboundRequest {
                    request_id: 1, stream_id: sid,
                } => {
                    stream_id = Some(sid);
                },
                ClientH3Event::Core(H3Event::IncomingHeaders(incoming))
                    if Some(incoming.stream_id) == stream_id =>
                {
                    let status = incoming
                        .headers
                        .iter()
                        .find(|h| h.name() == b":status")
                        .map(|h| String::from_utf8_lossy(h.value()).to_string());
                    assert_eq!(
                        status.as_deref(),
                        Some("200"),
                        "CONNECT with anywhere-auth must be accepted"
                    );
                    break H3Relay::new(incoming.send, incoming.recv);
                },
                ClientH3Event::Core(H3Event::ConnectionError(e)) => {
                    panic!("connection error: {e:?}");
                },
                _ => {},
            }
        };

        let payload: Vec<u8> =
            (0..4096u32).map(|i| (i * 7 % 251) as u8).collect();
        relay.write(&payload).await.expect("write payload");
        let expected = payload.len();
        let mut received = vec![0u8; expected];
        let mut got = 0usize;
        while got < received.len() {
            let n = tokio::time::timeout(
                Duration::from_secs(10),
                relay.read(&mut received[got..]),
            )
            .await
            .expect("echo budget")
            .expect("echo read");
            assert!(n > 0, "echo EOF after {got}/{expected} bytes");
            got += n;
        }
        assert_eq!(received, payload, "echo round-trip over the punched path");
        let _ = relay.shutdown().await;

        hub_task.abort();
        let _ = hub_task.await;
    });
    guard.await.expect("punch_quic_roundtrip timed out");
    println!("punch_quic_roundtrip completed in {:?}", started.elapsed());
}

/// Negative: a static peer whose candidate is unreachable must fail
/// bounded (no hang), the race must resume via `try_next`, and the
/// unconfirmed ladder must exhaust after one attempt per candidate.
#[tokio::test(flavor = "multi_thread")]
async fn punch_leaf_unreachable_peer_bounded_failure() {
    let _ = env_logger::try_init();
    let started = std::time::Instant::now();
    let guard = tokio::time::timeout(Duration::from_secs(15), async {
        // Nothing listens on port 1.
        let dead: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let leaf_socket =
            PunchSocket::bind_at("127.0.0.1:0".parse().unwrap()).await.unwrap();

        let engine = PunchEngine::with_sockets(
            EngineConfig {
                role: EngineRole::Leaf,
                punch_timeout: Duration::from_millis(1200),
                probe_interval: Duration::from_millis(100),
                ..EngineConfig::new(EngineRole::Leaf)
            },
            AnySignal::static_(
                &signal_config("leaf-neg"),
                "ghost",
                vec![Candidate { addr: dead, kind: CandidateKind::V4Lan }],
            ),
            vec![leaf_socket],
        );

        let err = engine
            .leaf_punch()
            .await
            .expect_err("an unreachable peer must never confirm");
        assert!(
            matches!(
                err,
                PunchError::Timeout | PunchError::NoPeer | PunchError::Exhausted
            ),
            "bounded failure expected, got {err:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "leaf_punch must fail within the budget, took {:?}",
            started.elapsed()
        );

        // try_next: resumes the race (another deadline), then falls back to
        // the unconfirmed ladder — one attempt at the dead candidate, with
        // the (futile) handshake as arbiter.
        let path = engine
            .try_next()
            .await
            .expect("one unconfirmed attempt before exhaustion");
        assert!(!path.confirmed, "ladder attempts are unconfirmed");
        assert_eq!(path.peer, dead);
        drop(path);

        let err = engine
            .try_next()
            .await
            .expect_err("the ladder must exhaust after the single candidate");
        assert!(matches!(err, PunchError::Exhausted), "got {err:?}");
    });
    guard.await.expect("negative test timed out");
    println!(
        "punch_leaf_unreachable_peer_bounded_failure completed in {:?}",
        started.elapsed()
    );
}
