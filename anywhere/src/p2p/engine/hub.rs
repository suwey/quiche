// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! Hub role, phase A: own the punch socket until the leaf is ready to be
//! listened to.
//!
//! Rationale: `tokio_quiche::listen` consumes the UDP socket, so the engine
//! cannot keep probing after the handoff. Phase A does everything that must
//! happen BEFORE the leaf's QUIC Initials arrive — publish our candidates,
//! learn the leaf's, and probe them (`hub_probe_interval`) so the leaf has
//! outbound-consistent state to confirm against and, on v6, a stateful
//! firewall entry for our inbound QUIC packets. The hub's probe packet
//! doubles as the leaf's confirmation beacon; the leaf's probes inbound are
//! absorbed as the reverse liveness signal (keep probing).
//!
//! Handoff triggers, in order of preference:
//!
//! 1. A QUIC-sized (>= 1200 B, non-probe) datagram — the leaf is already
//!    handshaking; return the socket immediately. One absorbed Initial is
//!    tolerable because quiche retransmits.
//! 2. `hub_probe_window` expiry — best effort: hand the socket over anyway;
//!    the leaf's Initials retransmit until the listener answers.
//!
//! Phase B (post-handoff continuous probing) is out of scope for v1:
//! re-punch epochs are the recovery path for a lost mapping, and mid-session
//! path-level NAT rebinding is handled passively by quiche.

use std::net::IpAddr;
use std::net::SocketAddr;
use std::time::Duration;

use tokio::sync::watch;
use tokio::time::Instant;
use tokio::time::MissedTickBehavior;
use tokio::time::interval;

use super::MAX_DATAGRAM;
use super::PunchEngine;
use super::PunchError;
use super::QUIC_LIKE_MIN_LEN;
use super::random_tag;
use crate::p2p::AddressFamily;
use crate::p2p::candidate::Candidate;
use crate::p2p::candidate::gather_local_candidates;
use crate::p2p::sock::build_probe;
use crate::p2p::sock::parse_probe;
use crate::p2p::sock::PunchSocket;

/// How phase A ended.
enum PhaseAOutcome {
    /// The leaf is already handshaking — hand the socket to the listener
    /// immediately.
    LeafHandshaking,
    /// Window expired: best effort, hand the socket over anyway.
    WindowExpired,
    /// The socket itself failed.
    SocketError(std::io::Error),
}

impl PunchEngine {
    /// Hub phase A: take ownership of `socket`, discover/publish on it,
    /// poll the leaf's candidates and probe them, then return the socket
    /// for the `tokio_quiche::listen` handoff (via
    /// [`PunchSocket::into_inner`]).
    ///
    /// The signal side (peer polls + keepalive re-register) runs on a
    /// separate task — its HTTP budgets (up to 8s) must never stall the
    /// receive loop below — and is aborted on every phase-A exit.
    pub async fn hub_prepare(
        &self, socket: PunchSocket,
    ) -> Result<PunchSocket, PunchError> {
        let local = socket.local_addr().map_err(PunchError::Socket)?;
        let family = AddressFamily::of(local);
        log::info!(
            "p2p: hub phase A starting on {local} (device {}, epoch {})",
            self.signal.device(),
            self.current_epoch()
        );

        // H2: with `upnp` on, ask the default gateway for a UDP port
        // mapping CONCURRENTLY with STUN/registration — a slow router (8s
        // IGD stage) must never serialize phase-A startup. The result
        // flows back through the engine's watch channel; the monitor
        // stores it and republishes the offer with the `V4External`
        // candidate (mapping wins the addr dedupe). Failure logs one
        // warning inside the task and the candidate set stays as it was.
        if self.config.upnp {
            let mapping_tx = self.mapping_tx.clone();
            let config = self.config.clone();
            tokio::spawn(async move {
                if let Some(entry) =
                    super::request_mapping_entry(&config, local).await
                {
                    let _ = mapping_tx.send(Some(entry));
                }
            });
        }

        let reflexives = self.discover_reflexives(&socket).await;
        let locals = gather_local_candidates(&self.config.exclude_ifaces);
        // One published set: local + reflexive candidates, plus the
        // configured static candidates (user-asserted DNAT/DDNS external
        // addresses, V4External/V6Direct) merged in with static entries
        // winning the addr dedupe. The monitor keepalive re-resolves the
        // static half for DDNS freshness; this signal task only lives for
        // the phase-A window, so it just re-registers the set published
        // moments ago.
        self.build_and_publish(locals, &[(family, local)], reflexives)
            .await;

        // Signal task: poll the leaf's candidates (1s cadence) and
        // re-register our set every keepalive. Updates flow through a watch
        // channel; identical sets are filtered so the probe loop only wakes
        // when the leaf actually changed. The keepalive re-registers the
        // LATEST engine-published set (the `published` watch), not a
        // spawn-time snapshot — otherwise a UPnP mapping landing mid-phase-A
        // (or a monitor re-punch) would be flapped back out by this task for
        // up to one keepalive cycle.
        let published_rx = self.published_tx.subscribe();
        let (leaf_tx, mut leaf_rx) = watch::channel(Vec::new());
        let signal = self.signal.clone();
        let keepalive = Duration::from_secs(self.config.keepalive_secs);
        let epoch = self.current_epoch();
        let signal_task = tokio::spawn(async move {
            let mut poll_tick = interval(Duration::from_secs(1));
            poll_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let mut ka_tick = interval(keepalive);
            ka_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = poll_tick.tick() => match signal.poll_peer().await {
                        Ok(Some((device, mut cands, _epoch))) => {
                            cands.sort_by_key(|c| (c.rank(), c.addr));
                            log::debug!(
                                "p2p: hub sees {} candidate(s) from {device}",
                                cands.len()
                            );
                            leaf_tx.send_if_modified(|prev| {
                                if *prev != cands {
                                    *prev = cands;
                                    true
                                } else {
                                    false
                                }
                            });
                        },
                        Ok(None) => {},
                        Err(e) => {
                            log::warn!("p2p: hub peer poll failed: {e}")
                        },
                    },
                    _ = ka_tick.tick() => {
                        // Clone out and drop the watch guard BEFORE the
                        // register await (the guard is not Send). Empty =
                        // nothing published yet; registering an empty set
                        // would clear the worker's device entry.
                        let published = published_rx.borrow().clone();
                        if published.is_empty() {
                            continue;
                        }
                        if let Err(e) = signal.register(&published, epoch).await {
                            log::warn!(
                                "p2p: hub keepalive re-register failed: {e}"
                            );
                        }
                    },
                }
            }
        });

        let deadline = Instant::now() + self.config.hub_probe_window;
        let mut probe_tick = interval(self.config.hub_probe_interval);
        probe_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut buf = vec![0u8; MAX_DATAGRAM];
        let mut leaf_candidates: Vec<Candidate> = Vec::new();
        let outcome = loop {
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {
                    break PhaseAOutcome::WindowExpired
                },
                _ = leaf_rx.changed() => {
                    leaf_candidates = leaf_rx.borrow_and_update().clone();
                    if !leaf_candidates.is_empty() {
                        log::info!(
                            "p2p: hub probing {} leaf candidate(s)",
                            leaf_candidates.len()
                        );
                    }
                },
                _ = probe_tick.tick() => {
                    if leaf_candidates.is_empty() {
                        continue;
                    }
                    let probe = build_probe(&random_tag());
                    for cand in &leaf_candidates {
                        let Some(target) = probe_addr(cand.addr, family)
                        else {
                            continue;
                        };
                        if let Err(e) = socket.send_to(&probe, target).await {
                            // Best-effort per candidate: a v6-only socket
                            // (Windows V6ONLY=1 default) rejects the
                            // v4-mapped form — skip, the same-family
                            // candidates still carry the punch.
                            log::debug!(
                                "p2p: hub probe to {} (as {target}) failed: \
                                 {e}",
                                cand.addr
                            );
                        }
                    }
                },
                r = socket.recv_from(&mut buf) => match r {
                    Ok((n, from)) => {
                        if parse_probe(&buf[..n]).is_some() {
                            // The leaf is alive and probing — keep probing
                            // back so it can confirm.
                            log::debug!("p2p: hub absorbed probe from {from}");
                            continue;
                        }
                        if n >= QUIC_LIKE_MIN_LEN {
                            log::info!(
                                "p2p: hub saw a {n}-byte datagram from {from} \
                                 — leaf is handshaking, handing the socket to \
                                 the listener"
                            );
                            break PhaseAOutcome::LeafHandshaking;
                        }
                        log::debug!(
                            "p2p: hub absorbed stray {n}-byte datagram from \
                             {from}"
                        );
                    },
                    Err(e) => {
                        log::warn!("p2p: hub punch socket receive failed: {e}");
                        break PhaseAOutcome::SocketError(e);
                    },
                },
            }
        };

        signal_task.abort();
        let _ = signal_task.await;

        match outcome {
            PhaseAOutcome::LeafHandshaking | PhaseAOutcome::WindowExpired => {
                log::info!("p2p: hub phase A done — socket handed off");
                Ok(socket)
            },
            PhaseAOutcome::SocketError(e) => Err(PunchError::Socket(e)),
        }
    }
}

/// Socket form in which `cand` is reachable from a `family` socket.
///
/// A dual-stack v6 wildcard socket (`[::]` with V6ONLY=0, the Linux/macOS
/// default) also reaches plain v4 addresses through their v4-mapped form
/// (`::ffff:a.b.c.d`) — without this, a hub on `listen = "[::]:4433"`
/// would never probe leaf v4 candidates and v4 punching would depend on
/// the hub's NAT being filterless (cone passes the leaf's Initials,
/// dependent filtering does not). Same-family addresses pass through
/// unchanged; a family a mapped address cannot bridge (v6 candidate on a
/// v4 socket) returns `None` — the caller skips it.
fn probe_addr(cand: SocketAddr, family: AddressFamily) -> Option<SocketAddr> {
    match cand.ip() {
        IpAddr::V4(v4) if family == AddressFamily::V6 => Some(SocketAddr::new(
            IpAddr::V6(v4.to_ipv6_mapped()),
            cand.port(),
        )),
        _ if AddressFamily::of(cand) == family => Some(cand),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_addr_maps_v4_for_dual_stack_v6_socket() {
        let v4_cand: SocketAddr = "203.0.113.9:4242".parse().unwrap();
        assert_eq!(
            probe_addr(v4_cand, AddressFamily::V6),
            Some("[::ffff:203.0.113.9]:4242".parse().unwrap()),
            "plain v4 candidate probed via its v4-mapped form"
        );
    }

    #[test]
    fn probe_addr_passes_same_family_through_unchanged() {
        let v4_cand: SocketAddr = "192.168.1.7:4242".parse().unwrap();
        let v6_cand: SocketAddr = "[2001:db8::7]:4242".parse().unwrap();
        assert_eq!(probe_addr(v4_cand, AddressFamily::V4), Some(v4_cand));
        assert_eq!(probe_addr(v6_cand, AddressFamily::V6), Some(v6_cand));
    }

    #[test]
    fn probe_addr_skips_unbridgeable_family_mismatch() {
        let v6_cand: SocketAddr = "[2001:db8::7]:4242".parse().unwrap();
        assert_eq!(
            probe_addr(v6_cand, AddressFamily::V4),
            None,
            "a v4 socket cannot reach a v6 candidate"
        );
    }
}
