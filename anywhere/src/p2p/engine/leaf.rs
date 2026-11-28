// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! Leaf role: race the punch, confirm on the first plausible inbound
//! datagram, release the connected socket as the QUIC data path.
//!
//! The race is a `select!` between per-socket receive loops (reader tasks
//! over `Arc` clones, so [`PunchSocket::connect_and_release`]'s `self`
//! receiver can be recovered afterwards) and probe-send ticks carrying a
//! fresh random tag per round. Confirmation needs no echo protocol: the
//! hub's probe packet IS the beacon, and any other datagram from a plausible
//! source confirms just as well (the leaf may already be receiving the
//! hub's QUIC Initials — same ground truth, same winner).
//!
//! [`PunchEngine::try_next`] is the recovery ladder after a failed
//! handshake on a returned [`PunchedPath`]: first the race is resumed
//! (excluding confirmed pairs), then — pairs exhausted — unconfirmed
//! connects in rank order, one per call, letting the caller's handshake be
//! the arbiter (covers filterless peer NATs where confirmation is
//! impossible).

use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio::time::MissedTickBehavior;
use tokio::time::interval;

use super::MAX_DATAGRAM;
use super::POLL_INTERVAL;
use super::PunchEngine;
use super::PunchError;
use super::PunchedPath;
use super::build_offer;
use super::random_tag;
use super::usable_peers;
use crate::p2p::AddressFamily;
use crate::p2p::candidate::Candidate;
use crate::p2p::candidate::gather_local_candidates;
use crate::p2p::sock::build_probe;
use crate::p2p::sock::parse_probe;
use crate::p2p::sock::PunchSocket;

/// One datagram surfaced by a race reader task. (Socket errors are logged
/// by the reader itself; the event only marks the socket as gone.)
enum RaceEvent {
    Datagram {
        family: AddressFamily,
        from: SocketAddr,
        is_probe: bool,
    },
    SocketDown,
}

/// How the probe/recv race ended.
enum RaceOutcome {
    /// A plausible source confirmed a (socket family, peer) pair.
    Confirmed(AddressFamily, SocketAddr),
    /// The race budget elapsed with nothing plausible inbound.
    Deadline,
    /// Every race socket failed — racing them again is pointless.
    SocketsDown,
}

impl PunchEngine {
    /// Leaf flow: bind → discover → publish → wait for the peer's
    /// candidates → race probes → confirm the first plausible inbound
    /// datagram → release the connected socket as the QUIC data path.
    ///
    /// On a race deadline with zero confirmation the error is
    /// [`PunchError::Timeout`] and the sockets stay parked in the engine —
    /// call [`PunchEngine::try_next`] to resume the race and then walk the
    /// unconfirmed ladder.
    pub async fn leaf_punch(&self) -> Result<PunchedPath, PunchError> {
        let deadline = Instant::now() + self.config.punch_timeout;
        log::info!(
            "p2p: leaf punch starting (device {}, epoch {})",
            self.signal.device(),
            self.current_epoch()
        );

        let sockets = self.acquire_leaf_sockets().await?;
        let mut socket_refs = Vec::with_capacity(sockets.len());
        let mut reflexives = Vec::new();
        for (fam, socket) in &sockets {
            let local = socket.local_addr().map_err(PunchError::Socket)?;
            socket_refs.push((*fam, local));
            reflexives.extend(self.discover_reflexives(socket).await);
        }

        let locals = gather_local_candidates(&self.config.exclude_ifaces);
        let offer = build_offer(locals, &socket_refs, reflexives);
        let mut published = false;

        // Wait for the peer's candidate set. Publish retries and polls ride
        // the same budget (`timeout_at` cancels in-flight signal calls at
        // the deadline): a peer that never registers is NoPeer, not a hang.
        let (device, candidates) = loop {
            if !published {
                published = tokio::time::timeout_at(
                    deadline,
                    self.publish(&offer),
                )
                .await
                .unwrap_or(false);
            }
            // Erase the backend's error to a String in the SAME statement:
            // the backend's `Box<dyn Error>` is `!Send`, and a binding
            // typed with it lives in the loop body across the sleeps below
            // — that would poison the whole future (`leaf_punch` /
            // `try_next` are awaited, `tokio::spawn`able, on the caller's
            // runtime by outbound/p2p.rs). The box is dropped inside this
            // match's scrutinee, never carried across an await.
            let polled: Result<Option<(String, Vec<Candidate>, u64)>, String> =
                match tokio::time::timeout_at(deadline, self.signal.poll_peer())
                    .await
                {
                    Ok(Ok(ok)) => Ok(ok),
                    Ok(Err(e)) => Err(e.to_string()),
                    Err(_) => {
                        log::warn!(
                            "p2p: no peer in signaling within the punch budget"
                        );
                        let mut st = self.leaf.lock().unwrap();
                        st.sockets = arc_sockets(sockets);
                        return Err(PunchError::NoPeer);
                    },
                };
            match polled {
                Ok(Some((device, cands, _epoch))) => break (device, cands),
                Ok(None) => {},
                Err(e) => log::warn!("p2p: peer poll failed, retrying: {e}"),
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                let mut st = self.leaf.lock().unwrap();
                st.sockets = arc_sockets(sockets);
                return Err(PunchError::NoPeer);
            }
            tokio::time::sleep(left.min(POLL_INTERVAL)).await;
        };

        let families: Vec<AddressFamily> =
            socket_refs.iter().map(|(f, _)| *f).collect();
        let peers = usable_peers(candidates, &families);
        if peers.is_empty() {
            log::warn!(
                "p2p: peer {device} offered no candidate for our families \
                 ({families:?})"
            );
            let mut st = self.leaf.lock().unwrap();
            st.sockets = arc_sockets(sockets);
            st.ever_had_peer = true;
            return Err(PunchError::NoPeer);
        }
        log::info!(
            "p2p: leaf racing {} peer candidate(s) from {device}",
            peers.len()
        );

        let sockets = arc_sockets(sockets);
        match self.race(&sockets, &peers, deadline, &HashSet::new()).await {
            RaceOutcome::Confirmed(fam, peer) => {
                {
                    let mut st = self.leaf.lock().unwrap();
                    st.peers = peers;
                    st.ever_had_peer = true;
                }
                self.accept_confirmed(sockets, fam, peer).await
            },
            RaceOutcome::Deadline => {
                log::warn!("p2p: race deadline hit with no confirmation");
                let mut st = self.leaf.lock().unwrap();
                st.sockets = sockets;
                st.peers = peers;
                st.ever_had_peer = true;
                Err(PunchError::Timeout)
            },
            RaceOutcome::SocketsDown => {
                log::warn!("p2p: all race sockets failed");
                let mut st = self.leaf.lock().unwrap();
                st.sockets = sockets;
                st.peers = peers;
                st.race_done = true;
                st.ever_had_peer = true;
                Err(PunchError::Timeout)
            },
        }
    }

    /// Resume the punch after a failed handshake attempt on a previously
    /// returned [`PunchedPath`].
    ///
    /// Phase 1 — resume the race (excluding confirmed pairs) if it has not
    /// already run to its deadline. Phase 2 — when pairs are exhausted, fall
    /// back to unconfirmed attempts: connect the top-ranked remaining peer
    /// candidate and let the caller's handshake be the arbiter. One attempt
    /// per call; [`PunchError::Exhausted`] once everything is spent.
    ///
    /// When no engine-owned socket of the candidate's family remains, a
    /// fresh bypass socket is bound. Its port differs from the published
    /// offer, so that path relies on the peer's NAT being filterless — the
    /// handshake's outbound Initials create the mapping it answers on.
    pub async fn try_next(&self) -> Result<PunchedPath, PunchError> {
        // Phase 1: resume the race.
        let resume = {
            let st = self.leaf.lock().unwrap();
            if !st.race_done && st.ever_had_peer && !st.sockets.is_empty() {
                Some((
                    st.sockets.clone(),
                    st.peers.clone(),
                    st.confirmed.iter().map(|(_, peer)| *peer).collect(),
                ))
            } else {
                None
            }
        };
        if let Some((sockets, peers, exclude)) = resume {
            if peers.is_empty() {
                self.leaf.lock().unwrap().race_done = true;
            } else {
                log::info!(
                    "p2p: leaf resuming the race ({} candidate(s) left)",
                    peers.len()
                );
                let deadline = Instant::now() + self.config.punch_timeout;
                match self.race(&sockets, &peers, deadline, &exclude).await {
                    RaceOutcome::Confirmed(fam, peer) => {
                        return self.accept_confirmed(sockets, fam, peer).await;
                    },
                    RaceOutcome::Deadline | RaceOutcome::SocketsDown => {
                        let mut st = self.leaf.lock().unwrap();
                        st.race_done = true;
                        st.sockets = sockets;
                    },
                }
            }
        }

        // Phase 2: unconfirmed ladder, one connect per call, rank order.
        loop {
            let plan = {
                let mut st = self.leaf.lock().unwrap();
                let Some(idx) = st
                    .peers
                    .iter()
                    .position(|c| !st.attempted.contains(&c.addr))
                else {
                    log::warn!("p2p: candidate ladder exhausted");
                    return Err(PunchError::Exhausted);
                };
                let cand = st.peers[idx].clone();
                st.attempted.insert(cand.addr);
                let socket = st
                    .sockets
                    .iter()
                    .position(|(f, _)| *f == AddressFamily::of(cand.addr))
                    .map(|i| st.sockets.swap_remove(i).1);
                (cand, socket)
            };
            let (cand, socket) = plan;
            let socket = match socket {
                Some(arc) => Arc::try_unwrap(arc).ok(),
                None => None,
            };
            let socket = match socket {
                Some(socket) => Some(socket),
                None => {
                    let fam = AddressFamily::of(cand.addr);
                    match PunchSocket::bind(fam).await {
                        Ok(socket) => Some(socket),
                        Err(e) => {
                            log::warn!(
                                "p2p: fresh bind for unconfirmed attempt failed: \
                                 {e}"
                            );
                            None
                        },
                    }
                },
            };
            let Some(socket) = socket else { continue };
            match socket.connect_and_release(cand.addr).await {
                Ok((udp, local)) => {
                    log::info!(
                        "p2p: unconfirmed attempt — {local} → {} (handshake \
                         is the arbiter)",
                        cand.addr
                    );
                    return Ok(PunchedPath {
                        socket: udp,
                        peer: cand.addr,
                        local,
                        family: AddressFamily::of(cand.addr),
                        confirmed: false,
                    });
                },
                Err(e) => {
                    log::warn!(
                        "p2p: unconfirmed connect to {} failed: {e}",
                        cand.addr
                    );
                },
            }
        }
    }

    /// Collect the leaf's punch sockets, in priority order: sockets parked
    /// by a previous punch attempt (their NAT mappings and published ports
    /// are still valid), then pre-bound sockets (loopback tests, callers
    /// that control binding), then fresh bypass binds — v6 first, then v4,
    /// collecting successes (a family that cannot bind is skipped, a
    /// mobile host usually binds both).
    async fn acquire_leaf_sockets(
        &self,
    ) -> Result<Vec<(AddressFamily, PunchSocket)>, PunchError> {
        let mut sockets: Vec<(AddressFamily, PunchSocket)> = Vec::new();

        let parked = std::mem::take(&mut self.leaf.lock().unwrap().sockets);
        for (fam, arc) in parked {
            match Arc::try_unwrap(arc) {
                Ok(socket) => sockets.push((fam, socket)),
                Err(_) => {
                    log::debug!(
                        "p2p: parked {fam:?} punch socket still referenced; \
                         dropping"
                    );
                },
            }
        }

        for socket in std::mem::take(&mut *self.prebound.lock().unwrap()) {
            let fam = match socket.local_addr() {
                Ok(local) => AddressFamily::of(local),
                Err(e) => {
                    log::warn!("p2p: pre-bound socket has no local addr: {e}");
                    continue;
                },
            };
            if sockets.iter().any(|(f, _)| *f == fam) {
                log::debug!("p2p: dropping extra pre-bound {fam:?} socket");
                continue;
            }
            sockets.push((fam, socket));
        }

        for fam in [AddressFamily::V6, AddressFamily::V4] {
            if sockets.iter().any(|(f, _)| *f == fam) {
                continue;
            }
            match PunchSocket::bind(fam).await {
                Ok(socket) => sockets.push((fam, socket)),
                Err(e) => {
                    log::warn!("p2p: {fam:?} punch socket bind failed: {e}")
                },
            }
        }

        if sockets.is_empty() {
            return Err(PunchError::Socket(io::Error::other(
                "p2p: no punch socket could be bound (v4 and v6)",
            )));
        }
        Ok(sockets)
    }

    /// Drive the probe/recv race on `sockets` until a plausible datagram
    /// confirms a pair, the deadline hits, or every socket dies.
    ///
    /// Reader tasks own `Arc` clones of the sockets while racing; they are
    /// aborted and joined on EVERY exit so the parent regains sole ownership
    /// ([`PunchSocket::connect_and_release`] needs `self`).
    ///
    /// Confirmation rule: the source address of any inbound datagram that is
    /// not one of our own addrs, a configured STUN server, or an
    /// already-confirmed peer is ground truth for the peer's mapped address
    /// — registered candidates may lie (NAT remaps), observed sources cannot.
    async fn race(
        &self, sockets: &[(AddressFamily, Arc<PunchSocket>)],
        peers: &[Candidate], deadline: Instant, exclude: &HashSet<SocketAddr>,
    ) -> RaceOutcome {
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
        let mut readers = Vec::with_capacity(sockets.len());
        for (fam, socket) in sockets {
            let tx = ev_tx.clone();
            let socket = Arc::clone(socket);
            let fam = *fam;
            readers.push(tokio::spawn(async move {
                let mut buf = vec![0u8; MAX_DATAGRAM];
                loop {
                    match socket.recv_from(&mut buf).await {
                        Ok((n, from)) => {
                            let is_probe = parse_probe(&buf[..n]).is_some();
                            let event = RaceEvent::Datagram {
                                family: fam,
                                from,
                                is_probe,
                            };
                            if tx.send(event).is_err() {
                                break; // race over, receiver gone
                            }
                        },
                        Err(e) => {
                            log::warn!("p2p: race socket ({fam:?}) failed: {e}");
                            let _ = tx.send(RaceEvent::SocketDown);
                            break;
                        },
                    }
                }
            }));
        }
        drop(ev_tx);

        let our_addrs: HashSet<SocketAddr> = sockets
            .iter()
            .filter_map(|(_, s)| s.local_addr().ok())
            .collect();
        let mut probe_tick = interval(self.config.probe_interval);
        probe_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

        let outcome = match tokio::time::timeout_at(deadline, async {
            loop {
                tokio::select! {
                    ev = ev_rx.recv() => match ev {
                        // Every reader is gone: nothing left to race on.
                        None => break RaceOutcome::SocketsDown,
                        Some(RaceEvent::SocketDown) => continue,
                        Some(RaceEvent::Datagram {
                            family, from, is_probe, ..
                        }) => {
                            if our_addrs.contains(&from) {
                                log::debug!("p2p: absorbed self-echo {from}");
                                continue;
                            }
                            if self.config.stun_servers.contains(&from) {
                                log::debug!(
                                    "p2p: absorbed late STUN response from {from}"
                                );
                                continue;
                            }
                            if exclude.contains(&from) {
                                log::debug!(
                                    "p2p: absorbed datagram from \
                                     already-confirmed {from}"
                                );
                                continue;
                            }
                            log::info!(
                                "p2p: confirmed pair — inbound {} from {from} \
                                 (socket family {family:?})",
                                if is_probe { "probe" } else { "datagram" }
                            );
                            break RaceOutcome::Confirmed(family, from);
                        },
                    },
                    _ = probe_tick.tick() => {
                        self.send_probe_round(sockets, peers, exclude).await;
                    },
                }
            }
        })
        .await
        {
            Ok(outcome) => outcome,
            Err(_elapsed) => RaceOutcome::Deadline,
        };

        for reader in &readers {
            reader.abort();
        }
        for reader in readers {
            let _ = reader.await;
        }
        outcome
    }

    /// Send one probe round: a fresh random tag per round, to every peer
    /// candidate matching each socket's family.
    async fn send_probe_round(
        &self, sockets: &[(AddressFamily, Arc<PunchSocket>)],
        peers: &[Candidate], exclude: &HashSet<SocketAddr>,
    ) {
        let probe = build_probe(&random_tag());
        for (fam, socket) in sockets {
            for cand in peers
                .iter()
                .filter(|c| {
                    AddressFamily::of(c.addr) == *fam
                        && !exclude.contains(&c.addr)
                })
            {
                if let Err(e) = socket.send_to(&probe, cand.addr).await {
                    log::debug!("p2p: probe to {} failed: {e}", cand.addr);
                }
            }
        }
    }

    /// Recover the confirmed socket from `sockets`, park the leftovers in
    /// the leaf state, and release the confirmed one into a
    /// [`PunchedPath`] (probe-source ground truth for the peer address).
    async fn accept_confirmed(
        &self, mut sockets: Vec<(AddressFamily, Arc<PunchSocket>)>,
        fam: AddressFamily, peer: SocketAddr,
    ) -> Result<PunchedPath, PunchError> {
        let socket = match sockets.iter().position(|(f, _)| *f == fam) {
            Some(idx) => sockets.swap_remove(idx).1,
            None => {
                log::warn!("p2p: confirmed family {fam:?} has no socket left");
                return Err(PunchError::Timeout);
            },
        };
        let socket = Arc::try_unwrap(socket).map_err(|_| {
            PunchError::Socket(io::Error::other(
                "p2p: punch socket still owned by a race reader",
            ))
        })?;
        {
            let mut st = self.leaf.lock().unwrap();
            st.sockets = sockets;
            st.confirmed.insert((fam, peer));
            st.ever_had_peer = true;
        }
        release_confirmed(socket, peer).await
    }
}

/// Wrap punch sockets in Arcs for the race's reader tasks.
fn arc_sockets(
    sockets: Vec<(AddressFamily, PunchSocket)>,
) -> Vec<(AddressFamily, Arc<PunchSocket>)> {
    sockets
        .into_iter()
        .map(|(fam, socket)| (fam, Arc::new(socket)))
        .collect()
}

/// `connect()` the confirmed socket to the winning peer and release it as
/// the punched path. `connect()` pins the peer so the kernel drops spoofed
/// datagrams that race the punch, and fixes the family.
async fn release_confirmed(
    socket: PunchSocket, peer: SocketAddr,
) -> Result<PunchedPath, PunchError> {
    let (udp, local) = socket.connect_and_release(peer).await?;
    Ok(PunchedPath {
        socket: udp,
        peer,
        local,
        family: AddressFamily::of(peer),
        confirmed: true,
    })
}
