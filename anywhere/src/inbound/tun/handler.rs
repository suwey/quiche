//! TUN device I/O handler loop.
//!
//! Reads raw IP packets from the TUN device, classifies them as TCP or UDP,
//! applies NAT (forward path) or un-NAT (reverse path) for TCP, and
//! dispatches UDP connections through the channel.
//!
//! UDP flows are tracked by 5-tuple so multiple datagrams (QUIC, DNS, etc.)
//! reuse the same outbound relay.

use std::collections::HashMap;
use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use async_trait::async_trait;
use tokio::sync::Mutex;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use crate::inbound::tun::TunDevice;

use crate::dns::DnsHijack;
use crate::inbound::Address;
use crate::inbound::Destination;
use crate::inbound::InboundConn;
use crate::inbound::tun::nat::TCPNat;
use crate::inbound::tun::packet::IpPacket;
use crate::inbound::tun::packet::IpPacketMeta;
use crate::inbound::tun::packet::{self};
use crate::inbound::tun::reverse_dns::ReverseDnsCache;
use crate::relay::PacketRelay;

const UDP_SESSION_TIMEOUT: Duration = Duration::from_secs(30);
const UDP_SESSION_CLEANUP_INTERVAL: Duration = Duration::from_secs(30);
const TUN_BACKPRESSURE_MAX: Duration = Duration::from_secs(1);
const TUN_BACKPRESSURE_STEP: Duration = Duration::from_millis(10);

// =========================================================================
// UDP Session Table
// =========================================================================

/// Key for the UDP session table: (src_ip, dst_ip, dst_port).
///
/// src_port is intentionally excluded so that QUIC connections (which
/// rotate source ports per packet) reuse the same relay + outbound
/// socket instead of creating a new one for every packet. The relay
/// updates resp_dst_port on each subsequent packet so responses are
/// delivered to the correct source port.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct UdpSessionKey {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    dst_port: u16,
}

impl UdpSessionKey {
    fn from_meta(meta: &IpPacketMeta) -> Self {
        Self {
            src_ip: meta.src_ip,
            dst_ip: meta.dst_ip,
            dst_port: meta.dst_port,
        }
    }
}

struct UdpSession {
    /// Sender for forwarding subsequent datagrams to the relay task.
    /// Payload is (data, latest_client_port) so the relay can update its
    /// response destination port when QUIC rotates source ports.
    tx: mpsc::Sender<(Vec<u8>, u16)>,
    /// Last activity timestamp (for idle timeout).
    last_activity: Instant,
}

/// Table of active UDP sessions keyed by 5-tuple.
struct UdpSessionTable {
    sessions: HashMap<UdpSessionKey, UdpSession>,
    timeout: Duration,
}

impl UdpSessionTable {
    fn new(timeout: Duration) -> Self {
        Self {
            sessions: HashMap::new(),
            timeout,
        }
    }

    /// Remove all expired sessions. Returns the number of expired sessions
    /// removed (for logging).
    fn cleanup(&mut self) -> usize {
        let now = Instant::now();
        let timeout = self.timeout;
        let expired: Vec<UdpSessionKey> = self
            .sessions
            .iter()
            .filter(|(_, s)| now.duration_since(s.last_activity) > timeout)
            .map(|(k, _)| k.clone())
            .collect();
        let n = expired.len();
        for k in expired {
            self.sessions.remove(&k);
        }
        n
    }
}

/// Shared TUN writer for use by the handler and UDP relays.
#[derive(Clone)]
pub struct TunWriter {
    inner: Arc<TunDevice>,
}

impl TunWriter {
    pub fn new(device: Arc<TunDevice>) -> Self {
        Self { inner: device }
    }

    pub async fn write(&self, buf: &[u8]) -> std::io::Result<usize> {
        self.inner.send(buf).await
    }
}

/// Relay plumbing shared by the TUN I/O loop and the NAT accept loop:
/// where new inbound connections are offered, plus the reverse-DNS /
/// fake-ip state used to restore destination domain names.
#[derive(Clone)]
pub(crate) struct TunRelayCtx {
    pub(crate) conn_tx: mpsc::Sender<InboundConn>,
    pub(crate) reverse_dns: Option<Arc<ReverseDnsCache>>,
    pub(crate) dns_hijack: Option<Arc<DnsHijack>>,
}

/// Addresses assigned to the TUN interface, per family. IPv4-only tunnels
/// leave `v6` as `None` (the leak guard then rejects v6 at the routing
/// layer); a v6-primary tunnel leaves `v4` as `None` symmetrically (guard
/// capture is rejected with ICMPv4 net-unreachable); a dual-stack tunnel
/// (`tun.addr` + `tun.addr6`) carries both.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TunAddrs {
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
}

impl TunAddrs {
    /// True when `ip` is one of the TUN interface's own addresses. Used to
    /// recognize the interface's own packets (reverse-path detection and the
    /// re-injection guards that stop response loops).
    fn is_local(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.v4 == Some(v4),
            IpAddr::V6(v6) => self.v6 == Some(v6),
        }
    }

    /// The gateway-style "next" address (tun_addr + 1) for `ip`'s family —
    /// the source address used in packets rewritten back onto the TUN so
    /// the kernel routes responses into the NAT listener. `None` when the
    /// tunnel has no address for that family (packet dropped, matching the
    /// v4-only behavior for v6 packets before Phase 2).
    fn next_hop_for(&self, ip: IpAddr) -> Option<IpAddr> {
        match ip {
            IpAddr::V4(_) => self.v4.map(|a| IpAddr::V4(next_addr_v4(a))),
            IpAddr::V6(_) => self.v6.map(|a| IpAddr::V6(next_addr_v6(a))),
        }
    }
}

/// Run the TUN I/O handler loop.
///
/// Reads packets from the TUN device, applies NAT/un-NAT for TCP,
/// and sends UDP connections through the channel.
/// All `tun.send()` calls go through a dedicated writer task so the
/// reader never blocks.
pub async fn run_tun_handler(
    tun: Arc<TunDevice>, addrs: TunAddrs, nat: Arc<Mutex<TCPNat>>,
    listener_port: u16, ctx: TunRelayCtx, shutdown: CancellationToken,
) {
    let writer = TunWriter::new(tun.clone());

    // UDP session table — same 5-tuple reuses the same outbound relay.
    let mut udp_sessions = UdpSessionTable::new(UDP_SESSION_TIMEOUT);
    let mut last_cleanup = Instant::now();

    let mut buf = vec![0u8; 65535]; // Max IP packet size

    // Backpressure: when conn_tx is full (system under load / fd exhausted),
    // back off reading from TUN to let the kernel throttle retransmits
    // instead of creating a positive feedback loop.
    let mut backoff = Duration::ZERO;
    const MAX_BACKOFF: Duration = TUN_BACKPRESSURE_MAX;
    const BACKOFF_STEP: Duration = TUN_BACKPRESSURE_STEP;

    log::info!(
        "TUN handler started on {addrs:?}, listener port {listener_port}"
    );

    loop {
        // Apply backpressure sleep before reading the next packet.
        if !backoff.is_zero() {
            tokio::time::sleep(backoff).await;
        }

        // Cheap atomic check; the real shutdown is handle.abort() in
        // TunLifecycle::shutdown (which cancels the .await below). Avoid
        // tokio::select! here - it would create+register+deregister a
        // cancellation future on every packet, which is costly in debug
        // builds at high packet rates.
        if shutdown.is_cancelled() {
            return;
        }

        let n = match tun.recv(&mut buf).await {
            Ok(n) => n,
            Err(e) => {
                log::error!("TUN read error: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            },
        };

        let Some(pkt) = packet::classify(&buf[..n]) else {
            continue;
        };

        match pkt {
            IpPacket::Tcp(meta) => {
                handle_tcp_packet(
                    &mut buf[..n],
                    &meta,
                    &addrs,
                    listener_port,
                    &nat,
                    &tun,
                )
                .await;
            },
            IpPacket::Udp(meta) => {
                if meta.dst_port == 53 {
                    log::debug!(
                        "TUN DNS hijack: {src}:{sp} -> {dst}:{dp}",
                        src = meta.src_ip,
                        sp = meta.src_port,
                        dst = meta.dst_ip,
                        dp = meta.dst_port,
                    );
                    if let Some(ref dns) = ctx.dns_hijack {
                        let l4_off = meta.l4_offset;
                        let udp_hdr_end = l4_off + 8;
                        if udp_hdr_end < meta.total_len {
                            let payload =
                                buf[udp_hdr_end..meta.total_len].to_vec();
                            let dns = dns.clone();
                            let dns_shutdown = dns.shutdown.clone();
                            let src_ip = meta.src_ip;
                            let src_port = meta.src_port;
                            let dst_ip = meta.dst_ip;
                            let dst_port = meta.dst_port;
                            tokio::spawn(async move {
                                // Exit promptly on shutdown so the cloned
                                // `Arc<DnsHijack>` (and the `TunWriter` ->
                                // `Arc<AsyncDevice>` it owns) is released before
                                // the next `run()` recreates the TUN device.
                                tokio::select! {
                                    _ = dns_shutdown.cancelled() => {},
                                    _ = dns.handle_query(
                                        &payload, src_ip, src_port, dst_ip, dst_port,
                                    ) => {},
                                }
                            });
                            continue;
                        }
                    }
                }
                // v4-only tunnel + leak-guard capture: reject v6 UDP with
                // ICMPv6 no-route instead of relaying it — a v6 relay here
                // would send clients after destinations the tunnel cannot
                // carry (direct v6 UDP cannot even bind). Deliberately
                // placed after the UDP/53 hijack above so v6 DNS is still
                // hijacked. No ICMP for multicast/link-local destinations.
                if addrs.v6.is_none()
                    && meta.src_ip.is_ipv6()
                    && !is_non_routable(meta.dst_ip)
                {
                    if let Some(raw) = packet::build_icmpv6_unreachable_ipv6(
                        &buf[..meta.total_len],
                    ) && let Err(e) = writer.write(&raw).await
                    {
                        log::debug!("TUN write error (icmpv6 no-route): {e}");
                    }
                    continue;
                }
                // v6-primary tunnel (tun.addr is an IPv6 CIDR) + v4
                // leak-guard capture: reject v4 UDP with ICMPv4
                // net-unreachable instead of relaying it — the tunnel has
                // no v4 data plane, and relaying would either hang the
                // client or feed this same relay back into itself. Mirrors
                // the v6 branch above for v4-only tunnels. No ICMP for
                // multicast/broadcast/link-local destinations.
                if addrs.v4.is_none()
                    && meta.src_ip.is_ipv4()
                    && !is_non_routable(meta.dst_ip)
                {
                    if let Some(raw) = packet::build_icmpv4_unreachable_ipv4(
                        &buf[..meta.total_len],
                    ) && let Err(e) = writer.write(&raw).await
                    {
                        log::debug!("TUN write error (icmpv4 no-route): {e}");
                    }
                    continue;
                }

                let dropped = handle_udp_packet(
                    &buf[..n],
                    &meta,
                    &addrs,
                    &ctx,
                    &writer,
                    &mut udp_sessions,
                )
                .await;

                // Backpressure: when packets are being dropped (channel full),
                // increase backoff to throttle the read loop. This prevents a
                // retransmit storm when the system can't keep up (e.g. fd
                // exhaustion, outbound failures).
                if dropped {
                    backoff = (backoff + BACKOFF_STEP).min(MAX_BACKOFF);
                } else {
                    // Successful dispatch — reduce backoff gradually.
                    backoff = backoff.saturating_sub(BACKOFF_STEP);
                }
            },
            IpPacket::Icmp(meta) => {
                if let Some(raw) = icmp_reply(
                    &buf[..meta.total_len.min(n)],
                    &meta,
                    &addrs,
                ) && let Err(e) = writer.write(&raw).await
                {
                    log::debug!("TUN write error (icmp): {e}");
                }
            },
            IpPacket::Other => {
                // Silently drop anything that is not TCP/UDP/ICMP
            },
        }

        // Periodic cleanup of expired UDP sessions (every ~30s).
        if last_cleanup.elapsed() >= UDP_SESSION_CLEANUP_INTERVAL {
            let n = udp_sessions.cleanup();
            if n > 0 {
                log::debug!(
                    "UDP session table: removed {n} expired sessions, {} remaining",
                    udp_sessions.sessions.len()
                );
            }
            last_cleanup = Instant::now();
        }
    }
}

/// Handle a TCP packet: apply NAT (forward) or un-NAT (reverse).
async fn handle_tcp_packet(
    buf: &mut [u8], meta: &IpPacketMeta, addrs: &TunAddrs, listener_port: u16,
    nat: &Arc<Mutex<TCPNat>>, tun: &TunDevice,
) {
    // Extract TCP flags for diagnostic logging.
    let tcp_flags = if meta.l4_offset + 14 <= meta.total_len {
        let f = buf[meta.l4_offset + 13];
        let mut s = String::new();
        if f & 0x01 != 0 {
            s.push('F');
        }
        if f & 0x02 != 0 {
            s.push('S');
        }
        if f & 0x04 != 0 {
            s.push('R');
        }
        if f & 0x08 != 0 {
            s.push('P');
        }
        if f & 0x10 != 0 {
            s.push('A');
        }
        if s.is_empty() {
            s.push('-');
        }
        s
    } else {
        "?".to_string()
    };

    // Check if this is a reverse-path packet (kernel sending data back
    // through TUN after NAT): the source must be one of the TUN interface's
    // own addresses on the NAT listener port, per address family.
    let is_reverse =
        meta.src_port == listener_port && addrs.is_local(meta.src_ip);

    if is_reverse {
        // Reverse path: un-NAT and write back to TUN.
        let nat_port = meta.dst_port;
        let guard = nat.lock().await;
        if let Some(session) = guard.lookup_back(nat_port).cloned() {
            drop(guard); // Release lock before I/O

            // Only log connection-level events (SYN/FIN/RST), not every ACK.
            if tcp_flags.contains('S')
                || tcp_flags.contains('F')
                || tcp_flags.contains('R')
            {
                log::debug!(
                    "TUN TCP REV [{tcp_flags}] {src}:{sp} -> {dst}:{dp} | nat_port={nat_port} -> client={client}",
                    src = meta.src_ip,
                    sp = meta.src_port,
                    dst = meta.dst_ip,
                    dp = meta.dst_port,
                    client = session.client_addr,
                );
            }

            // We need to set source = original target, dest = original client
            match (session.target_addr, session.client_addr) {
                (SocketAddr::V4(target), SocketAddr::V4(client)) => {
                    packet::rewrite_tcp_ipv4(
                        buf,
                        meta,
                        *target.ip(),
                        target.port(),
                        *client.ip(),
                        client.port(),
                    );
                },
                (SocketAddr::V6(target), SocketAddr::V6(client)) => {
                    packet::rewrite_tcp_ipv6(
                        buf,
                        meta,
                        *target.ip(),
                        target.port(),
                        *client.ip(),
                        client.port(),
                    );
                },
                _ => return, // Mismatched address families
            }

            if let Err(e) = tun.send(&buf[..meta.total_len]).await {
                log::debug!("TUN write error (reverse TCP): {e}");
            }
        } else {
            // NAT entry already removed (connection closed). Late packets
            // (retransmitted FIN, keepalive) are expected - drop silently.
        }
        return;
    }

    // Guard: if destination is one of the TUN interface's own addresses
    // (and not the NAT listener), this packet is a response to a local
    // process that was just written back to TUN by the reverse path.
    if addrs.is_local(meta.dst_ip) && meta.dst_port != listener_port {
        log::debug!(
            "TUN TCP REINJECT [{tcp_flags}] {src}:{sp} -> {dst}:{dp} - dropped (local response)",
            src = meta.src_ip,
            sp = meta.src_port,
            dst = meta.dst_ip,
            dp = meta.dst_port,
        );
        return;
    }
    // Forward path: NAT and write back to TUN.
    let client_addr = SocketAddr::new(meta.src_ip, meta.src_port);
    let target_addr = SocketAddr::new(meta.dst_ip, meta.dst_port);

    // Guard: packets aimed at our TUN listener must be the synthetic
    // `tun_next:nat_port -> tun_addr:listener_port` packets created below.
    if addrs.is_local(meta.dst_ip) && meta.dst_port == listener_port {
        if addrs.next_hop_for(meta.src_ip) == Some(meta.src_ip) {
            let guard = nat.lock().await;
            if guard.contains_port(meta.src_port) {
                return; // Valid NAT'd packet, already handled by listener
            }
        }
        log::debug!(
            "TUN TCP STALE [{tcp_flags}] {src}:{sp} -> {dst}:{dp} - dropped (stale listener)",
            src = meta.src_ip,
            sp = meta.src_port,
            dst = meta.dst_ip,
            dp = meta.dst_port,
        );
        return;
    }

    // A bare RST for a 5-tuple with no session must not allocate one — the
    // connection it refers to is already gone, and `lookup` below would hand
    // it a fresh NAT port. RSTs for a live session keep flowing as before.
    //
    // Deliberately not a relay-teardown signal: with fake-ip the target is a
    // shared 198.18.0.x:443 and local ports get reused, so an RST left over
    // from the previous connection on a 4-tuple kills the *new* session that
    // just claimed it.
    if tcp_flags.contains('R')
        && {
            let guard = nat.lock().await;
            guard.lookup_existing(client_addr, target_addr).is_none()
        }
    {
        return;
    }

    // Calculate the "next" address for the TUN interface (used as the
    // source IP in rewritten packets so the kernel routes responses back
    // through TUN). Missing for a family the tunnel doesn't carry — e.g. a
    // v6 packet arriving on a v4-only tunnel — which drops the packet.
    //
    // Checked before `lookup` below: a packet the tunnel cannot carry must
    // not burn a NAT port, or a client looping its SYN retransmit ladder
    // against the leak guard fills the port table with entries no relay will
    // ever claim (2026-12-11 Windows log: 212 captured v6 SYNs in one
    // minute, each allocated a port and then dropped).
    let Some(tun_next) = addrs.next_hop_for(meta.src_ip) else {
        // A v6 packet on a v4-only tunnel is the leak-guard capture case
        // (Windows/Android guard routes steer ::/1+8000::/1 into the TUN
        // when `tun.addr6` is unset): reject with TCP RST so the client
        // falls back to v4 immediately instead of timing out. RST over
        // ICMPv6 for the same reason the v4 branch below uses it — field
        // testing showed Windows ignoring the ICMP and running the full SYN
        // retransmit ladder, while RST processing is mandatory.
        if addrs.v6.is_none()
            && meta.src_ip.is_ipv6()
            && !is_non_routable(meta.dst_ip)
            && let Some(raw) = packet::build_tcp_rst_ipv6(
                &buf[..meta.total_len],
            )
            && let Err(e) = tun.send(&raw).await
        {
            log::debug!("TUN write error (tcp rst v6): {e}");
        }
        // v6-primary tunnel + v4 leak-guard capture: the symmetric reject —
        // the tunnel has no v4 data plane, so answer TCP RST instead of
        // silently dropping (clients would otherwise hang). RST over ICMPv4
        // because field testing showed Windows ignoring the ICMP (clients
        // ran their full SYN retransmit ladder); RST processing is
        // mandatory and aborts the connect attempt on the first reply.
        if addrs.v4.is_none()
            && meta.src_ip.is_ipv4()
            && !is_non_routable(meta.dst_ip)
            && let Some(raw) = packet::build_tcp_rst_ipv4(
                &buf[..meta.total_len],
            )
            && let Err(e) = tun.send(&raw).await
        {
            log::debug!("TUN write error (tcp rst): {e}");
        }
        log::debug!(
            "TUN TCP FWD [{tcp_flags}] {src}:{sp} -> {dst}:{dp} - dropped (no local address for family)",
            src = meta.src_ip,
            sp = meta.src_port,
            dst = meta.dst_ip,
            dp = meta.dst_port,
        );
        return;
    };

    let nat_port = {
        let mut guard = nat.lock().await;
        guard.lookup(client_addr, target_addr)
    };

    // Only log connection-level events (SYN/FIN/RST), not every ACK.
    if tcp_flags.contains('S')
        || tcp_flags.contains('F')
        || tcp_flags.contains('R')
    {
        log::debug!(
            "TUN TCP FWD [{tcp_flags}] {src}:{sp} -> {dst}:{dp} | nat_port={nat_port}",
            src = meta.src_ip,
            sp = meta.src_port,
            dst = meta.dst_ip,
            dp = meta.dst_port,
        );
    }

    match (tun_next, meta.src_ip, meta.dst_ip) {
        (IpAddr::V4(tun_next_v4), IpAddr::V4(_), IpAddr::V4(_)) => {
            let Some(tun_v4) = addrs.v4 else {
                return;
            };

            packet::rewrite_tcp_ipv4(
                buf,
                meta,
                tun_next_v4,
                nat_port,
                tun_v4,
                listener_port,
            );
        },
        (IpAddr::V6(tun_next_v6), IpAddr::V6(_), IpAddr::V6(_)) => {
            let Some(tun_v6) = addrs.v6 else {
                return;
            };

            packet::rewrite_tcp_ipv6(
                buf,
                meta,
                tun_next_v6,
                nat_port,
                tun_v6,
                listener_port,
            );
        },
        _ => return, // Mismatched address families
    }

    if let Err(e) = tun.send(&buf[..meta.total_len]).await {
        log::debug!("TUN write error (forward TCP): {e}");
    }
}

/// What to write back to the TUN for a captured ICMP packet, if anything.
///
/// The tunnel has no ICMP carrier, so an echo request routed into it would
/// time out; it is answered here instead. The request never leaves the device
/// and the reply only goes back to the requester on the TUN, so there is no
/// reflection. The two leak-guard captures are the exception: there a pong
/// would claim reachability the tunnel lacks, so the family gets the same
/// no-route reply the UDP path sends.
fn icmp_reply(
    orig: &[u8],
    meta: &packet::IcmpMeta,
    addrs: &TunAddrs,
) -> Option<Vec<u8>> {
    if is_non_routable(meta.dst_ip)
        || !packet::is_echo_request(orig, meta.l4_offset)
    {
        return None;
    }
    if addrs.v6.is_none() && meta.src_ip.is_ipv6() {
        packet::build_icmpv6_unreachable_ipv6(orig)
    } else if addrs.v4.is_none() && meta.src_ip.is_ipv4() {
        packet::build_icmpv4_unreachable_ipv4(orig)
    } else {
        packet::build_echo_reply(orig, meta.l4_offset)
    }
}

/// Check if an IP address is a broadcast, multicast, or link-local address
/// that should not be proxied through TUN.
fn is_non_routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            // Broadcast: 255.255.255.255 or host-broadcast (x.x.x.255/24)
            v4.is_broadcast()
            // Multicast: 224.0.0.0/4
            || v4.is_multicast()
            // Link-local: 169.254.0.0/16
            || v4.is_link_local()
            // Unspecified: 0.0.0.0
            || v4.is_unspecified()
        },
        IpAddr::V6(v6) => {
            // Multicast: ff00::/8
            v6.is_multicast()
            // Link-local: fe80::/10
            || v6.is_unicast_link_local()
            // Unspecified: ::
            || v6.is_unspecified()
        },
    }
}

/// Handle a UDP packet: dispatch via session table, or create a new
/// relay session.
///
/// Returns `true` if the packet was dropped (channel full / system under
/// load), `false` if it was successfully dispatched.
async fn handle_udp_packet(
    buf: &[u8], meta: &IpPacketMeta, addrs: &TunAddrs, ctx: &TunRelayCtx,
    writer: &TunWriter, sessions: &mut UdpSessionTable,
) -> bool {
    // Drop broadcast / multicast / link-local packets early — these are
    // local discovery protocols (mDNS, SSDP, NetBIOS, etc.) that must not
    // be proxied. Without this, every SSDP/mDNS probe from local apps
    // creates a phantom UDP connection in the UI.
    if is_non_routable(meta.dst_ip) || is_non_routable(meta.src_ip) {
        return false;
    }

    let l4_off = meta.l4_offset;
    let udp_hdr_end = l4_off + 8; // UDP header is 8 bytes
    let udp_payload = if udp_hdr_end < meta.total_len {
        &buf[udp_hdr_end..meta.total_len]
    } else {
        return false; // Malformed UDP packet
    };

    // Guard: if destination is one of the TUN interface's own addresses,
    // this packet is a response to a local process (e.g. NTP reply, DNS
    // reply) that was just written back to TUN by
    // TunUdpSessionRelay::write_packet. The kernel has already delivered it
    // via `iif tun0 lookup main`. Processing it again would create a new
    // relay and outbound connection, causing a self-sustaining loop.
    if addrs.is_local(meta.dst_ip) {
        log::error!(
            "TUN re-injection (UDP): dst={}:{} (local process response) — dropped",
            meta.dst_ip,
            meta.dst_port,
        );
        return false;
    }
    let payload = udp_payload.to_vec();

    let key = UdpSessionKey::from_meta(meta);

    // Try to find existing session.
    if let Some(session) = sessions.sessions.get_mut(&key) {
        session.last_activity = Instant::now();
        if session.tx.try_send((payload, meta.src_port)).is_err() {
            // Receiver dropped — the relay task exited. Remove the stale
            // session so the next packet creates a fresh one.
            sessions.sessions.remove(&key);
        }
        return false;
    }

    // No existing session — create a new relay.
    let (packet_tx, packet_rx) = mpsc::channel::<(Vec<u8>, u16)>(256);

    let relay = TunUdpSessionRelay::new(
        writer.clone(),
        meta.dst_ip,
        meta.dst_port,
        meta.src_ip,
        meta.src_port,
        payload,   // first datagram = pending payload
        packet_rx, // subsequent datagrams arrive here
    );

    let initial_destination = if let Some(ref rev) = ctx.reverse_dns {
        match meta.dst_ip {
            IpAddr::V4(v4) => {
                if let Some(domain) = rev.lookup_ipv4(v4).await {
                    Destination::with_resolved(
                        Address::Domain(domain),
                        meta.dst_port,
                        meta.dst_ip,
                    )
                } else {
                    if let Some(hj) = &ctx.dns_hijack
                        && hj.fakeip_contains(IpAddr::V4(v4)) {
                            log::warn!(
                                "TUN fake-ip missing reverse mapping: {}:{}",
                                v4,
                                meta.dst_port,
                            );
                        }
                    Destination::new(ip_to_address(meta.dst_ip), meta.dst_port)
                }
            },
            IpAddr::V6(v6) => {
                if let Some(domain) = rev.lookup_ipv6(v6).await {
                    Destination::with_resolved(
                        Address::Domain(domain),
                        meta.dst_port,
                        meta.dst_ip,
                    )
                } else {
                    // A v6 fake-ip without a reverse mapping means the DNS
                    // answer was evicted from the LRU — same diagnostic as
                    // the v4 path.
                    if let Some(hj) = &ctx.dns_hijack
                        && hj.fakeip_contains(meta.dst_ip)
                    {
                        log::warn!(
                            "TUN fake-ip missing reverse mapping: {}:{}",
                            v6,
                            meta.dst_port,
                        );
                    }
                    Destination::new(ip_to_address(meta.dst_ip), meta.dst_port)
                }
            },
        }
    } else {
        Destination::new(ip_to_address(meta.dst_ip), meta.dst_port)
    };
    let source = SocketAddr::new(meta.src_ip, meta.src_port);

    let conn = InboundConn::Udp {
        initial_destination,
        packet: Box::new(relay),
        source,
        type_: "tun".into(),
    };

    if ctx.conn_tx.try_send(conn).is_ok() {
        // Insert session entry only after conn_tx accepted it.
        sessions.sessions.insert(
            key,
            UdpSession {
                tx: packet_tx,
                last_activity: Instant::now(),
            },
        );
        false
    } else {
        // Channel full — system under load (fd exhaustion, outbound failures).
        // Return true so the caller backs off, preventing a retransmit storm.
        true
    }
}

/// Get the next address in the subnet (tun_addr + 1) for IPv4.
fn next_addr_v4(addr: Ipv4Addr) -> Ipv4Addr {
    let octets = addr.octets();
    Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3].wrapping_add(1))
}

/// Get the next address in the subnet (tun_addr + 1) for IPv6.
pub(crate) fn next_addr_v6(addr: Ipv6Addr) -> Ipv6Addr {
    let octets = addr.octets();
    let mut new_octets = octets;
    // Add 1 to the last byte.
    for i in (0..16).rev() {
        let (val, overflow) = new_octets[i].overflowing_add(1);
        new_octets[i] = val;
        if !overflow {
            break;
        }
    }
    Ipv6Addr::from(new_octets)
}

fn ip_to_address(ip: IpAddr) -> Address {
    match ip {
        IpAddr::V4(v4) => Address::Ipv4(v4.octets()),
        IpAddr::V6(v6) => Address::Ipv6(v6.octets()),
    }
}

// ---------------------------------------------------------------------------
// TunUdpSessionRelay
// ---------------------------------------------------------------------------

/// A UDP relay that reads datagrams from a channel (fed by the TUN reader
/// for subsequent packets) and writes responses as raw IP packets to the
/// TUN device.
///
/// The first datagram is held as `pending_payload` to avoid a round-trip
/// through the channel during session creation.
pub struct TunUdpSessionRelay {
    writer: TunWriter,
    /// IP and port for the source of response packets (original target).
    resp_src_ip: IpAddr,
    resp_src_port: u16,
    /// IP and port for the destination of response packets (original client).
    resp_dst_ip: IpAddr,
    resp_dst_port: u16,
    /// Buffered payload from the first incoming datagram.
    pending_payload: Option<Vec<u8>>,
    /// Channel receiver for subsequent datagrams from the same UDP flow.
    /// Items are (payload, latest_client_port).
    packet_rx: mpsc::Receiver<(Vec<u8>, u16)>,
}

impl TunUdpSessionRelay {
    pub fn new(
        writer: TunWriter, resp_src_ip: IpAddr, resp_src_port: u16,
        resp_dst_ip: IpAddr, resp_dst_port: u16, first_payload: Vec<u8>,
        packet_rx: mpsc::Receiver<(Vec<u8>, u16)>,
    ) -> Self {
        Self {
            writer,
            resp_src_ip,
            resp_src_port,
            resp_dst_ip,
            resp_dst_port,
            pending_payload: Some(first_payload),
            packet_rx,
        }
    }
}

#[async_trait]
impl PacketRelay for TunUdpSessionRelay {
    async fn read_packet(
        &mut self, buf: &mut [u8],
    ) -> std::io::Result<(usize, Destination)> {
        // Return the first datagram from pending payload.
        if let Some(payload) = self.pending_payload.take() {
            let len = payload.len().min(buf.len());
            buf[..len].copy_from_slice(&payload[..len]);
            let dest = Destination::new(
                ip_to_address(self.resp_src_ip),
                self.resp_src_port,
            );
            return Ok((len, dest));
        }

        // Subsequent datagrams arrive via channel.
        match self.packet_rx.recv().await {
            Some((data, new_port)) => {
                self.resp_dst_port = new_port;
                let len = data.len().min(buf.len());
                buf[..len].copy_from_slice(&data[..len]);
                let dest = Destination::new(
                    ip_to_address(self.resp_src_ip),
                    self.resp_src_port,
                );
                Ok((len, dest))
            },
            None => {
                // Channel closed → session table removed us (idle timeout
                // or connection end). Signal EOF.
                Ok((0, Destination::new(Address::Ipv4([0, 0, 0, 0]), 0)))
            },
        }
    }

    async fn write_packet(
        &mut self, buf: &[u8], _dest: &Destination,
    ) -> std::io::Result<()> {
        let raw = match (self.resp_src_ip, self.resp_dst_ip) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                packet::build_udp_response_ipv4(
                    src,
                    self.resp_src_port,
                    dst,
                    self.resp_dst_port,
                    buf,
                )
            },
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                packet::build_udp_response_ipv6(
                    src,
                    self.resp_src_port,
                    dst,
                    self.resp_dst_port,
                    buf,
                )
            },
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "mismatched IP versions",
                ));
            },
        };
        self.writer.write(&raw).await?;
        Ok(())
    }

    async fn close(&mut self) -> std::io::Result<()> {
        Ok(())
    }

    async fn send_port_unreachable(&mut self) -> std::io::Result<()> {
        log::debug!(
            "TUN: injecting ICMP port-unreachable for udp/{} {}:{} -> {}:{}",
            self.resp_src_port,
            self.resp_dst_ip,
            self.resp_dst_port,
            self.resp_src_ip,
            self.resp_src_port,
        );
        // Build an ICMP port-unreachable sourced from the server (resp_src)
        // and addressed to the client (resp_dst), embedding the original
        // UDP 5-tuple so the client's QUIC stack aborts and falls back to TCP.
        let raw = match (self.resp_dst_ip, self.resp_src_ip) {
            (IpAddr::V4(app), IpAddr::V4(srv)) => {
                packet::build_icmp_port_unreachable_ipv4(
                    app,
                    self.resp_dst_port,
                    srv,
                    self.resp_src_port,
                )
            },
            (IpAddr::V6(app), IpAddr::V6(srv)) => {
                packet::build_icmp_port_unreachable_ipv6(
                    app,
                    self.resp_dst_port,
                    srv,
                    self.resp_src_port,
                )
            },
            _ => return Ok(()),
        };
        self.writer.write(&raw).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icmp_echo_gets_a_local_pong_only_for_carried_families() {
        fn echo(
            src: IpAddr,
            dst: IpAddr,
            icmp_type: u8,
        ) -> (Vec<u8>, packet::IcmpMeta) {
            let v6 = src.is_ipv6();
            let hdr = if v6 { 40 } else { 20 };
            let mut pkt = vec![0u8; hdr + 8 + 8];
            pkt[0] = if v6 { 0x60 } else { 0x45 };
            if v6 {
                pkt[6] = 58;
                let (IpAddr::V6(s6), IpAddr::V6(d6)) = (src, dst) else {
                    panic!("family mismatch")
                };
                pkt[8..24].copy_from_slice(&s6.octets());
                pkt[24..40].copy_from_slice(&d6.octets());
            } else {
                pkt[9] = 1;
                let (IpAddr::V4(s4), IpAddr::V4(d4)) = (src, dst) else {
                    panic!("family mismatch")
                };
                pkt[12..16].copy_from_slice(&s4.octets());
                pkt[16..20].copy_from_slice(&d4.octets());
            }
            pkt[hdr] = icmp_type;
            pkt[hdr + 6..hdr + 8].copy_from_slice(&42u16.to_be_bytes());
            let meta = packet::IcmpMeta {
                src_ip: src,
                dst_ip: dst,
                l4_offset: hdr,
                total_len: pkt.len(),
            };
            (pkt, meta)
        }

        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let v4_dst = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        let v6: IpAddr = "fdfe:dcba:9876::2".parse().unwrap();
        let v6_dst: IpAddr = "2606:4700::1111".parse().unwrap();

        let dual = TunAddrs {
            v4: Some(Ipv4Addr::new(10, 0, 0, 1)),
            v6: Some("fdfe:dcba:9876::1".parse().unwrap()),
        };
        let (pkt, meta) = echo(v4, v4_dst, 8);
        let pong = icmp_reply(&pkt, &meta, &dual).expect("v4 echo answered");
        assert_eq!((pong[20], pong[12]), (0, 8), "v4 echo reply from 8.8.8.8");
        let (pkt, meta) = echo(v6, v6_dst, 128);
        let pong = icmp_reply(&pkt, &meta, &dual).expect("v6 echo answered");
        assert_eq!((pong[40], pong[8]), (129, 0x26), "v6 echo reply");

        // v4-only tunnel: the v6 leak-guard capture is refused, not faked.
        let v4_only = TunAddrs { v6: None, ..dual };
        let (pkt, meta) = echo(v6, v6_dst, 128);
        let reply = icmp_reply(&pkt, &meta, &v4_only).expect("v6 refused");
        assert_eq!(reply[40], 1, "v6 no-route, not a pong");

        // v6-primary tunnel: the v4 guard capture likewise.
        let v6_only = TunAddrs { v4: None, ..dual };
        let (pkt, meta) = echo(v4, v4_dst, 8);
        let reply = icmp_reply(&pkt, &meta, &v6_only).expect("v4 refused");
        assert_eq!(reply[20], 3, "v4 net-unreachable, not a pong");

        // Multicast and link-local destinations, and non-echo types, stay
        // silent exactly as before.
        let (pkt, meta) = echo(v4, IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)), 8);
        assert!(icmp_reply(&pkt, &meta, &dual).is_none());
        let (pkt, meta) = echo(v4_dst, v4, 0);
        assert!(icmp_reply(&pkt, &meta, &dual).is_none(), "a reply is not answered");
        let (pkt, meta) = echo(v4, v4_dst, 3);
        assert!(icmp_reply(&pkt, &meta, &dual).is_none(), "unreachable is not answered");
    }

    #[test]
    fn tun_addrs_recognize_local_addresses_per_family() {
        let dual = TunAddrs {
            v4: Some(Ipv4Addr::new(10, 0, 0, 1)),
            v6: Some("fdfe:dcba:9876::1".parse().unwrap()),
        };
        assert!(dual.is_local(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(dual.is_local(IpAddr::V6("fdfe:dcba:9876::1".parse().unwrap())));
        assert!(!dual.is_local(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))));
        assert!(!dual.is_local(IpAddr::V6("fdfe:dcba:9876::2".parse().unwrap())));

        // v4-only tunnel: no v6 address is local.
        let v4_only = TunAddrs {
            v4: Some(Ipv4Addr::new(10, 0, 0, 1)),
            v6: None,
        };
        assert!(
            !v4_only.is_local(IpAddr::V6("fdfe:dcba:9876::1".parse().unwrap()))
        );
    }

    #[test]
    fn tun_addrs_next_hop_is_per_family_plus_one() {
        let dual = TunAddrs {
            v4: Some(Ipv4Addr::new(10, 0, 0, 1)),
            v6: Some("fdfe:dcba:9876::1".parse().unwrap()),
        };
        assert_eq!(
            dual.next_hop_for(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1))),
            Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)))
        );
        assert_eq!(
            dual.next_hop_for(IpAddr::V6("2001:db8::1".parse().unwrap())),
            Some(IpAddr::V6("fdfe:dcba:9876::2".parse().unwrap()))
        );

        // v4-only tunnel has no v6 next hop — v6 packets are dropped with a
        // diagnostic instead of being rewritten with a mismatched family.
        let v4_only = TunAddrs {
            v4: Some(Ipv4Addr::new(10, 0, 0, 1)),
            v6: None,
        };
        assert_eq!(
            v4_only.next_hop_for(IpAddr::V6("2001:db8::1".parse().unwrap())),
            None
        );
    }

    #[test]
    fn next_addr_wraps_within_its_family() {
        assert_eq!(
            next_addr_v4(Ipv4Addr::new(10, 0, 0, 255)),
            Ipv4Addr::new(10, 0, 0, 0)
        );
        // Adding 1 carries across hextets (::ffff + 1 = ::1:0)...
        assert_eq!(
            next_addr_v6("fdfe:dcba:9876::ffff".parse().unwrap()),
            "fdfe:dcba:9876::1:0".parse::<Ipv6Addr>().unwrap()
        );
        // ...and wraps at the end of the 128-bit space.
        assert_eq!(
            next_addr_v6(
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
                    .parse::<Ipv6Addr>()
                    .unwrap()
            ),
            Ipv6Addr::UNSPECIFIED
        );
    }
}
