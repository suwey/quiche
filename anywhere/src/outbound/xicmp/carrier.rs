//! Echo carrier abstraction: the transport boundary of the xicmp tunnel.
//!
//! [`EchoCarrier`] moves opaque echo frames (the bytes inside an ICMP
//! echo request/reply data section) between the session layer and the
//! actual ICMP sockets. Implementations:
//!
//! - [`IcmpCarrier`] — real ICMP: raw sockets (root/CAP_NET_RAW) or
//!   unprivileged ping sockets (`SOCK_DGRAM + IPPROTO_ICMP`, the dgram
//!   mode). Family sockets are opened per target/whitelist IP. Unlike
//!   Xray — which fails unless BOTH v4 and v6 sockets open — families
//!   degrade independently.
//! - `UdpCarrier` (test-only, in `tests/xicmp_loopback.rs`) — the same
//!   framing over UDP so the whole session stack is testable without
//!   root: the shim even simulates the Linux kernel's automatic echo
//!   reply (a verbatim echo of the request, clientID prefix included)
//!   that the client must learn to discard.
//!
//! Filters applied inside the carrier (Xray `client.go:149-165` parity):
//! only Echo Reply frames reach a client and only Echo Request frames
//! reach a server; raw-mode clients additionally drop replies whose ident
//! does not match their own (dgram-mode ident is kernel-assigned, so the
//! check is skipped there — the kernel already demultiplexes). The
//! client-side kernel-auto-reply filter (data prefix == own ClientID)
//! lives in the session layer, which owns the ClientID.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use socket2::Domain;
use socket2::Protocol;
use socket2::Socket;
use socket2::Type;
use tokio::sync::mpsc;


/// Role the carrier plays: decides which echo types pass the recv filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Client: deliver Echo Reply frames (v4 type 0, v6 type 129).
    Client,
    /// Server: deliver Echo Request frames (v4 type 8, v6 type 128).
    Server,
}

/// Address family selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::V4,
            IpAddr::V6(_) => Self::V6,
        }
    }
}

/// The echo transport: send/receive opaque echo data sections.
#[async_trait]
pub trait EchoCarrier: Send + Sync {
    /// Send one echo frame to `dst`. `id`/`seq` land in the ICMP header
    /// (raw mode) or are kernel-assigned/pass-through (dgram mode);
    /// `data` is the echo data section.
    async fn send_to(
        &self, dst: IpAddr, id: u16, seq: u16, data: &[u8],
    ) -> io::Result<()>;

    /// Receive the next matching echo frame. Returns
    /// `(id, seq, data_len, source IP)` with the data section copied into
    /// `buf`.
    async fn recv(&self, buf: &mut [u8]) -> io::Result<(u16, u16, usize, IpAddr)>;
}

/// Build one ICMP socket (raw or ping socket) for `family`.
///
/// `bypass` marks the socket for physical-path routing on Linux
/// (`SO_MARK`, mirroring `outbound::common`'s UDP bypass) so the tunnel's
/// own echoes never re-enter a TUN. Mark setup failures are non-fatal
/// (a plain non-root process falls back to an unmarked socket).
fn build_icmp_socket(
    family: Family, dgram: bool, bind: IpAddr, bypass: bool,
) -> io::Result<tokio::net::UdpSocket> {
    let domain = match family {
        Family::V4 => Domain::IPV4,
        Family::V6 => Domain::IPV6,
    };
    let protocol = match family {
        // socket2 names the ICMP protocols itself, so the values come from
        // its per-platform sys layer — `libc::IPPROTO_ICMP*` does not exist
        // on Windows.
        Family::V4 => Protocol::ICMPV4,
        Family::V6 => Protocol::ICMPV6,
    };
    let socket = Socket::new(
        domain,
        if dgram { Type::DGRAM } else { Type::RAW },
        Some(protocol),
    )?;
    // SO_MARK bypass is a Linux-only concern (physical-path routing under
    // TUN); other platforms bind plainly.
    #[cfg(target_os = "linux")]
    if bypass && socket.set_mark(crate::inbound::tun::BYPASS_FWMARK).is_err() {
        // Non-root: an unmarked socket is the correct fallback (see
        // connect_tcp_bypass).
        log::debug!("xicmp carrier: set_mark failed, binding unmarked");
    }
    let _ = bypass;
    let bind_addr = std::net::SocketAddr::new(bind, 0);
    socket.bind(&bind_addr.into())?;
    let std_socket: std::net::UdpSocket = socket.into();
    std_socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(std_socket)
}

/// One received echo, queued by the per-socket receiver tasks.
struct Queued {
    id: u16,
    seq: u16,
    src: IpAddr,
    data: Vec<u8>,
}

/// Real-ICMP carrier. One socket per address family; per-socket receiver
/// tasks fan into a shared queue so `recv` multiplexes both families.
pub struct IcmpCarrier {
    sockets: Vec<Arc<tokio::net::UdpSocket>>,
    role: Role,
    dgram: bool,
    /// Raw-mode reply filter: only replies with this ident pass.
    own_id: Option<u16>,
    incoming: std::sync::Mutex<Option<mpsc::Receiver<Queued>>>,
}

impl IcmpCarrier {
    /// Client carrier: sockets for every family present in `ips`.
    /// `dgram` selects ping sockets (unprivileged) over raw. `own_id` is
    /// the session's echo ident — raw mode filters replies by it (a raw
    /// socket sees every ping on the host); dgram mode passes `None` (the
    /// kernel demultiplexes by its own ident).
    pub fn new_client(
        ips: &[IpAddr], dgram: bool, bypass: bool, own_id: Option<u16>,
    ) -> io::Result<Self> {
        let mut sockets = Vec::new();
        for family in [Family::V4, Family::V6] {
            if !ips.iter().any(|ip| Family::of(*ip) == family) {
                continue;
            }
            // Unlike Xray (which fails unless BOTH families open), open
            // what the configured targets need and degrade gracefully.
            let bind = match family {
                Family::V4 => IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                Family::V6 => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            };
            let sock = build_icmp_socket(family, dgram, bind, bypass)?;
            sockets.push(Arc::new(sock));
        }
        if sockets.is_empty() {
            return Err(io::Error::other(
                "xicmp carrier: no usable socket for the configured IPs",
            ));
        }
        Ok(Self {
            sockets,
            role: Role::Client,
            dgram,
            own_id,
            incoming: std::sync::Mutex::new(None),
        })
    }

    /// Server carrier: raw sockets bound to every address in `binds`
    /// (raw only — ping sockets cannot receive other hosts' requests).
    pub fn new_server(binds: &[IpAddr]) -> io::Result<Self> {
        let mut sockets = Vec::new();
        for ip in binds {
            let sock =
                build_icmp_socket(Family::of(*ip), false, *ip, false)?;
            sockets.push(Arc::new(sock));
        }
        if sockets.is_empty() {
            return Err(io::Error::other("xicmp carrier: no bind addresses"));
        }
        Ok(Self {
            sockets,
            role: Role::Server,
            dgram: false,
            own_id: None,
            incoming: std::sync::Mutex::new(None),
        })
    }
}

#[async_trait]
impl EchoCarrier for IcmpCarrier {
    async fn send_to(
        &self, dst: IpAddr, id: u16, seq: u16, data: &[u8],
    ) -> io::Result<()> {
        let family = Family::of(dst);
        let sock = self
            .sockets
            .iter()
            .find(|s| {
                s.local_addr().map(|a| Family::of(a.ip())).ok() == Some(family)
            })
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("xicmp carrier: no {family:?} socket for {dst}"),
                )
            })?;
        let frame = match (family, self.role, self.dgram) {
            (_, _, true) if self.role == Role::Client => {
                // Ping socket write: placeholder header — the kernel
                // forces type/code/checksum/ident and passes `seq`
                // through (net/ipv4/ping.c).
                crate::protocol::xicmp::icmp::build_dgram_write(seq, data)
            },
            (Family::V6, _, _) => {
                // ICMPv6 checksum is computed by the kernel (RFC 3542).
                crate::protocol::xicmp::icmp::build_echo_v6(
                    self.role == Role::Server,
                    id,
                    seq,
                    data,
                )
            },
            (_, _, _) => {
                // IPv4 raw: user-space checksum (RFC 1071).
                crate::protocol::xicmp::icmp::build_echo_v4(
                    self.role == Role::Server,
                    id,
                    seq,
                    data,
                )
            },
        };
        sock.send_to(&frame, std::net::SocketAddr::new(dst, 0)).await?;
        Ok(())
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<(u16, u16, usize, IpAddr)> {
        // Self-starting fan-in: one receiver task per socket queues
        // matching echoes; `recv` pops from the shared queue. The queue's
        // receiver is parked in an Option so a single consumer can await
        // it without holding the mutex across the await.
        let mut rx = {
            let mut guard = self.incoming.lock().unwrap();
            guard.take().unwrap_or_else(|| {
                let (tx, rx) = mpsc::channel(64);
                for sock in &self.sockets {
                    let sock = Arc::clone(sock);
                    let role = self.role;
                    let own_id = self.own_id;
                    let tx = tx.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 8192];
                        loop {
                            match sock.recv_from(&mut buf).await {
                                Ok((n, src)) => {
                                    // macOS/Windows raw v4 reads include
                                    // the IP header — parse_incoming
                                    // detects and strips it.
                                    let Some(parsed) = crate::protocol::xicmp::icmp::parse_incoming(&buf[..n]) else {
                                        continue;
                                    };
                                    let want = match role {
                                        Role::Client => parsed.is_reply,
                                        Role::Server => !parsed.is_reply,
                                    };
                                    if !want {
                                        continue;
                                    }
                                    // Raw-mode ident filter: a raw socket
                                    // sees every echo on the host; only
                                    // replies to OUR ident belong to this
                                    // carrier (Xray client.go:152-154).
                                    if role == Role::Client
                                        && let Some(own) = own_id
                                        && parsed.id != own
                                    {
                                        continue;
                                    }
                                    if tx.send(Queued {
                                        id: parsed.id,
                                        seq: parsed.seq,
                                        src: src.ip(),
                                        data: parsed.data,
                                    }).await.is_err() {
                                        return; // carrier dropped
                                    }
                                },
                                Err(e) => {
                                    log::debug!("xicmp carrier: recv error: {e}");
                                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                                },
                            }
                        }
                    });
                }
                rx
            })
        };
        let Some(queued) = rx.recv().await else {
            return Err(io::Error::other("xicmp carrier closed"));
        };
        self.incoming.lock().unwrap().replace(rx);

        let n = queued.data.len().min(buf.len());
        buf[..n].copy_from_slice(&queued.data[..n]);
        Ok((queued.id, queued.seq, n, queued.src))
    }
}
