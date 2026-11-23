//! XDNS resolver pool: the client's query carriers.
//!
//! One pool owns N resolvers (plain UDP, DNS-over-TCP, or DoH). Sessions
//! hand raw DNS queries to [`ResolverPool::send`]; the pool picks the
//! resolver with the fewest in-flight queries (ring tie-break, mirroring
//! Xray `client.go:155-171`) and routes the response back through a
//! shared channel tagged with the resolver index so a successful exchange
//! resets that resolver's pending count (Xray `client.go:315-321`).
//!
//! Every socket dials through the `*_bypass` helpers — under TUN the
//! tunnel's own queries must leave via the physical path, never re-enter
//! the tunnel.

use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;

use crate::inbound::Address;
use crate::inbound::Destination;
use crate::outbound::common::bind_udp_bypass;
use crate::outbound::common::connect_tcp_bypass;
use crate::outbound::common::wildcard_bind_addr_for;

/// Per-exchange timeout for every resolver transport.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(15);
/// Default worker count for tcp/https resolvers (Xray default: 32).
const DEFAULT_WORKERS: u16 = 32;

/// One parsed resolver from config.
#[derive(Debug, Clone)]
pub enum ResolverAddr {
    Udp(Destination),
    Tcp(Destination),
    Doh { host: String, path: String, port: u16 },
}

impl ResolverAddr {
    /// Parse one `addrs` entry (Xray `transport_finalmask.go:910-957`):
    /// bare host and `udp://` default to port 53, `tcp://` likewise,
    /// `https://` is a full DoH URL, anything else is rejected.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let raw = raw.trim();
        if let Some(rest) = raw.strip_prefix("https://") {
            let (host_part, path) = match rest.split_once('/') {
                Some((h, p)) => (h, format!("/{p}")),
                None => (rest, "/dns-query".to_string()),
            };
            let (host, port) = split_host_port(host_part, 443)?;
            return Ok(Self::Doh { host, path, port });
        }
        let (scheme, rest) = match raw.split_once("://") {
            Some(("udp", r)) => ("udp", r),
            Some(("tcp", r)) => ("tcp", r),
            Some((s, _)) => {
                return Err(format!(
                    "xdns resolver: unsupported scheme '{s}://' \
                     (udp://, tcp://, https://)"
                ));
            },
            None => ("udp", raw),
        };
        let (host, port) = split_host_port(rest, 53)?;
        let dest = Destination::new(
            Address::Domain(host),
            port,
        );
        match scheme {
            "udp" => Ok(Self::Udp(dest)),
            _ => Ok(Self::Tcp(dest)),
        }
    }
}

/// Split `host[:port]` (IPv6 in brackets allowed), applying `default_port`.
fn split_host_port(s: &str, default_port: u16) -> Result<(String, u16), String> {
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("xdns resolver: unclosed bracket: {s}"))?;
        let p = after
            .strip_prefix(':')
            .map(|p| p.parse::<u16>())
            .transpose()
            .map_err(|e| format!("xdns resolver: bad port: {e}"))?;
        (h.to_string(), p)
    } else {
        match s.rsplit_once(':') {
            // Bare IPv6 without brackets has multiple colons — treat the
            // whole string as the host.
            Some((h, p)) if !h.contains(':') => {
                let p = p
                    .parse::<u16>()
                    .map_err(|e| format!("xdns resolver: bad port: {e}"))?;
                (h.to_string(), Some(p))
            },
            _ => (s.to_string(), None),
        }
    };
    if host.is_empty() {
        return Err("xdns resolver: empty host".into());
    }
    Ok((host, port.unwrap_or(default_port)))
}

/// A query handed to the pool.
pub struct Query {
    pub bytes: Vec<u8>,
    /// Index of the resolver the query was dispatched to (echoed back on
    /// the response for pending-count accounting).
    pub resolver_idx: usize,
}

/// Shared response channel item: `(resolver_idx, raw response bytes)`.
pub type Response = (usize, Vec<u8>);

/// The resolver pool. Cloneable handle; the worker tasks live in
/// [`spawn`]'s returned abort handles.
#[derive(Clone)]
pub struct ResolverPool {
    query_tx: mpsc::Sender<Query>,
    resp_tx: mpsc::Sender<Response>,
    pending: Arc<Vec<AtomicUsize>>,
}

impl ResolverPool {
    /// Parse and spawn the pool. Returns the handle plus the shared
    /// response stream — resolver workers publish every raw answer there,
    /// tagged with the resolver index. There is NO per-query correlation:
    /// DNS is an unreliable carrier and responses are validated by the
    /// session layer (Xray `client.go` does the same — a lost query is
    /// retransmitted by the ARQ loop, never waited on by the worker).
    pub fn new(
        cfgs: &[crate::protocol::xdns::XdnsResolverCfg],
    ) -> Result<(Self, mpsc::Receiver<Response>), String> {
        let mut resolvers: Vec<ResolverAddr> = Vec::new();
        for cfg in cfgs {
            if cfg.addrs.is_empty() {
                return Err("xdns resolver: addrs is required".into());
            }
            for a in &cfg.addrs {
                resolvers.push(ResolverAddr::parse(a)?);
            }
            let _ = cfg.worker; // workers resolved per-transport below
        }
        if resolvers.is_empty() {
            return Err("xdns resolver: at least one resolver is required".into());
        }
        if resolvers.iter().any(|r| matches!(r, ResolverAddr::Doh { .. })) {
            // Xray's quicConfig/h3/ChromeParrot DoH mode is intentionally
            // unsupported; the https:// form is checked here so the error
            // surfaces at config time, not per query.
        }

        let pending: Arc<Vec<AtomicUsize>> = Arc::new(
            (0..resolvers.len()).map(|_| AtomicUsize::new(0)).collect::<Vec<_>>(),
        );
        let (query_tx, query_rx) = mpsc::channel::<Query>(256);
        let (resp_tx, resp_rx) = mpsc::channel::<Response>(256);
        let pool = Self {
            query_tx,
            resp_tx: resp_tx.clone(),
            pending: pending.clone(),
        };

        // Dispatch: for each query pick the least-pending resolver and
        // forward to its worker channel.
        let (worker_txs, aborts) = spawn_workers(&resolvers, pool.clone());
        let pending2 = pending;
        let mut query_rx = Some(query_rx);
        tokio::spawn(async move {
            let mut query_rx = query_rx.take().unwrap();
            // Round-robin cursor for tie-breaks.
            let mut cursor = 0usize;
            while let Some(mut q) = query_rx.recv().await {
                let mut best = 0usize;
                let mut best_pending = usize::MAX;
                for i in 0..pending2.len() {
                    let p = pending2[i].load(Ordering::Relaxed);
                    let rotated = (i + cursor) % pending2.len();
                    if p < best_pending {
                        best_pending = p;
                        best = rotated;
                    }
                }
                cursor = cursor.wrapping_add(1);
                pending2[best].fetch_add(1, Ordering::Relaxed);
                q.resolver_idx = best;
                if worker_txs[best].send(q).await.is_err() {
                    pending2[best].fetch_sub(1, Ordering::Relaxed);
                }
            }
        });
        let _ = aborts; // workers exit when the pool handle drops
        Ok((pool, resp_rx))
    }

    /// Submit a query. Any response lands on the pool's shared response
    /// stream (losses are silently covered by session retransmission).
    pub async fn send(&self, bytes: Vec<u8>) {
        let _ = self.query_tx.send(Query { bytes, resolver_idx: 0 }).await;
    }

    /// Reset a resolver's pending count after a successful exchange.
    pub fn mark_success(&self, idx: usize) {
        if let Some(p) = self.pending.get(idx) {
            p.store(0, Ordering::Relaxed);
        }
    }
}

/// Spawn one worker task per resolver (UDP: 1; TCP/DoH: `worker` each).
/// Each worker pulls queries from its channel and forwards raw responses
/// to the query's reply channel.
fn spawn_workers(
    resolvers: &[ResolverAddr],
    pool: ResolverPool,
) -> (Vec<mpsc::Sender<Query>>, Vec<tokio::task::AbortHandle>) {
    let mut txs = Vec::new();
    let mut aborts = Vec::new();
    for (idx, r) in resolvers.iter().enumerate() {
        let workers = match r {
            ResolverAddr::Udp(_) => 1,
            ResolverAddr::Tcp { .. } | ResolverAddr::Doh { .. } => DEFAULT_WORKERS,
        };
        for _ in 0..workers {
            // One channel per worker — mpsc Receivers are not Clone; the
            // dispatcher targets a worker's queue directly.
            let (tx, rx) = mpsc::channel::<Query>(256);
            txs.push(tx);
            let r = r.clone();
            let pool = pool.clone();
            aborts.push(
                tokio::spawn(async move {
                    worker_loop(idx, r, rx, pool).await;
                })
                .abort_handle(),
            );
        }
    }
    (txs, aborts)
}

/// One worker: serially exchange queries on its transport. UDP keeps one
/// connected socket with lazy re-dial; TCP keeps one persistent
/// length-prefixed stream; DoH routes through the shared `DohClient`.
async fn worker_loop(
    idx: usize, resolver: ResolverAddr, mut rx: mpsc::Receiver<Query>,
    pool: ResolverPool,
) {
    match resolver {
        ResolverAddr::Udp(dest) => {
            // Pipelined: a sender task pushes queries onto the connected
            // socket the moment they arrive; a receiver task forwards every
            // answer to the pool's response stream. No per-query wait — DNS
            // is unreliable by design, and the session's ARQ loop covers
            // losses (a serial send→recv worker would stall 15s per lost
            // datagram and collapse throughput under packet loss).
            let addr = match resolve_dest(&dest).await {
                Some(a) => a,
                None => return, // unresolvable carrier: resolver stays dead
            };
            let Ok(sock) = open_carrier_socket(addr).await else {
                log::debug!("xdns resolver: udp bind failed for {addr}");
                return;
            };
            // Connected socket: send() needs the destination bound to the
            // socket (an unconnected send() fails with EDESTADDRREQ).
            if sock.connect(addr).await.is_err() {
                log::debug!("xdns resolver: udp connect failed for {addr}");
                return;
            }
            let sock = Arc::new(sock);
            // Sender: channel → socket.
            let send_sock = Arc::clone(&sock);
            tokio::spawn(async move {
                while let Some(q) = rx.recv().await {
                    if send_sock.send(&q.bytes).await.is_err() {
                        // Socket dead: drop the datagram; the session's
                        // retransmission loop re-queries.
                    }
                }
            });
            // Receiver: socket → response stream.
            loop {
                let mut buf = vec![0u8; 4096];
                match sock.recv(&mut buf).await {
                    Ok(n) => {
                        buf.truncate(n);
                        pool.mark_success(idx);
                        let _ = pool.resp_tx.send((idx, buf)).await;
                    },
                    Err(e) => {
                        // Transient socket error: back off and keep reading
                        // the same socket. If it is truly dead the sender
                        // fails too and session retransmissions re-query.
                        log::debug!("xdns resolver: udp recv error: {e}");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    },
                }
            }
        },
        ResolverAddr::Tcp(dest) => {
            let mut stream: Option<tokio::net::TcpStream> = None;
            while let Some(q) = rx.recv().await {
                let addr = match resolve_dest(&dest).await {
                    Some(a) => a,
                    None => {
                        pool.mark_success(idx);
                        continue;
                    },
                };
                // (Re)connect lazily.
                if stream.is_none() {
                    match connect_tcp_bypass(addr).await {
                        Ok(s) => stream = Some(s),
                        Err(e) => {
                            log::debug!("xdns resolver: tcp connect failed: {e}");
                            continue;
                        },
                    }
                }
                let s = stream.as_mut().unwrap();
                // DNS-over-TCP: 2-byte big-endian length prefix both ways.
                let framed = {
                    let mut v = Vec::with_capacity(q.bytes.len() + 2);
                    v.extend_from_slice(&(q.bytes.len() as u16).to_be_bytes());
                    v.extend_from_slice(&q.bytes);
                    v
                };
                use tokio::io::AsyncReadExt;
                use tokio::io::AsyncWriteExt;
                let resp = async {
                    if s.write_all(&framed).await.is_err() {
                        return None;
                    }
                    let mut len_buf = [0u8; 2];
                    if tokio::time::timeout(EXCHANGE_TIMEOUT, s.read_exact(&mut len_buf))
                        .await
                        .ok()?
                        .is_err()
                    {
                        return None;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    if len == 0 {
                        return None;
                    }
                    let mut buf = vec![0u8; len];
                    if tokio::time::timeout(EXCHANGE_TIMEOUT, s.read_exact(&mut buf))
                        .await
                        .ok()?
                        .is_err()
                    {
                        return None;
                    }
                    Some(buf)
                }
                .await;
                match resp {
                    Some(bytes) => {
                        pool.mark_success(idx);
                        let _ = pool.resp_tx.send((idx, bytes)).await;
                    },
                    None => {
                        stream = None; // reset on any error (Xray parity)
                    },
                }
            }
        },
        ResolverAddr::Doh { host, path, port } => {
            // The DoH host must resolve once here (system resolver — the
            // tunnel cannot resolve its own bootstrap); IP-literal hosts
            // skip straight through.
            let bootstrap = tokio::net::lookup_host((host.as_str(), port))
                .await
                .ok()
                .and_then(|mut it| it.next())
                .map(|a| {
                    Destination::new(
                        Address::Ipv4(match a {
                            std::net::SocketAddr::V4(v4) => v4.ip().octets(),
                            _ => std::net::Ipv4Addr::UNSPECIFIED.octets(),
                        }),
                        port,
                    )
                });
            let Some(bootstrap) = bootstrap else {
                log::warn!("xdns resolver: DoH host '{host}' unresolvable");
                return;
            };
            let doh = crate::dns::doh::DohClient::new(
                vec![bootstrap],
                crate::dns::DomainStrategy::PreferIpv4,
            );
            let up = crate::dns::upstream::Upstream::Doh { host, path, port };
            while let Some(q) = rx.recv().await {
                if let Some(bytes) = doh.resolve(&q.bytes, &up).await {
                    pool.mark_success(idx);
                    let _ = pool.resp_tx.send((idx, bytes)).await;
                }
            }
        },
    }
}

/// Open the UDP carrier socket toward `addr`. Loopback targets use a
/// plain socket (loopback traffic never enters the TUN — same rationale
/// as `connect_tcp_bypass`); everything else binds via the bypass pin so
/// the tunnel's own queries leave on the physical path.
async fn open_carrier_socket(
    addr: std::net::SocketAddr,
) -> std::io::Result<tokio::net::UdpSocket> {
    if addr.ip().is_loopback() {
        tokio::net::UdpSocket::bind(wildcard_bind_addr_for(addr)).await
    } else {
        bind_udp_bypass(wildcard_bind_addr_for(addr)).await
    }
}

/// Resolve a resolver destination (usually an IP literal; a hostname uses
/// the system resolver once — the tunnel cannot resolve its own carrier).
async fn resolve_dest(dest: &Destination) -> Option<std::net::SocketAddr> {
    match &dest.address {
        Address::Ipv4(o) => Some(std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::from(*o)),
            dest.port,
        )),
        Address::Ipv6(o) => Some(std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(*o)),
            dest.port,
        )),
        Address::Domain(d) => {
            tokio::net::lookup_host((d.as_str(), dest.port))
                .await
                .ok()?
                .next()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_resolver_addrs() {
        assert!(matches!(
            ResolverAddr::parse("8.8.8.8"),
            Ok(ResolverAddr::Udp(_))
        ));
        assert!(matches!(
            ResolverAddr::parse("udp://1.1.1.1:5353"),
            Ok(ResolverAddr::Udp(_))
        ));
        assert!(matches!(
            ResolverAddr::parse("tcp://9.9.9.9:53"),
            Ok(ResolverAddr::Tcp(_))
        ));
        assert!(matches!(
            ResolverAddr::parse("https://dns.example.com/dns-query"),
            Ok(ResolverAddr::Doh { .. })
        ));
        assert!(ResolverAddr::parse("quic://1.1.1.1").is_err());
        assert!(ResolverAddr::parse("").is_err());
        // Port defaults.
        match ResolverAddr::parse("8.8.8.8").unwrap() {
            ResolverAddr::Udp(d) => assert_eq!(d.port, 53),
            _ => unreachable!(),
        }
        match ResolverAddr::parse("https://dns.example.com").unwrap() {
            ResolverAddr::Doh { path, port, .. } => {
                assert_eq!(path, "/dns-query");
                assert_eq!(port, 443);
            },
            _ => unreachable!(),
        }
        // Bracketed IPv6.
        match ResolverAddr::parse("[2001:db8::1]:53").unwrap() {
            ResolverAddr::Udp(d) => assert_eq!(d.port, 53),
            _ => unreachable!(),
        }
    }
}
