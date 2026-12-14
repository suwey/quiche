use boring::ssl::Ssl;
use boring::ssl::SslContextBuilder;
use boring::ssl::SslMethod;
use boring::ssl::SslSignatureAlgorithm;
use boring::ssl::SslStream;
use boring::ssl::SslVerifyMode;
use std::io;
use tokio::net::TcpStream;
use tokio::net::UdpSocket;

use crate::tlsfragment::{FragmentConfig, FragmentTcpStream};

/// Default error message returned by [`OutboundClient::dial_udp`] when
/// the outbound does not support UDP at all.
pub const ERR_UDP_NOT_SUPPORTED: &str = "UDP not supported by this outbound";

// ---------------------------------------------------------------------------
// Bypass helpers — SO_MARK on Linux, VpnService.protect on Android,
// IP_BOUND_IF on macOS, so outbound sockets avoid the TUN route.
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
#[derive(Clone, Debug, PartialEq, Eq)]
struct MacosPhysicalIface {
    name: String,
    index: u32,
    ipv4: Option<std::net::Ipv4Addr>,
}

#[cfg(target_os = "macos")]
static MACOS_PHYSICAL_IFACE_CACHE: std::sync::OnceLock<
    std::sync::RwLock<Option<MacosPhysicalIface>>,
> = std::sync::OnceLock::new();

/// On macOS, load the current default physical interface (en0/en1/…) and
/// its IPv4 address. The cache is refreshed explicitly when the TUN route
/// watcher detects a wake or network change.
#[cfg(target_os = "macos")]
fn load_macos_physical_iface() -> Option<MacosPhysicalIface> {
    let output = std::process::Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut iface = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("interface:") {
            let name = rest.trim();
            if !name.is_empty() && !name.starts_with("utun") {
                iface = Some(name.to_string());
            }
            break;
        }
    }

    let name = iface?;
    let c_iface = std::ffi::CString::new(name.as_str()).ok()?;
    let index = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
    if index == 0 {
        return None;
    }

    let output = std::process::Command::new("ifconfig")
        .arg(&name)
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut ipv4 = None;
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("inet ") {
            if let Some(ip_str) = rest.split_whitespace().next()
                && let Ok(ip) = ip_str.parse::<std::net::Ipv4Addr>() {
                    ipv4 = Some(ip);
                }
            break;
        }
    }

    Some(MacosPhysicalIface { name, index, ipv4 })
}

/// Replace the cached macOS physical interface after a wake or network change.
#[cfg(target_os = "macos")]
pub fn refresh_macos_physical_iface_cache() {
    let cache = MACOS_PHYSICAL_IFACE_CACHE
        .get_or_init(|| std::sync::RwLock::new(load_macos_physical_iface()));
    if let Ok(mut cached) = cache.write() {
        *cached = load_macos_physical_iface();
    }
}

#[cfg(target_os = "macos")]
fn cached_macos_physical_iface() -> Option<MacosPhysicalIface> {
    let cache = MACOS_PHYSICAL_IFACE_CACHE
        .get_or_init(|| std::sync::RwLock::new(load_macos_physical_iface()));
    if let Ok(cached) = cache.read()
        && cached.as_ref().is_some_and(|iface| iface.ipv4.is_some()) {
            return cached.clone();
        }

    refresh_macos_physical_iface_cache();
    cache.read().ok().and_then(|cached| cached.clone())
}

/// Cached interface index for IP_BOUND_IF.
#[cfg(target_os = "macos")]
fn physical_iface_index() -> Option<u32> {
    cached_macos_physical_iface().map(|iface| iface.index)
}

/// On macOS, get the IPv4 address of the physical interface (e.g. en0).
/// Used as the bind source address for outbound sockets so traffic
/// bypasses TUN split routes.
#[cfg(target_os = "macos")]
fn physical_iface_ipv4() -> Option<std::net::Ipv4Addr> {
    cached_macos_physical_iface().and_then(|iface| iface.ipv4)
}

/// Cached default-route interface indexes on Windows, per family.
///
/// v4 uses the legacy `GetIpForwardTable` (0.0.0.0/0 with mask 0 — the TUN's
/// split routes carry a /1 mask and are excluded, so the physical interface
/// is found even after TUN routes are installed). v6 has no legacy table and
/// goes through `GetIpForwardTable2` (::/0) — needed because a v6-only host
/// has no v4 default route at all, so the v6 index cannot fall back to the
/// v4 lookup.
#[cfg(target_os = "windows")]
fn physical_iface_index(ipv4: bool) -> Option<u32> {
    use std::sync::LazyLock;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        FreeMibTable, GetIpForwardTable, GetIpForwardTable2, MIB_IPFORWARDTABLE,
        MIB_IPFORWARD_TABLE2,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET6;

    struct FamilyIdx {
        v4: Option<u32>,
        v6: Option<u32>,
    }
    static CACHED: LazyLock<FamilyIdx> = LazyLock::new(|| unsafe {
        let v4 = {
            let mut size: u32 = 0;
            GetIpForwardTable(std::ptr::null_mut(), &mut size, 0);
            if size == 0 {
                None
            } else {
                let mut buf = vec![0u8; size as usize];
                let table = buf.as_mut_ptr() as *mut MIB_IPFORWARDTABLE;
                if GetIpForwardTable(table, &mut size, 0) != 0 {
                    None
                } else {
                    let table = &*table;
                    let entries = std::slice::from_raw_parts(
                        table.table.as_ptr(),
                        table.dwNumEntries as usize,
                    );
                    entries
                        .iter()
                        .find(|e| e.dwForwardDest == 0 && e.dwForwardMask == 0)
                        .map(|e| e.dwForwardIfIndex)
                }
            }
        };
        let v6 = {
            let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
            if GetIpForwardTable2(AF_INET6, &mut table) != 0 || table.is_null()
            {
                None
            } else {
                let rows = std::slice::from_raw_parts(
                    (*table).Table.as_ptr(),
                    (*table).NumEntries as usize,
                );
                let found = rows
                    .iter()
                    .find(|e| {
                        e.DestinationPrefix.PrefixLength == 0
                            && e.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte
                                == [0u8; 16]
                    })
                    .map(|e| e.InterfaceIndex);
                // The table buffer is heap-allocated by iphlpapi: release it.
                FreeMibTable(table.cast());
                found
            }
        };
        FamilyIdx { v4, v6 }
    });
    let cached = &*CACHED;
    if ipv4 {
        cached.v4
    } else {
        cached.v6
    }
}

/// On Windows, set IP_UNICAST_IF (IPv4) / IPV6_UNICAST_IF (IPv6) on a raw
/// socket so its traffic egresses via the physical interface, bypassing the
/// TUN split routes.
///
/// Failure is FATAL by design: an unbound socket follows the system routing
/// table, and the TUN captures everything by design (`::/1` + `8000::/1` /
/// `0.0.0.0/1` + `128.0.0.0/1`), so the packet loops back into this very
/// process — observed on 2026-11-16 as a 43k/min self-DDoS storm when the
/// v6 binds failed and DNS upstream sockets kept re-entering the tunnel.
#[cfg(target_os = "windows")]
fn set_unicast_if(raw: libc::SOCKET, ipv4: bool) -> io::Result<()> {
    let Some(idx) = physical_iface_index(ipv4) else {
        return Err(io::Error::other(format!(
            "no default-route physical interface for {} — an unbound \
             socket would loop back into the TUN",
            if ipv4 { "IPv4" } else { "IPv6" }
        )));
    };
    // Byte order asymmetry between the two options (verified empirically
    // on Windows 11: v4 net-order OK / host-order WSAEINVAL, v6 the exact
    // inverse): IP_UNICAST_IF expects the interface index in NETWORK byte
    // order (per MSDN), while IPV6_UNICAST_IF expects HOST byte order like
    // RFC 3493's if_index. Passing the swapped value fails with
    // WSAEINVAL — which silently disabled EVERY v6 outbound bind (DNS
    // upstreams, direct v6 dials) on v6-primary tunnels.
    let ret = unsafe {
        if ipv4 {
            const IPPROTO_IP: libc::c_int = 0;
            const IP_UNICAST_IF: libc::c_int = 31;
            let idx_be: u32 = idx.to_be();
            libc::setsockopt(
                raw,
                IPPROTO_IP,
                IP_UNICAST_IF,
                &idx_be as *const _ as *const libc::c_char,
                std::mem::size_of::<u32>() as libc::c_int,
            )
        } else {
            const IPPROTO_IPV6: libc::c_int = 41;
            const IPV6_UNICAST_IF: libc::c_int = 31;
            libc::setsockopt(
                raw,
                IPPROTO_IPV6,
                IPV6_UNICAST_IF,
                &idx as *const _ as *const libc::c_char,
                std::mem::size_of::<u32>() as libc::c_int,
            )
        }
    };
    if ret != 0 {
        return Err(io::Error::other(format!(
            "{} bind failed (idx={idx}): {}",
            if ipv4 { "IP_UNICAST_IF" } else { "IPV6_UNICAST_IF" },
            io::Error::last_os_error()
        )));
    }
    log::debug!(
        "Windows: {} set ok (idx={idx})",
        if ipv4 { "IP_UNICAST_IF" } else { "IPV6_UNICAST_IF" }
    );
    Ok(())
}

/// On macOS, bind a socket to the physical interface using IP_BOUND_IF
/// so its traffic bypasses the TUN device.
///
/// Note: IP_BOUND_IF alone is NOT sufficient when TUN split routes
/// (0.0.0.0/1 + 128.0.0.0/1) are installed. The caller should also
/// bind() the socket to the physical interface's source IP address
/// before connect().
#[cfg(target_os = "macos")]
#[allow(dead_code)]
fn bind_to_physical_iface(fd: std::os::fd::RawFd) -> io::Result<()> {
    let iface = cached_macos_physical_iface().ok_or_else(|| {
        io::Error::other("no physical interface")
    })?;
    let idx = iface.index;
    // IP_BOUND_IF = 25 (IP level) on macOS. See <netinet/in.h>.
    const IP_BOUND_IF: libc::c_int = 25;
    let ret = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            IP_BOUND_IF,
            &idx as *const _ as *const _,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if ret != 0 {
        return Err(io::Error::last_os_error());
    }
    log::trace!("macOS: IP_BOUND_IF fd={fd} -> {} (idx={idx})", iface.name);
    Ok(())
}

/// Connect timeout for the bypass TCP dial helpers. Bounds the connect's
/// poll budget so a blackholed destination (SYN dropped) fails fast instead
/// of hanging for the OS-level connect timeout (75s+ on macOS).
/// Only the Android dial path ignores it, polling with its own 10s budget.
#[cfg_attr(target_os = "android", allow(dead_code))]
const TCP_CONNECT_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(5);

/// Connect a TCP socket, applying SO_MARK on Linux so it bypasses TUN routing.
/// The address MUST be a resolved `SocketAddr` (IP:port), not a domain.
pub async fn connect_tcp_bypass(
    addr: std::net::SocketAddr,
) -> io::Result<TcpStream> {
    // Loopback destinations never enter the TUN — no mark/interface binding
    // is needed, and forcing them out the physical interface (the WSS
    // bridge listener case) blackholes the SYN entirely.
    if addr.ip().is_loopback() {
        #[cfg(not(target_os = "windows"))]
        {
            let stream = TcpStream::connect(addr).await?;
            let _ = stream.set_nodelay(true);
            return Ok(stream);
        }
        #[cfg(target_os = "windows")]
        {
            return TcpStream::connect(addr).await;
        }
    }
    #[cfg(target_os = "linux")]
    {
        use crate::inbound::tun::BYPASS_FWMARK;
        use socket2::Domain;
        use socket2::Protocol;
        use socket2::Socket;
        use socket2::Type;

        let domain = if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let fwmark = BYPASS_FWMARK;

        tokio::task::spawn_blocking(move || {
            let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
            // SO_MARK needs CAP_NET_ADMIN. A plain non-root process cannot
            // have brought up a TUN either, so connecting unmarked is safe
            // there — better than failing every outbound connection.
            if let Err(e) = socket.set_mark(fwmark) {
                log::warn!("tcp bypass: set_mark failed: {e}, connecting unmarked");
            }
            // Disable Nagle for low-latency protocols (DoH, proxy handshakes).
            socket.set_tcp_nodelay(true)?;
            // Enable TCP keepalive to detect half-open connections.
            socket.set_keepalive(true)?;
            socket.set_tcp_keepalive(
                &socket2::TcpKeepalive::new()
                    .with_time(std::time::Duration::from_secs(60))
                    .with_interval(std::time::Duration::from_secs(15))
                    .with_retries(3),
            )?;
            socket.connect_timeout(&addr.into(), TCP_CONNECT_TIMEOUT)?;
            // `connect_timeout` restores the blocking flag when it returns, and
            // `TcpStream::from_std` requires a non-blocking fd — handing it a
            // blocking socket leaves every write past the handshake parked
            // forever (loopback dials take the early return above and are
            // unaffected, so only cross-host outbounds showed it).
            socket.set_nonblocking(true)?;
            let std_stream: std::net::TcpStream = socket.into();
            TcpStream::from_std(std_stream)
        })
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?
    }
    #[cfg(target_os = "android")]
    {
        use crate::inbound::tun::platform::android::get_protector;
        use std::os::fd::AsRawFd;

        // IMPORTANT: VpnService.protect() MUST be called BEFORE connect(),
        // otherwise the SYN packet is already routed into the TUN.
        // tokio::TcpStream::connect() creates the socket and connects in
        // one step, leaving no window to protect the fd.  We must manually
        // create the socket, protect it, then connect.
        let domain = if addr.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };

        let protector = get_protector();

        tokio::task::spawn_blocking(move || {
            let socket = socket2::Socket::new(
                domain,
                socket2::Type::STREAM,
                Some(socket2::Protocol::TCP),
            )?;
            let fd = socket.as_raw_fd();
            let protected = protector.protect(fd);
            if !protected {
                log::warn!(
                    "VpnService.protect() failed for TCP fd={fd} addr={addr}"
                );
            } else {
                log::debug!("protect(fd={fd}) ok, connecting to {addr}");
            }
            socket.set_tcp_nodelay(true)?;
            // Enable TCP keepalive to detect half-open connections.
            socket.set_keepalive(true)?;
            socket.set_tcp_keepalive(
                &socket2::TcpKeepalive::new()
                    .with_time(std::time::Duration::from_secs(60))
                    .with_interval(std::time::Duration::from_secs(15))
                    .with_retries(3),
            )?;
            socket.set_nonblocking(true)?;

            // Non-blocking connect returns EINPROGRESS immediately.
            // We need to poll for writability, then check SO_ERROR.
            match socket.connect(&addr.into()) {
                Ok(()) => {},
                Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {
                    // Wait for the socket to become writable (connect completes).
                    // Use poll() with a timeout.
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let ret = unsafe { libc::poll(&mut pfd, 1, 10_000) };
                    if ret < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if ret == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "connect poll timeout",
                        ));
                    }
                    // Check SO_ERROR to see if connect succeeded.
                    let mut err: i32 = 0;
                    let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
                    let ret = unsafe {
                        libc::getsockopt(
                            fd,
                            libc::SOL_SOCKET,
                            libc::SO_ERROR,
                            &mut err as *mut _ as *mut _,
                            &mut len,
                        )
                    };
                    if ret < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if err != 0 {
                        return Err(io::Error::from_raw_os_error(err));
                    }
                },
                Err(e) => return Err(e),
            }

            let std_stream: std::net::TcpStream = socket.into();
            Ok(TcpStream::from_std(std_stream))
        })
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))??
    }
    #[cfg(target_os = "macos")]
    {
        connect_tcp_bypass_macos(addr, true).await
    }
    #[cfg(target_os = "windows")]
    {
        use socket2::Domain;
        use socket2::Protocol;
        use socket2::Socket;
        use socket2::Type;
        use std::os::windows::io::AsRawSocket;

        // Loopback: never enter the TUN, never bind IP_UNICAST_IF (see the
        // macOS branch for the blackhole rationale).
        if addr.ip().is_loopback() {
            return TcpStream::connect(addr).await;
        }

        // Windows: bind the socket to the physical interface via IP_UNICAST_IF
        // so outbound traffic bypasses the TUN split routes.
        let domain = if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_tcp_nodelay(true)?;
        socket.set_keepalive(true)?;
        socket.set_tcp_keepalive(
            &socket2::TcpKeepalive::new()
                .with_time(std::time::Duration::from_secs(60))
                .with_interval(std::time::Duration::from_secs(15))
                .with_retries(3),
        )?;

        let ipv4 = addr.is_ipv4();
        set_unicast_if(socket.as_raw_socket() as libc::SOCKET, ipv4)?;

        // Bounded connect on a cloned handle; the original retains the
        // IP_UNICAST_IF setting (duplicated sockets share the same state).
        // connect_timeout runs a nonblocking connect + WSAPoll internally and
        // returns TimedOut on expiry, so a blackholed destination can't wedge
        // a blocking-pool thread for the OS-level connect timeout.
        let socket_clone = socket.try_clone()?;
        let connect_result = tokio::task::spawn_blocking(move || {
            socket_clone.connect_timeout(&addr.into(), TCP_CONNECT_TIMEOUT)
        })
        .await;
        match connect_result {
            Ok(Ok(())) => {},
            Ok(Err(e)) => {
                log::warn!("Windows TCP bypass: connect to {addr} failed: {e}");
                return Err(e);
            },
            Err(e) => return Err(io::Error::new(io::ErrorKind::Other, e)),
        }

        socket.set_nonblocking(true)?;
        let std_stream: std::net::TcpStream = socket.into();
        Ok(TcpStream::from_std(std_stream)?)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    )))]
    {
        let stream = TcpStream::connect(addr).await?;
        let sock_ref = socket2::SockRef::from(&stream);
        let _ = sock_ref.set_tcp_keepalive(
            &socket2::TcpKeepalive::new()
                .with_time(std::time::Duration::from_secs(60))
                .with_interval(std::time::Duration::from_secs(15))
                .with_retries(3),
        );
        Ok(stream)
    }
}

#[cfg(target_os = "macos")]
async fn connect_tcp_bypass_macos(
    addr: std::net::SocketAddr, bind_interface: bool,
) -> io::Result<TcpStream> {
    use socket2::Domain;
    use socket2::Protocol;
    use socket2::Socket;
    use socket2::Type;
    use std::os::fd::AsRawFd;

    // Loopback destinations must NOT be bound to the physical interface:
    // the WSS bridge listener lives on 127.0.0.1, and a loopback SYN forced
    // out en0 (physical-iface source bind + IP_BOUND_IF, while the TUN's
    // pf ruleset and split routes are active) blackholes — every bridge
    // transport build then times out and all proxied dials die. Loopback
    // traffic never enters the TUN, so the bypass is pointless for it.
    if addr.ip().is_loopback() {
        let stream = TcpStream::connect(addr).await?;
        let _ = stream.set_nodelay(true);
        return Ok(stream);
    }

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_tcp_nodelay(true)?;
    socket.set_keepalive(true)?;
    socket.set_tcp_keepalive(
        &socket2::TcpKeepalive::new()
            .with_time(std::time::Duration::from_secs(60))
            .with_interval(std::time::Duration::from_secs(15))
            .with_retries(3),
    )?;

    if addr.is_ipv4()
        && let Some(src_ip) = physical_iface_ipv4() {
            socket.bind(&std::net::SocketAddr::from((src_ip, 0)).into())?;
        }

    if bind_interface {
        let fd = socket.as_raw_fd();
        // Failure is FATAL by design, mirroring the Windows set_unicast_if
        // guard: an unbound socket follows the system routing table, and the
        // TUN split routes capture it — the packet loops back into this very
        // process (the 2026-11-16 self-DDoS retry storm).
        let Some(idx) = physical_iface_index() else {
            return Err(io::Error::other(
                "macOS TCP bypass: no default-route physical interface — \
                 an unbound socket would loop back into the TUN",
            ));
        };
        let ret = if addr.is_ipv4() {
            const IP_BOUND_IF: libc::c_int = 25;
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    IP_BOUND_IF,
                    &idx as *const _ as *const _,
                    std::mem::size_of::<u32>() as libc::socklen_t,
                )
            }
        } else {
            const IPV6_BOUND_IF: libc::c_int = 125;
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    IPV6_BOUND_IF,
                    &idx as *const _ as *const _,
                    std::mem::size_of::<u32>() as libc::socklen_t,
                )
            }
        };
        if ret != 0 {
            let e = io::Error::last_os_error();
            return Err(io::Error::other(format!(
                "macOS TCP bypass: {} failed (idx={idx}): {e}",
                if addr.is_ipv4() {
                    "IP_BOUND_IF"
                } else {
                    "IPV6_BOUND_IF"
                }
            )));
        }
    }

    // Non-blocking connect + poll (mirrors the Android path): a blackholed
    // destination (SYN dropped) must fail within TCP_CONNECT_TIMEOUT instead
    // of hanging for the OS-level connect timeout (75s+ on macOS) while
    // leaking a blocking-pool thread.
    socket.set_nonblocking(true)?;
    let fd = socket.as_raw_fd();
    let connect_result =
        tokio::task::spawn_blocking(move || -> io::Result<std::net::TcpStream> {
            match socket.connect(&addr.into()) {
                Ok(()) => {},
                Err(e)
                    if e.raw_os_error() == Some(libc::EINPROGRESS)
                        || e.raw_os_error() == Some(libc::EWOULDBLOCK) =>
                {
                    // Connect in progress: poll for writability with a bounded
                    // budget, then fetch the connect result via SO_ERROR.
                    let mut pfd = libc::pollfd {
                        fd,
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let ret = unsafe {
                        libc::poll(
                            &mut pfd,
                            1,
                            TCP_CONNECT_TIMEOUT.as_millis() as libc::c_int,
                        )
                    };
                    if ret < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if ret == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "connect poll timeout",
                        ));
                    }
                    // Writable: check SO_ERROR for the connect result.
                    let mut err: i32 = 0;
                    let mut len = std::mem::size_of::<i32>() as libc::socklen_t;
                    let ret = unsafe {
                        libc::getsockopt(
                            fd,
                            libc::SOL_SOCKET,
                            libc::SO_ERROR,
                            &mut err as *mut _ as *mut _,
                            &mut len,
                        )
                    };
                    if ret < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if err != 0 {
                        return Err(io::Error::from_raw_os_error(err));
                    }
                },
                Err(e) => return Err(e),
            }
            // Non-blocking mode was set before connect and is preserved for
            // the tokio registration below.
            Ok(socket.into())
        })
        .await;
    match connect_result {
        Ok(Ok(std_stream)) => Ok(TcpStream::from_std(std_stream)?),
        Ok(Err(e)) => {
            log::warn!("macOS TCP bypass: connect to {addr} failed: {e}");
            if e.kind() == io::ErrorKind::NetworkUnreachable {
                let destination = addr.ip();
                let _ = tokio::task::spawn_blocking(move || {
                    crate::inbound::tun::platform::macos::log_network_diagnostics(
                        destination,
                    )
                })
                .await;
            }
            Err(e)
        },
        Err(e) => Err(io::Error::other(e)),
    }
}

/// A wildcard bind `SocketAddr` matching `addr`'s address family.
///
/// The UDP companion of `connect_tcp_bypass`'s per-family socket domain:
/// an AF_INET socket cannot `connect()` to a v6 peer (and vice versa), so
/// every "bind wildcard, then connect to peer" dial must pick the wildcard
/// from the peer's family first.
pub fn wildcard_bind_addr_for(
    addr: std::net::SocketAddr,
) -> std::net::SocketAddr {
    match addr {
        std::net::SocketAddr::V4(_) => "0.0.0.0:0".parse().unwrap(),
        std::net::SocketAddr::V6(_) => "[::]:0".parse().unwrap(),
    }
}

/// Bind a UDP socket, applying SO_MARK on Linux so it bypasses TUN routing.
pub async fn bind_udp_bypass(
    bind_addr: std::net::SocketAddr,
) -> io::Result<UdpSocket> {
    #[cfg(target_os = "linux")]
    {
        use crate::inbound::tun::BYPASS_FWMARK;
        use socket2::Domain;
        use socket2::Protocol;
        use socket2::Socket;
        use socket2::Type;

        let domain = if bind_addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let fwmark = BYPASS_FWMARK;

        tokio::task::spawn_blocking(move || {
            let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
            socket.set_reuse_address(true)?;
            // SO_MARK needs CAP_NET_ADMIN; see connect_tcp_bypass — a plain
            // non-root process has no owned TUN routing to bypass, so
            // connecting/binding unmarked is the correct fallback.
            if let Err(e) = socket.set_mark(fwmark) {
                log::warn!("udp bypass: set_mark failed: {e}, binding unmarked");
            }
            socket.bind(&bind_addr.into())?;
            let std_socket: std::net::UdpSocket = socket.into();
            std_socket.set_nonblocking(true)?;
            UdpSocket::from_std(std_socket)
        })
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?
    }
    #[cfg(target_os = "android")]
    {
        use crate::inbound::tun::platform::android::get_protector;
        use std::os::fd::AsRawFd;

        let socket = UdpSocket::bind(bind_addr).await?;
        let protector = get_protector();
        let fd = socket.as_raw_fd();
        if !protector.protect(fd) {
            log::warn!("VpnService.protect() failed for UDP fd={}", fd);
        }
        Ok(socket)
    }
    #[cfg(target_os = "macos")]
    {
        bind_udp_bypass_macos(bind_addr, true).await
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::io::AsRawSocket;
        // Bind the UDP socket, then pin it to the physical interface so
        // responses route back via the physical NIC (bypassing TUN).
        let ipv4 = bind_addr.is_ipv4();
        let socket = UdpSocket::bind(bind_addr).await?;
        set_unicast_if(socket.as_raw_socket() as libc::SOCKET, ipv4)?;
        Ok(socket)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    )))]
    {
        UdpSocket::bind(bind_addr).await
    }
}

pub async fn bind_udp_bypass_fallback(
    bind_addr: std::net::SocketAddr,
) -> io::Result<UdpSocket> {
    #[cfg(target_os = "macos")]
    {
        bind_udp_bypass_macos(bind_addr, true).await
    }
    #[cfg(not(target_os = "macos"))]
    {
        bind_udp_bypass(bind_addr).await
    }
}

#[cfg(target_os = "macos")]
async fn bind_udp_bypass_macos(
    bind_addr: std::net::SocketAddr, bind_interface: bool,
) -> io::Result<UdpSocket> {
    use std::os::fd::AsRawFd;

    // Failure is FATAL by design, mirroring the Windows set_unicast_if
    // guard: an unbound-source or un-pinned socket follows the system
    // routing table and loops back into the TUN (the 2026-11-16 self-DDoS
    // retry storm).
    //
    // Source-bind only the v4 family to the physical address. A v6 socket
    // must stay unspecified: binding it to the physical IPv4 is a family
    // mismatch (and would make every v6 dial fail outright); the v6 source
    // address is picked by the kernel after the IPV6_BOUND_IF pin below.
    let effective_bind = if bind_addr.ip().is_unspecified()
        && bind_addr.is_ipv4()
    {
        let Some(src_ip) = physical_iface_ipv4() else {
            return Err(io::Error::other(
                "macOS UDP bypass: no physical IPv4 — an unbound-source \
                 socket would loop back into the TUN",
            ));
        };
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(src_ip),
            bind_addr.port(),
        )
    } else {
        bind_addr
    };
    let socket = UdpSocket::bind(effective_bind).await?;

    if bind_interface {
        let fd = socket.as_raw_fd();
        // Same fatal semantics as the source bind above: an un-pinned
        // socket loops back into the TUN.
        let Some(idx) = physical_iface_index() else {
            return Err(io::Error::other(
                "macOS UDP bypass: no default-route physical interface — \
                 an unbound socket would loop back into the TUN",
            ));
        };
        // Match the socket option to the address family: IP_BOUND_IF
        // (IPPROTO_IP) pins v4 sockets, IPV6_BOUND_IF (IPPROTO_IPV6)
        // pins v6 sockets — the TCP bypass path below does the same
        // split (see connect_tcp_bypass).
        if bind_addr.is_ipv6() {
            const IPV6_BOUND_IF: libc::c_int = 125;
            let ret = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    IPV6_BOUND_IF,
                    &idx as *const _ as *const _,
                    std::mem::size_of::<u32>() as libc::socklen_t,
                )
            };
            if ret != 0 {
                let e = io::Error::last_os_error();
                return Err(io::Error::other(format!(
                    "macOS UDP bypass: IPV6_BOUND_IF failed (idx={idx}): {e}"
                )));
            }
        } else {
            const IP_BOUND_IF: libc::c_int = 25;
            let ret = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    IP_BOUND_IF,
                    &idx as *const _ as *const _,
                    std::mem::size_of::<u32>() as libc::socklen_t,
                )
            };
            if ret != 0 {
                let e = io::Error::last_os_error();
                return Err(io::Error::other(format!(
                    "macOS UDP bypass: IP_BOUND_IF failed (idx={idx}): {e}"
                )));
            }
        }
    }
    Ok(socket)
}

// Synchronous connect — for use inside `spawn_blocking`.
// Bound the blocking connect so a stuck dial (e.g. unreachable proxy server)
// can't wedge the tokio blocking pool — and therefore Ctrl+C shutdown — for
// the OS-level connect timeout (which can be many seconds to minutes).
const SYNC_CONNECT_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(5);
/// On Linux, applies SO_MARK before connect so the socket bypasses TUN routing.
/// The address MUST be a resolved `SocketAddr` (IP:port), not a domain.
pub fn connect_tcp_bypass_sync(
    addr: std::net::SocketAddr,
) -> io::Result<std::net::TcpStream> {
    #[cfg(target_os = "linux")]
    {
        use crate::inbound::tun::BYPASS_FWMARK;
        use socket2::Domain;
        use socket2::Protocol;
        use socket2::Socket;
        use socket2::Type;

        let domain = if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        // SO_MARK needs CAP_NET_ADMIN. A plain non-root process cannot
        // have brought up a TUN either, so connecting unmarked is safe
        // there — better than failing every outbound connection.
        if let Err(e) = socket.set_mark(BYPASS_FWMARK) {
            log::warn!("tcp bypass: set_mark failed: {e}, connecting unmarked");
        }
        socket.set_tcp_nodelay(true)?;
        socket.set_keepalive(true)?;
        socket.set_tcp_keepalive(
            &socket2::TcpKeepalive::new()
                .with_time(std::time::Duration::from_secs(60))
                .with_interval(std::time::Duration::from_secs(15))
                .with_retries(3),
        )?;
        socket.connect_timeout(&addr.into(), SYNC_CONNECT_TIMEOUT)?;
        Ok(socket.into())
    }
    #[cfg(target_os = "android")]
    {
        use crate::inbound::tun::platform::android::get_protector;
        use std::os::fd::AsRawFd;

        // protect() MUST be called BEFORE connect().
        let domain = if addr.is_ipv4() {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let socket = socket2::Socket::new(
            domain,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        let fd = socket.as_raw_fd();
        let protector = get_protector();
        if !protector.protect(fd) {
            log::warn!("VpnService.protect() failed for sync TCP fd={fd}");
        }
        socket.set_keepalive(true)?;
        socket.set_tcp_keepalive(
            &socket2::TcpKeepalive::new()
                .with_time(std::time::Duration::from_secs(60))
                .with_interval(std::time::Duration::from_secs(15))
                .with_retries(3),
        )?;
        socket.connect_timeout(&addr.into(), SYNC_CONNECT_TIMEOUT)?;
        Ok(socket.into())
    }
    #[cfg(target_os = "macos")]
    {
        use socket2::Domain;
        use socket2::Protocol;
        use socket2::Socket;
        use socket2::Type;
        use std::os::fd::AsRawFd;

        let domain = if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };

        let make_socket = || -> io::Result<Socket> {
            let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
            socket.set_tcp_nodelay(true)?;
            socket.set_keepalive(true)?;
            socket.set_tcp_keepalive(
                &socket2::TcpKeepalive::new()
                    .with_time(std::time::Duration::from_secs(60))
                    .with_interval(std::time::Duration::from_secs(15))
                    .with_retries(3),
            )?;
            Ok(socket)
        };

        // Same as async: IP_BOUND_IF to physical interface.
        if let Ok(socket) = make_socket() {
            let fd = socket.as_raw_fd();
            if let Some(idx) = physical_iface_index() {
                if addr.is_ipv4() {
                    const IP_BOUND_IF: libc::c_int = 25;
                    unsafe {
                        libc::setsockopt(
                            fd,
                            libc::IPPROTO_IP,
                            IP_BOUND_IF,
                            &idx as *const _ as *const _,
                            std::mem::size_of::<u32>() as libc::socklen_t,
                        )
                    };
                } else {
                    const IPV6_BOUND_IF: libc::c_int = 125;
                    unsafe {
                        libc::setsockopt(
                            fd,
                            libc::IPPROTO_IPV6,
                            IPV6_BOUND_IF,
                            &idx as *const _ as *const _,
                            std::mem::size_of::<u32>() as libc::socklen_t,
                        )
                    };
                }
            }

            match socket.connect_timeout(&addr.into(), SYNC_CONNECT_TIMEOUT)
            {
                Ok(()) => return Ok(socket.into()),
                Err(e) => {
                    // The bound interface cannot reach `addr` (e.g. a
                    // loopback target in a local chain). Fall through to
                    // a plain socket following the routing table instead
                    // of failing hard.
                    log::debug!(
                        "tcp bypass: iface-bound connect to {addr} failed: {e}, retrying unbound"
                    );
                },
            }
        }

        let socket = make_socket()?;
        socket.connect_timeout(&addr.into(), SYNC_CONNECT_TIMEOUT)?;
        Ok(socket.into())
    }
    #[cfg(target_os = "windows")]
    {
        use socket2::Domain;
        use socket2::Protocol;
        use socket2::Socket;
        use socket2::Type;
        use std::os::windows::io::AsRawSocket;

        let domain = if addr.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
        socket.set_tcp_nodelay(true)?;
        socket.set_keepalive(true)?;
        socket.set_tcp_keepalive(
            &socket2::TcpKeepalive::new()
                .with_time(std::time::Duration::from_secs(60))
                .with_interval(std::time::Duration::from_secs(15))
                .with_retries(3),
        )?;

        set_unicast_if(socket.as_raw_socket() as libc::SOCKET, addr.is_ipv4())?;

        socket.connect_timeout(&addr.into(), SYNC_CONNECT_TIMEOUT)?;
        Ok(socket.into())
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "windows"
    )))]
    {
        let stream =
            std::net::TcpStream::connect_timeout(addr, SYNC_CONNECT_TIMEOUT)?;
        let sock_ref = socket2::SockRef::from(&stream);
        let _ = sock_ref.set_tcp_keepalive(
            &socket2::TcpKeepalive::new()
                .with_time(std::time::Duration::from_secs(60))
                .with_interval(std::time::Duration::from_secs(15))
                .with_retries(3),
        );
        Ok(stream)
    }
}

// ---------------------------------------------------------------------------
// Brotli certificate decompressor (Chrome fingerprint — adds TLS extension 27)

/// Apply Chrome-like TLS fingerprint settings to an [`SslContextBuilder`].
///
/// Configures curves, signature algorithms, and verify algorithm prefs
/// to mimic Chrome's ClientHello.
pub fn apply_fingerprint_to_ctx(builder: &mut SslContextBuilder) {
    builder
        .set_curves_list("X25519MLKEM768:X25519:P-256:P-384")
        .expect("failed to set curves");
    builder
        .set_sigalgs_list(
            "ecdsa_secp256r1_sha256:\
             rsa_pss_rsae_sha256:\
             rsa_pkcs1_sha256:\
             ecdsa_secp384r1_sha384:\
             rsa_pss_rsae_sha384:\
             rsa_pkcs1_sha384:\
             rsa_pss_rsae_sha512:\
             rsa_pkcs1_sha512",
        )
        .expect("failed to set sigalgs");
    builder
        .set_verify_algorithm_prefs(&[
            SslSignatureAlgorithm::ECDSA_SECP256R1_SHA256,
            SslSignatureAlgorithm::RSA_PSS_RSAE_SHA256,
            SslSignatureAlgorithm::RSA_PKCS1_SHA256,
            SslSignatureAlgorithm::ECDSA_SECP384R1_SHA384,
            SslSignatureAlgorithm::RSA_PSS_RSAE_SHA384,
            SslSignatureAlgorithm::RSA_PKCS1_SHA384,
            SslSignatureAlgorithm::RSA_PSS_RSAE_SHA512,
            SslSignatureAlgorithm::RSA_PKCS1_SHA512,
            SslSignatureAlgorithm::RSA_PKCS1_SHA1,
        ])
        .expect("failed to set verify algorithm prefs");
    // Certificate compression is intentionally omitted here — the current
    // BrotliCertDecompressor stub advertises brotli support but can't actually
    // decompress, causing CERT_DECOMPRESSION_FAILED with Cloudflare servers.
    // Omission slightly changes the JA3 fingerprint, but beats hard failures.
}

/// Extract SNI from config, defaulting to the hostname portion of `server`.
/// Returns an error if `server` is an IP address and `sni` was not explicitly
/// configured. Shared by anytls, vless, and any future outbound needing TLS
/// SNI.
pub fn resolve_sni(
    cfg: &crate::config::OutboundConfig,
) -> Result<String, String> {
    let server = cfg.server.as_deref().ok_or("missing server field")?;
    let host = server.rsplit_once(':').map(|(h, _)| h).unwrap_or(server);
    match &cfg.sni {
        Some(s) => Ok(s.clone()),
        None => {
            if host.parse::<std::net::IpAddr>().is_ok() {
                Err(format!(
                    "server '{server}' is an IP but sni is not configured"
                ))
            } else {
                Ok(host.to_string())
            }
        },
    }
}

/// The unified TLS stream type returned by [`create_tls_stream`].
///
/// When TLS fragment is enabled, the underlying TCP stream is wrapped in
/// [`FragmentTcpStream`] which splits the first ClientHello write across
/// multiple TCP segments.  When disabled, the wrapper still exists but
/// passes all writes through unchanged.
pub type TlsStream = SslStream<FragmentTcpStream<std::net::TcpStream>>;

/// One outbound TLS dial's settings, shared by the sync and async builders.
///
/// The seven knobs are independent (SNI, browser fingerprint, verification,
/// PQ enforcement, ClientHello fragmentation, ECH, certificate pinning), so
/// passing them positionally made both entry points unreadable and pushed
/// them past clippy's argument limit. Named fields keep each call site
/// self-documenting: `insecure: false, pq_tls: true` says what it means in a
/// way that `false, true` never did.
#[derive(Clone, Copy)]
pub struct TlsDialParams<'a> {
    /// SNI, also the hostname-verification target. Empty means "no SNI".
    pub sni: &'a str,
    /// Apply the browser TLS fingerprint (cipher/curve/extension order).
    pub fp: bool,
    /// Skip certificate verification — this also disables
    /// `certificate`/`certificate_pin`, with a warning.
    pub insecure: bool,
    /// `true` fails the dial unless the negotiated group is PQ (ML-KEM
    /// hybrid); `false` only warns.
    pub pq_tls: bool,
    /// ClientHello fragmentation; `None` sends it in one segment.
    pub fragment: Option<&'a FragmentConfig>,
    /// ECH offer — `EchOffer::None` sends no ECH config.
    pub ech: &'a crate::ech::EchOffer<'a>,
    /// Certificate anchors/pins for this dial.
    pub trust: Option<&'a crate::certpin::TrustConfig>,
}

/// Build a TLS connection: SSL context → fingerprint → verify → SNI →
/// connect. Shared by anytls, vless, and any future outbound that needs TLS.
///
/// If `fragment` is Some, the underlying TCP stream is wrapped with
/// `FragmentTcpStream` before TLS handshake, causing the ClientHello to be
/// split across multiple TCP segments to evade DPI SNI matching.
///
/// `trust` (certificate/certificate_pin config) opts the handshake into
/// verification: this sync path historically left BoringSSL's default
/// `SSL_VERIFY_NONE` in place unless `insecure` was false — without a pin
/// callback, plain `insecure = false` now also verifies (PEER + system
/// roots), matching the async path's connector behavior.
///
/// `pq_tls` controls the post-handshake PQ (post-quantum key exchange)
/// check in [`crate::crypto::pq::check_negotiated_group`]: `true` enforces
/// it — a classical (or unknown) negotiated group fails the dial with an
/// `io::Error`; `false` only emits a `log::warn!` and keeps the link
/// usable (the rollout/grey-period default).
pub fn create_tls_stream(
    tcp: std::net::TcpStream, p: &TlsDialParams<'_>,
) -> io::Result<TlsStream> {
    let TlsDialParams {
        sni,
        fp,
        insecure,
        pq_tls,
        fragment,
        ech,
        trust,
    } = *p;
    let mut builder =
        SslContextBuilder::new(SslMethod::tls()).map_err(io::Error::other)?;
    if fp {
        apply_fingerprint_to_ctx(&mut builder);
    } else {
        // Non-fingerprint path: BoringSSL's native default curve list may
        // or may not include ML-KEM depending on the vendored version
        // (audit doc, key fact 2), so pin the same PQ-first list the
        // fingerprint path uses instead of leaving it to the default.
        builder
            .set_curves_list("X25519MLKEM768:X25519:P-256:P-384")
            .map_err(io::Error::other)?;
    }
    if insecure {
        builder.set_verify(SslVerifyMode::NONE);
    } else {
        // SslContextBuilder::new leaves SSL_VERIFY_NONE (unlike
        // SslConnector::builder, which presets PEER + default paths) — the
        // verify mode and roots must be set explicitly here.
        builder.set_verify(SslVerifyMode::PEER);
        builder
            .set_default_verify_paths()
            .map_err(io::Error::other)?;
        // set_default_verify_paths probes /etc/ssl, which does not exist on
        // Windows/Android — an empty trust store breaks verified dials.
        // Load the platform trust store like the async path does (cached
        // after the first call). No-op elsewhere.
        #[cfg(any(target_os = "android", target_os = "windows"))]
        load_platform_system_roots(&mut builder);
    }
    if let Some(trust) = trust {
        if insecure {
            log::warn!(
                "certpin: certificate/certificate_pin ignored (insecure = true)"
            );
        } else {
            crate::certpin::apply_to_builder(&mut builder, sni, trust)?;
        }
    }
    let ctx = builder.build();
    let mut ssl =
        Ssl::new(&ctx).map_err(io::Error::other)?;
    if !sni.is_empty() {
        ssl.set_hostname(sni)
            .map_err(io::Error::other)?;
        if !insecure {
            // Hostname verification parity with the connector path (which
            // does this in ConnectConfiguration::into_ssl): IP SNI → set_ip,
            // DNS → set_host. set_hostname above is SNI-only.
            use boring::x509::verify::X509CheckFlags;
            let param = ssl.param_mut();
            param.set_hostflags(X509CheckFlags::NO_PARTIAL_WILDCARDS);
            let _ = match sni.parse() {
                Ok(ip) => param.set_ip(ip),
                Err(_) => param.set_host(sni),
            };
        }
    }
    let trust_id = trust
        .map(crate::certpin::TrustConfig::resume_identity)
        .unwrap_or_default();
    let resume_key = crate::tlsresume::cache_key(sni, fp, insecure, &trust_id);
    crate::tlsresume::try_resume(&mut ssl, &resume_key);
    crate::ech::apply_ech_offer(&mut ssl, ech).map_err(io::Error::other)?;
    // Always wrap with FragmentTcpStream.  When fragment is None,
    // fragment_enabled is false and all writes pass through unchanged.
    #[cfg(unix)]
    let frag_stream = FragmentTcpStream::new(tcp, fragment.cloned());
    #[cfg(not(unix))]
    let frag_stream = FragmentTcpStream::new_no_ack(tcp, fragment.cloned());
    let mut stream =
        SslStream::new(ssl, frag_stream).map_err(io::Error::other)?;
    stream.connect().map_err(io::Error::other)?;
    crate::ech::verify_ech_outcome(stream.ssl(), ech)
        .map_err(io::Error::other)?;
    // PQ check must run after a completed handshake (the negotiated group
    // only becomes readable then) and after ECH verification, so an
    // enforced failure never leaves a verified-but-classical link behind.
    crate::crypto::pq::check_negotiated_group(
        sni,
        stream.ssl().curve_name(),
        pq_tls,
    )?;
    if stream.ssl().session_reused() {
        log::info!("TLS: session resumed for {sni} (PSK, no cert flight)");
    } else if let Some(session) = stream.ssl().session() {
        // TLS 1.2 tickets ride the handshake flight, so the session is
        // already resumable here; TLS 1.3 tickets only land once the
        // caller reads post-handshake records (see build_ws_async), and
        // `store` gates on resumability so this is a no-op until then.
        crate::tlsresume::store(&resume_key, session);
    }
    Ok(stream)
}

/// The async TLS stream type returned by [`create_tls_stream_async`].
///
/// Uses `tokio_boring::SslStream` wrapped around `AsyncFragmentStream`
/// for TLS fragment support, implementing `AsyncRead + AsyncWrite`.
pub type AsyncTlsStream = tokio_boring::SslStream<
    crate::obfuscation::fragment::AsyncFragmentStream<tokio::net::TcpStream>,
>;

/// Build an async TLS connection using `tokio_boring`.
///
/// This mirrors [`create_tls_stream`] but returns a `tokio_boring::SslStream`
/// that implements `tokio::io::AsyncRead + AsyncWrite`, enabling fully async
/// WebSocket I/O. TLS fragment splitting is supported via
/// `AsyncFragmentStream`.
///
/// `pq_tls` controls the post-handshake PQ (post-quantum key exchange)
/// check in [`crate::crypto::pq::check_negotiated_group`]: `true` enforces
/// it — a classical (or unknown) negotiated group fails the dial with an
/// `io::Error`; `false` only emits a `log::warn!` and keeps the link
/// usable (the rollout/grey-period default).
pub async fn create_tls_stream_async(
    tcp: tokio::net::TcpStream, p: &TlsDialParams<'_>,
) -> io::Result<AsyncTlsStream> {
    let TlsDialParams {
        sni,
        fp,
        insecure,
        pq_tls,
        fragment,
        ech,
        trust,
    } = *p;
    use crate::obfuscation::fragment::AsyncFragmentStream;
    use boring::ssl::SslConnector;
    // SslConnector::builder hands back an SslContextBuilder, so the
    // PQ-first curve list below uses the exact same API as the sync path.
    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(io::Error::other)?;
    if fp {
        apply_fingerprint_to_ctx(&mut builder);
    } else {
        // Non-fingerprint path: pin the PQ-first curve list explicitly
        // (same list and rationale as the sync builder above) instead of
        // relying on the vendored BoringSSL's default.
        builder
            .set_curves_list("X25519MLKEM768:X25519:P-256:P-384")
            .map_err(io::Error::other)?;
    }
    if insecure {
        builder.set_verify(SslVerifyMode::NONE);
    } else {
        // SslConnector::builder() already ran set_default_verify_paths(), but
        // that probes /etc/ssl (see boringssl x509_def.c), which exists on
        // macOS only — load the platform trust store explicitly elsewhere.
        #[cfg(target_os = "android")]
        load_android_system_roots(&mut builder);
        #[cfg(target_os = "windows")]
        load_windows_system_roots(&mut builder);
    }
    if let Some(trust) = trust {
        log::debug!(
            "certpin: applying trust (anchors={}, pins={}) sni={sni}",
            trust.extra_certs.len(),
            trust.pins.len()
        );
        if insecure {
            log::warn!(
                "certpin: certificate/certificate_pin ignored (insecure = true)"
            );
        } else {
            crate::certpin::apply_to_builder(&mut builder, sni, trust)?;
        }
    } else {
        log::debug!("certpin: no trust config for sni={sni}");
    }
    let connector = builder.build();
    let mut config = connector.configure().map_err(io::Error::other)?;
    let trust_id = trust
        .map(crate::certpin::TrustConfig::resume_identity)
        .unwrap_or_default();
    let resume_key = crate::tlsresume::cache_key(sni, fp, insecure, &trust_id);
    crate::tlsresume::try_resume(&mut config, &resume_key);
    crate::ech::apply_ech_offer(&mut config, ech).map_err(io::Error::other)?;
    let frag_stream = AsyncFragmentStream::new(tcp, fragment);
    let tls = tokio_boring::connect(config, sni, frag_stream)
        .await
        .map_err(io::Error::other)?;
    crate::ech::verify_ech_outcome(tls.ssl(), ech).map_err(io::Error::other)?;
    // See the sync create_tls_stream: PQ check runs post-handshake, after
    // ECH verification, so enforced failures leave no classical link.
    crate::crypto::pq::check_negotiated_group(
        sni,
        tls.ssl().curve_name(),
        pq_tls,
    )?;
    if tls.ssl().session_reused() {
        log::info!("TLS: session resumed for {sni} (PSK, no cert flight)");
    } else if let Some(session) = tls.ssl().session() {
        // See create_tls_stream: TLS 1.2 sessions are resumable right here;
        // TLS 1.3 tickets land on the caller's first post-handshake read,
        // where build_ws_async re-captures them.
        crate::tlsresume::store(&resume_key, session);
    }
    Ok(tls)
}

/// Android keeps its trusted root CAs as individual PEM files under
/// /system/etc/security/cacerts (moved into the Conscrypt APEX on 14+).
/// boringssl's `SSL_CTX_set_default_verify_paths` only probes the classic
/// Unix locations (/etc/ssl, /usr/lib/ssl, ...), none of which exist on
/// Android, leaving an empty trust store — every verified TLS handshake
/// then fails with CERTIFICATE_VERIFY_FAILED ("unable to get local issuer
/// certificate"). Load the system store explicitly.
#[cfg(target_os = "android")]
/// conscrypt CA directories are read once and cached process-wide (file I/O
/// over ~150 PEMs per dial is wasteful); only the cheap from_pem + add_cert
/// stays per connection — boring's X509 is not Send, so parsed certs cannot
/// be shared across threads.
#[cfg(target_os = "android")]
static ANDROID_SYSTEM_CERT_PEMS: std::sync::OnceLock<Vec<Vec<u8>>> =
    std::sync::OnceLock::new();

#[cfg(target_os = "android")]
fn android_system_cert_pems() -> &'static [Vec<u8>] {
    ANDROID_SYSTEM_CERT_PEMS.get_or_init(|| {
        let dirs = [
            "/apex/com.android.conscrypt/cacerts", // Android 14+
            "/system/etc/security/cacerts",        // Android 13 and older
        ];
        for dir in dirs {
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            let mut pems = Vec::new();
            for entry in entries.flatten() {
                if let Ok(pem) = std::fs::read(entry.path()) {
                    pems.push(pem);
                }
            }
            if !pems.is_empty() {
                log::info!(
                    "TLS: cached {} Android system CA certs from {dir} (one-time read)",
                    pems.len()
                );
                return pems;
            }
        }
        Vec::new()
    })
}

#[cfg(target_os = "android")]
pub(crate) fn load_android_system_roots(builder: &mut SslContextBuilder) {
    let pems = android_system_cert_pems();
    let mut loaded = 0usize;
    for pem in pems {
        if let Ok(cert) = boring::x509::X509::from_pem(pem) {
            if builder.cert_store_mut().add_cert(cert).is_ok() {
                loaded += 1;
            }
        }
    }
    if pems.is_empty() {
        log::warn!("TLS: no Android system CA directory readable; verified TLS will fail");
    } else {
        log::debug!("TLS: added {loaded} cached Android system CA certs to trust store");
    }
}

/// Platform trust store for targets where the classic OpenSSL default paths
/// (/etc/ssl) do not exist: Windows CryptoAPI stores, Android conscrypt dirs.
#[cfg(any(target_os = "android", target_os = "windows"))]
pub(crate) fn load_platform_system_roots(builder: &mut SslContextBuilder) {
    #[cfg(target_os = "android")]
    load_android_system_roots(builder);
    #[cfg(target_os = "windows")]
    load_windows_system_roots(builder);
}

/// Windows keeps its trusted root CAs in CryptoAPI certificate stores
/// ("ROOT" and "CA"), not as files on disk. boringssl's
/// `SSL_CTX_set_default_verify_paths` only probes /etc/ssl (x509_def.c),
/// which never exists on native Windows, leaving an empty trust store —
/// every verified TLS handshake then fails with CERTIFICATE_VERIFY_FAILED
/// ("unable to get local issuer certificate"). Export the system stores
/// into the boring context instead.
///
/// The CryptoAPI enumeration is slow (tens of ms contending with concurrent
/// dials) and showed up directly in per-connection dial latency, so the DER
/// bytes are cached process-wide. Only the cheap from_der + add_cert stays
/// per connection — boring's X509 is not Send, so parsed certs cannot be
/// shared across threads.
#[cfg(target_os = "windows")]
static WINDOWS_SYSTEM_CERT_DERS: std::sync::OnceLock<Vec<Vec<u8>>> =
    std::sync::OnceLock::new();

#[cfg(target_os = "windows")]
fn windows_system_cert_ders() -> &'static [Vec<u8>] {
    WINDOWS_SYSTEM_CERT_DERS.get_or_init(|| {
        // Partial CERT_CONTEXT (cryptoapi layout); only the fields we read.
        #[repr(C)]
        #[allow(dead_code)]
        struct CertContext {
            dw_cert_encoding_type: u32,
            pb_cert_encoded: *mut u8,
            cb_cert_encoded: u32,
            p_cert_info: *mut std::ffi::c_void,
            h_cert_store: *mut std::ffi::c_void,
        }

        #[link(name = "crypt32")]
        unsafe extern "system" {
            fn CertOpenSystemStoreW(
                hprov: *mut std::ffi::c_void, sz_subsystem_protocol: *const u16,
            ) -> *mut std::ffi::c_void;
            fn CertEnumCertificatesInStore(
                h_cert_store: *mut std::ffi::c_void,
                p_prev_cert_context: *const CertContext,
            ) -> *const CertContext;
            fn CertCloseStore(
                h_cert_store: *mut std::ffi::c_void, dw_flags: u32,
            ) -> i32;
        }

        let mut ders = Vec::new();
        // UTF-16 store names: "ROOT", "CA" (null-terminated; padded to [u16; 5]).
        for name in [
            [0x0052u16, 0x004F, 0x004F, 0x0054, 0x0000],
            [0x0043u16, 0x0041, 0x0000, 0x0000, 0x0000],
        ] {
            let store = unsafe {
                CertOpenSystemStoreW(std::ptr::null_mut(), name.as_ptr())
            };
            if store.is_null() {
                continue;
            }
            let mut prev: *const CertContext = std::ptr::null();
            // CertEnumCertificatesInStore frees the previous context on each
            // call, so copy the DER bytes out before the next iteration.
            loop {
                let ctx = unsafe { CertEnumCertificatesInStore(store, prev) };
                if ctx.is_null() {
                    break;
                }
                prev = ctx;
                let der = unsafe {
                    std::slice::from_raw_parts(
                        (*ctx).pb_cert_encoded,
                        (*ctx).cb_cert_encoded as usize,
                    )
                };
                ders.push(der.to_vec());
            }
            unsafe { CertCloseStore(store, 0) };
        }
        log::info!(
            "TLS: cached {} Windows system CA certs (one-time enumeration)",
            ders.len()
        );
        ders
    })
}

#[cfg(target_os = "windows")]
pub(crate) fn load_windows_system_roots(builder: &mut SslContextBuilder) {
    let ders = windows_system_cert_ders();
    let mut loaded = 0usize;
    for der in ders {
        if let Ok(cert) = boring::x509::X509::from_der(der) {
            if builder.cert_store_mut().add_cert(cert).is_ok() {
                loaded += 1;
            }
        }
    }
    if ders.is_empty() {
        log::warn!("TLS: no Windows system CA certs found; verified TLS will fail");
    } else {
        log::debug!("TLS: added {loaded} cached Windows system CA certs to trust store");
    }
}

/// Resolve a `server` string (IP:port or domain:port) to a `SocketAddr`.
///
/// For domains, retries DNS resolution up to 5 times with 500ms gaps.
/// This is called at registration time (before TUN comes up) to avoid
/// loopback DNS queries through the proxy later. Both anytls and vless
/// use this.
pub fn resolve_addr(server: &str) -> Result<std::net::SocketAddr, String> {
    // Try IP:port first — no DNS needed.
    if let Ok(addr) = server.parse() {
        return Ok(addr);
    }

    // Domain:port — retry DNS before TUN is up.
    let mut last_err = String::new();
    for attempt in 0..5 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        match std::net::ToSocketAddrs::to_socket_addrs(server) {
            Ok(mut addrs) => {
                if let Some(addr) = addrs.next() {
                    return Ok(addr);
                }
            },
            Err(e) => last_err = format!("{e}"),
        }
    }
    Err(format!(
        "failed to resolve server '{server}' after 5 attempts: {last_err}"
    ))
}

/// Plain-UDP upstreams used by [`resolve_bypass`] when the engine's own DNS
/// upstreams are not reachable from this call site. Mirrors the DNS engine's
/// injected direct default (dns::DnsConfig: `223.5.5.5` auto-appended) plus
/// the classic secondary.
const BYPASS_RESOLVER_UPSTREAMS: [std::net::SocketAddr; 2] = [
    std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
        223, 5, 5, 5,
    )), 53),
    std::net::SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::new(
        114, 114, 114, 114,
    )), 53),
];

/// Per-upstream receive budget for [`resolve_bypass`]. Bounded so a silent
/// upstream cannot stall the caller past its own attempt budget.
const BYPASS_RESOLVE_RECV_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(3);

/// Is `ip` inside the engine's default fake-ip space (198.18.0.0/15, and
/// the default v6 pool `fdfe:dcba:9876::/64`)?
///
/// The system stub resolver answers with fake-ip while the TUN DNS hijack is
/// active, so a bypass dial must never use system-resolver answers from that
/// range — the packet would leave the physical interface toward a bogon and
/// blackhole. A custom `[dns] fakeip` CIDR is not detected here; the system
/// fallback only runs after both direct upstreams failed, in which case the
/// hijack itself is unlikely to be answering.
fn is_default_fake_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        // 198.18.0.0/15 = 198.18.0.0 – 198.19.255.255.
        std::net::IpAddr::V4(v4) => {
            v4.octets()[0] == 198
                && matches!(v4.octets()[1], 18 | 19)
        },
        // The default fake-ip v6 pool (dns::DEFAULT_FAKEIP_V6_RANGE,
        // fdfe:dcba:9876::/64) — the first 8 octets are fixed.
        std::net::IpAddr::V6(v6) => {
            v6.octets()[..8]
                == [0xfd, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x00, 0x00]
        },
    }
}

/// Resolve `host:port` for a connection that must **not** enter the TUN.
///
/// The engine's DNS hijack rewrites the system resolver's answers to fake-ip
/// for non-CN names (`198.18.0.0/15`), so any `lookup_host`/`ToSocketAddrs`
/// call made by anywhere itself resolves to a bogon while the TUN is up, and
/// a plain `TcpStream::connect` to the real address is routed back into the
/// tunnel — the WSS ticket path deadlocked exactly this way (its own ticket
/// request was steered into the dead proxy it was trying to heal). The
/// resolver here sends the A query through a bypass-bound UDP socket
/// ([`bind_udp_bypass`], the same mark/binding the DNS engine's direct
/// upstreams use), so the answer is a real address regardless of the hijack.
///
/// Order: IP literals pass through; A query to each bypass upstream; finally
/// the system resolver with fake-ip answers rejected (safe while the TUN is
/// down, when the hijack is not answering anyway).
pub(crate) async fn resolve_bypass(
    host: &str, port: u16,
) -> io::Result<std::net::SocketAddr> {
    resolve_bypass_via(&BYPASS_RESOLVER_UPSTREAMS, host, port, true).await
}

/// [`resolve_bypass`] with injectable upstreams and bind mode. `bypass_bind`
/// selects the mark/physical-iface-bound socket (`true`, production) or a
/// plain socket (tests, where the physical-iface bind would detour loopback
/// mock upstreams).
///
/// Both families are queried per upstream (A then AAAA on the same socket);
/// A wins under the DNS layer's default `prefer_ipv4` ordering, AAAA covers
/// v6-only fronts that have no A record at all.
async fn resolve_bypass_via(
    upstreams: &[std::net::SocketAddr], host: &str, port: u16,
    bypass_bind: bool,
) -> io::Result<std::net::SocketAddr> {
    // IP literal — no DNS involved.
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(std::net::SocketAddr::new(ip, port));
    }

    // One send/recv round trip with the bypass sanity checks (our txn id,
    // response bit set).
    async fn send_recv(
        sock: &tokio::net::UdpSocket, query: &[u8],
    ) -> Option<Vec<u8>> {
        if sock.send(query).await.is_err() {
            return None;
        }
        let mut buf = vec![0u8; 4096];
        let read = tokio::time::timeout(
            BYPASS_RESOLVE_RECV_TIMEOUT,
            sock.recv(&mut buf),
        )
        .await
        .ok()?
        .ok()?;
        // Sanity: the response must carry our txn id (build_dns_query uses 0)
        // and must not be a plain query echo.
        if read < 12
            || crate::dns::wire::txn_id(&buf[..read]) != 0
            || (buf[2] & 0x80) == 0
        {
            return None;
        }
        Some(buf[..read].to_vec())
    }

    let a_query = crate::dns::wire::build_a_query(host);
    let aaaa_query = crate::dns::wire::build_dns_query(host, 28);
    let mut a_answer: Option<std::net::IpAddr> = None;
    let mut aaaa_answer: Option<std::net::IpAddr> = None;
    for upstream in upstreams {
        let bind_addr: std::net::SocketAddr =
            if upstream.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }
                .parse()
                .expect("static bind addr");
        let sock = if bypass_bind {
            match bind_udp_bypass(bind_addr).await {
                Ok(s) => s,
                // No physical iface to bind (pre-TUN, unusual envs): a
                // plain socket still reaches the upstream as long as the
                // hijack isn't rewriting it.
                Err(_) => tokio::net::UdpSocket::bind(bind_addr).await?,
            }
        } else {
            tokio::net::UdpSocket::bind(bind_addr).await?
        };
        if sock.connect(upstream).await.is_err() {
            continue;
        }
        if a_answer.is_none()
            && let Some(resp) = send_recv(&sock, &a_query).await
            && let Some(ip) = crate::dns::wire::first_a_record(&resp)
        {
            a_answer = Some(ip);
        }
        if aaaa_answer.is_none()
            && let Some(resp) = send_recv(&sock, &aaaa_query).await
            && let Some(ip) = crate::dns::wire::first_aaaa_record(&resp)
        {
            aaaa_answer = Some(ip);
        }
        if a_answer.is_some() && aaaa_answer.is_some() {
            break;
        }
    }

    // prefer_ipv4 ordering (the DNS layer's default): A first; AAAA covers
    // v6-only fronts. Fake-ip answers (default pools) are rejected.
    let chosen = a_answer
        .filter(|ip| !is_default_fake_ip(*ip))
        .or_else(|| aaaa_answer.filter(|ip| !is_default_fake_ip(*ip)));
    if let Some(ip) = chosen {
        return Ok(std::net::SocketAddr::new(ip, port));
    }

    // System fallback — correct whenever the TUN (and thus the hijack) is
    // down; fake-ip answers are rejected so a half-up state degrades to an
    // error instead of a blackholed bypass dial.
    let last_err = {
        let host = host.to_string();
        tokio::task::spawn_blocking(move || {
            std::net::ToSocketAddrs::to_socket_addrs(&(host.as_str(), port))
                .map(|addrs| {
                addrs
                    .filter(|a| !is_default_fake_ip(a.ip()))
                    .collect::<Vec<_>>()
            })
        })
        .await
        .map_err(io::Error::other)?
    };
    match last_err {
        Ok(addrs) => addrs
            .into_iter()
            .next()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no non-fake-ip addresses for {host}"),
                )
            }),
        Err(e) => Err(io::Error::other(
            format!("system resolve {host}: {e}"),
        )),
    }
}

#[cfg(test)]
mod ech_offer_tests {
    use super::*;
    use crate::ech::EchOffer;

    const CERT_PEM: &str = include_str!(
        "../../spikes/reality-session-id/certs/cert.pem"
    );
    const KEY_PEM: &str = include_str!(
        "../../spikes/reality-session-id/certs/key.pem"
    );

    /// A plain tokio-boring TLS server with NO ECH support — the stand-in
    /// for any ordinary proxy-node TLS endpoint.
    async fn spawn_non_ech_tls_server() -> std::net::SocketAddr {
        let cert =
            boring::x509::X509::from_pem(CERT_PEM.as_bytes()).unwrap();
        let pkey = boring::pkey::PKey::private_key_from_pem(
            KEY_PEM.as_bytes(),
        )
        .unwrap();
        let mut acceptor = boring::ssl::SslAcceptor::mozilla_intermediate_v5(
            boring::ssl::SslMethod::tls(),
        )
        .unwrap();
        acceptor.set_certificate(&cert).unwrap();
        acceptor.set_private_key(&pkey).unwrap();
        let acceptor = acceptor.build();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    // Ordinary server: an ECH extension it does not know is
                    // simply ignored.
                    let _ = tokio_boring::accept(&acceptor, stream).await;
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn grease_offer_handshakes_with_non_ech_server() {
        let addr = spawn_non_ech_tls_server().await;
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let stream = create_tls_stream_async(tcp, &TlsDialParams {
            sni: "localhost",
            fp: false,
            insecure: true,
            pq_tls: false,
            fragment: None,
            ech: &EchOffer::Grease,
            trust: None,
        })
        .await
        .expect("grease offer must not break an ordinary TLS server");
        // Grease offers are meant to be rejected: the check is informational.
        assert!(!stream.ssl().ech_accepted());
    }

    #[tokio::test]
    async fn real_ech_offer_fails_closed_against_non_ech_server() {
        let addr = spawn_non_ech_tls_server().await;
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let offer = EchOffer::Config(std::borrow::Cow::Borrowed(
            crate::ech::OPENRUNG_CLOUDFLARE_ECH_CONFIG_LIST,
        ));
        assert!(
            create_tls_stream_async(tcp, &TlsDialParams {
                sni: "localhost",
                fp: false,
                insecure: true,
                pq_tls: false,
                fragment: None,
                ech: &offer,
                trust: None,
            })
            .await
            .is_err(),
            "a real ECH offer against a non-ECH server must fail closed"
        );
    }
}

#[cfg(test)]
mod resolve_bypass_tests {
    use super::*;

    /// An IP literal needs no DNS at all — even an empty upstream list must
    /// resolve it (proves the fast path and that no network is touched).
    #[tokio::test]
    async fn ip_literal_fast_path() {
        let got = resolve_bypass_via(&[], "127.0.0.1", 8080, true)
            .await
            .expect("ip literal must resolve without DNS");
        assert_eq!(got, "127.0.0.1:8080".parse().unwrap());
    }

    /// The default fake-ip space is 198.18.0.0/15 → 198.18.x and 198.19.x.
    #[test]
    fn fake_ip_range_detection() {
        for ip in ["198.18.0.1", "198.18.255.255", "198.19.0.0", "198.19.9.9"] {
            assert!(
                is_default_fake_ip(ip.parse().unwrap()),
                "{ip} must be detected as fake-ip"
            );
        }
        for ip in ["198.17.255.255", "198.20.0.1", "8.8.8.8", "1.2.3.4"] {
            assert!(
                !is_default_fake_ip(ip.parse().unwrap()),
                "{ip} must not be detected as fake-ip"
            );
        }
        assert!(!is_default_fake_ip("::1".parse().unwrap()));
    }

    /// A loopback mock upstream answering with a real A record must be used:
    /// this exercises the query build, txn-id/QR sanity checks, and the
    /// answer parse (`first_a_record`) end-to-end without any real network.
    #[tokio::test]
    async fn mock_upstream_answer_is_parsed() {
        let mock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock.local_addr().unwrap();
        let answer_ip: std::net::Ipv4Addr = "93.184.216.34".parse().unwrap();
        let server = tokio::spawn(async move {
            let mut buf = vec![0u8; 1500];
            let (n, peer) = mock.recv_from(&mut buf).await.unwrap();
            let resp = crate::dns::wire::build_a_response(
                &buf[..n],
                answer_ip,
            )
            .expect("mock response must build");
            mock.send_to(&resp, peer).await.unwrap();
        });

        let got = resolve_bypass_via(
            &[mock_addr],
            "front.example-cdn.test",
            443,
            false,
        )
        .await
        .expect("mock upstream must resolve");
        server.await.unwrap();
        assert_eq!(got, "93.184.216.34:443".parse().unwrap());
    }

    /// A query echo (QR bit unset) must not be mistaken for a response: the
    /// mock echoes, the sanity check skips it, both upstreams "fail", and the
    /// system fallback rejects the unresolvable test name with an error.
    #[tokio::test]
    async fn query_echo_is_not_treated_as_response() {
        let mock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buf = vec![0u8; 1500];
            let (n, peer) = mock.recv_from(&mut buf).await.unwrap();
            mock.send_to(&buf[..n], peer).await.unwrap();
        });

        let got = resolve_bypass_via(
            &[mock_addr],
            "unresolvable-bypass-test.invalid",
            443,
            false,
        )
        .await;
        server.await.unwrap();
        assert!(got.is_err(), "echo must not resolve: {got:?}");
    }
}

#[cfg(test)]
mod bypass_connect_tests {
    use super::*;

    /// Success case: dial a local listener through the bypass path
    /// (socket2 socket + nonblocking connect + poll) and confirm the returned
    /// stream is registered with tokio in nonblocking mode.
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn bypass_connect_succeeds_to_local_listener() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = connect_tcp_bypass(addr)
            .await
            .expect("loopback dial through the bypass path must succeed");
        // The stream must be usable as an async stream (nonblocking mode
        // preserved through the connect).
        stream.set_nodelay(true).unwrap();
    }

    /// Regression: a blackholed destination (unroutable RFC1918 address whose
    /// SYNs are silently dropped) must return an error within the connect
    /// poll budget instead of hanging for the OS-level connect timeout
    /// (75s+ on macOS). The 20s wall bound is generous headroom above the
    /// 5s budget; an environment that actively rejects the SYN just fails
    /// faster (still an error).
    /// Regression guard for the WSS bridge leg: the bridge listener is on
    /// 127.0.0.1, and the bypass dial must NOT bind it to the physical
    /// interface — a loopback destination forced out en0 blackholes (the
    /// bridge builds then time out and every proxied dial dies).
    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn bypass_connect_loopback_works_with_warm_iface_cache() {
        // Warm the physical-iface cache exactly like the running engine.
        refresh_macos_physical_iface_cache();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = tokio::time::timeout(
            std::time::Duration::from_secs(6),
            connect_tcp_bypass(addr),
        )
        .await
        .expect("loopback dial must not hang")
        .expect("loopback dial through the bypass path must succeed");
        drop(stream);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn bypass_connect_to_blackhole_fails_fast() {
        let addr: std::net::SocketAddr = "10.255.255.1:65534".parse().unwrap();
        let start = std::time::Instant::now();
        let result = connect_tcp_bypass(addr).await;
        let elapsed = start.elapsed();
        assert!(
            result.is_err(),
            "dial to a blackhole must not succeed: {:?}",
            result
        );
        assert!(
            elapsed < std::time::Duration::from_secs(20),
            "dial to a blackhole must fail within the connect budget, \
             took {elapsed:?}"
        );
    }
}
