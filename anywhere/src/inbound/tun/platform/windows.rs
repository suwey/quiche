//! Windows-specific TUN route management.
//!
//! The Wintun adapter itself is created by the `tun` crate (which loads
//! `wintun.dll` at runtime) in `TunInbound::new()`. This module handles only
//! routing and cleanup - mirroring `macos.rs`.
//!
//! Routing is pure iphlpapi v2 via `windows_route.rs`
//! (`MIB_IPFORWARD_ROW2` + `CreateIpForwardEntry2`/`DeleteIpForwardEntry2`):
//! no child processes, no text parsing, no OEM code-page garbage.
//!
//! DNS is NOT hijacked via `netsh` (pointing the system DNS at the TUN's own
//! address sends queries down the Windows loopback path — packets to a local
//! IP never traverse the adapter — and a crash without cleanup would leave a
//! dead resolver). Instead the split-default routes funnel every udp/53
//! packet into the TUN where the handler intercepts it by port — with one
//! hole: the physical subnet's own on-link route (192.168.50.0/24, the ISP's
//! RA v6 /64) is longer than the /1 funnel, so DNS to an on-link resolver
//! (the router, the ISP's v6 DNS) escaped and was resolved by the domestic
//! ISP resolver. `install_dns_hijack_routes` closes it: a /32 (v4) or /128
//! (v6) host route per system DNS server beats every subnet and pulls each
//! query into the funnel (2026-11-16: ippure showed a v4+v6 domestic DNS
//! leak with the v6 address itself already blocked).
//!
//! v6 plane (mirrors `macos.rs:244-262`):
//! - `tun.addr6` set → dual-stack: a v6 unicast address is added to the
//!   adapter via iphlpapi (the `tun` crate cannot) and `::/1`+`8000::/1`
//!   become capture routes into the TUN's v6 data plane.
//! - `tun.addr6` unset + a physical interface holds a global v6
//!   (2000::/3) → the same prefixes are installed as capture
//!   routes into the TUN where the handler rejects the packets with ICMPv6
//!   no-route (iphlpapi has no reject-route flavor, so the in-handler
//!   answer is the Windows equivalent of macOS's RTF_REJECT). A 10 s poll
//!   watcher (`TunInbound::new`) re-evaluates both directions mid-session,
//!   mirroring the macOS route watcher.
//!
//! v4 plane (family-swapped mirror of the above; macos.rs is the
//! reference implementation):
//! - `tun.addr` v6-primary + a physical interface holds a global v4
//!   (private NAT'd space included) → `0.0.0.0/1` +
//!   `128.0.0.0/1` are installed as capture routes into the TUN — the
//!   builder gave the adapter the guard-only TEST-NET-1 v4 address for
//!   exactly this — where the handler answers ICMPv4 net-unreachable.
//!   The same 10 s poll watcher re-evaluates both guards mid-session.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use super::windows_route;

/// The v6 prefixes every v6 plane mode needs: the two halves of the IPv6
/// space, more specific than any default route (macos.rs `V6_GUARD_ROUTES`).
const V6_SPLIT_PREFIXES: [(IpAddr, u8); 2] = [
    (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 1),                      // ::/1
    (IpAddr::V6(Ipv6Addr::new(0x8000, 0, 0, 0, 0, 0, 0, 0)), 1), // 8000::/1
];

/// The v4 prefixes the v4 leak guard needs: the two halves of the IPv4
/// space, more specific than any default route (macos.rs `V4_GUARD_ROUTES`).
const V4_SPLIT_PREFIXES: [(IpAddr, u8); 2] = [
    (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1),       // 0.0.0.0/1
    (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1), // 128.0.0.0/1
];

/// Remove leftover TUN routes from a previous run that crashed without
/// cleaning up. Best-effort: a missing route is not an error. Scans the whole
/// forwarding table by prefix (same global semantics as the old
/// `route DELETE` calls), so no manager state is needed at startup.
pub fn cleanup_stale_routing() {
    let v4 = windows_route::routes_delete_by_prefix(
        AF_INET,
        &[
            (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1), // 0.0.0.0/1
            (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1), // 128.0.0.0/1
        ],
    );
    let mut v6_prefixes = V6_SPLIT_PREFIXES.to_vec();
    // The project ULA aggregate (fdfe::/16) installed by dual-stack tunnels.
    v6_prefixes.push((IpAddr::V6(Ipv6Addr::new(0xfdfe, 0, 0, 0, 0, 0, 0, 0)), 16));
    let v6 = windows_route::routes_delete_by_prefix(AF_INET6, &v6_prefixes);
    // Stale DNS-hijack host routes: the system DNS servers are re-collected
    // (the network did not change while we were dead) and their /32 (v4) or
    // /128 (v6) host routes deleted. Both families live in separate tables,
    // so they are deleted per-family like the funnel prefixes above.
    let dns_prefixes: Vec<(IpAddr, u8)> = windows_route::collect_dns_servers(
        None,
    )
    .into_iter()
    .map(|ip| match ip {
        IpAddr::V4(_) => (ip, 32),
        IpAddr::V6(_) => (ip, 128),
    })
    .collect();
    let dns_removed = dns_prefixes.len();
    let (dns_v4, dns_v6): (Vec<_>, Vec<_>) = dns_prefixes
        .iter()
        .partition(|(ip, _)| ip.is_ipv4());
    let dns_v4_removed =
        windows_route::routes_delete_by_prefix(AF_INET, &dns_v4);
    let dns_v6_removed =
        windows_route::routes_delete_by_prefix(AF_INET6, &dns_v6);
    log::info!(
        "Windows: stale TUN routes cleaned up ({v4} IPv4 + {v6} IPv6 entries \
         removed, {dns_v4_removed} + {dns_v6_removed} of {dns_removed} DNS \
         host routes)"
    );
}

/// One installed split-default route, remembered for exact cleanup.
#[derive(Clone, Copy)]
struct InstalledRoute {
    prefix: IpAddr,
    prefix_len: u8,
    iface_index: u32,
    next_hop: IpAddr,
}

/// Route manager for the Windows TUN (Wintun) interface.
///
/// Manages:
/// - Default route via TUN (0.0.0.0/1 + 128.0.0.0/1 split trick)
/// - v6 plane: dual-stack capture routes, or the leak guard's
///   capture-into-TUN rejection when the tunnel is v4-only
/// - v4 plane: the leak guard's capture-into-TUN rejection when the
///   tunnel is v6-primary (family-swapped mirror of the v6 plane)
/// - Cleanup of routes on drop
///
/// DNS is deliberately left to the system resolver, but every configured
/// DNS server gets a host route into the TUN funnel (see `install_dns_
/// hijack_routes`): the handler intercepts udp/53 by port regardless of the
/// configured resolver. The leak guard extends the funnel to v6: with the
/// capture routes installed, v6 DNS to a router's global address is also
/// steered into the TUN (hijacked or rejected) instead of bypassing it.
pub struct WindowsTunManager {
    pub iface_name: String,
    pub tun_addr: IpAddr,
    /// Dual-stack v6 address (`tun.addr6`), set on the adapter via
    /// iphlpapi in `setup_interface`. `None` keeps the tunnel v4-only.
    v6_addr: Option<Ipv6Addr>,
    /// Prefix length for the v6 unicast address add.
    v6_prefix: u8,
    /// Whether the v4 guard capture routes are currently installed —
    /// `reconcile_v4_guard`'s state flag (macOS `v4_guard_installed`).
    v4_guard_installed: bool,
    /// The adapter's IfIndex, resolved once and reused by the watcher.
    iface_index: Option<u32>,
    /// Split-default routes installed by `setup_routing` (exact cleanup).
    installed_routes: Vec<InstalledRoute>,
    /// Dual-stack v6 capture routes (`tun.addr6` set).
    v6_routes: Vec<InstalledRoute>,
    /// Leak-guard capture routes (`tun.addr6` unset). Tracked separately
    /// so the watcher can install/remove them independently.
    guard_routes: Vec<InstalledRoute>,
    /// v4 leak-guard capture routes (`tun.addr` v6-primary). Tracked
    /// separately from `guard_routes`: the v6 reconcile drains that vec
    /// unconditionally, so sharing it would corrupt the v4 state machine.
    v4_guard_routes: Vec<InstalledRoute>,
    /// DNS-hijack host routes: one /32 (v4) or /128 (v6) per configured
    /// system DNS server, steering every resolver query into the TUN funnel.
    dns_routes: Vec<InstalledRoute>,
}

impl WindowsTunManager {
    pub fn new(iface_name: String, tun_addr: IpAddr) -> Self {
        Self {
            iface_name,
            tun_addr,
            v6_addr: None,
            v6_prefix: 64,
            v4_guard_installed: false,
            iface_index: None,
            installed_routes: Vec::new(),
            v6_routes: Vec::new(),
            guard_routes: Vec::new(),
            v4_guard_routes: Vec::new(),
            dns_routes: Vec::new(),
        }
    }

    /// Configure the v6 data plane (`tun.addr6`): when set, the adapter
    /// gets a v6 unicast address and `::/1`+`8000::/1` become capture
    /// routes; when unset they serve the leak guard instead.
    pub fn set_v6_addr(&mut self, v6: Option<Ipv6Addr>, prefix: u8) {
        self.v6_addr = v6;
        self.v6_prefix = prefix;
    }

    /// Resolve (and cache) the Wintun adapter's IfIndex. Anchor: the
    /// adapter's own unicast address (v4 from the builder, v6 from
    /// `add_address_v6` — both are addresses we configured ourselves), so
    /// the match cannot be thrown off by naming; falls back to the
    /// configured name.
    fn resolve_adapter(&mut self) -> Result<u32, String> {
        if let Some(idx) = self.iface_index {
            return Ok(idx);
        }
        let tun_addr = self.tun_addr;
        let (iface_index, _matched_by) =
            windows_route::find_tun_adapter(tun_addr, &self.iface_name)
                .ok_or_else(|| {
                    format!(
                        "TUN adapter not found via GetAdaptersAddresses by \
                         address {tun_addr} or name '{}' (routing not installed)",
                        self.iface_name
                    )
                })?;
        self.iface_index = Some(iface_index);
        Ok(iface_index)
    }

    /// The Wintun adapter (with address/MTU) is created and addressed by
    /// tun_rs in `TunInbound::new()` (v4 via the builder, v6 via
    /// `add_address_v6`), so this is a no-op apart from logging.
    pub fn setup_interface(&mut self) -> Result<(), String> {
        if self.v6_addr.is_some() {
            log::info!(
                "Windows TUN interface {} configured at {} (dual-stack, +{})",
                self.iface_name,
                self.tun_addr,
                self.v6_addr.unwrap()
            );
        } else {
            log::info!(
                "Windows TUN interface {} configured at {}",
                self.iface_name,
                self.tun_addr
            );
        }
        Ok(())
    }

    /// Install the v6 capture routes (dual-stack, `tun.addr6` set): the
    /// same prefixes as the guard, but packets are carried by the TUN's
    /// v6 data plane instead of being rejected.
    fn install_v6_capture_routes(
        &mut self, iface_index: u32,
    ) -> Result<(), String> {
        for (prefix, prefix_len) in V6_SPLIT_PREFIXES {
            let _ = windows_route::route_delete(
                prefix,
                prefix_len,
                iface_index,
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            );
            windows_route::route_add(
                prefix,
                prefix_len,
                iface_index,
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            )
            .map_err(|e| {
                format!(
                    "v6 capture route add {prefix}/{prefix_len} failed \
                     (Win32 error {e})"
                )
            })?;
            // Record only after a successful install so cleanup stays exact.
            self.v6_routes.push(InstalledRoute {
                prefix,
                prefix_len,
                iface_index,
                next_hop: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            });
        }
        log::info!(
            "Windows TUN v6 capture routes installed on {} (dual-stack)",
            self.iface_name
        );
        Ok(())
    }

    /// Install the leak-guard capture routes (v4-only tunnel + physical
    /// global v6): v6 packets are steered into the TUN where the handler
    /// answers ICMPv6 no-route (see `handler.rs`).
    fn install_guard_routes(&mut self, iface_index: u32) -> Result<(), String> {
        for (prefix, prefix_len) in V6_SPLIT_PREFIXES {
            // Delete-before-install keeps re-runs (watcher retries, partial
            // previous installs) idempotent.
            let _ = windows_route::route_delete(
                prefix,
                prefix_len,
                iface_index,
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            );
            windows_route::route_add(
                prefix,
                prefix_len,
                iface_index,
                IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            )
            .map_err(|e| {
                format!(
                    "v6 guard route add {prefix}/{prefix_len} failed \
                     (Win32 error {e})"
                )
            })?;
            // Record only after a successful install so cleanup stays exact.
            self.guard_routes.push(InstalledRoute {
                prefix,
                prefix_len,
                iface_index,
                next_hop: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            });
        }
        Ok(())
    }

    /// Remove the leak-guard capture routes. Idempotent.
    fn remove_guard_routes(&mut self) {
        for route in self.guard_routes.drain(..) {
            if let Err(e) = windows_route::route_delete(
                route.prefix,
                route.prefix_len,
                route.iface_index,
                route.next_hop,
            ) {
                log::warn!(
                    "Windows v6 guard route delete {}/{} failed (Win32 error {})",
                    route.prefix,
                    route.prefix_len,
                    e
                );
            }
        }
    }

    /// Install the v4 leak-guard capture routes (v6-primary tunnel +
    /// physical global v4): v4 packets are steered into the TUN where the
    /// handler answers ICMPv4 net-unreachable (see `handler.rs`).
    fn install_v4_guard_routes(
        &mut self, iface_index: u32,
    ) -> Result<(), String> {
        for (prefix, prefix_len) in V4_SPLIT_PREFIXES {
            // Delete-before-install keeps re-runs (watcher retries, partial
            // previous installs) idempotent.
            let _ = windows_route::route_delete(
                prefix,
                prefix_len,
                iface_index,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            );
            windows_route::route_add(
                prefix,
                prefix_len,
                iface_index,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            )
            .map_err(|e| {
                format!(
                    "v4 guard route add {prefix}/{prefix_len} failed \
                     (Win32 error {e})"
                )
            })?;
            // Record only after a successful install so cleanup stays exact.
            self.v4_guard_routes.push(InstalledRoute {
                prefix,
                prefix_len,
                iface_index,
                next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            });
        }
        self.v4_guard_installed = true;
        Ok(())
    }

    /// Remove the v4 leak-guard capture routes. Idempotent.
    fn remove_v4_guard_routes(&mut self) {
        for route in self.v4_guard_routes.drain(..) {
            if let Err(e) = windows_route::route_delete(
                route.prefix,
                route.prefix_len,
                route.iface_index,
                route.next_hop,
            ) {
                log::warn!(
                    "Windows v4 guard route delete {}/{} failed \
                     (Win32 error {})",
                    route.prefix,
                    route.prefix_len,
                    e
                );
            }
        }
        self.v4_guard_installed = false;
    }

    /// Install DNS-hijack host routes: one /32 (v4) or /128 (v6) per
    /// configured system DNS server, pointing at the TUN.
    ///
    /// The 0/1+128/1 funnel cannot catch DNS to an on-link server: the
    /// physical subnet's own route (192.168.50.0/24, the ISP's v6 RA
    /// prefix /64) is longer and outranks it, so queries to the router or
    /// the ISP's v6 resolver leave via the physical NIC and are resolved
    /// by the domestic ISP resolver — the ippure-style DNS-leak visibility
    /// (v4 and v6). A host route per server is longer than every subnet
    /// and pulls each query into the TUN, where the handler intercepts
    /// udp/53 by port and answers via the hijack (fake-ip / upstream).
    ///
    /// Best-effort: a failure logs a warning and leaves DNS as-is (leaky
    /// but functional) instead of failing the whole TUN setup.
    fn install_dns_hijack_routes(&mut self, iface_index: u32) {
        let servers =
            windows_route::collect_dns_servers(Some(iface_index));
        let mut installed = 0usize;
        for ip in servers {
            // The TUN's own address never needs a host route (its /24 or
            // on-link route already exists) and would only shadow it.
            if ip == self.tun_addr {
                continue;
            }
            // fec0::/10 entries are Windows placeholder defaults for
            // adapters without configured DNS; never queried, skip them.
            if matches!(ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfec0)
            {
                continue;
            }
            let prefix_len = match ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            let next_hop = match ip {
                IpAddr::V4(_) => self.tun_addr,
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            };
            let _ = windows_route::route_delete(
                ip, prefix_len, iface_index, next_hop,
            );
            match windows_route::route_add(ip, prefix_len, iface_index, next_hop)
            {
                Ok(()) => {
                    self.dns_routes.push(InstalledRoute {
                        prefix: ip,
                        prefix_len,
                        iface_index,
                        next_hop,
                    });
                    installed += 1;
                },
                Err(e) => log::warn!(
                    "Windows DNS hijack route add {ip}/{prefix_len} failed \
                     (Win32 error {e})"
                ),
            }
        }
        if installed > 0 {
            log::info!(
                "Windows DNS hijack: {installed} resolver host-route(s) \
                 into TUN (on-link subnet DNS now funneled)"
            );
        } else {
            log::debug!(
                "Windows DNS hijack: no system DNS servers found to funnel"
            );
        }
    }

    /// Remove the DNS-hijack host routes. Idempotent.
    fn remove_dns_routes(&mut self) {
        for route in self.dns_routes.drain(..) {
            if let Err(e) = windows_route::route_delete(
                route.prefix,
                route.prefix_len,
                route.iface_index,
                route.next_hop,
            ) {
                log::warn!(
                    "Windows DNS hijack route delete {}/{} failed \
                     (Win32 error {})",
                    route.prefix,
                    route.prefix_len,
                    e
                );
            }
        }
    }

    /// Leak-guard state machine, evaluated at setup and by the poll
    /// watcher: v4-only tunnel + physical global v6 → install capture
    /// routes; physical v6 gone → remove. Mirrors macOS
    /// `reconcile_routes` (macos.rs:896-910).
    pub fn reconcile_v6_guard(&mut self) {
        // Dual-stack tunnels own the v6 space via capture routes; the
        // guard never runs alongside them.
        if self.v6_addr.is_some() {
            return;
        }
        let physical_v6 =
            windows_route::physical_iface_global_v6(self.iface_index);
        match (self.guard_routes.is_empty(), physical_v6) {
            (true, true) => match self.iface_index {
                Some(idx) => {
                    match self.install_guard_routes(idx) {
                        Ok(()) => log::info!(
                            "Windows v6 leak guard: capture routes installed \
                             (physical global v6 detected, tunnel v4-only)"
                        ),
                        Err(e) => log::warn!(
                            "Windows v6 leak guard install failed: {e}"
                        ),
                    }
                },
                None => {
                    log::debug!(
                        "Windows v6 leak guard: adapter not resolved yet"
                    );
                },
            },
            (false, false) => {
                self.remove_guard_routes();
                log::info!(
                    "Windows v6 leak guard removed (physical global v6 gone)"
                );
            },
            _ => {},
        }
    }

    /// Leak-guard state machine for the v4 plane, evaluated at setup and
    /// by the poll watcher: v6-primary tunnel + physical global v4 →
    /// install capture routes; physical v4 gone → remove. Mirror of
    /// `reconcile_v6_guard`, family-swapped.
    pub fn reconcile_v4_guard(&mut self) {
        // v4-capable tunnels own the v4 space via the split-default
        // routes; the guard never runs alongside them (mirror of the v6
        // check above).
        if matches!(self.tun_addr, IpAddr::V4(_)) {
            return;
        }
        let physical_v4 = physical_iface_global_v4(self.iface_index);
        match (self.v4_guard_installed, physical_v4) {
            (false, true) => match self.iface_index {
                Some(idx) => {
                    match self.install_v4_guard_routes(idx) {
                        Ok(()) => log::info!(
                            "Windows v4 leak guard: 0.0.0.0/1 + 128.0.0.0/1 \
                             captured into the TUN — the tunnel is v6-primary, \
                             so IPv4 is contained (handler answers ICMPv4 \
                             net-unreachable)"
                        ),
                        Err(e) => log::warn!(
                            "Windows v4 leak guard install failed: {e}"
                        ),
                    }
                },
                None => {
                    log::debug!(
                        "Windows v4 leak guard: adapter not resolved yet"
                    );
                },
            },
            (true, false) => {
                self.remove_v4_guard_routes();
                log::info!(
                    "Windows v4 leak guard removed (physical global v4 gone)"
                );
            },
            _ => {},
        }
    }

    /// Install split-default routes to capture traffic via the TUN interface.
    ///
    /// Uses the 0.0.0.0/1 + 128.0.0.0/1 trick: two /1 routes are more specific
    /// than the default 0.0.0.0/0, so all traffic follows them through the TUN
    /// without touching the original default route. Routes are keyed to the
    /// Wintun adapter's IfIndex (resolved once via `GetAdaptersAddresses`)
    /// with the TUN address as next hop; only the TUN address family is
    /// touched, same as the old route.exe behavior.
    pub fn setup_routing(
        &mut self, _bypass_ips: &[String],
    ) -> Result<(), String> {
        let iface_index = self.resolve_adapter()?;

        let prefixes: [(IpAddr, u8); 2] = match self.tun_addr {
            IpAddr::V4(_) => [
                (IpAddr::V4(Ipv4Addr::UNSPECIFIED), 1), // 0.0.0.0/1
                (IpAddr::V4(Ipv4Addr::new(128, 0, 0, 0)), 1), // 128.0.0.0/1
            ],
            IpAddr::V6(_) => V6_SPLIT_PREFIXES,
        };

        for (prefix, prefix_len) in prefixes {
            // AF_INET6 routes are on-link on the Wintun adapter: the next
            // hop must be the unspecified address (`::`). Using the TUN's
            // IPv4 address as gateway for a v6 destination fails with
            // ERROR_INVALID_PARAMETER (family mismatch).
            let next_hop = match prefix {
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                IpAddr::V4(_) => self.tun_addr,
            };
            windows_route::route_add(prefix, prefix_len, iface_index, next_hop)
                .map_err(|e| {
                    format!(
                        "route add {prefix}/{prefix_len} failed (Win32 error {e})"
                    )
                })?;
            // Record only after a successful install so cleanup stays exact.
            self.installed_routes.push(InstalledRoute {
                prefix,
                prefix_len,
                iface_index,
                next_hop,
            });
        }

        log::info!(
            "Windows TUN split-default routes installed on {} \
             (ifindex {iface_index}, gateway {})",
            self.iface_name,
            self.tun_addr
        );

        // v6 plane decision (only when the primary address is v4 — a v6
        // primary address already installed the v6 split above):
        // `tun.addr6` → dual-stack capture routes; unset → the leak guard
        // evaluates the physical interfaces.
        if matches!(self.tun_addr, IpAddr::V4(_)) {
            if self.v6_addr.is_some() {
                self.install_v6_capture_routes(iface_index)?;
            } else {
                self.reconcile_v6_guard();
            }
        }

        // v6-primary tunnel: the v4 split above only runs for a v4-capable
        // tunnel, so on a dual-stack machine IPv4 would bypass the TUN (and the
        // rules engine — STUN/WebRTC) entirely. The v4 leak guard captures it
        // into the TUN instead (mirror of the v6 block above).
        if matches!(self.tun_addr, IpAddr::V6(_)) {
            self.reconcile_v4_guard();
        }

        // DNS hijack host routes: the on-link subnet route beats the /1
        // funnel for LAN/ISP resolvers, so each system DNS server gets a
        // /32 or /128 into the TUN (see install_dns_hijack_routes).
        // Best-effort: a failure leaves DNS leaky but functional.
        self.install_dns_hijack_routes(iface_index);

        // No system-DNS change: the split routes already funnel every
        // udp/53 packet into the TUN, where the handler intercepts it by
        // port (see module docs for why pointing the system resolver at the
        // TUN's own address is broken on Windows).

        Ok(())
    }

    /// Remove all installed routes — split-default, dual-stack capture and
    /// leak-guard alike — using the remembered prefix/iface/next-hop
    /// parameters for exact deletion (`route_delete` treats a missing route
    /// as success). Guard removal runs unconditionally: the watcher can
    /// install it midway through a session even when no split-default
    /// routes were ever created (macos.rs:808-812 rationale).
    pub fn cleanup_routing(&mut self) {
        self.remove_guard_routes();
        self.remove_v4_guard_routes();
        self.remove_dns_routes();
        for route in self.v6_routes.drain(..) {
            if let Err(e) = windows_route::route_delete(
                route.prefix,
                route.prefix_len,
                route.iface_index,
                route.next_hop,
            ) {
                log::warn!(
                    "Windows TUN v6 route delete {}/{} failed (Win32 error {})",
                    route.prefix,
                    route.prefix_len,
                    e
                );
            }
        }
        if !self.installed_routes.is_empty() {
            for route in self.installed_routes.drain(..) {
                if let Err(e) = windows_route::route_delete(
                    route.prefix,
                    route.prefix_len,
                    route.iface_index,
                    route.next_hop,
                ) {
                    log::warn!(
                        "Windows TUN route delete {}/{} failed (Win32 error {})",
                        route.prefix,
                        route.prefix_len,
                        e
                    );
                }
            }
            log::info!("Windows TUN routes removed");
        }
    }

    /// Enable TUN routing (install split-default routes).
    /// Idempotent: no-op if already enabled. Used by the runtime
    /// `tun_routing_enable` API; the TUN interface itself stays up.
    pub fn enable_routing(&mut self) -> Result<(), String> {
        if !self.installed_routes.is_empty() {
            return Ok(());
        }
        self.setup_routing(&[])
    }

    /// Disable TUN routing (remove routes, capture routes, guard and DNS
    /// hijack). Idempotent: no-op if nothing is installed. The TUN interface
    /// stays up.
    pub fn disable_routing(&mut self) {
        if self.installed_routes.is_empty()
            && self.v6_routes.is_empty()
            && self.guard_routes.is_empty()
            && self.v4_guard_routes.is_empty()
            && self.dns_routes.is_empty()
        {
            return;
        }
        self.cleanup_routing()
    }

    /// Whether TUN routing (split-default routes) is currently active.
    pub fn is_routing_enabled(&self) -> bool {
        !self.installed_routes.is_empty()
    }
}

/// Whether an IPv4 address is a global unicast — the v4 leak guard's
/// trigger predicate ("the physical interface carries a routable v4
/// address"). Private (NAT'd) space included: it still means routable
/// connectivity that could leak past the TUN. Excludes loopback (127/8),
/// link-local (169.254/16), unspecified, multicast (224/4), broadcast
/// (255.255.255.255) and TEST-NET-1 (192.0.2.0/24 — where the guard
/// address `V4_GUARD_TUN_ADDR` lives). Pure and unit-testable, mirroring
/// `is_global_v6` in platform/mod.rs.
pub(crate) fn is_global_v4(ip: Ipv4Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.octets().starts_with(&[192, 0, 2])
}

/// True when any adapter except the TUN's own carries a global unicast v4
/// address — the v4 leak-guard trigger. Mirror of
/// `windows_route::physical_iface_global_v6`, family-swapped, reusing the
/// same `GetAdaptersAddresses` enumeration; the address-space exclusions
/// live in [`is_global_v4`].
fn physical_iface_global_v4(tun_ifindex: Option<u32>) -> bool {
    windows_route::collect_adapter_addresses().into_iter().any(|a| {
        Some(a.ifindex) != tun_ifindex
            && a.addrs.iter().any(|ip| {
                matches!(ip, IpAddr::V4(v4) if is_global_v4(*v4))
            })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_v4_on_physical_iface_is_detected() {
        // Private LAN space still means routable (NAT'd) connectivity.
        for text in ["192.168.50.30", "100.66.12.33", "223.5.5.5", "10.0.0.5"] {
            let ip: Ipv4Addr = text.parse().unwrap();
            assert!(is_global_v4(ip), "{text} must be global");
        }
    }

    #[test]
    fn loopback_link_local_multicast_and_test_net_are_not_global() {
        for text in [
            "127.0.0.1",       // loopback
            "169.254.77.9",    // link-local
            "0.0.0.0",         // unspecified
            "224.0.0.251",     // multicast (mDNS)
            "255.255.255.255", // broadcast
            "192.0.2.1",       // TEST-NET-1 (the guard address)
            "192.0.2.99",      // TEST-NET-1, other host
        ] {
            let ip: Ipv4Addr = text.parse().unwrap();
            assert!(!is_global_v4(ip), "{text} must not be global");
        }
    }
}
