//! macOS-specific TUN route management.
//!
//! Uses `route` and `pfctl` commands to manage routing and DNS hijacking.
//! Unlike Linux's rtnetlink approach, macOS keeps it simple with shell commands.

use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::Ipv6Addr;
use std::net::SocketAddr;
use std::process::Command;
use std::process::Stdio;
use std::time::Duration;
use std::time::Instant;
use tokio::io::AsyncBufReadExt;

const ROUTE_ECHO_SUPPRESSION: Duration = Duration::from_secs(10);
/// IPv6 prefixes covered by the leak guard: ::/1 + 8000::/1 = the entire
/// IPv6 unicast space. The same pair doubles as the split-default capture
/// for a dual-stack tunnel — reject routes when the tunnel is v4-only,
/// regular TUN routes when the tunnel has a v6 address.
const V6_GUARD_ROUTES: [&str; 2] = ["::/1", "8000::/1"];

/// IPv4 prefixes covered by the leak guard: 0.0.0.0/1 + 128.0.0.0/1 = the
/// entire IPv4 space. Unlike the v6 pair, these never double as anything
/// else — v4 split routes for a v4-capable tunnel are installed with the
/// tunnel's own address; the guard only uses the TEST-NET-1 gateway.
const V4_GUARD_ROUTES: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];

/// The project's ULA aggregate (`fdfe::/16`): covers the fake-ip v6 pool
/// default (`fdfe:dcba:9876::/64`), the v6-primary DNS address
/// (`fdfe:dcba:9876::2`) and the guard ULA (`fdfe:dcba:9877::1`). A /16
/// gateway route to the TUN beats macOS's interface-scoped `::/1` clone on
/// every physical interface (longer prefix wins) — without it the scoped
/// clone captures in-subnet fake-ips/DNS and NDP-hangs them (utun has no
/// NDP). Custom `addr6`/`fakeip_inet6_range` values outside `fdfe::/16`
/// need their own route; the shipped defaults are all inside.
const V6_PROJECT_ROUTE: &str = "fdfe::/16";
static RECENT_ROUTE_COMMAND_PIDS: std::sync::Mutex<Vec<(u32, Instant)>> =
    std::sync::Mutex::new(Vec::new());
static NETWORK_DIAGNOSTICS_LAST: std::sync::Mutex<Option<Instant>> =
    std::sync::Mutex::new(None);

/// `route` arguments (without the `route` binary and operation prefix) for
/// the v6 split-default pair as **gateway routes**:
/// `route -n add -inet6 ::/1 <tun_v6>` — the TUN's own v6 address plays the
/// gateway role (utun is point-to-point). Shared by setup / reconcile /
/// cleanup so the add and delete shapes stay symmetric; unit tests pin the
/// exact arguments. Callers prepend the family flag (`-inet6`) plus the
/// operation (`-n add` / `-n delete` / `-n replace`).
///
/// Why a gateway and not `-interface`: interface routes carry RTF_CLONING,
/// and macOS clones from them at lookup time — observed in the field as a
/// `fdfe:dcba:9876::/64 → en0` clone (the default interface wins the clone)
/// that outranked the `::/1` capture route itself and swallowed every
/// fake-ip v6 / DNS packet. A gateway route is not cloning: lookups keep
/// matching `::/1` and the packet is handed to the utun gateway. The DAD
/// window right after the address add is covered by reconcile retries.
fn v6_split_route_args(tun_v6: &str) -> Vec<Vec<String>> {
    V6_GUARD_ROUTES
        .iter()
        .map(|dest| vec![dest.to_string(), tun_v6.to_string()])
        .collect()
}

/// [`v6_split_route_args`] for the v4 leak guard: the guard-only TEST-NET-1
/// address (`V4_GUARD_TUN_ADDR`, put on the TUN by `TunInbound::new`) plays
/// the gateway role. Shared by setup / reconcile / cleanup so the add and
/// delete shapes stay symmetric; unit tests pin the exact arguments.
/// Callers prepend the family flag (`-inet`) plus the operation (`-n add` /
/// `-n delete`).
///
/// Why a gateway and not `-interface`: interface routes carry RTF_CLONING,
/// and macOS clones from them at lookup time — see `v6_split_route_args`
/// (an `-interface` route cloned a /64 -> en0 in the field and outranked
/// the capture route itself). A gateway route is not cloning: lookups keep
/// matching the /1 and the packet is handed to the utun gateway.
fn v4_split_route_args(guard_v4: &str) -> Vec<Vec<String>> {
    V4_GUARD_ROUTES
        .iter()
        .map(|dest| vec![dest.to_string(), guard_v4.to_string()])
        .collect()
}

/// Route manager for macOS TUN interface.
///
/// Manages:
/// - Default route via TUN (using 0.0.0.0/1 + 128.0.0.0/1 split trick)
/// - DNS hijacking via pfctl rdr (port 53 → 1053)
/// - Bypass for the TUN's own outbound traffic
pub struct MacosTunManager {
    pub iface_name: String,
    pub tun_addr: IpAddr,
    /// Secondary IPv6 interface address (`tun.addr6`, or `tun_addr` itself
    /// when it is an IPv6 CIDR). `None` keeps the tunnel v4-only and lets
    /// the leak guard reject v6 at the routing layer.
    v6_addr: Option<Ipv6Addr>,
    /// Prefix length for `v6_addr`.
    v6_prefix: u8,
    /// Whether we installed pf bypass rules (for cleanup).
    pf_bypass_installed: bool,
    /// Whether we installed pf DNS hijack rules (for cleanup).
    pf_rules_installed: bool,
    /// Whether we installed routes.
    routes_installed: bool,
    /// Whether the v6 split-default routes (TUN capture, not leak-guard
    /// reject) are installed.
    v6_routes_installed: bool,
    /// Original default gateway (if captured).
    original_gateway: Option<IpAddr>,
    /// Original physical interface (en0/en1/…, if captured).
    physical_iface: Option<String>,
    /// Whether DNS hijacking is active (copied from config at startup).
    auto_hijack: bool,
    /// Whether the v6 leak-guard reject routes are installed.
    v6_guard_installed: bool,
    /// Whether the v4 leak-guard capture routes are installed.
    v4_guard_installed: bool,
    /// Whether fake-ip mode is enabled (only set system DNS when fakeip is on).
    fakeip_enabled: bool,
    /// Original system DNS servers (saved for cleanup).
    original_dns: Option<Vec<String>>,
    /// Network service name (e.g. "Wi-Fi") for DNS restore.
    network_service: Option<String>,
    /// Whether system DNS was modified and still needs restoration.
    system_dns_modified: bool,
}

impl MacosTunManager {
    pub fn new(iface_name: String, tun_addr: IpAddr, auto_hijack: bool) -> Self {
        Self {
            iface_name,
            tun_addr,
            v6_addr: None,
            v6_prefix: 64,
            pf_bypass_installed: false,
            pf_rules_installed: false,
            routes_installed: false,
            v6_routes_installed: false,
            original_gateway: None,
            physical_iface: None,
            auto_hijack,
            v6_guard_installed: false,
            v4_guard_installed: false,
            fakeip_enabled: false,
            original_dns: None,
            network_service: None,
            system_dns_modified: false,
        }
    }

    /// Set whether fake-ip DNS mode is enabled.
    /// When true, setup_routing will set system DNS to public IPs so that
    /// DNS queries go through TUN and get fake-ip responses.
    /// When false, system DNS is left untouched (DNS may leak but this is
    /// expected when fake-ip is disabled).
    pub fn set_fakeip_enabled(&mut self, enabled: bool) {
        self.fakeip_enabled = enabled;
    }

    /// Set the tunnel's IPv6 address (`tun.addr6`). When set, the TUN
    /// interface gets the address via tun_rs (`add_address_v6` ioctl)
    /// and `::/1` + `8000::/1` point at the TUN instead of the leak guard's
    /// reject routes.
    pub fn set_v6_addr(&mut self, v6: Option<Ipv6Addr>, prefix: u8) {
        self.v6_addr = v6;
        self.v6_prefix = prefix;
    }

    /// The interface's IPv4 address, when the tunnel is v4-capable.
    fn v4_addr(&self) -> Option<Ipv4Addr> {
        match self.tun_addr {
            IpAddr::V4(v4) => Some(v4),
            IpAddr::V6(_) => None,
        }
    }

    /// Install the IPv6 leak-guard capture routes.
    ///
    /// `::/1` and `8000::/1` cover the whole v6 space; per-interface link-local
    /// routes (fe80::/64) are more specific and keep working, so NDP, mDNS and
    /// other local v6 services are unaffected.
    ///
    /// Shape: direct interface routes (`-interface utunX`), same as the
    /// dual-stack capture routes — the earlier `-reject` shape is rejected
    /// by the kernel with EINVAL (`::` alone is the unspecified address and
    /// a gateway-less reject route is not acceptable), which left the guard
    /// silently absent. Packets captured by these routes reach the TUN
    /// handler, which answers them with a synthesized ICMPv6 no-route — the
    /// same capture-into-TUN mechanism Windows and Android use.
    fn install_v6_guard_routes(&mut self) {
        let mut any_failed = false;
        // Gateway: the guard-only ULA that TunInbound::new put on the TUN
        // (an address-less interface cannot carry AF_INET6 routes at all).
        let guard_gw = crate::inbound::tun::V6_GUARD_TUN_ADDR.to_string();
        for args in v6_split_route_args(&guard_gw) {
            if let Err(e) = run_route_args(&["-n", "add", "-inet6"], &args) {
                any_failed = true;
                log::warn!(
                    "macOS v6 leak guard: add {:?} failed: {e}",
                    args.join(" ")
                );
            }
        }
        self.v6_guard_installed = !any_failed;
        if any_failed {
            log::warn!("macOS v6 leak guard: capture routes incomplete — \
             v6 may leak until the next reconcile");
        } else {
            log::warn!(
                "macOS v6 leak guard: capture routes installed (::/1 + 8000::/1 \
                 → TUN, handler answers ICMPv6 no-route) — the physical network \
                 has global IPv6 but the tunnel is IPv4-only, so IPv6 is \
                 contained to prevent leaks"
            );
        }
    }

    /// Remove the IPv6 leak-guard reject routes (cleanup, or the physical
    /// network lost global IPv6 again).
    fn remove_v6_guard_routes(&mut self) {
        if !self.v6_guard_installed {
            return;
        }
        for dest in V6_GUARD_ROUTES {
            let _ = run_route_cmd(&["-n", "delete", "-inet6", dest]);
        }
        self.v6_guard_installed = false;
        log::info!("macOS v6 leak guard: reject routes removed");
    }

    /// Install the IPv4 leak-guard capture routes.
    ///
    /// `0.0.0.0/1` and `128.0.0.0/1` cover the whole v4 space; the LAN
    /// bypass routes (172.16/12, 192.168/16, 169.254/16, 224/4) are more
    /// specific and keep winning, so LAN, mDNS and other local v4 services
    /// are unaffected. Packets captured by these routes reach the TUN
    /// handler, which answers them with a synthesized ICMPv4
    /// net-unreachable — the same capture-into-TUN mechanism the v6 guard
    /// uses.
    fn install_v4_guard_routes(&mut self) {
        let mut any_failed = false;
        // Gateway: the guard-only TEST-NET-1 address that TunInbound::new
        // put on the TUN (an address-less interface cannot carry AF_INET
        // routes at all).
        let guard_gw = crate::inbound::tun::V4_GUARD_TUN_ADDR.to_string();
        for args in v4_split_route_args(&guard_gw) {
            if let Err(e) = run_route_args(&["-n", "add", "-inet"], &args) {
                any_failed = true;
                log::warn!(
                    "macOS v4 leak guard: add {:?} failed: {e}",
                    args.join(" ")
                );
            }
        }
        self.v4_guard_installed = !any_failed;
        if any_failed {
            log::warn!("macOS v4 leak guard: capture routes incomplete — \
             IPv4 may leak until the next reconcile");
        } else {
            log::warn!(
                "macOS v4 leak guard: capture routes installed (0.0.0.0/1 + \
                 128.0.0.0/1 → TUN, handler answers ICMPv4 net-unreachable) — \
                 the tunnel is v6-primary, so IPv4 is contained — \
                 WebRTC/STUN over IPv4 cannot bypass the rules engine"
            );
        }
    }

    /// Remove the IPv4 leak-guard capture routes (cleanup, or the physical
    /// network lost global IPv4 again).
    fn remove_v4_guard_routes(&mut self) {
        if !self.v4_guard_installed {
            return;
        }
        for dest in V4_GUARD_ROUTES {
            let _ = run_route_cmd(&["-n", "delete", "-inet", dest]);
        }
        self.v4_guard_installed = false;
        log::info!("macOS v4 leak guard: capture routes removed");
    }

    // Interface addressing is fully handled by tun_rs at creation time
    // (v4 via the builder's SIOCAIFADDR, v6 via `add_address_v6`'s
    // siocaifaddr_in6 ioctl — see `TunInbound::new`), so there is no
    // setup_interface step anymore; this manager only owns routing,
    // DNS and the leak guard.

    /// Install routes to capture traffic via the TUN interface.
    ///
    /// Uses the split-default-route trick: install two /1 routes
    /// (0.0.0.0/1 and 128.0.0.0/1) that are more specific than the
    /// default 0.0.0.0/0 route, so all traffic goes through TUN without
    /// touching the original default route. A dual-stack tunnel does the
    /// same for IPv6 (::/1 + 8000::/1); a v4-only tunnel installs reject
    /// routes there instead (the leak guard).
    pub fn setup_routing(
        &mut self, auto_hijack: bool, _bypass_ips: &[String],
    ) -> Result<(), String> {
        // Save original default gateway for reference.
        self.original_gateway = get_default_gateway();
        self.physical_iface = default_physical_iface();

        // Find the actual TUN interface name for -ifscope.
        let tun_iface = find_tun_interface_name();
        log::info!("TUN interface for ifscope: {tun_iface}");

        // Install split default routes for IPv4 — only when the tunnel is
        // v4-capable (a v6 `tun.addr` has no v4 gateway to point at).
        // NO -ifscope: scoped routes are only used for IP_BOUND_IF traffic,
        // general traffic would bypass TUN entirely. Instead, rely on the
        // host route for TUN address (below) to make IP_BOUND_IF work:
        // the host route makes the gateway (10.0.0.1) resolve to utun4,
        // so IP_BOUND_IF=en0 ignores split routes (output=utun4).
        if let Some(v4) = self.v4_addr() {
            let tun_addr_str = v4.to_string();
            run_route_cmd(&["-n", "add", "-net", "0.0.0.0/1", &tun_addr_str])?;

            run_route_cmd(&["-n", "add", "-net", "128.0.0.0/1", &tun_addr_str])?;
        } else if physical_iface_global_v4() {
            // v4 leak guard for a v6-primary tunnel: the physical network
            // almost always has global IPv4, which would bypass the tunnel
            // (and the rules engine — STUN/WebRTC) entirely. Capture routes
            // fail it fast at the handler with ICMPv4 net-unreachable
            // instead. (mirror of the v6 branch)
            self.install_v4_guard_routes();
        }

        // IPv6 half. With a tunnel v6 address, ::/1 + 8000::/1 point into
        // the TUN (the v6 analog of the v4 split trick) so fake-ip v6
        // answers are reachable and v6 traffic is proxied. Without one, the
        // tunnel is v4-only: make IPv6 fail fast instead of leaking.
        //
        // The leak-guard case: the TUN only covers IPv4, so any IPv6 the
        // host has connectivity for bypasses the proxy entirely — and
        // Happy Eyeballs makes clients PREFER it the moment the physical
        // interface holds a global address. Reject routes (::/1 +
        // 8000::/1, RTF_REJECT) answer with ICMPv6 unreachable so clients
        // fall back to IPv4 immediately instead of timing out.
        if let Some(v6) = self.v6_addr {
            let v6_str = v6.to_string();
            for args in v6_split_route_args(&v6_str) {
                run_route_args(&["-n", "add", "-inet6"], &args)?;
            }
            // Project ULA aggregate (fdfe::/16 → TUN): out-ranks the
            // interface-scoped `::/1` clones macOS keeps on every physical
            // interface, which would otherwise NDP-hang the fake-ip v6 pool
            // and the v6-primary DNS address (utun has no NDP).
            run_route_args(
                &["-n", "add", "-inet6"],
                &[V6_PROJECT_ROUTE.to_string(), v6_str.clone()],
            )?;
            self.v6_routes_installed = true;
            log::info!(
                "macOS TUN v6 split routes installed ({} + 8000::/1 + {} via {v6})",
                V6_GUARD_ROUTES[0],
                V6_PROJECT_ROUTE
            );
        } else if physical_iface_global_v6() {
            self.install_v6_guard_routes();
        }

        // Bypass routes for private networks so LAN traffic doesn't
        // go through TUN. Without this, local discovery protocols (mDNS,
        // SSDP, NetBIOS) and direct LAN access get proxied unnecessarily.
        for subnet in &[
            // NOTE: 10.0.0.0/8 is excluded because the TUN address (10.0.0.1)
            // is in this range. If we add a bypass route for it, IP_BOUND_IF
            // can't bypass the split routes (gateway 10.0.0.1 resolves via
            // en0 instead of utun4). LAN traffic to 10.x.x.x will go through
            // TUN, which is acceptable for most setups.
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "224.0.0.0/4",
        ] {
            // Use the original gateway as the next-hop for private subnets.
            if let Some(gw) = self.original_gateway {
                let _ = run_route_cmd(&[
                    "-n",
                    "add",
                    "-net",
                    subnet,
                    &gw.to_string(),
                ]);
            } else {
                // No gateway found - add direct interface route via default route.
                let _ = run_route_cmd(&[
                    "-n",
                    "add",
                    "-net",
                    subnet,
                    "-interface",
                    self.physical_iface.as_deref().unwrap_or("en0"),
                ]);
            }
        }

        // Add a host route for the TUN address via the TUN interface.
        // Without this, the bypass route for 10.0.0.0/8 routes the TUN
        // address (10.0.0.1) via en0, making IP_BOUND_IF ineffective
        // (split routes' gateway resolves via en0, not utun).
        // The host route (/32) is more specific than the /8 bypass route.
        if let Err(e) = run_route_cmd(&[
            "-n",
            "add",
            "-host",
            &self.tun_addr.to_string(),
            "-interface",
            &tun_iface,
        ]) {
            log::warn!(
                "failed to add host route {} via {}: {}",
                self.tun_addr,
                tun_iface,
                e
            );
        } else {
            log::info!("Added host route {} via {}", self.tun_addr, tun_iface);
        }
        // Add default routes scoped to en0 for IP_BOUND_IF.
        // macOS IP_BOUND_IF may require scoped routes to find a path.
        if let Some(gw) = self.original_gateway {
            let gw_s = gw.to_string();
            let iface = self.physical_iface.as_deref().unwrap_or("en0");
            let v4_ok = run_route_cmd(&[
                "-n",
                "add",
                "-net",
                "0.0.0.0/1",
                "-ifscope",
                iface,
                &gw_s,
            ])
            .is_ok();
            let v4b_ok = run_route_cmd(&[
                "-n",
                "add",
                "-net",
                "128.0.0.0/1",
                "-ifscope",
                iface,
                &gw_s,
            ])
            .is_ok();
            if v4_ok && v4b_ok {
                log::info!("Added {iface}-scoped default routes via {gw_s}");
            } else {
                log::warn!(
                    "failed to add {iface}-scoped default routes via {gw_s} \
                     (0.0.0.0/1: {}, 128.0.0.0/1: {}) — bypass sockets that \
                     rely on scoped lookups may hit the TUN capture routes",
                    if v4_ok { "ok" } else { "FAILED" },
                    if v4b_ok { "ok" } else { "FAILED" }
                );
            }
        }

        crate::outbound::common::refresh_macos_physical_iface_cache();

        self.routes_installed = true;
        log::info!(
            "macOS TUN routes installed via {} (gateway was {:?})",
            self.iface_name,
            self.original_gateway
        );

        // Install the minimal PF rules required by TUN mode.
        // Direct outbound traffic uses IP_BOUND_IF with scoped routes.
        self.setup_bypass_pf()?;

        // DNS hijacking: set system DNS to a public IP so mDNSResponder
        // sends queries to a public address (not the router). These queries
        // flow through TUN split routes and are intercepted by the TUN
        // handler's dst_port==53 check. Also install pf rdr for LAN DNS as
        // a fallback for apps that hardcode router DNS.
        if auto_hijack {
            // Only set system DNS when fake-ip is enabled. In fake-ip mode,
            // DNS queries are answered locally (fake IP allocated), so
            // redirecting system DNS through TUN is safe and prevents leaks.
            // When fake-ip is disabled, DNS queries need real upstream
            // resolution — setting system DNS to a public IP would force
            // all DNS through TUN, which breaks if the proxy outbound
            // doesn't support UDP relay (e.g. SS with obfs plugin).
            if self.fakeip_enabled {
                self.setup_system_dns()?;
            }
            self.setup_dns_hijack()?;
        }

        Ok(())
    }

    /// Set system DNS servers to public IPs so DNS queries route through
    /// TUN instead of the LAN bypass route to the router.
    ///
    /// macOS `mDNSResponder` sends DNS queries to the configured system DNS
    /// server. When the system DNS is the router (e.g. 192.168.50.1), the
    /// LAN bypass route (192.168.0.0/16 → physical gateway) takes precedence
    /// over TUN split routes, so DNS queries never reach TUN.
    ///
    /// By setting the system DNS to a public IP (e.g. 223.5.5.5), DNS queries
    /// match the TUN split route (0.0.0.0/1 or 128.0.0.0/1 → 10.0.0.1) and
    /// are intercepted by the TUN handler's dst_port==53 check.
    ///
    /// The proxy's own DNS queries use IP_BOUND_IF to bypass TUN, so they
    /// are not affected.
    fn setup_system_dns(&mut self) -> Result<(), String> {
        // Find the active network service (e.g. "Wi-Fi").
        //
        // Strategy: use `route -n get default` to find the default interface
        // (e.g. en0), then map it to a network service name via
        // `networksetup -listallhardwareports`. This reliably picks the
        // primary interface regardless of connection type (Wi-Fi, Ethernet,
        // USB tethering, etc.). Falls back to iterating services by IPv4.
        let service = self.find_primary_network_service();

        let Some(service) = service else {
            log::warn!("DNS hijack: could not find active network service");
            return Ok(());
        };
        log::info!("DNS hijack: active network service: {service}");

        // Save original DNS servers.
        let original = run_networksetup_cmd(&["-getdnsservers", &service]);
        let original_dns: Vec<String> =
            if original.contains("There aren't any DNS Servers set") {
                Vec::new()
            } else {
                original
                    .lines()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            };
        self.original_dns = Some(original_dns.clone());
        self.network_service = Some(service.clone());

        // Set system DNS to public IPs. These addresses will route through
        // TUN split routes and be intercepted by the TUN handler.
        // Using 223.5.5.5 and 114.114.114.114 (Alibaba DNS) as they are
        // fast public resolvers in China. The actual resolution is handled
        // by anywhere's DNS engine (direct upstream), not these IPs directly.
        // The DNS addresses must route through the TUN to be intercepted by
        // the handler (dst_port 53, family-agnostic), so they are scoped to
        // the tunnel's family: a v4 tunnel uses public v4 IPs; a v6-primary
        // tunnel (NO v4 capture routes) uses the TUN's gateway-style v6
        // next address — otherwise DNS queries bypass the hijack entirely
        // and fake-ip never comes up on that mode.
        let dns_servers: Vec<String> = match self.tun_addr {
            IpAddr::V6(v6) => vec![
                crate::inbound::tun::next_addr_v6(v6).to_string(),
            ],
            IpAddr::V4(_) => vec![
                "223.5.5.5".to_string(),
                "114.114.114.114".to_string(),
            ],
        };
        let dns_log = dns_servers.join(", ");
        let set_dns_result = Command::new("networksetup")
            .args(
                ["-setdnsservers", &service]
                    .into_iter()
                    .chain(dns_servers.iter().map(String::as_str)),
            )
            .output();
        let set_dns_success = set_dns_result
            .as_ref()
            .is_ok_and(|output| output.status.success());
        if set_dns_success {
            self.system_dns_modified = true;
        } else {
            log::warn!("DNS hijack: failed to set system DNS servers");
        }
        log::info!(
            "DNS hijack: system DNS set to {dns_log} (was {:?})",
            original_dns
        );

        // Flush DNS cache so mDNSResponder picks up the new servers.
        let _ = Command::new("dscacheutil").arg("-flushcache").output();
        let _ = Command::new("killall")
            .arg("-HUP")
            .arg("mDNSResponder")
            .output();

        Ok(())
    }

    /// Restore original system DNS servers.
    fn restore_system_dns(&mut self) {
        if !self.system_dns_modified {
            return;
        }
        let Some(ref service) = self.network_service else {
            return;
        };
        let Some(ref original) = self.original_dns else {
            return;
        };

        if original.is_empty() {
            // Clear DNS (back to DHCP-assigned): pass no server args.
            let _ = Command::new("networksetup")
                .args(["-setdnsservers", service])
                .output();
        } else {
            let mut args = vec!["-setdnsservers".to_string(), service.clone()];
            args.extend(original.iter().cloned());
            let _ = Command::new("networksetup").args(&args).output();
        }
        log::info!("DNS hijack: system DNS restored to {:?}", original);
        self.system_dns_modified = false;

        // Flush DNS cache.
        let _ = Command::new("dscacheutil").arg("-flushcache").output();
        let _ = Command::new("killall")
            .arg("-HUP")
            .arg("mDNSResponder")
            .output();
    }

    /// Find the primary network service name by looking up the default
    /// route's interface and mapping it via `networksetup -listallhardwareports`.
    /// Falls back to iterating services for one with a real IPv4 address.
    fn find_primary_network_service(&self) -> Option<String> {
        // 1. Get the default route's interface (e.g. "en0").
        let route_output = Command::new("route")
            .args(["-n", "get", "default"])
            .output()
            .ok()?;
        let route_str = String::from_utf8_lossy(&route_output.stdout);
        let iface: Option<&str> = route_str
            .lines()
            .map(|l| l.trim())
            .find_map(|l| l.strip_prefix("interface:").map(|s| s.trim()));

        if let Some(iface) = iface {
            log::debug!("DNS hijack: default route interface: {iface}");
            // 2. Map interface (en0) → hardware port name (Wi-Fi) via
            // `networksetup -listallhardwareports` which outputs:
            //   Hardware Port: Wi-Fi
            //   Device: en0
            //   Ethernet Address: ...
            let hw_output = run_networksetup_cmd(&["-listallhardwareports"]);
            let mut last_port: Option<String> = None;
            for line in hw_output.lines() {
                let line = line.trim();
                if let Some(rest) = line.strip_prefix("Hardware Port:") {
                    last_port = Some(rest.trim().to_string());
                } else if line.strip_prefix("Device:").map(|s| s.trim())
                    == Some(iface)
                    && let Some(port) = &last_port {
                        // Verify this service has a real IPv4 address.
                        let info = run_networksetup_cmd(&["-getinfo", port]);
                        let has_ipv4 = info.lines().any(|l| {
                            l.trim().starts_with("IP address")
                                && !l.contains("none")
                        });
                        if has_ipv4 {
                            return Some(port.clone());
                        }
                    }
            }
        }

        // 3. Fallback: iterate services, find first with real IPv4.
        log::debug!("DNS hijack: falling back to service iteration");
        run_networksetup_cmd(&["-listallnetworkservices"])
            .lines()
            .filter(|l| {
                !l.is_empty()
                    && !l.starts_with('*')
                    && !l.starts_with("An asterisk")
            })
            .find(|l| {
                let info = run_networksetup_cmd(&["-getinfo", l]);
                info.lines().any(|line| {
                    line.trim().starts_with("IP address")
                        && !line.contains("none")
                })
            })
            .map(|s| s.trim().to_string())
    }

    /// Install the minimal PF rules required by TUN mode.
    ///
    /// Direct outbound traffic uses IP_BOUND_IF with scoped physical routes.
    /// PF `route-to` is deliberately avoided because it can black-hole after
    /// macOS Deep Idle reinitializes the physical interface.
    ///
    fn setup_bypass_pf(&mut self) -> Result<(), String> {
        let en0_ip = match get_en0_ipv4() {
            Some(ip) => ip,
            None => {
                log::warn!("No en0 IPv4 found; skipping pf bypass");
                return Ok(());
            },
        };
        let gw_str = match &self.original_gateway {
            Some(gw) => gw.to_string(),
            None => {
                log::warn!("No default gateway found; skipping pf bypass");
                return Ok(());
            },
        };

        let iface = default_physical_iface().unwrap_or_else(|| "en0".to_string());

        // Read existing /etc/pf.conf and insert our rules directly
        // into the main ruleset (not via anchor). Anchor-based route-to
        // doesn't work reliably for route-to rules — the rule loads but
        // packets don't get redirected. Direct main-ruleset rules work.
        let existing_pf = std::fs::read_to_string("/etc/pf.conf")
            .unwrap_or_else(|_| String::new());

        // Find the actual TUN interface name. The tun crate creates a utun
        // device but doesn't expose the name. Reuse find_tun_interface_name
        // to avoid a duplicate ifconfig fork.
        let tun_iface = find_tun_interface_name();
        log::info!("TUN interface detected: {tun_iface}");
        log::info!(
            "setup_bypass_pf: tun_iface={tun_iface}, en0_ip={en0_ip}, gw={gw_str}, iface={iface}"
        );

        // Keep PF free of route-to rules. Direct sockets use IP_BOUND_IF and
        // scoped physical routes instead; route-to can black-hole after deep
        // idle when macOS reinitializes the physical interface.
        let nat_rule = "";
        let filter_rules = "pass out quick on lo0 inet proto { tcp udp } keep state\n".to_string();

        // Insert nat rule before filtering section, filter rules after load anchor.
        let mut combined = String::new();
        for line in existing_pf.lines() {
            if line == "anchor \"com.apple/*\""
                && !existing_pf.contains("anywhere_nat")
            {
                combined.push_str("# anywhere nat rule (translation)\n");
                combined.push_str(nat_rule);
            }
            combined.push_str(line);
            combined.push('\n');
            if line.starts_with("load anchor \"com.apple\"")
                && !existing_pf.contains("anywhere_bypass") {
                    combined.push_str("# anywhere bypass rules (filtering)\n");
                    combined.push_str(&filter_rules);
                }
        }

        std::fs::write(
            "/tmp/anywhere_bypass.pf",
            format!("{nat_rule}{filter_rules}"),
        )
        .map_err(|e| format!("Failed to write bypass rules: {e}"))?;

        // Write the combined pf.conf and load it.
        std::fs::write("/tmp/anywhere_combined.pf", &combined)
            .map_err(|e| format!("Failed to write combined pf.conf: {e}"))?;

        // Disable pf first to avoid "DIOCADDRULE: Resource busy".
        let _ = run_pfctl_cmd(&["-d"]);

        log::debug!("Loading pf ruleset (combined with bypass + DNS anchors)");
        run_pfctl_cmd(&["-f", "/tmp/anywhere_combined.pf"])?;

        // Ensure pf is enabled.
        let _ = run_pfctl_cmd(&["-E"]);

        self.pf_bypass_installed = true;
        log::info!(
            "macOS PF bypass installed: lo0 state rules only (tun_iface={tun_iface})"
        );
        Ok(())
    }

    /// Set up DNS hijacking: redirect LAN DNS traffic to the loopback
    /// listener using pfctl rdr rules.
    ///
    /// Only redirect UDP port 53 traffic destined to private/LAN ranges
    /// (192.168.0.0/16, 172.16.0.0/12, 10.0.0.0/8). This covers the common
    /// case where the system DNS server is the router (e.g. 192.168.50.1)
    /// and that traffic bypasses TUN via LAN bypass routes.
    ///
    /// DNS queries to public IPs (e.g. 223.5.5.5) are NOT redirected here —
    /// they flow through TUN split routes and are intercepted by the TUN
    /// handler's `dst_port == 53` check.
    ///
    /// The proxy's own DNS queries (resolve_direct_udp) target public IPs
    /// (223.5.5.5, 114.114.114.114) and use IP_BOUND_IF to bypass TUN, so
    /// they are not caught by this rdr (not in LAN ranges).
    ///
    /// This avoids the need for `no rdr from <en0_ip>` which was too broad
    /// and exempted ALL local DNS traffic, causing DNS leaks.
    fn setup_dns_hijack(&mut self) -> Result<(), String> {
        let dns_rules = format!(
            "rdr pass inet proto udp from any to 192.168.0.0/16 port 53 -> 127.0.0.1 port {hijack_port}\n\
             rdr pass inet proto udp from any to 172.16.0.0/12 port 53 -> 127.0.0.1 port {hijack_port}\n\
             rdr pass inet proto udp from any to 10.0.0.0/8 port 53 -> 127.0.0.1 port {hijack_port}\n",
            hijack_port = crate::dns::DNS_REDIRECT_PORT,
        );

        // Read the current combined pf.conf and insert DNS rdr rules.
        // rdr is a translation rule — must come BEFORE filter rules (pass).
        // pf order: options, normalization, queueing, translation, filtering.
        // We insert rdr rules after the com.apple rdr-anchor line and before
        // the anchor (filtering) line.
        let combined = std::fs::read_to_string("/tmp/anywhere_combined.pf")
            .unwrap_or_else(|_| {
                std::fs::read_to_string("/etc/pf.conf").unwrap_or_default()
            });

        let mut updated = String::new();
        let mut inserted = false;
        for line in combined.lines() {
            // Insert DNS rdr rules right before the filtering section
            // (anchor "com.apple/*" is the first filtering rule).
            if !inserted && line == "anchor \"com.apple/*\"" {
                updated.push_str(&dns_rules);
                inserted = true;
            }
            updated.push_str(line);
            updated.push('\n');
        }
        if !inserted {
            // Fallback: prepend before pass rules.
            let mut done = false;
            let mut tmp = String::new();
            for line in updated.lines() {
                if !done && line.starts_with("pass ") {
                    tmp.push_str(&dns_rules);
                    done = true;
                }
                tmp.push_str(line);
                tmp.push('\n');
            }
            updated = tmp;
        }

        std::fs::write("/tmp/anywhere_combined.pf", &updated)
            .map_err(|e| format!("Failed to write combined pf.conf: {e}"))?;

        // Disable pf, reload, re-enable.
        let _ = run_pfctl_cmd(&["-d"]);
        run_pfctl_cmd(&["-f", "/tmp/anywhere_combined.pf"])?;
        let _ = run_pfctl_cmd(&["-E"]);

        self.pf_rules_installed = true;
        log::info!("macOS DNS hijack installed via pfctl");
        Ok(())
    }

    /// Remove all installed routes and pf rules.
    pub fn cleanup_routing(&mut self) {
        // Remove pf bypass: reload original /etc/pf.conf to flush our rules.
        // Guarded by `pf_bypass_installed` so the second cleanup (from Drop)
        // doesn't run pfctl again — `fork()` is O(RSS) and the double call
        // was a major source of shutdown latency.
        if self.pf_bypass_installed {
            let _ = run_pfctl_cmd(&["-f", "/etc/pf.conf"]);
            let _ = std::fs::remove_file("/tmp/anywhere_bypass.pf");
            let _ = std::fs::remove_file("/tmp/anywhere_dns.pf");
            let _ = std::fs::remove_file("/tmp/anywhere_combined.pf");
            log::info!("macOS pf bypass removed (restored /etc/pf.conf)");
            self.pf_bypass_installed = false;
        }

        if self.pf_rules_installed {
            log::info!("macOS DNS hijack rules removed");
            self.pf_rules_installed = false;
        }

        if self.routes_installed {
            // Delete v4 split routes — only ever installed for a
            // v4-capable tunnel.
            if let Some(v4) = self.v4_addr() {
                let tun_addr_str = v4.to_string();
                let _ = run_route_cmd(&[
                    "-n",
                    "delete",
                    "-net",
                    "0.0.0.0/1",
                    &tun_addr_str,
                ]);
                let _ = run_route_cmd(&[
                    "-n",
                    "delete",
                    "-net",
                    "128.0.0.0/1",
                    &tun_addr_str,
                ]);
            }

            // Delete v6 split routes (symmetric shape with the install).
            if self.v6_routes_installed {
                if let Some(v6) = self.v6_addr {
                    for args in v6_split_route_args(&v6.to_string()) {
                        let _ =
                            run_route_args(&["-n", "delete", "-inet6"], &args);
                    }
                    let _ = run_route_args(
                        &["-n", "delete", "-inet6"],
                        &[V6_PROJECT_ROUTE.to_string(), v6.to_string()],
                    );
                }
                self.v6_routes_installed = false;
            }

            // Delete host route for TUN address.
            let tun_addr_str = self.tun_addr.to_string();
            let _ = run_route_cmd(&["-n", "delete", "-host", &tun_addr_str]);

            // Delete physical-interface-scoped default routes (added for
            // IP_BOUND_IF).
            if let Some(gw) = &self.original_gateway {
                let gw_s = gw.to_string();
                let iface = self.physical_iface.as_deref().unwrap_or("en0");
                let _ = run_route_cmd(&[
                    "-n",
                    "delete",
                    "-net",
                    "0.0.0.0/1",
                    "-ifscope",
                    iface,
                    &gw_s,
                ]);
                let _ = run_route_cmd(&[
                    "-n",
                    "delete",
                    "-net",
                    "128.0.0.0/1",
                    "-ifscope",
                    iface,
                    &gw_s,
                ]);
            }

            // Delete bypass routes (only the ones we actually install).
            for subnet in &[
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "224.0.0.0/4",
            ] {
                let _ = run_route_cmd(&["-n", "delete", "-net", subnet]);
            }

            log::info!("macOS TUN routes removed");
            self.routes_installed = false;
        }

        // Guard removal is its own idempotent step (tracked by
        // `v6_guard_installed` / `v4_guard_installed`), NOT nested in
        // `routes_installed`: the guard installs mid-way through
        // setup_routing, so a later pf/DNS failure can return before
        // routes_installed is ever set.
        self.remove_v6_guard_routes();
        self.remove_v4_guard_routes();

        // Restore original system DNS servers.
        self.restore_system_dns();
    }

    /// Enable TUN routing (install routes + pf rules + DNS hijack).
    /// Idempotent: no-op if already enabled. Used by the runtime
    /// `tun_routing_enable` API; the TUN interface itself stays up.
    pub fn enable_routing(&mut self) -> Result<(), String> {
        if self.routes_installed {
            return Ok(());
        }
        self.setup_routing(self.auto_hijack, &[])
    }

    /// Disable TUN routing (remove routes + pf rules + DNS).
    /// Idempotent: no-op if already disabled. The TUN interface stays up.
    pub fn disable_routing(&mut self) {
        if !self.routes_installed {
            return;
        }
        self.cleanup_routing()
    }

    /// Whether TUN routing (routes + pf rules + DNS) is currently active.
    pub fn is_routing_enabled(&self) -> bool {
        self.routes_installed
    }

    /// Reinstall missing TUN routes after a wake and replace old physical
    /// bypass routes when the default gateway or interface changes.
    ///
    /// Returns false while the physical network has not become ready yet.
    fn reconcile_routes(&mut self) -> bool {
        let Some(gateway) = get_default_gateway() else {
            return false;
        };
        let Some(iface) = default_physical_iface() else {
            return false;
        };
        if !physical_iface_is_ready(&iface, gateway.is_ipv4()) {
            log::debug!("macOS physical interface {iface} is not ready");
            return false;
        }

        let network_changed = self.original_gateway != Some(gateway)
            || self.physical_iface.as_deref() != Some(iface.as_str());
        if network_changed {
            log::info!(
                "macOS physical network changed: gateway {:?} -> {gateway}, iface {:?} -> {iface}",
                self.original_gateway,
                self.physical_iface
            );
            self.remove_physical_bypass_routes();
        }

        self.original_gateway = Some(gateway);
        self.physical_iface = Some(iface.clone());

        let tun_iface = find_tun_interface_name();
        let gateway_s = gateway.to_string();

        // v4 split routes, only for a v4-capable tunnel.
        if let Some(v4) = self.v4_addr() {
            let tun_addr = v4.to_string();
            if replace_route(&["-net", "0.0.0.0/1", &tun_addr]).is_err() {
                return false;
            }
            if replace_route(&["-net", "128.0.0.0/1", &tun_addr]).is_err() {
                return false;
            }
        }

        // v6 split routes, only for a tunnel with a v6 address (otherwise
        // the leak guard below owns those prefixes).
        if let Some(v6) = self.v6_addr {
            for args in v6_split_route_args(&v6.to_string()) {
                if replace_route_args(&args, "-inet6").is_err() {
                    return false;
                }
            }
            if replace_route_args(
                &[V6_PROJECT_ROUTE.to_string(), v6.to_string()],
                "-inet6",
            )
            .is_err()
            {
                return false;
            }
        }

        // Re-evaluate the v6 leak guard: a global v6 address can appear
        // mid-session (router RA after TUN start — RTM_NEWADDR triggers this
        // reconcile) or disappear again. Never runs for a dual-stack tunnel:
        // there the guard prefixes are the TUN's own capture routes.
        if self.v6_addr.is_none() {
            match (self.v6_guard_installed, physical_iface_global_v6()) {
                (false, true) => self.install_v6_guard_routes(),
                (true, false) => self.remove_v6_guard_routes(),
                _ => {},
            }
        }

        // Re-evaluate the v4 leak guard the same way: global v4 can appear
        // or disappear mid-session, same as v6. Never runs for a
        // v4-capable tunnel: there the guard prefixes are the TUN's own
        // capture routes.
        if self.v4_addr().is_none() {
            match (self.v4_guard_installed, physical_iface_global_v4()) {
                (false, true) => self.install_v4_guard_routes(),
                (true, false) => self.remove_v4_guard_routes(),
                _ => {},
            }
        }

        if network_changed {
            for subnet in &[
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16",
                "224.0.0.0/4",
            ] {
                if run_route_cmd(&["-n", "add", "-net", subnet, &gateway_s])
                    .is_err()
                {
                    return false;
                }
            }
        }

        // Host route for the TUN address (keeps IP_BOUND_IF effective —
        // see setup_routing). Only meaningful for the v4 primary.
        if let Some(v4) = self.v4_addr()
            && replace_route(&[
                "-host",
                &v4.to_string(),
                "-interface",
                &tun_iface,
            ])
            .is_err()
        {
            return false;
        }
        if recreate_scoped_route(&[
            "-net",
            "0.0.0.0/1",
            "-ifscope",
            &iface,
            &gateway_s,
        ])
        .is_err()
        {
            return false;
        }
        if recreate_scoped_route(&[
            "-net",
            "128.0.0.0/1",
            "-ifscope",
            &iface,
            &gateway_s,
        ])
        .is_err()
        {
            return false;
        }

        self.routes_installed = true;
        crate::outbound::common::refresh_macos_physical_iface_cache();
        if network_changed {
            log::info!(
                "macOS TUN routes reconciled for gateway {gateway_s} via {iface}"
            );
        } else {
            log::info!("macOS TUN routes reconciled after route/interface event");
        }
        true
    }

    fn remove_physical_bypass_routes(&self) {
        for subnet in &[
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "224.0.0.0/4",
        ] {
            let _ = run_route_cmd(&["-n", "delete", "-net", subnet]);
        }

        if let Some(gateway) = self.original_gateway {
            let gateway_s = gateway.to_string();
            let iface = self.physical_iface.as_deref().unwrap_or("en0");
            let _ = run_route_cmd(&[
                "-n",
                "delete",
                "-net",
                "0.0.0.0/1",
                "-ifscope",
                iface,
                &gateway_s,
            ]);
            let _ = run_route_cmd(&[
                "-n",
                "delete",
                "-net",
                "128.0.0.0/1",
                "-ifscope",
                iface,
                &gateway_s,
            ]);
        }
    }
}

impl Drop for MacosTunManager {
    fn drop(&mut self) {
        self.cleanup_routing();
    }
}

/// Watch for route loss after sleep and gateway/interface changes while TUN
/// routing is enabled.
pub async fn run_route_watcher(
    manager: std::sync::Arc<std::sync::Mutex<MacosTunManager>>,
    shutdown: tokio_util::sync::CancellationToken,
) {
    let mut restart_delay = Duration::from_secs(1);
    loop {
        let mut monitor = match tokio::process::Command::new("route")
            .args(["-n", "monitor"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(monitor) => monitor,
            Err(e) => {
                log::warn!(
                    "macOS route watcher: failed to start route monitor: {e}"
                );
                if shutdown.is_cancelled() {
                    return;
                }
                tokio::time::sleep(restart_delay).await;
                restart_delay = (restart_delay * 2).min(Duration::from_secs(30));
                continue;
            },
        };

        let stdout = match monitor.stdout.take() {
            Some(stdout) => stdout,
            None => {
                log::warn!("macOS route watcher: route monitor has no stdout");
                let _ = monitor.kill().await;
                if shutdown.is_cancelled() {
                    return;
                }
                tokio::time::sleep(restart_delay).await;
                continue;
            },
        };

        let mut lines = tokio::io::BufReader::new(stdout).lines();
        let mut last_reconcile = Instant::now();
        let mut gateway_probe_interval =
            tokio::time::interval(Duration::from_secs(5));
        gateway_probe_interval
            .set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        log::info!("macOS route watcher: route monitor started");

        loop {
            tokio::select! {
                _ = shutdown.cancelled() => {
                    let _ = monitor.kill().await;
                    return;
                },
                line = lines.next_line() => {
                    let line = match line {
                        Ok(Some(line)) => line,
                        Err(e) => {
                            log::warn!("macOS route watcher: read failed: {e}");
                            break;
                        },
                        Ok(None) => {
                            log::warn!("macOS route watcher: route monitor exited");
                            break;
                        },
                    };

                    if !route_event_requires_reconciliation(&line) {
                        continue;
                    }
                    if route_event_is_from_own_command(&line) {
                        continue;
                    }
                    if last_reconcile.elapsed() < Duration::from_secs(5) {
                        continue;
                    }

                    log::debug!("macOS route watcher: {line}");
                    last_reconcile = Instant::now();
                    reconcile_routes_with_retries(&manager, &shutdown).await;
                },
                _ = gateway_probe_interval.tick() => {
                    let (gateway, routes_installed) = {
                        let Ok(manager) = manager.lock() else {
                            continue;
                        };
                        (manager.original_gateway, manager.routes_installed)
                    };
                    if !routes_installed {
                        continue;
                    }
                    let Some(gateway) = gateway else {
                        continue;
                    };
                    if physical_gateway_probe(gateway).await {
                        continue;
                    }

                    log::warn!("macOS physical gateway probe failed: {gateway}");
                    last_reconcile = Instant::now();
                    reconcile_routes_with_retries(&manager, &shutdown).await;
                },
            }
        }

        let _ = monitor.wait().await;
        if shutdown.is_cancelled() {
            return;
        }

        tokio::time::sleep(restart_delay).await;
        restart_delay = (restart_delay * 2).min(Duration::from_secs(30));
    }
}

async fn physical_gateway_probe(gateway: IpAddr) -> bool {
    if gateway.is_ipv6() {
        return true;
    }

    let bind_addr = SocketAddr::new(IpAddr::from([0, 0, 0, 0]), 0);
    let probe_addr = SocketAddr::new(gateway, 9);
    let socket = match crate::outbound::common::bind_udp_bypass(bind_addr).await {
        Ok(socket) => socket,
        Err(e) => {
            log::debug!("macOS gateway probe bind failed: {e}");
            return false;
        },
    };
    if let Err(e) = socket.connect(probe_addr).await {
        log::debug!("macOS gateway probe connect failed: {e}");
        return false;
    }
    match socket.send(&[0]).await {
        Ok(_) => true,
        Err(e) => {
            log::debug!("macOS gateway probe send failed: {e}");
            false
        },
    }
}

async fn reconcile_routes_with_retries(
    manager: &std::sync::Arc<std::sync::Mutex<MacosTunManager>>,
    shutdown: &tokio_util::sync::CancellationToken,
) {
    let mut retry_delay = Duration::from_millis(250);
    for _ in 0..20 {
        tokio::time::sleep(retry_delay).await;
        if shutdown.is_cancelled() {
            return;
        }
        retry_delay = (retry_delay * 2).min(Duration::from_secs(1));

        let reconciled = match manager.lock() {
            Ok(mut manager) => manager.reconcile_routes(),
            Err(_) => false,
        };
        if reconciled {
            return;
        }
        log::warn!("macOS physical network not ready after wake; retrying");
    }
}

fn route_event_requires_reconciliation(line: &str) -> bool {
    line.starts_with("RTM_DELETE:")
        || line.starts_with("RTM_CHANGE:")
        || line.starts_with("RTM_IFINFO:")
        || line.starts_with("RTM_IFANNOUNCE:")
        || line.starts_with("RTM_NEWADDR:")
        || line.starts_with("RTM_DELADDR:")
}

fn replace_route(route_args: &[&str]) -> Result<(), String> {
    let mut change_args = vec!["-n", "change"];
    change_args.extend_from_slice(route_args);
    if let Err(e) = run_route_cmd(&change_args) {
        log::debug!("route change failed, adding instead: {e}");
        let mut add_args = vec!["-n", "add"];
        add_args.extend_from_slice(route_args);
        return run_route_cmd(&add_args);
    }
    Ok(())
}

/// [`run_route_cmd`] for owned (String) argument lists.
fn run_route_args(prefix: &[&str], args: &[String]) -> Result<(), String> {
    let mut argv: Vec<&str> = prefix.to_vec();
    argv.extend(args.iter().map(String::as_str));
    run_route_cmd(&argv)
}

/// [`replace_route`] for owned (String) argument lists.
fn replace_route_args(route_args: &[String], family: &str) -> Result<(), String> {
    let mut refs: Vec<&str> = vec![family];
    refs.extend(route_args.iter().map(String::as_str));
    replace_route(&refs)
}


fn recreate_scoped_route(route_args: &[&str]) -> Result<(), String> {
    let mut delete_args = vec!["-n", "delete"];
    delete_args.extend_from_slice(route_args);
    let _ = run_route_cmd(&delete_args);

    let mut add_args = vec!["-n", "add"];
    add_args.extend_from_slice(route_args);
    run_route_cmd(&add_args)
}

fn route_event_pid(line: &str) -> Option<u32> {
    let pid_section = line.split("pid:").nth(1)?;
    let pid = pid_section.split(',').next()?.trim();
    pid.parse().ok()
}

fn record_route_command_pid(pid: u32) {
    if let Ok(mut recent_pids) = RECENT_ROUTE_COMMAND_PIDS.lock() {
        recent_pids.retain(|(_, recorded_at)| {
            recorded_at.elapsed() < ROUTE_ECHO_SUPPRESSION
        });
        recent_pids.push((pid, Instant::now()));
    }
}

fn route_event_is_from_own_command(line: &str) -> bool {
    let Some(pid) = route_event_pid(line) else {
        return false;
    };

    let Ok(mut recent_pids) = RECENT_ROUTE_COMMAND_PIDS.lock() else {
        return false;
    };
    recent_pids.retain(|(_, recorded_at)| {
        recorded_at.elapsed() < ROUTE_ECHO_SUPPRESSION
    });
    recent_pids.iter().any(|(recent_pid, _)| *recent_pid == pid)
}

pub fn log_network_diagnostics(destination: IpAddr) {
    let Ok(mut last_diagnostics) = NETWORK_DIAGNOSTICS_LAST.lock() else {
        return;
    };
    let now = Instant::now();
    if last_diagnostics
        .is_some_and(|last| now.duration_since(last) < Duration::from_secs(10))
    {
        return;
    }
    *last_diagnostics = Some(now);

    let default_route = run_diagnostic_cmd("route", &["-n", "get", "default"]);
    log::warn!("macOS network diagnostics: default route\n{default_route}");

    let gateway = default_route
        .lines()
        .find_map(|line| line.trim().strip_prefix("gateway:"))
        .map(str::trim);
    let iface = default_route
        .lines()
        .find_map(|line| line.trim().strip_prefix("interface:"))
        .map(str::trim);

    if let Some(iface) = iface {
        let interface = run_diagnostic_cmd("ifconfig", &[iface]);
        log::warn!("macOS network diagnostics: ifconfig {iface}\n{interface}");

        let destination_str = destination.to_string();
        let scoped_route = run_diagnostic_cmd(
            "route",
            &["-n", "get", "-ifscope", iface, &destination_str],
        );
        log::warn!(
            "macOS network diagnostics: {iface}-scoped route to {destination}\n{scoped_route}"
        );
    }

    let destination_str = destination.to_string();
    let destination_route =
        run_diagnostic_cmd("route", &["-n", "get", &destination_str]);
    log::warn!(
        "macOS network diagnostics: route to {destination}\n{destination_route}"
    );

    let routing_table = run_diagnostic_cmd("netstat", &["-rn", "-f", "inet"]);
    log::warn!("macOS network diagnostics: IPv4 routes\n{routing_table}");

    if let Some(gateway) = gateway {
        let arp = run_diagnostic_cmd("arp", &["-n", gateway]);
        log::warn!("macOS network diagnostics: ARP {gateway}\n{arp}");
        let ping =
            run_diagnostic_cmd("ping", &["-c", "1", "-W", "1000", gateway]);
        log::warn!("macOS network diagnostics: ping {gateway}\n{ping}");
    }
}

fn run_diagnostic_cmd(command: &str, args: &[&str]) -> String {
    match Command::new(command).args(args).output() {
        Ok(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            format!("{stdout}{stderr}").trim().to_string()
        },
        Err(e) => format!("failed to run {command}: {e}"),
    }
}

fn physical_iface_is_ready(iface: &str, require_ipv4: bool) -> bool {
    let output = Command::new("ifconfig").arg(iface).output();
    let stdout = match output {
        Ok(output) => String::from_utf8_lossy(&output.stdout).into_owned(),
        Err(_) => return false,
    };
    interface_output_is_ready(&stdout, require_ipv4)
}

/// True when the physical interface holds a global IPv6 address (2000::/3).
///
/// Link-local (fe80::/10), ULA (fc00::/7) and multicast addresses never
/// represent a routable v6 network that could leak past the TUN, so they
/// don't count.
fn physical_iface_global_v6() -> bool {
    let Some(iface) = default_physical_iface() else {
        return false;
    };
    let output = Command::new("ifconfig").arg(&iface).output();
    let stdout = match output {
        Ok(output) => String::from_utf8_lossy(&output.stdout).into_owned(),
        Err(_) => return false,
    };
    ifconfig_output_has_global_v6(&stdout)
}

/// Pure parser for [`physical_iface_global_v6`], unit-testable.
fn ifconfig_output_has_global_v6(stdout: &str) -> bool {
    stdout.lines().any(|line| {
        let line = line.trim_start();
        let Some(rest) = line.strip_prefix("inet6 ") else {
            return false;
        };
        // First token is the address, e.g. "inet6 240e:f7::41 prefixlen 64"
        // — with an optional %iface suffix on scoped addresses.
        let addr = rest
            .split(|c: char| c.is_whitespace() || c == '%')
            .next()
            .unwrap_or(rest);
        global_v6_address(addr)
    })
}

/// Global unicast = 2000::/3 — the shared predicate from
/// `platform/mod.rs` applied to the ifconfig address token (the caller
/// has already stripped any `%iface` scope suffix). One definition per
/// platform family, per `is_global_v6`'s doc.
fn global_v6_address(addr: &str) -> bool {
    addr.parse::<std::net::Ipv6Addr>()
        .map(super::is_global_v6)
        .unwrap_or(false)
}

/// True when the physical interface holds a global IPv4 address — private
/// (NAT'd) space included: it still means routable connectivity that could
/// leak past the TUN.
///
/// Loopback (127/8), link-local (169.254/16), multicast (224/4) and
/// TEST-NET-1 (192.0.2.0/24 — the guard address itself) never represent a
/// routable v4 network that could leak, so they don't count.
fn physical_iface_global_v4() -> bool {
    let Some(iface) = default_physical_iface() else {
        return false;
    };
    let output = Command::new("ifconfig").arg(&iface).output();
    let stdout = match output {
        Ok(output) => String::from_utf8_lossy(&output.stdout).into_owned(),
        Err(_) => return false,
    };
    ifconfig_output_has_global_v4(&stdout)
}

/// Pure parser for [`physical_iface_global_v4`], unit-testable.
///
/// Unlike the v6 parser — where the TUN can be assumed to carry no v6 of
/// its own — the TUN here DOES carry the guard-only TEST-NET-1 v4 address,
/// so utun output is rejected outright: the probe must only ever judge the
/// physical interface's addresses.
fn ifconfig_output_has_global_v4(stdout: &str) -> bool {
    // utun skip: the TUN carries the guard v4 address (TEST-NET-1 is
    // excluded below anyway, belt-and-braces); utun must never count as
    // the physical network having global IPv4.
    let is_utun = stdout
        .lines()
        .next()
        .is_some_and(|first| first.trim_start().starts_with("utun"));
    if is_utun {
        return false;
    }
    stdout.lines().any(|line| {
        let line = line.trim_start();
        let Some(rest) = line.strip_prefix("inet ") else {
            return false;
        };
        // First token is the address, e.g. "inet 192.168.50.30 netmask ..."
        // — with an optional `--> peer` suffix on point-to-point links.
        let addr = rest.split_whitespace().next().unwrap_or(rest);
        global_v4_address(addr)
    })
}

/// Global v4 = anything real: not loopback (127/8), link-local
/// (169.254/16), unspecified (0.0.0.0), multicast (224/4) or TEST-NET-1
/// (192.0.2.0/24 — where the guard address itself lives).
fn global_v4_address(addr: &str) -> bool {
    addr.parse::<Ipv4Addr>().ok().is_some_and(|ip| {
        !ip.is_loopback()
            && !ip.is_link_local()
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !ip.octets().starts_with(&[192, 0, 2])
    })
}

fn interface_output_is_ready(stdout: &str, require_ipv4: bool) -> bool {
    let Some(status_line) = stdout.lines().next() else {
        return false;
    };
    let Some(flags_section) = status_line.split("flags=").nth(1) else {
        return false;
    };
    let Some(flags) = flags_section
        .split('<')
        .nth(1)
        .and_then(|section| section.split('>').next())
    else {
        return false;
    };
    let flags: Vec<&str> = flags.split(',').map(str::trim).collect();
    let is_up = flags.contains(&"UP");
    let is_running = flags.contains(&"RUNNING");
    let status = stdout.lines().find_map(|line| {
        let line = line.trim_start();
        line.strip_prefix("status:").map(str::trim)
    });
    let status_is_ready = match status {
        Some("active") | Some("associated") => true,
        Some(_) => false,
        None => true,
    };
    let has_ipv4 = stdout
        .lines()
        .any(|line| line.trim_start().starts_with("inet "));

    is_up && is_running && status_is_ready && (!require_ipv4 || has_ipv4)
}

/// Find the TUN interface name by listing all interfaces and picking
/// the highest-numbered utun (most recently created).
fn find_tun_interface_name() -> String {
    let output = Command::new("ifconfig").arg("-l").output();
    if let Ok(o) = output {
        let s = String::from_utf8_lossy(&o.stdout);
        let mut utun_ifaces: Vec<&str> = s
            .split_whitespace()
            .filter(|n| n.starts_with("utun"))
            .collect();
        utun_ifaces.sort();
        if let Some(name) = utun_ifaces.last() {
            return name.to_string();
        }
    }
    "utun0".to_string()
}

/// Get the current default gateway by parsing `route -n get default`.
fn get_default_gateway() -> Option<IpAddr> {
    let output = Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let line = line.trim();
        if let Some(gateway_str) = line.strip_prefix("gateway:") {
            let gateway_str = gateway_str.trim();
            if let Ok(ip) = gateway_str.parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }
    None
}

/// Sweep leftovers from a crashed / SIGKILLed run (the Drop-based cleanup
/// never ran): capture/guard routes, the fdfe::/16 aggregate, NDP entries
/// for the project ULA range, and a pf ruleset that may still hold the DNS
/// rdr. DNS restore is NOT possible here (the original servers are process
/// state) — the system keeps the public resolvers anywhere set, which start
/// working again once the dead rdr is disabled.
pub fn cleanup_stale_routing() {
    for dest in V6_GUARD_ROUTES {
        let _ = run_route_cmd(&["-n", "delete", "-inet6", dest]);
    }
    let _ = run_route_cmd(&["-n", "delete", "-inet6", V6_PROJECT_ROUTE]);

    // Stale v4 guard captures from a crashed run; these double as the
    // v4-primary split-default pair, so a crashed v4-primary run's routes
    // are swept too (same accepted hazard as the ::/1 sweep above: another
    // VPN's identical route dies with ours).
    let _ = run_route_cmd(&["-n", "delete", "-inet", "0.0.0.0/1"]);
    let _ = run_route_cmd(&["-n", "delete", "-inet", "128.0.0.0/1"]);

    // NDP leftovers for the project ULA range: failed resolutions leave
    // HOST routes (/128) that outrank every prefix route and survive the
    // process.
    let ndp_out = Command::new("ndp").arg("-an").output();
    if let Ok(out) = ndp_out {
        let stdout = String::from_utf8_lossy(&out.stdout);
        for line in stdout.lines() {
            if !line.contains("fdfe") {
                continue;
            }
            let Some(entry) = line.split_whitespace().next() else {
                continue;
            };
            let _ = Command::new("ndp").args(["-d", entry]).status();
        }
    }

    // anywhere enabled pf with `-E` for the DNS rdr; after a crash the rdr
    // points port-53 queries at a listener that no longer exists, which
    // breaks ALL system DNS. Disabling is the lesser residue (anywhere's
    // own ruleset dies with it; unrelated pf rulesets should re-enable).
    let _ = run_pfctl_cmd(&["-d"]);

    log::info!("macOS: stale TUN routes / NDP / pf cleaned up");
}

/// Run a `route` command, returning an error on non-zero exit.
///
/// Uses `status()` (not `output()`) so macOS uses `posix_spawn` instead of
/// `fork()+exec()`. `fork()` is O(RSS): it copies the entire page table even
/// though pages are copy-on-write. With hundreds of MB of RSS this makes each
/// command take 0.5-2s instead of ~1ms.
fn run_route_cmd(args: &[&str]) -> Result<(), String> {
    log::debug!("route {}", args.join(" "));
    let mut command = Command::new("route");
    command.args(args);
    let mut child = command.spawn().map_err(|e| e.to_string())?;
    record_route_command_pid(child.id());
    let status = child.wait().map_err(|e| e.to_string())?;
    if !status.success() {
        // "route delete" may fail if route doesn't exist; log but don't error.
        if args.contains(&"delete") {
            log::debug!("route delete (may be already gone)");
            return Ok(());
        }
        return Err(format!(
            "route {} failed (exit {})",
            args.join(" "),
            status.code().unwrap_or(-1)
        ));
    }
    Ok(())
}
/// Run a `pfctl` command, returning an error on non-zero exit.
///
/// Uses `status()` (not `output()`) so macOS uses `posix_spawn` instead of
/// `fork()+exec()`. See [`run_route_cmd`] for rationale.
fn run_pfctl_cmd(args: &[&str]) -> Result<(), String> {
    log::debug!("pfctl {}", args.join(" "));
    let status = Command::new("pfctl")
        .args(args)
        .status()
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err(format!(
            "pfctl {} failed (exit {})",
            args.join(" "),
            status.code().unwrap_or(-1)
        ));
    }
    Ok(())
}

/// Run a `networksetup` command and return stdout as a string.
fn run_networksetup_cmd(args: &[&str]) -> String {
    log::debug!("networksetup {}", args.join(" "));
    let output = Command::new("networksetup").args(args).output();
    match output {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(e) => {
            log::warn!("networksetup {} failed: {e}", args.join(" "));
            String::new()
        },
    }
}

/// Get the IPv4 address of the primary physical interface (en0/en1/...).
fn get_en0_ipv4() -> Option<String> {
    let iface = default_physical_iface()?;
    let output = Command::new("ifconfig").args([&iface]).output().ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("inet ")
            && let Some(ip) = rest.split_whitespace().next() {
                return Some(ip.to_string());
            }
    }
    None
}

/// Find the default physical interface by looking up the default route.
fn default_physical_iface() -> Option<String> {
    let output = Command::new("route")
        .args(["-n", "get", "default"])
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let line = line.trim();
        if let Some(iface) = line.strip_prefix("interface:") {
            let iface = iface.trim();
            if !iface.is_empty() {
                return Some(iface.to_string());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::ifconfig_output_has_global_v4;
    use super::ifconfig_output_has_global_v6;
    use super::interface_output_is_ready;
    use super::route_event_pid;
    use super::route_event_requires_reconciliation;
    use super::v4_split_route_args;
    use super::v6_split_route_args;

    #[test]
    fn v6_split_route_args_cover_the_whole_v6_space() {
        let args = v6_split_route_args("fdfe:dcba:9876::1");
        assert_eq!(args.len(), 2);

        // Same destinations as the leak guard, but as gateway routes: the
        // TUN's own /128 address plays the point-to-point gateway. Gateway
        // routes do not CLONE (an `-interface` route cloned a /64 -> en0 in
        // the field and swallowed every fake-ip v6 packet).
        assert_eq!(
            args[0],
            vec!["::/1".to_string(), "fdfe:dcba:9876::1".to_string()]
        );
        assert_eq!(
            args[1],
            vec!["8000::/1".to_string(), "fdfe:dcba:9876::1".to_string()]
        );

        // The two halves must tile the v6 space exactly (no gap, no overlap):
        // ::/1 = 0000::..7fff:, 8000::/1 = 8000::..ffff:.
        let joined = format!("{} {}", args[0][0], args[1][0]);
        assert_eq!(joined, "::/1 8000::/1");
    }

    #[test]
    fn v4_split_route_args_cover_the_whole_v4_space() {
        let args = v4_split_route_args("192.0.2.1");
        assert_eq!(args.len(), 2);

        // Gateway routes, same shape as the v6 pair: the guard-only
        // TEST-NET-1 address plays the point-to-point gateway (an
        // `-interface` route CLONEs and can be outranked — see
        // v6_split_route_args).
        assert_eq!(
            args[0],
            vec!["0.0.0.0/1".to_string(), "192.0.2.1".to_string()]
        );
        assert_eq!(
            args[1],
            vec!["128.0.0.0/1".to_string(), "192.0.2.1".to_string()]
        );

        // The two halves must tile the v4 space exactly (no gap, no
        // overlap): 0.0.0.0/1 = 0.0.0.0..127.255.255.255, 128.0.0.0/1 =
        // 128.0.0.0..255.255.255.255.
        let joined = format!("{} {}", args[0][0], args[1][0]);
        assert_eq!(joined, "0.0.0.0/1 128.0.0.0/1");
    }

    #[test]
    fn global_v6_on_physical_iface_is_detected() {
        // China Telecom / Unicom / Mobile global prefixes.
        let global = "\
            en0: flags=<UP, RUNNING>\n\
            \tinet6 fe80::1%en0 prefixlen 64 secured scopeid 0xe\n\
            \tinet6 240e:f7:c010:119:3::41 prefixlen 64 autoconf secured\n";
        assert!(ifconfig_output_has_global_v6(global));
        assert!(ifconfig_output_has_global_v6(
            "en0: flags=<UP>\n\tinet6 2001:db8::1 prefixlen 64\n"
        ));
        assert!(ifconfig_output_has_global_v6(
            "en0: flags=<UP>\n\tinet6 3fff:dead::1 prefixlen 64\n"
        ));
    }

    #[test]
    fn link_local_ula_and_multicast_are_not_global() {
        let local_only = "\
            en0: flags=<UP, RUNNING>\n\
            \tinet6 fe80::18f5:a812:eeef:d10f%en0 prefixlen 64 secured\n";
        assert!(!ifconfig_output_has_global_v6(local_only));
        assert!(!ifconfig_output_has_global_v6(
            "en0: flags=<UP>\n\tinet6 fd12:3456::1 prefixlen 64\n"
        ));
        assert!(!ifconfig_output_has_global_v6(
            "en0: flags=<UP>\n\tinet6 ff02::1 prefixlen 8\n"
        ));
        assert!(!ifconfig_output_has_global_v6(""));
        assert!(!ifconfig_output_has_global_v6("en0: flags=<UP>\n\tinet 192.168.50.3\n"));
    }

    #[test]
    fn global_v4_on_physical_iface_is_detected() {
        // Private LAN space still means routable (NAT'd) connectivity.
        let lan = "\
            en0: flags=<UP, RUNNING>\n\
            \tinet 192.168.50.30 netmask 0xffffff00 broadcast 192.168.50.255\n";
        assert!(ifconfig_output_has_global_v4(lan));
        assert!(ifconfig_output_has_global_v4(
            "en0: flags=<UP>\n\tinet 100.66.12.33 netmask 0xfffffc00\n"
        ));
        assert!(ifconfig_output_has_global_v4(
            "en0: flags=<UP>\n\tinet 223.5.5.5\n"
        ));
    }

    #[test]
    fn loopback_link_local_multicast_and_test_net_are_not_global() {
        assert!(!ifconfig_output_has_global_v4(
            "lo0: flags=<UP,RUNNING>\n\tinet 127.0.0.1 netmask 0xff000000\n"
        ));
        assert!(!ifconfig_output_has_global_v4(
            "en0: flags=<UP>\n\tinet 169.254.77.9\n"
        ));
        assert!(!ifconfig_output_has_global_v4(
            "en0: flags=<UP>\n\tinet 0.0.0.0\n"
        ));
        assert!(!ifconfig_output_has_global_v4(
            "en0: flags=<UP>\n\tinet 224.0.0.251\n"
        ));
        // TEST-NET-1 hosts the guard address itself.
        assert!(!ifconfig_output_has_global_v4(
            "en0: flags=<UP>\n\tinet 192.0.2.1\n"
        ));
        assert!(!ifconfig_output_has_global_v4(""));
        // inet6 lines never count as global v4.
        assert!(!ifconfig_output_has_global_v4(
            "en0: flags=<UP>\n\tinet6 240e:f7:c010:119:3::41 prefixlen 64\n"
        ));
    }

    #[test]
    fn utun_carried_v4_is_ignored() {
        // The TUN carries the guard TEST-NET-1 address on a v6-primary
        // tunnel; utun output must never count as physical v4 — even when
        // the carried address would parse as global on a physical iface.
        assert!(!ifconfig_output_has_global_v4(
            "utun5: flags=<UP, RUNNING>\n\tinet 192.0.2.1 --> 192.0.2.1\n"
        ));
        assert!(!ifconfig_output_has_global_v4(
            "utun4: flags=<UP>\n\tinet 192.168.50.30\n"
        ));
    }

    #[test]
    fn route_and_interface_changes_trigger_reconciliation() {
        assert!(route_event_requires_reconciliation(
            "RTM_DELETE: Delete Route: len 128, pid: 0, seq 0, errno 0, flags:<DONE>"
        ));
        assert!(route_event_requires_reconciliation(
            "RTM_CHANGE: Change Route: len 128, pid: 0, seq 0, errno 0, flags:<DONE>"
        ));
        assert!(route_event_requires_reconciliation(
            "RTM_IFINFO: Interface Status Changed: len 168, if# 6, flags:<UP,RUNNING>"
        ));
        assert!(route_event_requires_reconciliation(
            "RTM_IFANNOUNCE: Interface announce: len 96, if# 6, what: 0"
        ));
        assert!(route_event_requires_reconciliation(
            "RTM_NEWADDR: Interface address added: len 0"
        ));
        assert!(route_event_requires_reconciliation(
            "RTM_DELADDR: Interface address deleted: len 0"
        ));
        assert!(!route_event_requires_reconciliation(
            "RTM_MISS: Lookup failed on this address: len 120, pid: 0, seq 0"
        ));
        assert!(!route_event_requires_reconciliation(
            "got message of size 120"
        ));
    }

    #[test]
    fn route_event_pid_is_parsed() {
        assert_eq!(
            route_event_pid(
                "RTM_CHANGE: Change Route: len 132, pid: 86790, seq 1, errno 0"
            ),
            Some(86790)
        );
        assert_eq!(route_event_pid("RTM_CHANGE: no pid"), None);
    }

    #[test]
    fn physical_interface_requires_up_running_and_ipv4_when_required() {
        let ready = "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\
             \tinet 192.168.50.30 netmask 0xffffff00 broadcast 192.168.50.255\n";
        let not_up = "en0: flags=863<BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\
             \tinet 192.168.50.30 netmask 0xffffff00 broadcast 192.168.50.255\n";
        let no_ipv4 = "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n";

        assert!(interface_output_is_ready(ready, true));
        assert!(!interface_output_is_ready(not_up, false));
        assert!(interface_output_is_ready(no_ipv4, false));
        assert!(!interface_output_is_ready(no_ipv4, true));
        let not_associated = "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLE,MULTICAST>\n\tstatus: associating\n\tinet 192.168.50.30\n";
        assert!(!interface_output_is_ready(not_associated, true));
    }
}
