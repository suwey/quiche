//! Linux-specific TUN route management via rtnetlink.

use std::net::IpAddr;
use std::net::Ipv6Addr;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::dns::DNS_REDIRECT_PORT;

use super::bypass_watcher::BypassWatcherHandle;
use super::bypass_watcher::{self};
use super::run_cmd;

use rtnetlink::Handle;

/// Sentinel fwmark used on outbound sockets to bypass the TUN routing table.
/// Must match the value used in `setup_bypass_routing`.
pub const BYPASS_FWMARK: u32 = 0x1;

/// Routing table that holds the default route via the TUN interface for
/// policy-routed traffic. The kernel's main table is left untouched so
/// router daemons like wanduck (Asuswrt) don't trigger captive portal.
pub const TUN_ROUTING_TABLE: u32 = 200;

/// Priority of the catch-all policy rule that steers all traffic to the TUN
/// routing table. Must be above the kernel's default (32766 / main) and below
/// the DNS hijack rule (2500) and the bypass rule (100).
const TUN_CATCH_ALL_PRIO: u32 = 3000;

/// Priority of the exception rule that lets TUN handler responses (arriving
/// on the TUN interface) use the main routing table so they reach LAN.
const TUN_IIF_EXCEPTION_PRIO: u32 = 400;

/// The v4-only leak guard's reject prefixes (`::/1` + `8000::/1`), covering
/// the whole IPv6 space with two routes more specific than any default
/// route (macos.rs `V6_GUARD_ROUTES`). Link-local /64 routes stay more
/// specific, so NDP/RA keep working.
const V6_GUARD_PREFIXES: [&str; 2] = ["::/1", "8000::/1"];

/// Common teardown for routing rules. Used on normal shutdown (Drop).
///
/// WAN/LAN bypass rules are NOT touched here: the
/// `BypassWatcherHandle::shutdown_blocking` in `TunRouteManager::drop` removes
/// them precisely before this function runs.
/// When `iface_name` is `None`, interface-specific iptables rules are skipped.
fn teardown_routing(iface_name: Option<&str>) {
    // Policy routing rules & bypass — both families (the v6 deletes fail
    // harmlessly when the tunnel never had a v6 address).
    if let Err(e) =
        run_ip(&["rule", "del", "priority", &TUN_CATCH_ALL_PRIO.to_string()])
    {
        log::debug!("teardown: del catch-all rule failed: {e}");
    }
    if let Err(e) = run_ip(&[
        "rule",
        "del",
        "priority",
        &TUN_IIF_EXCEPTION_PRIO.to_string(),
    ]) {
        log::debug!("teardown: del iif exception rule failed: {e}");
    }
    if let Err(e) = run_ip(&[
        "-6",
        "rule",
        "del",
        "priority",
        &TUN_CATCH_ALL_PRIO.to_string(),
    ]) {
        log::debug!("teardown: del v6 catch-all rule failed: {e}");
    }
    if let Err(e) = run_ip(&[
        "-6",
        "rule",
        "del",
        "priority",
        &TUN_IIF_EXCEPTION_PRIO.to_string(),
    ]) {
        log::debug!("teardown: del v6 iif exception rule failed: {e}");
    }

    // Bypass fwmark rule & table 200 — only safe when the TUN device is about
    // to be deleted (Drop) or doesn't exist yet (startup cleanup).
    if let Err(e) = run_ip(&[
        "rule", "del", "fwmark", "1", "table", "100", "priority", "100",
    ]) {
        log::debug!("teardown: del fwmark rule failed: {e}");
    }
    if let Err(e) = run_ip(&[
        "-6",
        "rule",
        "del",
        "fwmark",
        "1",
        "table",
        "100",
        "priority",
        "100",
    ]) {
        log::debug!("teardown: del v6 fwmark rule failed: {e}");
    }
    if let Err(e) =
        run_ip(&["route", "flush", "table", &TUN_ROUTING_TABLE.to_string()])
    {
        log::debug!("teardown: flush table 200 failed: {e}");
    }
    if let Err(e) = run_ip(&[
        "-6",
        "route",
        "flush",
        "table",
        &TUN_ROUTING_TABLE.to_string(),
    ]) {
        log::debug!("teardown: flush v6 table 200 failed: {e}");
    }

    // v4-only leak guard reject routes — harmless deletes when the tunnel
    // never ran with a physical global v6 address.
    for args in v6_guard_route_args(false) {
        if let Err(e) = run_ip_args(&args) {
            log::debug!("teardown: del v6 guard route failed: {e}");
        }
    }

    // The v4 guard (v6-primary tunnels) needs no extra sweep here: its
    // fwmark/catch-all rules and the table 200 v4 capture default are
    // deleted by the family-agnostic rule deletes and table flushes above.

    // Note: LAN mangle DNAT mark rules are removed by the BypassWatcher on
    // normal shutdown. On stale cleanup we cannot enumerate which LAN
    // interfaces were marked previously, so any leftover mangle rules from a
    // crash will accumulate -- they only fire on DNAT'd packets so duplicates
    // are harmless but should be cleaned manually if seen.

    // Interface-specific iptables (INPUT/FORWARD ACCEPT, POSTROUTING).
    if let Some(name) = iface_name {
        for chain in &["INPUT", "FORWARD"] {
            if let Err(e) =
                run_cmd("iptables", &["-D", chain, "-i", name, "-j", "ACCEPT"])
            {
                log::debug!(
                    "teardown: iptables -D {chain} -i {name} ACCEPT failed: {e}"
                );
            }
            if let Err(e) = run_cmd(
                "ip6tables",
                &["-D", chain, "-i", name, "-j", "ACCEPT"],
            ) {
                log::debug!(
                    "teardown: ip6tables -D {chain} -i {name} ACCEPT failed: {e}"
                );
            }
        }
        if let Err(e) =
            run_cmd("iptables", &["-D", "FORWARD", "-o", name, "-j", "ACCEPT"])
        {
            log::debug!(
                "teardown: iptables -D FORWARD -o {name} ACCEPT failed: {e}"
            );
        }
        if let Err(e) = run_cmd(
            "ip6tables",
            &["-D", "FORWARD", "-o", name, "-j", "ACCEPT"],
        ) {
            log::debug!(
                "teardown: ip6tables -D FORWARD -o {name} ACCEPT failed: {e}"
            );
        }
        if let Err(e) = run_cmd(
            "iptables",
            &["-t", "nat", "-D", "POSTROUTING", "-o", name, "-j", "ACCEPT"],
        ) {
            log::debug!(
                "teardown: iptables -t nat -D POSTROUTING -o {name} ACCEPT failed: {e}"
            );
        }
    }

    // IPv6 DNS REDIRECT rule (OUTPUT — local processes).
    if let Err(e) = run_cmd_args("ip6tables", &dns_redirect_args6(false)) {
        log::debug!("teardown: del v6 DNS OUTPUT redirect failed: {e}");
    }

    // DNS REDIRECT rules.
    if let Err(e) = run_cmd(
        "iptables",
        &[
            "-t",
            "nat",
            "-D",
            "OUTPUT",
            "-p",
            "udp",
            "--dport",
            "53",
            "-m",
            "mark",
            "!",
            "--mark",
            &BYPASS_FWMARK.to_string(),
            "-j",
            "REDIRECT",
            "--to-port",
            &DNS_REDIRECT_PORT.to_string(),
        ],
    ) {
        log::debug!("teardown: del DNS OUTPUT redirect failed: {e}");
    }
    if let Err(e) = run_cmd(
        "iptables",
        &[
            "-t",
            "nat",
            "-D",
            "PREROUTING",
            "-p",
            "udp",
            "--dport",
            "53",
            "-m",
            "addrtype",
            "--dst-type",
            "LOCAL",
            "-j",
            "REDIRECT",
            "--to-port",
            &DNS_REDIRECT_PORT.to_string(),
        ],
    ) {
        log::debug!("teardown: del DNS PREROUTING redirect failed: {e}");
    }
}

/// Clean up stale routing rules from a previous crash.
///
/// Must be called before any outbound DNS resolution happens (i.e. before
/// OutboundRegistry::from_config), so that DNS requests don't get routed
/// into a TUN device that isn't running yet.
///
/// This does a brute-force sweep of the priority ranges used by the watcher
/// (WAN/LAN from-rules: 150..180, LAN to-rules: 200..280) because after a crash
/// there is no watcher state to enumerate which interfaces had rules installed.
pub fn cleanup_stale_routing() {
    // Clean up bypass from-rules (priorities 150-179) — both families, the
    // v6 deletes fail harmlessly when no v6 rules were ever installed.
    for prio in 150u32..180u32 {
        let _ = run_ip(&["rule", "del", "priority", &prio.to_string()]);
        let _ = run_ip(&["-6", "rule", "del", "priority", &prio.to_string()]);
    }
    // Clean up bypass to-rules (priorities 200-279) — both families.
    for prio in 200u32..280u32 {
        let _ = run_ip(&["rule", "del", "priority", &prio.to_string()]);
        let _ = run_ip(&["-6", "rule", "del", "priority", &prio.to_string()]);
    }

    teardown_routing(None);
}

/// Manages Linux routing table entries for the TUN interface.
pub struct TunRouteManager {
    pub handle: Handle,
    pub link_index: u32,
    pub tun_addr: IpAddr,
    /// Secondary IPv6 address (`tun.addr6`, or `tun_addr` itself when it is
    /// an IPv6 CIDR). `None` keeps the tunnel v4-only — no v6 policy rules,
    /// so v6 traffic keeps using the main table and cannot leak into a TUN
    /// that would not carry it.
    pub v6_addr: Option<Ipv6Addr>,
    /// Prefix length for `v6_addr`.
    pub v6_prefix: u8,
    pub iface_name: String,
    /// Whether to install iptables rules and DNS redirect (auto-hijack mode).
    pub auto_hijack: bool,
    /// WAN interfaces to monitor dynamically. Only `from <wan_ip>` rules are
    /// installed for these interfaces.
    monitor_wan_ifaces: Vec<String>,
    /// LAN interfaces to install startup bypass rules for. These get `from`,
    /// `to <subnet>`, and mangle DNAT mark rules.
    bypass_lan_ifaces: Vec<String>,
    /// Handle to the bypass watcher task. Owns the lifecycle of all WAN/LAN
    /// bypass rules. `None` until `setup_routing` runs, or when both lists are
    /// empty.
    bypass_watcher: Option<BypassWatcherHandle>,
    /// Whether TUN capture rules (catch-all + iif exception) are installed.
    pub tun_capture: AtomicBool,
    /// Whether the guard's reject routes (`unreachable ::/1` + `8000::/1`)
    /// are currently installed.
    v6_guard_installed: bool,
    /// Whether the guard's v4 rules + table 200 capture default are
    /// currently installed.
    v4_guard_installed: bool,
}

impl TunRouteManager {
    pub fn new(
        handle: Handle, link_index: u32, tun_addr: IpAddr,
        v6_addr: Option<Ipv6Addr>, v6_prefix: u8, iface_name: String,
        auto_hijack: bool, monitor_wan_ifaces: Vec<String>,
        bypass_lan_ifaces: Vec<String>,
    ) -> Self {
        Self {
            handle,
            link_index,
            tun_addr,
            v6_addr,
            v6_prefix,
            iface_name,
            auto_hijack,
            monitor_wan_ifaces,
            bypass_lan_ifaces,
            bypass_watcher: None,
            tun_capture: AtomicBool::new(false),
            v6_guard_installed: false,
            v4_guard_installed: false,
        }
    }

    /// Add the TUN IP address(es) to the interface and bring it up.
    pub async fn setup_interface(
        &self,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let prefix_len = if self.tun_addr.is_ipv4() { 24 } else { 64 };

        self.handle
            .address()
            .add(self.link_index, self.tun_addr, prefix_len)
            .replace()
            .execute()
            .await?;

        // Dual-stack: the v6 address comes from `tun.addr6` and is added as
        // a second interface address (the kernel then has an on-link route
        // for the fake-ip v6 pool's /64). rtnetlink stays the Linux-native
        // path for v6 address management — tun_rs's Linux v6 add uses the
        // legacy SIOCSIFADDR-in6 ioctl. For a v6-primary tunnel this is the
        // primary address (the builder configured no v4 address at all).
        if let Some(v6) = self.v6_addr {
            self.handle
                .address()
                .add(self.link_index, IpAddr::V6(v6), self.v6_prefix)
                .replace()
                .execute()
                .await?;
        }

        let msg = rtnetlink::LinkUnspec::new_with_index(self.link_index)
            .up()
            .build();
        self.handle.link().set(msg).execute().await?;

        // Set rp_filter to loose mode (2) globally. After setup_policy_routing
        // adds a default route via tun0 in the TUN routing table, strict mode (1)
        // would drop incoming packets on ppp0/eth0 because their source IPs
        // are no longer reachable via the receiving interface specifically.
        // Loose mode only requires reachability via ANY interface, which the
        // default route through tun0 satisfies.
        //
        // Mode 2 is the standard approach used by VPN/TUN software — it
        // prevents IP spoofing while tolerating asymmetric routing.
        // Setting conf/all is sufficient — the kernel uses max(conf/all, iface)
        // as the effective value for each interface.
        let _ = std::fs::write("/proc/sys/net/ipv4/conf/all/rp_filter", "2");

        match self.v6_addr {
            Some(v6) => {
                log::info!(
                    "TUN interface is up with addresses {} and [{v6}]",
                    self.tun_addr
                );
            },
            None => {
                log::info!("TUN interface is up with address {}", self.tun_addr);
            },
        }
        Ok(())
    }

    /// Configure all routing: bypass fwmark, policy routing, and optional
    /// router-specific iptables hacks. Both address families when the
    /// tunnel is dual-stack (`v6_addr` set); policy rules on Linux are
    /// family-scoped, so every rule exists twice (`ip rule` / `ip -6 rule`).
    ///
    /// When `auto_hijack` is true (default), also:
    ///   - Starts a DNS loopback listener (port 1053, redirected from 53 via
    ///     iptables so dnsmasq DHCP is untouched)
    ///   - Adds iptables ACCEPT rules so TUN traffic passes through the
    ///   - For each WAN interface in `monitor_wan_ifaces`, auto-discovers its
    ///     local IP and adds `from <wan_ip> lookup main`; these interfaces are
    ///     monitored for PPPoE redial/address changes
    ///   - For each LAN interface in `bypass_lan_ifaces`, auto-discovers its
    ///     IP/subnet at startup and adds `from <ip>` / `to <subnet>` rules plus
    ///     mangle DNAT mark so port-forwarded traffic bypasses TUN
    ///
    /// Set `auto_hijack = false` to leave routing completely unmodified
    /// (useful when the user manages routing externally).
    ///
    /// Rules installed (per enabled family):
    ///   priority  match              action
    ///      100    fwmark 0x1         lookup 100  (anywhere's own sockets)
    ///      150+   from <wan_ip>      lookup main (WAN monitor, per family)
    ///      150+   from <lan_ip>      lookup main (LAN bypass, per family)
    ///      200+   to <lan_subnet>    lookup main (LAN bypass, per family)
    ///      400    iif tun0           lookup main (TUN responses reach LAN)
    ///     3000    from all           lookup 200  (everything else → TUN)
    ///    32766    (built-in)         lookup main
    pub fn setup_routing(
        &mut self, auto_hijack: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // v4 half — only meaningful when the tunnel has a v4 address
        // (`refresh_policy_tables` builds table 200 from the TUN address's
        // family and would fail on a v6 destination under plain `ip route`).
        if self.tun_addr.is_ipv4() {
            run_ip(&[
                "rule", "add", "fwmark", "1", "table", "100", "priority", "100",
            ])?;

            refresh_policy_tables(self.tun_addr, &self.iface_name)?;

            log::info!("Bypass routing configured (fwmark 1 → table 100, v4)");
        }

        // v6 half — mirror of the v4 policy routing. Only installed when the
        // tunnel has a v6 address: without it the v6 catch-all rule would
        // steer v6 traffic into a tunnel that cannot carry it.
        if let Some(v6) = self.v6_addr {
            run_ip_args(&v6_rule_args(100, &["fwmark", "1", "table", "100"]))?;

            refresh_v6_policy_tables(v6, self.v6_prefix, &self.iface_name)?;

            log::info!("Bypass routing configured (fwmark 1 → table 100, v6)");
        }

        // v4-only leak guard: when the physical interfaces hold a global v6
        // address, reject routes (`unreachable ::/1` + `8000::/1`) make the
        // kernel answer ICMPv6 "no route" for every global v6 destination —
        // the same semantics as macOS's RTF_REJECT guard (macos.rs:244-262).
        // Without it, Happy Eyeballs clients on a dual-stack LAN would send
        // v6 straight out the WAN, bypassing a tunnel that cannot carry it.
        // Link-local /64 routes are more specific, so NDP/RA are unaffected.
        if self.v6_addr.is_none() {
            self.reconcile_v6_guard();
        }

        // v4 half for a v6-primary tunnel: rule-level capture of unmarked v4
        // into the TUN (table 200 default dev tun0) + a v4 fwmark bypass half
        // (table 100) so anywhere's own v4 uplink survives. Mirror of the v6
        // data plane above; NOT the v6 guard's main-table unreachable shape —
        // unreachable routes in main would defeat the WAN/LAN `lookup main`
        // bypass rules, while rule-level capture (priority 3000, below them)
        // leaves those bypasses intact.
        if self.tun_addr.is_ipv6() {
            self.reconcile_v4_guard();
        }

        // --- policy routing: table 200 + rules ---
        log::info!(
            "Policy routing tables refreshed (table 100 bypass, table {} via {})",
            TUN_ROUTING_TABLE,
            self.iface_name
        );

        self.enable_tun_capture(auto_hijack)?;

        // --- router hacks (only when auto_hijack is true) ---
        if auto_hijack {
            // ACCEPT rules for the TUN interface — iptables always, ip6tables
            // when the tunnel carries v6 (otherwise the rules would never
            // match and only accumulate).
            let mut binaries: Vec<&str> = vec!["iptables"];
            if self.v6_addr.is_some() {
                binaries.push("ip6tables");
            }
            for binary in binaries {
                for chain in &["INPUT", "FORWARD"] {
                    if let Err(e) = run_cmd(
                        binary,
                        &[
                            "-I",
                            chain,
                            "1",
                            "-i",
                            &self.iface_name,
                            "-j",
                            "ACCEPT",
                        ],
                    ) {
                        log::error!(
                            "Failed to add {binary} -I {chain} ACCEPT for TUN interface {}: {e}. TUN traffic may be dropped by firewall.",
                            self.iface_name
                        );
                    }
                }
                if let Err(e) = run_cmd(
                    binary,
                    &[
                        "-I",
                        "FORWARD",
                        "1",
                        "-o",
                        &self.iface_name,
                        "-j",
                        "ACCEPT",
                    ],
                ) {
                    log::error!(
                        "Failed to add {binary} -I FORWARD -o {} ACCEPT: {e}. TUN outbound traffic may be dropped by firewall.",
                        self.iface_name
                    );
                }
            }
            if let Err(e) = run_cmd(
                "iptables",
                &[
                    "-t",
                    "nat",
                    "-I",
                    "POSTROUTING",
                    "1",
                    "-o",
                    &self.iface_name,
                    "-j",
                    "ACCEPT",
                ],
            ) {
                log::error!(
                    "Failed to add iptables -t nat -I POSTROUTING ACCEPT for TUN interface {}: {e}. TUN traffic may not reach external networks.",
                    self.iface_name
                );
            }

            // --- Interface-based bypass routes ---
            // Spawn the BypassIfaceWatcher: it owns the lifecycle of all WAN
            // source-address rules and LAN bypass rules. WAN interfaces are
            // monitored dynamically (PPPoE redial/address changes); LAN rules
            // are installed during the initial snapshot and removed on
            // shutdown.
            //
            // Storing the handle on `self` (rather than spawning detached)
            // ensures Drop can synchronously block on rule cleanup.
            if !self.monitor_wan_ifaces.is_empty()
                || !self.bypass_lan_ifaces.is_empty()
            {
                let watcher_handle = bypass_watcher::spawn(
                    self.handle.clone(),
                    self.monitor_wan_ifaces.clone(),
                    self.bypass_lan_ifaces.clone(),
                    self.tun_addr,
                    self.iface_name.clone(),
                    self.v6_addr,
                    self.v6_prefix,
                );
                self.bypass_watcher = Some(watcher_handle);
            }
        }

        Ok(())
    }

    /// Install the v4-only leak guard's reject routes. Delete-before-install
    /// keeps re-runs (watcher retries, stale leftovers) idempotent.
    fn install_v6_guard(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        for args in v6_guard_route_args(true) {
            run_ip_args(&args)?;
        }
        self.v6_guard_installed = true;
        log::info!(
            "v6 leak guard: unreachable ::/1 + 8000::/1 installed \
             (physical global v6, tunnel v4-only)"
        );
        Ok(())
    }

    /// Remove the leak guard's reject routes. Idempotent.
    fn remove_v6_guard(&mut self) {
        if !self.v6_guard_installed {
            return;
        }
        for args in v6_guard_route_args(false) {
            let _ = run_ip_args(&args);
        }
        self.v6_guard_installed = false;
        log::info!("v6 leak guard removed");
    }

    /// Leak-guard state machine, evaluated at setup, on capture-mode
    /// toggles and by the 10 s poll watcher: install when (no guard,
    /// physical global v6), remove when (guard, no physical global v6).
    /// Mirrors macOS `reconcile_routes` (macos.rs:896-910).
    pub fn reconcile_v6_guard(&mut self) {
        // Dual-stack tunnels own the v6 space via the capture policy rules.
        if self.v6_addr.is_some() {
            return;
        }
        let physical_v6 = physical_iface_global_v6();
        match (self.v6_guard_installed, physical_v6) {
            (false, true) => {
                if let Err(e) = self.install_v6_guard() {
                    log::warn!("v6 leak guard install failed: {e}");
                }
            },
            (true, false) => self.remove_v6_guard(),
            _ => {},
        }
    }

    /// Rebuild the v4 policy tables + rules for the v4 leak guard's two
    /// halves (see `install_v4_guard`): (a) main's v4 defaults into table
    /// 100, (b) main's non-default v4 routes into table 100, (c) a
    /// `default dev <tun_iface>` capture route into table 200 — a device
    /// route needs no address, so this works without a TUN v4 address —
    /// and (d) the v4 rules (fwmark bypass at priority 100, catch-all
    /// capture at priority 3000). Delete-before-install keeps re-runs
    /// idempotent (the kernel stacks duplicate rules).
    fn refresh_v4_guard_policy_tables(
        &self, tun_iface: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let _ = run_ip(&["route", "flush", "table", "100"]);
        let _ = run_ip(&[
            "route",
            "flush",
            "table",
            &TUN_ROUTING_TABLE.to_string(),
        ]);

        // Copy v4 default routes into table 100 for bypass.
        let output = Command::new("ip")
            .args(["route", "show", "default"])
            .output()?;
        let stdout = String::from_utf8(output.stdout)?;
        let mut found_default = false;
        for line in stdout.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            found_default = true;
            let spec = line.strip_prefix("default ").unwrap_or(line);
            log::info!("Adding v4 bypass route: default {spec} → table 100");
            add_default_route_for_table(spec, Some("100"))?;
        }
        if !found_default {
            log::warn!(
                "No v4 default route in main table — v4 bypass routing \
                 (table 100) will NOT work. v4 outbound connections will \
                 fail. Ensure the WAN interface has v4 connectivity before \
                 starting anywhere."
            );
        }

        copy_main_non_default_routes("100", false)?;

        // Capture half: unmarked v4 lands here via the priority-3000 rule
        // below; the TUN handler answers ICMPv4 net-unreachable.
        let table = TUN_ROUTING_TABLE.to_string();
        run_ip(&[
            "route", "replace", "default", "dev", tun_iface, "table", &table,
        ])?;

        // Bypass rule for anywhere's own SO_MARK-marked sockets — same
        // shape the v4-primary branch installs in `setup_routing`, so the
        // family-agnostic teardown deletes match exactly.
        let _ = run_ip(&[
            "rule", "del", "fwmark", "1", "table", "100", "priority", "100",
        ]);
        run_ip_args(&v4_rule_args(100, &["fwmark", "1", "table", "100"]))?;

        // Catch-all capture rule — same priority as the v4-primary path's
        // rule in `enable_tun_capture`: unmarked v4 reaches table 200 only
        // after the fwmark/WAN/LAN/iif bypass rules.
        let _ = run_ip(&[
            "rule",
            "del",
            "priority",
            &TUN_CATCH_ALL_PRIO.to_string(),
        ]);
        run_ip_args(&v4_rule_args(
            TUN_CATCH_ALL_PRIO,
            &["from", "all", "lookup", &TUN_ROUTING_TABLE.to_string()],
        ))?;

        Ok(())
    }

    /// Install the v4 leak guard for a v6-primary tunnel: rebuild the v4
    /// policy tables + rules via `refresh_v4_guard_policy_tables` — a
    /// fwmark bypass half (table 100) so anywhere's own SO_MARK-marked
    /// uplink sockets keep reaching the physical WAN, and a rule-level
    /// capture half (priority 3000 → table 200 → TUN) that contains
    /// unmarked v4. Delete-before-install keeps re-runs idempotent.
    fn install_v4_guard(&mut self) -> Result<(), Box<dyn std::error::Error>> {
        self.refresh_v4_guard_policy_tables(&self.iface_name)?;
        self.v4_guard_installed = true;
        log::info!(
            "v4 leak guard: fwmark bypass (table 100) + rule-level capture \
             into the TUN installed — the tunnel is v6-primary, so unmarked \
             IPv4 is contained (handler answers ICMPv4 net-unreachable)"
        );
        Ok(())
    }

    /// Remove the v4 leak guard's rules + capture route. Idempotent.
    /// Table 100's contents stay (inert without the fwmark rule — the
    /// v4-primary path treats them the same way, see
    /// `disable_tun_capture`'s does-NOT-touch list).
    fn remove_v4_guard(&mut self) {
        if !self.v4_guard_installed {
            return;
        }
        let _ = run_ip(&[
            "rule", "del", "fwmark", "1", "table", "100", "priority", "100",
        ]);
        let _ = run_ip(&[
            "rule",
            "del",
            "priority",
            &TUN_CATCH_ALL_PRIO.to_string(),
        ]);
        let _ = run_ip(&[
            "route",
            "del",
            "default",
            "dev",
            &self.iface_name,
            "table",
            &TUN_ROUTING_TABLE.to_string(),
        ]);
        self.v4_guard_installed = false;
        log::info!("v4 leak guard removed");
    }

    /// Leak-guard state machine for a v6-primary tunnel, evaluated at
    /// setup, on capture-mode toggles and by the 10 s poll watcher: install
    /// when (no guard, physical global v4), remove when (guard, no
    /// physical global v4). Family mirror of `reconcile_v6_guard`; macOS
    /// v4 half is `reconcile_routes` (macos.rs:1069-1079).
    pub fn reconcile_v4_guard(&mut self) {
        // v4-capable tunnels (v4-primary, dual-stack) own the v4 space via
        // the capture policy rules.
        if self.tun_addr.is_ipv4() {
            return;
        }
        let physical_v4 = physical_iface_global_v4();
        match (self.v4_guard_installed, physical_v4) {
            (false, true) => {
                if let Err(e) = self.install_v4_guard() {
                    log::warn!("v4 leak guard install failed: {e}");
                }
            },
            (true, false) => self.remove_v4_guard(),
            // (false, false): nothing installed, physical v4 absent — the
            // v4 space has no route to leak through; nothing to do.
            (false, false) => {},
            // (true, true): unlike the v6 guard's main-table reject routes,
            // the capture half (table 200 `default dev`) is flushed by the
            // bypass watcher's `refresh_policy_tables` on WAN events — it
            // rebuilds table 200 from the TUN address's family and fails
            // before reaching the v4 default (see `setup_routing`). Verify
            // and re-install so a WAN flap cannot silently un-contain v4.
            (true, true) => {
                if !v4_capture_default_installed(&self.iface_name)
                    && let Err(e) = self.install_v4_guard()
                {
                    log::warn!("v4 leak guard re-install failed: {e}");
                }
            },
        }
    }

    /// Re-enable only the rules disabled by `disable_tun_capture`.
    /// Used when switching from direct mode back to rule/global mode.
    pub fn enable_tun_capture(
        &mut self, auto_hijack: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if self.tun_capture.load(Ordering::Acquire) {
            log::debug!("TUN capture already enabled, skipping");
            return Ok(());
        }

        // Delete first to make this robust against partial previous toggles.
        let _ = run_ip(&[
            "rule",
            "del",
            "priority",
            &TUN_IIF_EXCEPTION_PRIO.to_string(),
        ]);
        run_ip(&[
            "rule",
            "add",
            "priority",
            &TUN_IIF_EXCEPTION_PRIO.to_string(),
            "iif",
            &self.iface_name,
            "lookup",
            "main",
        ])?;

        let _ =
            run_ip(&["rule", "del", "priority", &TUN_CATCH_ALL_PRIO.to_string()]);
        run_ip(&[
            "rule",
            "add",
            "priority",
            &TUN_CATCH_ALL_PRIO.to_string(),
            "from",
            "all",
            "lookup",
            &TUN_ROUTING_TABLE.to_string(),
        ])?;

        // v6 mirror of the two capture rules — only when the tunnel carries
        // v6 (otherwise v6 traffic must keep using the main table).
        if self.v6_addr.is_some() {
            let _ = run_ip(&[
                "-6",
                "rule",
                "del",
                "priority",
                &TUN_IIF_EXCEPTION_PRIO.to_string(),
            ]);
            run_ip_args(&v6_rule_args(
                TUN_IIF_EXCEPTION_PRIO,
                &["iif", &self.iface_name, "lookup", "main"],
            ))?;

            let _ = run_ip(&[
                "-6",
                "rule",
                "del",
                "priority",
                &TUN_CATCH_ALL_PRIO.to_string(),
            ]);
            run_ip_args(&v6_rule_args(
                TUN_CATCH_ALL_PRIO,
                &["from", "all", "lookup", &TUN_ROUTING_TABLE.to_string()],
            ))?;
        }

        if auto_hijack {
            let _ = run_cmd(
                "iptables",
                &[
                    "-t",
                    "nat",
                    "-D",
                    "OUTPUT",
                    "-p",
                    "udp",
                    "--dport",
                    "53",
                    "-m",
                    "mark",
                    "!",
                    "--mark",
                    &BYPASS_FWMARK.to_string(),
                    "-j",
                    "REDIRECT",
                    "--to-port",
                    &DNS_REDIRECT_PORT.to_string(),
                ],
            );
            if let Err(e) = run_cmd(
                "iptables",
                &[
                    "-t",
                    "nat",
                    "-I",
                    "OUTPUT",
                    "1",
                    "-p",
                    "udp",
                    "--dport",
                    "53",
                    "-m",
                    "mark",
                    "!",
                    "--mark",
                    &BYPASS_FWMARK.to_string(),
                    "-j",
                    "REDIRECT",
                    "--to-port",
                    &DNS_REDIRECT_PORT.to_string(),
                ],
            ) {
                log::error!(
                    "Failed to redirect local DNS (53→{}): {e}",
                    DNS_REDIRECT_PORT
                );
            }

            // v6 mirror of the local DNS redirect. The REDIRECT lands on
            // ::1:1053, which is where `start_hijack_listener` binds a
            // dedicated listener on Linux. LAN-client v6 DNS is NOT
            // redirected (no PREROUTING rule): it flows into the TUN via
            // the policy rules above and is hijacked there by the
            // dst_port==53 check — same as queries to public v6 resolvers.
            if self.v6_addr.is_some() {
                let _ = run_cmd_args("ip6tables", &dns_redirect_args6(false));
                if let Err(e) =
                    run_cmd_args("ip6tables", &dns_redirect_args6(true))
                {
                    log::error!(
                        "Failed to redirect local v6 DNS (53→{}): {e}",
                        DNS_REDIRECT_PORT
                    );
                }
            }

            let _ = run_cmd(
                "iptables",
                &[
                    "-t",
                    "nat",
                    "-D",
                    "PREROUTING",
                    "-p",
                    "udp",
                    "--dport",
                    "53",
                    "-m",
                    "addrtype",
                    "--dst-type",
                    "LOCAL",
                    "-j",
                    "REDIRECT",
                    "--to-port",
                    &DNS_REDIRECT_PORT.to_string(),
                ],
            );
            if let Err(e) = run_cmd(
                "iptables",
                &[
                    "-t",
                    "nat",
                    "-I",
                    "PREROUTING",
                    "1",
                    "-p",
                    "udp",
                    "--dport",
                    "53",
                    "-m",
                    "addrtype",
                    "--dst-type",
                    "LOCAL",
                    "-j",
                    "REDIRECT",
                    "--to-port",
                    &DNS_REDIRECT_PORT.to_string(),
                ],
            ) {
                log::error!(
                    "Failed to redirect LAN client DNS (53→{}): {e}",
                    DNS_REDIRECT_PORT
                );
            }
        }

        self.tun_capture.store(true, Ordering::Release);

        // Capture is back: re-evaluate the leak guards (the physical v6/v4
        // situation may have changed while capture was off).
        self.reconcile_v6_guard();
        self.reconcile_v4_guard();
        Ok(())
    }

    /// Remove rules that direct traffic into the TUN interface.
    /// Safe to call when switching to direct mode — does NOT touch:
    ///   - fwmark bypass rule (outbound sockets still need table 100)
    ///   - table 100 / table 200 route contents
    ///   - iptables ACCEPT rules (INPUT/FORWARD, POSTROUTING)
    ///
    /// (The v4 leak guard's state — fwmark rule, table 200 v4 capture
    /// default — is removed with the guard itself via `remove_v4_guard`
    /// below.)
    ///
    /// Rules removed:
    ///   priority 400  iif tun0           lookup main
    ///   priority 3000  from all           lookup 200
    ///   iptables -t nat -I OUTPUT ... DNS REDIRECT
    ///   iptables -t nat -I PREROUTING ... DNS REDIRECT
    pub fn disable_tun_capture(&mut self) {
        if !self.tun_capture.load(Ordering::Acquire) {
            log::debug!("TUN capture already disabled, skipping");
            return;
        }
        if let Err(e) =
            run_ip(&["rule", "del", "priority", &TUN_CATCH_ALL_PRIO.to_string()])
        {
            log::debug!("disable_tun_capture: del catch-all rule failed: {e}");
        }
        if let Err(e) = run_ip(&[
            "rule",
            "del",
            "priority",
            &TUN_IIF_EXCEPTION_PRIO.to_string(),
        ]) {
            log::debug!(
                "disable_tun_capture: del iif exception rule failed: {e}"
            );
        }

        // v6 mirror of the capture-rule deletes (harmless when absent).
        if let Err(e) = run_ip(&[
            "-6",
            "rule",
            "del",
            "priority",
            &TUN_CATCH_ALL_PRIO.to_string(),
        ]) {
            log::debug!(
                "disable_tun_capture: del v6 catch-all rule failed: {e}"
            );
        }
        if let Err(e) = run_ip(&[
            "-6",
            "rule",
            "del",
            "priority",
            &TUN_IIF_EXCEPTION_PRIO.to_string(),
        ]) {
            log::debug!(
                "disable_tun_capture: del v6 iif exception rule failed: {e}"
            );
        }

        // Remove DNS redirect so local processes can resolve directly.
        if let Err(e) = run_cmd(
            "iptables",
            &[
                "-t",
                "nat",
                "-D",
                "OUTPUT",
                "-p",
                "udp",
                "--dport",
                "53",
                "-m",
                "mark",
                "!",
                "--mark",
                &BYPASS_FWMARK.to_string(),
                "-j",
                "REDIRECT",
                "--to-port",
                &DNS_REDIRECT_PORT.to_string(),
            ],
        ) {
            log::debug!(
                "disable_tun_capture: del DNS OUTPUT redirect failed: {e}"
            );
        }
        if let Err(e) = run_cmd(
            "iptables",
            &[
                "-t",
                "nat",
                "-D",
                "PREROUTING",
                "-p",
                "udp",
                "--dport",
                "53",
                "-m",
                "addrtype",
                "--dst-type",
                "LOCAL",
                "-j",
                "REDIRECT",
                "--to-port",
                &DNS_REDIRECT_PORT.to_string(),
            ],
        ) {
            log::debug!(
                "disable_tun_capture: del DNS PREROUTING redirect failed: {e}"
            );
        }
        // v6 mirror of the OUTPUT redirect delete (harmless when absent).
        if let Err(e) = run_cmd_args("ip6tables", &dns_redirect_args6(false)) {
            log::debug!(
                "disable_tun_capture: del v6 DNS OUTPUT redirect failed: {e}"
            );
        }
        // Direct mode intentionally lets traffic flow as-is: with the TUN
        // capture gone the v6 guard's reject routes would block ALL v6 and
        // the v4 guard's capture rule would swallow unmarked v4 — neither
        // is what a direct-mode user asked for. Remove both guards; they
        // come back with the next capture enable / reconcile.
        self.remove_v6_guard();
        self.remove_v4_guard();
        self.tun_capture.store(false, Ordering::Release);
    }

    pub fn cleanup_routing(&mut self) {
        // Stop the bypass watcher first and synchronously wait for it to
        // remove every rule it installed.
        if let Some(mut watcher) = self.bypass_watcher.take() {
            watcher.shutdown_blocking();
        }
        self.disable_tun_capture();
    }
}

impl Drop for TunRouteManager {
    fn drop(&mut self) {
        self.cleanup_routing();
        // Full teardown including fwmark/DNS/table 200 — safe here because
        // the TUN device is about to be deleted, so no traffic can loop.
        teardown_routing(Some(&self.iface_name));

        let status = Command::new("ip")
            .args(["link", "delete", &self.iface_name])
            .status();
        match status {
            Ok(s) if s.success() => {
                log::info!("TUN interface {} deleted", self.iface_name);
            },
            Ok(s) => {
                log::warn!(
                    "Failed to delete TUN interface {} (exit {})",
                    self.iface_name,
                    s.code().unwrap_or(-1)
                );
            },
            Err(e) => {
                log::warn!("Failed to run ip link delete: {e}");
            },
        }
    }
}

/// Run an `ip` command, returning an error on non-zero exit.
pub(super) fn run_ip(args: &[&str]) -> Result<(), Box<dyn std::error::Error>> {
    super::run_cmd("ip", args)
}

/// Rebuild routing tables derived from the current main table.
///
/// Table 100 is used by fwmark-bypassed sockets and needs current main default
/// routes plus connected/special routes. Table 200 is the catch-all TUN table:
/// it keeps current non-default main routes so LAN/peer/special routes are not
/// swallowed by its `default dev tun0` route.
pub(super) fn refresh_policy_tables(
    tun_addr: IpAddr, tun_iface: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let _ = run_ip(&["route", "flush", "table", "100"]);
    let _ = run_ip(&["route", "flush", "table", &TUN_ROUTING_TABLE.to_string()]);

    // Copy default routes into table 100 for bypass.
    let output = Command::new("ip")
        .args(["route", "show", "default"])
        .output()?;
    let stdout = String::from_utf8(output.stdout)?;
    let mut found_default = false;
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        found_default = true;
        let spec = line.strip_prefix("default ").unwrap_or(line);
        log::info!("Adding bypass route: default {spec} → table 100");
        add_default_route_for_table(spec, Some("100"))?;
    }
    if !found_default {
        log::warn!(
            "No default route in main table — bypass routing (table 100) \
             will NOT work. DoH and other bypass sockets will fail. \
             Ensure WAN interface is up before starting anywhere."
        );
    }

    copy_main_non_default_routes("100", false)?;

    let prefix_len = if tun_addr.is_ipv4() { 24 } else { 64 };
    let tun_net = match tun_addr {
        IpAddr::V4(a) => {
            let net = u32::from(a) & (!0u32 << (32 - prefix_len));
            IpAddr::V4(std::net::Ipv4Addr::from(net))
        },
        IpAddr::V6(a) => {
            let net = u128::from(a) & (!0u128 << (128 - prefix_len));
            IpAddr::V6(std::net::Ipv6Addr::from(net))
        },
    };

    let table = TUN_ROUTING_TABLE.to_string();
    run_ip(&[
        "route",
        "replace",
        &tun_net.to_string(),
        "dev",
        tun_iface,
        "table",
        &table,
    ])?;

    copy_main_non_default_routes(&table, false)?;

    run_ip(&[
        "route", "replace", "default", "dev", tun_iface, "table", &table,
    ])?;

    Ok(())
}

fn copy_main_non_default_routes(
    table: &str, v6: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let show_args: Vec<&str> = if v6 {
        vec!["-6", "route", "show", "table", "main"]
    } else {
        vec!["route", "show", "table", "main"]
    };
    let output = Command::new("ip").args(&show_args).output()?;
    let stdout = String::from_utf8(output.stdout)?;
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with("default ") {
            continue;
        }
        // `ip route show` flags a route whose nexthop device has no carrier
        // (a stopped docker0, a disconnected ethernet) with `linkdown`, and
        // `ip route replace` refuses to install it — skip instead of failing.
        if line.split_whitespace().any(|token| token == "linkdown") {
            log::debug!(
                "Skipping linkdown route for table {table}: {line}"
            );
            continue;
        }
        log::debug!("Copying route to table {table}: {line}");
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let mut args: Vec<&str> = if v6 {
            vec!["-6", "route", "replace", "table", table]
        } else {
            vec!["route", "replace", "table", table]
        };
        args.extend_from_slice(&tokens);
        if let Err(e) = run_ip(&args) {
            log::error!("Failed to copy route to table {table} (non-fatal): {e}");
        }
    }

    Ok(())
}

/// Add a default route with the given spec to a specific routing table.
///
/// `spec` is the part after "default " from `ip route show default`,
/// e.g. "via 125.121.62.193 dev ppp0". We split it by whitespace so each
/// token becomes a separate argument to `ip route`.
fn add_default_route_for_table(
    spec: &str, table: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let tokens: Vec<&str> = spec.split_whitespace().collect();
    let mut args = vec!["route", "replace"];
    if let Some(t) = table {
        args.push("table");
        args.push(t);
    }
    args.push("default");
    args.extend_from_slice(&tokens);
    run_ip(&args)
}

/// [`run_ip`] for owned (String) argument lists.
fn run_ip_args(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    run_ip(&refs)
}

/// [`super::run_cmd`] for owned (String) argument lists.
fn run_cmd_args(
    cmd: &str, args: &[String],
) -> Result<(), Box<dyn std::error::Error>> {
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    super::run_cmd(cmd, &refs)
}

/// `ip -6 rule add ... priority <prio> <spec…>` arguments — Linux policy
/// rules are family-scoped, so the v6 capture rules mirror the v4 ones with
/// the `-6` flag. Shared by setup/enable/teardown paths; unit tests pin the
/// exact shape.
fn v6_rule_args(priority: u32, spec: &[&str]) -> Vec<String> {
    let mut args: Vec<String> = vec!["-6".into(), "rule".into(), "add".into()];
    args.extend(spec.iter().map(|s| s.to_string()));
    args.push("priority".into());
    args.push(priority.to_string());
    args
}

/// `ip rule add ... priority <prio> <spec…>` arguments — the v4 flavor of
/// [`v6_rule_args`]: plain `ip` is already v4-scoped (Linux policy rules
/// are family-scoped), so only the `-6` prefix differs. Used by the v4
/// leak guard; unit tests pin the exact shape.
fn v4_rule_args(priority: u32, spec: &[&str]) -> Vec<String> {
    let mut args: Vec<String> = vec!["rule".into(), "add".into()];
    args.extend(spec.iter().map(|s| s.to_string()));
    args.push("priority".into());
    args.push(priority.to_string());
    args
}

/// ip6tables arguments for the local-process DNS REDIRECT (OUTPUT: udp/53 →
/// `DNS_REDIRECT_PORT`, engine sockets excluded via the bypass fwmark).
/// `insert` picks `-I OUTPUT 1` (install) vs `-D OUTPUT` (remove); shared by
/// enable/disable paths so the two shapes stay in sync.
fn dns_redirect_args6(insert: bool) -> Vec<String> {
    let mut args: Vec<String> = vec!["-t".into(), "nat".into()];
    if insert {
        args.extend(["-I".into(), "OUTPUT".into(), "1".into()]);
    } else {
        args.extend(["-D".into(), "OUTPUT".into()]);
    }
    for token in [
        "-p", "udp", "--dport", "53", "-m", "mark", "!", "--mark",
    ] {
        args.push(token.to_string());
    }
    args.push(BYPASS_FWMARK.to_string());
    args.extend(["-j", "REDIRECT", "--to-port"].iter().map(|s| s.to_string()));
    args.push(DNS_REDIRECT_PORT.to_string());
    args
}

/// `ip -6 route` argument vectors for the v4-only leak guard: an
/// `unreachable` route for each half of the IPv6 space in the main table —
/// the kernel answers ICMPv6 "no route" natively (the Linux equivalent of
/// macOS's `route add -reject`). `install` picks `replace` (idempotent
/// install) vs `del` (remove); shared by setup/enable/disable/teardown
/// paths so the shapes stay in sync. Unit tests pin the exact output.
fn v6_guard_route_args(install: bool) -> Vec<Vec<String>> {
    V6_GUARD_PREFIXES
        .iter()
        .map(|prefix| {
            vec![
                "-6".to_string(),
                "route".to_string(),
                if install { "replace" } else { "del" }.to_string(),
                "unreachable".to_string(),
                (*prefix).to_string(),
            ]
        })
        .collect()
}

/// True when `ip -o -6 addr show` output lists a global unicast v6 address
/// (2000::/3) on any interface — the leak-guard trigger on Linux. Pure
/// parser, mirrors macOS `ifconfig_output_has_global_v6` (macos.rs:1367-1389).
/// Called only for v4-only tunnels, so the TUN interface has no v6 address
/// of its own to exclude.
fn ip6_addr_output_has_global_v6(output: &str) -> bool {
    let mut after_inet6 = false;
    for token in output.split_whitespace() {
        if token == "inet6" {
            after_inet6 = true;
            continue;
        }
        if after_inet6 {
            after_inet6 = false;
            let addr = token.split('/').next().unwrap_or(token);
            if let Ok(a) = addr.parse::<std::net::Ipv6Addr>() {
                if super::is_global_v6(a) {
                    return true;
                }
            }
        }
    }
    false
}

/// Runtime probe behind [`ip6_addr_output_has_global_v6`].
fn physical_iface_global_v6() -> bool {
    match Command::new("ip").args(["-o", "-6", "addr", "show"]).output() {
        Ok(out) => {
            ip6_addr_output_has_global_v6(&String::from_utf8_lossy(&out.stdout))
        },
        Err(e) => {
            log::debug!("ip -o -6 addr show failed: {e}");
            false
        },
    }
}

/// Whether an IPv4 address is a global unicast — the v4 leak guard's
/// trigger predicate ("the physical interface carries a routable v4
/// address"). Private (NAT'd) space included: it still means routable
/// connectivity that could leak past the TUN. Excludes loopback (127/8),
/// link-local (169.254/16), unspecified, multicast (224/4), broadcast
/// (255.255.255.255) and TEST-NET-1 (192.0.2.0/24). Mirrors windows.rs
/// `is_global_v4`; kept local because platform/mod.rs shares only the v6
/// predicate.
fn is_global_v4(ip: std::net::Ipv4Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.octets().starts_with(&[192, 0, 2])
}

/// True when `ip -o -4 addr show` output lists a global unicast v4 address
/// on any interface — the v4 leak-guard trigger on Linux. Pure parser,
/// mirrors `ip6_addr_output_has_global_v6` (family-swapped). Called only
/// for v6-primary tunnels, so the TUN interface has no v4 address of its
/// own to exclude.
fn ip4_addr_output_has_global_v4(output: &str) -> bool {
    let mut after_inet = false;
    for token in output.split_whitespace() {
        if token == "inet" {
            after_inet = true;
            continue;
        }
        if after_inet {
            after_inet = false;
            let addr = token.split('/').next().unwrap_or(token);
            if let Ok(a) = addr.parse::<std::net::Ipv4Addr>() {
                if is_global_v4(a) {
                    return true;
                }
            }
        }
    }
    false
}

/// Runtime probe behind [`ip4_addr_output_has_global_v4`].
fn physical_iface_global_v4() -> bool {
    match Command::new("ip").args(["-o", "-4", "addr", "show"]).output() {
        Ok(out) => {
            ip4_addr_output_has_global_v4(&String::from_utf8_lossy(&out.stdout))
        },
        Err(e) => {
            log::debug!("ip -o -4 addr show failed: {e}");
            false
        },
    }
}

/// True when `ip route show table 200` (v4) output still holds the guard's
/// `default dev <tun_iface>` capture route. Pure parser.
fn table200_output_has_v4_capture_default(
    output: &str, tun_iface: &str,
) -> bool {
    output.lines().any(|line| {
        let mut tokens = line.trim().split_whitespace();
        if tokens.next() != Some("default") {
            return false;
        }
        let rest: Vec<&str> = tokens.collect();
        rest.windows(2).any(|w| w[0] == "dev" && w[1] == tun_iface)
    })
}

/// Runtime probe behind [`table200_output_has_v4_capture_default`]. The
/// bypass watcher's `refresh_policy_tables` rebuilds table 200 from the
/// TUN address's family and fails before reaching the v4 default on a
/// v6-primary tunnel (see `setup_routing`), so the capture route can
/// vanish on WAN events — `reconcile_v4_guard` heals from this probe.
fn v4_capture_default_installed(tun_iface: &str) -> bool {
    match Command::new("ip")
        .args(["route", "show", "table", &TUN_ROUTING_TABLE.to_string()])
        .output()
    {
        Ok(out) => table200_output_has_v4_capture_default(
            &String::from_utf8_lossy(&out.stdout),
            tun_iface,
        ),
        Err(e) => {
            log::debug!("ip route show table 200 failed: {e}");
            false
        },
    }
}

/// v6 mirror of [`refresh_policy_tables`]: table 100 gets the main table's
/// v6 defaults (for fwmark-bypassed sockets), table 200 gets the TUN subnet,
/// the main table's non-default v6 routes (so LAN/peer v6 subnets stay
/// reachable directly) and the default via the TUN device. Also used by the
/// bypass watcher when a WAN interface's global v6 address changes.
pub(super) fn refresh_v6_policy_tables(
    v6_addr: Ipv6Addr, v6_prefix: u8, tun_iface: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let _ = run_ip(&["-6", "route", "flush", "table", "100"]);
    let _ = run_ip(&[
        "-6",
        "route",
        "flush",
        "table",
        &TUN_ROUTING_TABLE.to_string(),
    ]);

    // Copy v6 default routes into table 100 for bypass.
    let output =
        Command::new("ip").args(["-6", "route", "show", "default"]).output()?;
    let stdout = String::from_utf8(output.stdout)?;
    let mut found_default = false;
    for line in stdout.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        found_default = true;
        let spec = line.strip_prefix("default ").unwrap_or(line);
        log::info!("Adding v6 bypass route: default {spec} → table 100");
        let mut args = vec!["-6", "route", "replace", "table", "100"];
        args.push("default");
        args.extend(spec.split_whitespace());
        run_ip(&args)?;
    }
    if !found_default {
        log::warn!(
            "No v6 default route in main table — v6 bypass routing (table 100) \
             will NOT work. v6 outbound connections will fail. Ensure the WAN \
             interface has v6 connectivity before starting anywhere."
        );
    }

    copy_main_non_default_routes("100", true)?;

    let net = u128::from(v6_addr) & (!0u128 << (128 - v6_prefix));
    let tun_net = IpAddr::V6(std::net::Ipv6Addr::from(net));

    let table = TUN_ROUTING_TABLE.to_string();
    run_ip(&[
        "-6",
        "route",
        "replace",
        &tun_net.to_string(),
        "dev",
        tun_iface,
        "table",
        &table,
    ])?;

    copy_main_non_default_routes(&table, true)?;

    run_ip(&[
        "-6",
        "route",
        "replace",
        "default",
        "dev",
        tun_iface,
        "table",
        &table,
    ])?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v6_rule_args_mirror_the_v4_capture_rules() {
        // The v6 policy rules are the v4 ones with `-6` prepended; the
        // priorities must stay identical so teardown by priority works for
        // both families.
        assert_eq!(
            v6_rule_args(
                TUN_CATCH_ALL_PRIO,
                &["from", "all", "lookup", &TUN_ROUTING_TABLE.to_string()],
            ),
            vec![
                "-6".to_string(),
                "rule".to_string(),
                "add".to_string(),
                "from".to_string(),
                "all".to_string(),
                "lookup".to_string(),
                "200".to_string(),
                "priority".to_string(),
                "3000".to_string(),
            ]
        );
        assert_eq!(
            v6_rule_args(TUN_IIF_EXCEPTION_PRIO, &["iif", "tun0", "lookup", "main"]),
            vec![
                "-6".to_string(),
                "rule".to_string(),
                "add".to_string(),
                "iif".to_string(),
                "tun0".to_string(),
                "lookup".to_string(),
                "main".to_string(),
                "priority".to_string(),
                "400".to_string(),
            ]
        );
    }

    #[test]
    fn v6_dns_redirect_args_are_symmetric_for_install_and_remove() {
        let install = dns_redirect_args6(true);
        let remove = dns_redirect_args6(false);

        // Install: ip6tables -t nat -I OUTPUT 1 <match> -j REDIRECT --to-port N
        // Remove:  ip6tables -t nat -D OUTPUT    <match> -j REDIRECT --to-port N
        // Identical apart from the operation — the delete must reference the
        // exact rule the insert created, otherwise stale rules accumulate.
        assert_eq!(install[2], "-I");
        assert_eq!(install[3], "OUTPUT");
        assert_eq!(install[4], "1");
        assert_eq!(&install[5..], &remove[3..]);

        // The match section mirrors the v4 rule: udp/53, fwmark bypass
        // excluded, REDIRECT to the loopback DNS port.
        let match_part = &remove[3..];
        let expected: Vec<String> = [
            "-p",
            "udp",
            "--dport",
            "53",
            "-m",
            "mark",
            "!",
            "--mark",
            "1",
            "-j",
            "REDIRECT",
            "--to-port",
            "1053",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(match_part, expected);
    }

    #[test]
    fn v6_guard_route_args_cover_both_halves_symmetrically() {
        let install = v6_guard_route_args(true);
        let remove = v6_guard_route_args(false);

        assert_eq!(install.len(), 2, "one route per half of the v6 space");
        assert_eq!(remove.len(), 2);
        for (install_args, remove_args) in install.iter().zip(&remove) {
            // Same route otherwise: `ip -6 route replace unreachable <p>`
            // vs `ip -6 route del unreachable <p>`.
            assert_eq!(&install_args[..3], &["-6", "route", "replace"]);
            assert_eq!(&remove_args[..3], &["-6", "route", "del"]);
            assert_eq!(install_args[3], "unreachable");
            assert_eq!(install_args[4..], remove_args[4..]);
        }
        let prefixes: Vec<&str> =
            install.iter().map(|a| a[4].as_str()).collect();
        assert_eq!(prefixes, ["::/1", "8000::/1"]);
    }

    #[test]
    fn ip6_addr_output_global_v6_detection() {
        // Typical `ip -o -6 addr show` lines (one line per address).
        let dual = "2: eth0    inet6 2001:db8::1/64 scope global mngtmpaddr \
                    valid_lft forever preferred_lft forever\n\
                    2: eth0    inet6 fe80::1234:5678/64 scope link \n\
                    3: wlan0   inet6 240e:391:ebc:2db0:1:2:3:4/64 scope global";
        assert!(ip6_addr_output_has_global_v6(dual));

        // Link-local / ULA / nothing: guard must not trigger.
        let lan_only = "2: br0    inet6 fd00:1986::1/64 scope global";
        assert!(!ip6_addr_output_has_global_v6(lan_only));
        let link_only = "2: eth0    inet6 fe80::1/64 scope link";
        assert!(!ip6_addr_output_has_global_v6(link_only));
        assert!(!ip6_addr_output_has_global_v6(""));
    }

    #[test]
    fn v4_rule_args_pin_the_guard_rule_shapes() {
        // The guard's v4 rules must be byte-identical to the shapes the
        // v4-primary path installs (the `setup_routing` fwmark rule; the
        // catch-all in `enable_tun_capture` — same rule, priority listed
        // first there) so the deletes-by-priority in teardown and
        // `remove_v4_guard` match exactly one instance.
        assert_eq!(
            v4_rule_args(100, &["fwmark", "1", "table", "100"]),
            vec![
                "rule".to_string(),
                "add".to_string(),
                "fwmark".to_string(),
                "1".to_string(),
                "table".to_string(),
                "100".to_string(),
                "priority".to_string(),
                "100".to_string(),
            ]
        );
        assert_eq!(
            v4_rule_args(
                TUN_CATCH_ALL_PRIO,
                &["from", "all", "lookup", &TUN_ROUTING_TABLE.to_string()],
            ),
            vec![
                "rule".to_string(),
                "add".to_string(),
                "from".to_string(),
                "all".to_string(),
                "lookup".to_string(),
                "200".to_string(),
                "priority".to_string(),
                "3000".to_string(),
            ]
        );
    }

    #[test]
    fn ip4_addr_output_global_v4_detection() {
        // Typical `ip -o -4 addr show` lines (one line per address).
        // Private (NAT'd LAN) space still means routable connectivity.
        let dual = "2: eth0    inet 192.168.1.23/24 brd 192.168.1.255 scope \
                    global dynamic valid_lft 85291sec preferred_lft 85291sec\n\
                    2: eth0    inet 169.254.9.9/16 scope link \n\
                    3: wlan0   inet 10.0.0.5/24 scope global";
        assert!(ip4_addr_output_has_global_v4(dual));

        // Loopback-only / nothing: guard must not trigger.
        let lo_only = "1: lo    inet 127.0.0.1/8 scope host lo";
        assert!(!ip4_addr_output_has_global_v4(lo_only));
        assert!(!ip4_addr_output_has_global_v4(""));
    }

    #[test]
    fn ip4_addr_output_exclusions_do_not_trigger_the_guard() {
        for line in [
            "1: lo    inet 127.0.0.1/8 scope host lo",         // loopback
            "2: eth0    inet 169.254.77.9/16 scope link",      // link-local
            "2: eth0    inet 0.0.0.0/32 scope global",         // unspecified
            "2: eth0    inet 224.0.0.251/32 scope global",     // multicast
            "2: eth0    inet 255.255.255.255/32 scope global", // broadcast
            "2: eth0    inet 192.0.2.1/24 scope global",       // TEST-NET-1
        ] {
            assert!(
                !ip4_addr_output_has_global_v4(line),
                "must not be global: {line}"
            );
        }
    }

    #[test]
    fn table200_capture_default_detection() {
        // The guard's own route lists as "default dev tun0".
        let own = "default dev tun0";
        assert!(table200_output_has_v4_capture_default(own, "tun0"));

        // Copied non-default routes may share the table; the default must
        // still be found among them.
        let mixed = "10.8.0.0/24 dev tun0 proto kernel scope link src \
                     10.8.0.1\ndefault dev tun0";
        assert!(table200_output_has_v4_capture_default(mixed, "tun0"));

        // A default via another device, no default, or empty output means
        // the capture route is gone and the reconcile heal re-installs.
        let foreign = "default via 192.168.1.1 dev eth0";
        assert!(!table200_output_has_v4_capture_default(foreign, "tun0"));
        let no_default = "10.8.0.0/24 dev tun0 proto kernel scope link";
        assert!(!table200_output_has_v4_capture_default(no_default, "tun0"));
        assert!(!table200_output_has_v4_capture_default("", "tun0"));
    }
}
