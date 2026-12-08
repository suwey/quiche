use serde::Deserialize;
use std::collections::HashMap;

use serde::Deserializer;

use crate::dns::DnsConfig;

#[derive(Debug, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub common: CommonConfig,

    #[serde(default)]
    pub users: Vec<UserConfig>,

    #[serde(default)]
    pub inbounds: Vec<InboundConfig>,

    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,

    #[serde(default)]
    pub rules: Vec<RuleConfig>,

    #[serde(default)]
    pub ui: UiConfig,

    #[serde(default)]
    pub dns: DnsConfig,
}

#[derive(Debug, Deserialize)]
pub struct UserConfig {
    pub name: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct InboundConfig {
    #[serde(rename = "type")]
    pub type_: String,

    pub tag: Option<String>,

    pub listen: Option<String>,

    pub cert: Option<String>,

    pub key: Option<String>,

    // --- TUN inbound fields ---
    /// TUN device address in CIDR form (default: "10.0.0.1/24").
    #[serde(default)]
    pub addr: Option<String>,

    /// TUN device MTU.
    #[serde(default)]
    pub mtu: Option<u16>,

    /// TUN interface name (default: "tun0").
    #[serde(default)]
    pub name: Option<String>,

    /// Automatically manage policy routing rules (`ip rule`/`ip route`).
    /// When false, only the TUN device is created; no routing rules are
    /// installed. Cleanup of stale rules from previous runs still happens
    /// at startup. Default: true.
    #[serde(default = "default_true")]
    pub auto_route: bool,

    /// Automatically manage routing and iptables. Gate for the router-extras
    /// layer ONLY (Linux: iptables DNS REDIRECT → loopback 1053 — the fake-ip
    /// hijack's entry point —, TUN ACCEPT rules, WAN/LAN bypass monitoring).
    /// The TUN capture itself (`ip rule` catch-all → table 200, fwmark bypass)
    /// installs whenever `auto_route` is on, regardless of this flag. Keep
    /// true (default) on desktop Linux too: without it the system resolver's
    /// queries bypass the DNS hijack and fake-ip never engages. Set false only
    /// when routing/firewalling is managed externally.
    #[serde(default = "default_auto_hijack")]
    pub auto_hijack: bool,
    /// When true, DNS queries from local processes (127.0.0.1) are always
    /// resolved via the direct upstream, bypassing rule matching. Useful on
    /// routers where the device's own DNS should not depend on proxy state.
    #[serde(default = "default_local_direct")]
    pub local_direct: bool,

    /// Sniff TLS SNI / HTTP Host from TCP streams to recover domain
    /// information in TUN mode. Default: true.
    #[serde(default = "default_sniff_true")]
    pub sniff: Option<bool>,

    /// WAN interfaces whose local address should bypass TUN routing via
    /// `from <wan_ip> lookup main`. These are monitored dynamically so PPPoE
    /// redial/address changes are handled. Only effective when auto_hijack is
    /// true.
    #[serde(default)]
    pub monitor_wan_ifaces: Option<Vec<String>>,

    /// LAN interfaces whose local address/subnet should bypass TUN routing
    /// via `from <lan_ip>` and `to <lan_subnet>` rules plus DNAT mangle marks.
    /// Installed at startup. Only effective when auto_hijack is true.
    #[serde(default)]
    pub bypass_lan_ifaces: Option<Vec<String>>,

    /// Secondary TUN interface IPv6 address in CIDR form, e.g.
    /// "fdfe:dcba:9876::1/64". Enables the IPv6 data plane: the interface
    /// gets the v6 address, `::/1` + `8000::/1` point at the TUN, and
    /// fake-ip AAAA answers become reachable. Leave unset (default) for a
    /// v4-only tunnel — behavior is then identical to pre-IPv6 releases and
    /// the leak guard contains v6.
    #[serde(default)]
    pub addr6: Option<String>,

    /// Android per-app VPN filter: when non-empty, ONLY these packages'
    /// traffic enters the TUN (`VpnService.addAllowedApplication`). The
    /// excluded-by-omission apps keep using the physical network directly.
    /// Mutually exclusive with `exclude_package`; ignored outside Android.
    #[serde(default)]
    pub include_package: Option<Vec<String>>,

    /// Android per-app VPN filter: these packages' traffic bypasses the VPN
    /// entirely (`VpnService.addDisallowedApplication`) — it never reaches
    /// the TUN, so routing rules never see it. Mutually exclusive with
    /// `include_package`; ignored outside Android.
    #[serde(default)]
    pub exclude_package: Option<Vec<String>>,

    /// Custom padding scheme text for anytls inbound (optional).
    #[serde(default)]
    pub padding_scheme: Option<String>,

    /// XDNS tunnel domains (`[[inbounds.xdns_domains]]`). xdns inbound only.
    #[serde(default)]
    pub xdns_domains: Vec<crate::protocol::xdns::XdnsDomainCfg>,

    /// XICMP client source-IP whitelist (server side). xicmp inbound only.
    #[serde(default, alias = "ips")]
    pub xicmp_ips: Vec<String>,

    /// QUIC inbound: accept UoT v2 (UDP-over-H3) sessions. A client
    /// signals a UDP session by CONNECTing to the UoT magic address
    /// (`sp.v2.udp-over-tcp.arpa`) — the same convention the anytls pair
    /// uses — after which the stream carries UoT request + associate-mode
    /// datagrams instead of TCP bytes. Default: false, which keeps the
    /// plain TCP CONNECT behavior byte-identical.
    #[serde(default)]
    pub udp: bool,

    /// Shadowsocks 2022 加密方法 (e.g. "2022-blake3-aes-256-gcm").
    /// 用户取自顶层 `[[users]]`：每条 password 与 outbound 的 password
    /// 同构（colon 分隔多段 base64 PSK，客户端填同样的串）。
    pub method: Option<String>,

    /// Optional transport for the vless inbound — same shape as the
    /// outbound's `[transport]` section. Only `type = "ws"` is supported:
    /// the inbound then performs an HTTP/1.1 WebSocket upgrade on every
    /// connection (path validated against `[transport.ws] path`, and the
    /// `Host` header against `[transport.ws] headers.Host` when configured).
    /// When absent, VLESS runs directly over TCP (inside TLS when cert/key
    /// are configured).
    #[serde(default)]
    pub transport: Option<TransportConfig>,

    /// REALITY server settings (`[inbounds.reality]`) for the vless inbound.
    /// Its presence switches the inbound from plain TLS (cert/key) to the
    /// REALITY protocol: pre-handshake ClientHello authentication, per-
    /// connection one-time Ed25519 certificates, and transparent fallback
    /// of unauthenticated connections to `dest`. Mutually exclusive with
    /// `cert`/`key` and with `[transport]` (ws).
    #[serde(default)]
    pub reality: Option<RealityInboundConfig>,

    /// QUIC inbound: bind the UDP listener through `bind_udp_bypass` (macOS
    /// source-bind + `IP_BOUND_IF`, Linux SO_MARK, Android protect, Windows
    /// `IP_UNICAST_IF`) instead of a plain bind. Needed when the QUIC
    /// listener runs on a box that also runs a TUN inbound: a naive bind
    /// follows the system routing table into our own TUN and the listener
    /// starves (the 2026-11-16 self-DDoS failure mode). Default: false —
    /// plain bind, byte-identical to the pre-p2p behavior.
    #[serde(default)]
    pub bypass: bool,

    /// QUIC inbound P2P hub mode (`[inbounds.p2p_hub]`): run the punch
    /// engine's hub phase A on the listener socket BEFORE handing it to
    /// `tokio_quiche::listen`, so leaf probes open the NAT/firewall path
    /// before the leaf's QUIC Initials arrive. The hub keeps serving plain
    /// (non-punched) QUIC clients regardless — phase-A failure is a warning,
    /// never fatal, and a config without `signal_url` skips the engine
    /// entirely.
    #[serde(default)]
    pub p2p_hub: Option<P2pHubConfig>,
}

/// `[inbounds.p2p_hub]` — signaling settings for the QUIC inbound's hub
/// phase A. Flat Option fields (serde default), mirroring the leaf-side
/// flat p2p fields of [`OutboundConfig`]: a section with no `signal_url`
/// disables the punch engine (the listener serves plain QUIC only).
#[derive(Debug, Default, Deserialize, Clone)]
pub struct P2pHubConfig {
    /// Base URL of the signaling worker (e.g. "https://hermes.example.com").
    /// Its presence enables the punch engine for this inbound.
    pub signal_url: Option<String>,
    /// Shared punch token (Bearer auth on every signaling call).
    #[serde(default)]
    pub punch_token: Option<String>,
    /// Our device id (the registration key on the signaling worker).
    #[serde(default)]
    pub device: Option<String>,
    /// The leaf's device id — informational (the hub accepts whichever
    /// peer registers under the token); documented for symmetric configs.
    #[serde(default)]
    pub peer_device: Option<String>,
    /// STUN servers ("stun://host:port", "host:port") for reflexive
    /// candidate discovery.
    #[serde(default)]
    pub stun_servers: Option<Vec<String>>,
    /// Interface names excluded from local candidate gathering (the TUN's
    /// names — a candidate pointing into our own TUN is the self-DDoS
    /// failure mode the bypass machinery exists to prevent).
    #[serde(default)]
    pub exclude_ifaces: Option<Vec<String>>,
    /// User-asserted externally reachable candidates ("host:port",
    /// `"[v6]:port"`; DDNS hostnames allowed): merged into the published
    /// candidate set with static entries winning the addr dedupe. This is
    /// the manual-DNAT + DDNS hook — the user port-forwards WAN UDP 4433
    /// to the hub and tells leaves the guaranteed-reachable address
    /// through signaling. Hostnames re-resolve every keepalive cycle
    /// (DDNS freshness). Requires `signal_url` — without it there is no
    /// signaling consumer and the candidates would never be published
    /// (`p2p_hub_candidates_require_signal_url`).
    #[serde(default)]
    pub candidates: Option<Vec<String>>,
    /// Opt-in automatic UPnP/NAT-PMP/PCP port mapping: the hub asks its
    /// default gateway (NAT-PMP 2s → PCP 2s → UPnP IGD 8s) for a UDP
    /// mapping of the punch socket's port and publishes the assigned
    /// external address as a `v4_external` candidate. Requires
    /// `signal_url` — the router assigns a RANDOM external port at
    /// runtime and only signaling can deliver it
    /// (`p2p_hub_upnp_require_signal_url`). Failure is a silent degrade:
    /// punching continues without the candidate.
    #[serde(default)]
    pub upnp: bool,
    /// Requested mapping lease in seconds (default 300). `natmap` clamps
    /// to [30, 86400] and the gateway may grant less; renewal runs at
    /// lease/2 of the granted lifetime and the mapping is deleted
    /// best-effort on shutdown.
    #[serde(default)]
    pub upnp_lease_secs: Option<u64>,
}

/// REALITY inbound section — field names mirror xray's REALITYConfig
/// (`infra/conf/transport_security.go:31-39`) in snake_case.
#[derive(Debug, Clone, Deserialize)]
pub struct RealityInboundConfig {
    /// xray `dest`/`target`: the camouflage site unauthenticated
    /// connections are transparently spliced to ("host:port", TCP only).
    pub dest: String,

    /// xray `serverNames`: SNI values a REALITY client must present;
    /// anything else falls back to `dest`.
    #[serde(default)]
    pub server_names: Vec<String>,

    /// xray `privateKey`: the server's X25519 private key, base64
    /// (32 raw bytes; `xray x25519` output "Private key").
    pub private_key: String,

    /// xray `shortIds`: accepted hex ids, at most 8 bytes each (xray
    /// zero-pads to the wire size); `""` is the all-zero id accepted by
    /// clients configured with an empty short_id. 缺省（空列表）时只接受
    /// 全零 short_id —— 与 sing-box 的默认行为一致（客户端不填 short_id
    /// 即发全零）。
    #[serde(default)]
    pub short_ids: Vec<String>,

    /// xray `maxTimeDiff`: maximum |now − session_id timestamp| in
    /// milliseconds. 0/absent disables the check (xray default).
    #[serde(default)]
    pub max_time_diff_ms: u64,

    /// xray `minClientVer` ("x.y.z"). Default: no limit — unlike xray,
    /// whose default floor [26, 3, 27] would also reject sing-box clients
    /// (`transport_security.go:118`). An explicit value is enforced as-is.
    #[serde(default)]
    pub min_client_ver: Option<String>,

    /// xray `maxClientVer` ("x.y.z"); absent disables the upper bound.
    #[serde(default)]
    pub max_client_ver: Option<String>,
}

fn default_auto_hijack() -> bool {
    true
}

fn default_true() -> bool {
    true
}

fn default_sniff_true() -> Option<bool> {
    Some(true)
}
fn default_local_direct() -> bool {
    true
}
/// WebSocket transport configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct WsConfig {
    pub path: Option<String>,
    pub headers: Option<HashMap<String, String>>,
    /// xray `max-early-data` (bytes): when set, the connection's first
    /// write (the vless request header plus first payload) rides the WS
    /// upgrade request header instead of a post-upgrade frame — saves one
    /// RTT per connection on CDN/worker frontends that support it
    /// (edgetunnel-family). A first write larger than the cap skips early
    /// data entirely (xray semantics — no split). WS transport only.
    #[serde(default)]
    pub max_early_data: Option<u32>,
    /// Header carrying the early data (default `Sec-WebSocket-Protocol`).
    /// Note: xray servers only ever read `Sec-WebSocket-Protocol`.
    #[serde(default)]
    pub early_data_header_name: Option<String>,
}

/// One OpenRung WSS CDN front (`[[outbounds.wss_fronts]]`) — mirrors the
/// signed descriptor's front entry (`crate::wssfront::WssFront`).
#[derive(Debug, Clone, Deserialize)]
pub struct WssFrontConfig {
    /// Stable front ID (bound into tickets; must be canonical per
    /// `wssfront::validate_front_id`).
    pub id: String,
    /// `wss://<cdn-host>/api/v1/wss-bridge` (canonical production URL).
    pub url: String,
    /// Front protocol version; only version 1 is supported (defaults to 1).
    #[serde(default = "default_wss_protocol_version")]
    pub protocol_version: i64,
}

fn default_wss_protocol_version() -> i64 {
    crate::wssfront::PROTOCOL_VERSION
}

/// Direct-first WSS/CDN fallback knobs (`[outbounds.wss_fallback]`).
///
/// Modeled after the Go client's connectcore ladder: when the direct REALITY
/// path to the relay fails with an eligible remote-network failure, anywhere
/// requests a broker-signed ticket for each advertised front in order and
/// tunnels the opaque REALITY byte stream through the relay-owned CDN front.
#[derive(Debug, Clone, Deserialize)]
pub struct WssFallbackConfig {
    /// Broker base URL used to request WSS session tickets
    /// (POST {broker}/api/v1/wss/tickets). Required for fallback to run; the
    /// OpenRung directory import records the front the directory was fetched
    /// from. Requests use HTTPS (plain http only to loopback, like the
    /// directory fetch) and never follow redirects.
    pub broker: Option<String>,
    /// The OpenRung relay ID of this node (`relay_...`), bound into every
    /// ticket (the broker issues front- and relay-bound tickets). Populated
    /// by the directory import from the signed descriptor.
    pub relay_id: Option<String>,
    /// Master switch. Default: true (fallback activates only when
    /// `wss_fronts` are present AND a broker is configured).
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Total deadline for the whole ticket ladder — every broker front, both
    /// rounds and the Retry-After wait — in milliseconds
    /// (Go connectcore `wssTicketTotalDeadline`, default 15000).
    pub ticket_budget_ms: Option<u64>,
    /// TLS + WebSocket handshake deadline per front dial in milliseconds
    /// (Go wsscore `DefaultHandshakeTimeout`, default 10000).
    pub handshake_timeout_ms: Option<u64>,
    /// Omit ClientHello SNI for native one-label `*.cloudfront.net` /
    /// `*.b-cdn.net` front URLs while still verifying the certificate against
    /// the exact signed URL hostname (Go wsscore `NativeFrontNoSNI`; the Go
    /// desktop client enables it). Custom CDN CNAMEs and other fronts keep
    /// ordinary SNI regardless.
    #[serde(default = "default_true")]
    pub native_no_sni: bool,
}

/// Nested transport configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct TransportConfig {
    #[serde(rename = "type")]
    pub type_: String,
    pub ws: Option<WsConfig>,
    pub xhttp: Option<crate::transport::xhttp::config::XhttpConfig>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct OutboundConfig {
    #[serde(rename = "type")]
    pub type_: String,

    pub tag: Option<String>,

    pub server: Option<String>,

    pub password: Option<String>,

    /// Shadowsocks 2022 加密方法 (e.g. "2022-blake3-aes-256-gcm").
    pub method: Option<String>,

    /// SIP003 plugin name (e.g. "obfs-local"). Shadowsocks only.
    pub plugin: Option<String>,

    /// SIP003 plugin options (semicolon-delimited k=v, e.g. "obfs=http;obfs-host=example.com").
    pub plugin_opts: Option<String>,

    /// UDP-over-TCP (UoT): tunnel UDP over the TCP stream instead of native
    /// UDP relay. For servers without UDP support (shadowsocks / anytls).
    /// Default: false.
    #[serde(default)]
    pub uot: bool,

    /// Command to spawn for tunnel creation (used by SSH outbound).
    /// e.g. `ssh -D 1080 -N user@host`.
    pub cmd: Option<String>,

    /// Proxy protocol for SSH outbound: "socks5" or "http" (default).
    pub proxy_type: Option<String>,

    /// TLS SNI for anytls / vless outbound (default: server hostname).
    pub sni: Option<String>,

    #[serde(default = "default_true")]
    pub fp: bool,

    pub ech_config: Option<String>,

    /// Offer ECH (Encrypted Client Hello) on this outbound's TLS handshakes.
    /// The ECHConfigList is acquired from the outbound host's DNS HTTPS
    /// record (type 65) through anywhere's DNS upstreams; an explicit
    /// `ech_config` value overrides the DNS lookup. When the server rejects
    /// the offer the connection fails closed (no plaintext-SNI fallback).
    /// Default: false. Not valid on REALITY outbounds (their borrowed-target
    /// SNI is the camouflage itself).
    #[serde(default)]
    pub ech: bool,

    /// Enable TLS ClientHello fragmentation with jitter to evade DPI SNI matching.
    /// Default: true. Fragments the first TLS write across multiple TCP
    /// segments with random sizes and delays.
    #[serde(default = "default_true")]
    pub tls_fragment: bool,

    /// Detailed TLS fragmentation parameters (packets, max_split, lengths, delays).
    /// Only effective when `tls_fragment = true`. If unset, uses
    /// [`FragmentConfig::default()`] (3-8 segments, 10-500B, 0-100ms delays).
    #[serde(default)]
    pub tls_fragment_config: Option<crate::tlsfragment::FragmentConfig>,

    // --- shared sub-config fields (urltest / vless) ---
    /// List of outbound tags this urltest node manages.
    #[serde(default)]
    pub outbounds: Option<Vec<String>>,

    /// Interval between latency tests in seconds (default: 600).
    pub interval: Option<u64>,

    /// Selection mode for urltest groups: "latency" (default) picks the
    /// lowest-latency child; "seq" picks the first alive child in order
    /// (a.k.a. fallback semantics).
    pub mode: Option<String>,

    /// URL to test latency against (e.g. "www.google.com").
    pub url: Option<String>,

    // --- vless flat fields ---
    /// Disable TLS certificate verification.
    #[serde(default)]
    pub insecure: bool,
    /// Post-quantum TLS enforcement for this outbound's TLS handshakes:
    /// `true` = the handshake must negotiate a PQ key-exchange group
    /// (MLKEM/Kyber, see `crypto::pq`), otherwise the outbound refuses to
    /// build the link; `false` (default) = a non-PQ negotiated group only
    /// logs a warning (grey-period default — most public nodes do not do
    /// ML-KEM yet, see docs/pq-tls-audit.md §5). PQ is deliberately NOT
    /// bound to `insecure` (whose single meaning stays "skip certificate
    /// verification"). Plaintext (no-TLS) outbounds are rejected outright
    /// at validation — the `outbound::registry` TLS-baseline check — so
    /// this knob only ever applies to TLS dials.
    #[serde(default)]
    pub pq_tls: bool,
    /// Trust-anchor certificate for outbound TLS: inline PEM (a
    /// `-----BEGIN CERTIFICATE-----` block, TOML multi-line string) or a
    /// path to a PEM file (relative paths resolve against the config file
    /// directory). Adds the anchor(s) on top of the system roots. Ignored
    /// (with a warning) when `insecure` is set, and rejected together with
    /// the `reality` section.
    #[serde(default)]
    pub certificate: Option<String>,
    /// Certificate pins for outbound TLS: SHA-256 of the leaf certificate
    /// DER, hex (`openssl x509 -fingerprint -sha256`) or base64. A
    /// handshake requires chain validation to pass AND the leaf to match
    /// one of the pins. Accepts a single string or an array. Ignored (with
    /// a warning) when `insecure` is set, and rejected together with the
    /// `reality` section.
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub certificate_pin: Option<Vec<String>>,

    // --- xdns flat fields (DNS-tunnel outbound) ---
    /// Tunnel domains: each query name is `<base32>.<name>`; the name's NS
    /// must point at the xdns server. Mirrors Xray `xdns.domains`
    /// (snake_case canonical; Xray camelCase aliases accepted).
    #[serde(default)]
    pub xdns_domains: Vec<crate::protocol::xdns::XdnsDomainCfg>,
    /// Query carriers: plain UDP (default port 53), DNS-over-TCP
    /// (`tcp://`), or DoH (`https://`). Mirrors Xray `xdns.resolvers`.
    #[serde(default)]
    pub xdns_resolvers: Vec<crate::protocol::xdns::XdnsResolverCfg>,
    /// Extra poll queries after each write (0–3, default 0). Mirrors Xray
    /// `xdns.extraPoll`.
    #[serde(default, alias = "extraPoll")]
    pub xdns_extra_poll: u8,

    // --- xicmp flat fields (ICMP-tunnel outbound) ---
    /// Use an unprivileged ping socket (SOCK_DGRAM + IPPROTO_ICMP) instead
    /// of a raw socket. Mirrors Xray `xicmp.dgram`. Default false (raw).
    #[serde(default, alias = "dgram")]
    pub xicmp_dgram: bool,
    /// Server literal IPs (ICMP has no name resolution). Mirrors Xray
    /// `xicmp.ips`. Required for the outbound.
    #[serde(default, alias = "ips")]
    pub xicmp_ips: Vec<String>,
    /// Nested transport config.
    #[serde(default)]
    pub transport: Option<TransportConfig>,
    /// VLESS flow control ("xtls-rprx-vision"). Only sent on TCP requests;
    /// requires the `reality` section.
    #[serde(default)]
    pub flow: Option<String>,
    /// REALITY transport section — its presence enables the REALITY transport
    /// for this outbound (replaces the WS transport; no `[transport]` needed).
    #[serde(default)]
    pub reality: Option<crate::transport::reality::RealityConfig>,

    /// OpenRung WSS CDN fronts for this relay (`[[outbounds.wss_fronts]]`,
    /// array of tables). Only meaningful together with the `reality` section:
    /// the fallback tunnels the same opaque REALITY byte stream through the
    /// front. Populated by `--sub-openrung` from signed descriptors.
    #[serde(default)]
    pub wss_fronts: Option<Vec<WssFrontConfig>>,
    /// Direct-first WSS/CDN fallback knobs (`[outbounds.wss_fallback]`).
    #[serde(default)]
    pub wss_fallback: Option<WssFallbackConfig>,

    // --- anytls session pool ---
    /// How often the pool cleanup task runs (seconds, default: 60).
    pub idle_session_check_interval: Option<u64>,

    /// Sessions idle longer than this are eligible for removal (seconds,
    /// default: 180).
    pub idle_session_timeout: Option<u64>,

    /// Minimum number of sessions to keep alive in the pool (default: 2).
    pub min_idle_session: Option<usize>,

    /// Connection pool tuning (applies to vless/mless/xhttp outbounds).
    /// Configured as a top-level `[outbounds.xmux]` section.
    /// For vless: `pool_size` controls the number of pre-built WS connections.
    /// For mless: `pool_size` controls the number of parallel WS multiplexers.
    /// For xhttp: uses `max_concurrency`, `max_connections`, etc.
    #[serde(default)]
    pub xmux: Option<crate::transport::xhttp::config::XmuxConfig>,

    // --- p2p hole-punching flat fields (outbound = leaf side; the inbound
    //     mirrors the signaling ones in `[inbounds.p2p_hub]`) ---
    /// Shared punch token (Bearer auth on every signaling call). Required
    /// with `signal_url`; unused with static `candidates`.
    #[serde(default)]
    pub punch_token: Option<String>,
    /// Our device id (the registration key on the signaling worker).
    /// Required with `signal_url`.
    #[serde(default)]
    pub device: Option<String>,
    /// The peer's device id to punch against. Required with `signal_url`
    /// or `candidates`.
    #[serde(default)]
    pub peer_device: Option<String>,
    /// Base URL of the hermes signaling worker
    /// (e.g. "https://hermes.example.com"). When set, candidates are
    /// exchanged through the worker (`POST /punch/register`,
    /// `GET /punch/peer/<device>`); when absent, static `candidates` are
    /// used instead. Exactly one of the two is required.
    #[serde(default)]
    pub signal_url: Option<String>,
    /// STUN servers ("stun://host:port", "host:port" — port defaults to
    /// 3478) for reflexive candidate discovery. Empty/absent = local
    /// candidates only (v6-direct punching needs no STUN).
    #[serde(default)]
    pub stun_servers: Option<Vec<String>>,
    /// Static peer candidates ("ip:port") — the no-signaling mode for
    /// pre-provisioned peers and loopback tests.
    #[serde(default)]
    pub candidates: Option<Vec<String>>,
    /// Leaf race budget in seconds (default 8): how long the punch engine
    /// keeps probing before giving up on confirmation.
    #[serde(default)]
    pub punch_timeout_secs: Option<u64>,
    /// Outbound tag to dial when the punch fails (peer never appeared,
    /// race budget spent, or both dial attempts after a punch failed).
    /// The tag must reference a defined, non-p2p outbound — validation
    /// rejects fallback chains so the reference graph stays a star.
    #[serde(default)]
    pub fallback: Option<String>,
    /// Interface names excluded from local candidate gathering (the TUN's
    /// names — a candidate pointing into our own TUN is the self-DDoS
    /// failure mode the bypass machinery exists to prevent). Auto-appended:
    /// none; the TUN name is only known at inbound construction, so on
    /// TUN-hosting devices configure it here explicitly.
    #[serde(default)]
    pub exclude_ifaces: Option<Vec<String>>,

    /// MASQUE outbound: RFC 9298 CONNECT-UDP request path template.
    /// `{target_host}` and `{target_port}` are substituted per dial; IPv6
    /// hosts render bracketed (`[2001:db8::1]`), domains and IPv4 as-is.
    /// Default: the RFC 9298 §3.2 example shape
    /// (`/.well-known/masque/udp/{target_host}/{target_port}/`) — the
    /// anywhere server half parses exactly that shape, so a custom template
    /// only works against third-party servers configured for it.
    #[serde(default)]
    pub udp_path_template: Option<String>,
}

fn default_rule_type() -> String {
    "default".to_string()
}

#[derive(Debug, Deserialize, Clone)]
pub struct RuleConfig {
    #[serde(rename = "type", default = "default_rule_type")]
    pub type_: String,

    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub domain: Option<Vec<String>>,

    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub domain_suffix: Option<Vec<String>>,

    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub domain_keyword: Option<Vec<String>>,

    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub ip_cidr: Option<Vec<String>>,

    pub port: Option<u16>,

    /// Inclusive range "min-max", e.g. "8000-9000".
    pub port_range: Option<String>,

    /// "tcp" or "udp".
    pub network: Option<String>,

    /// Protocol shorthand — expands to known port/network combinations.
    /// Supported: "bittorrent" (tcp:6881-6889, udp:6881).
    pub protocol: Option<String>,

    pub outbound: String,

    /// URL to a sing-box rule-set (.srs) file containing geo rules (site + ip).
    pub geo_url: Option<String>,

    /// Update interval string like "3d", "24h", "30m".
    pub update_interval: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct CommonConfig {
    pub cache_dir: Option<String>,
    /// Enable TLS ClientHello fragmentation on direct outbound connections
    /// to evade DPI SNI matching. Default: false.
    #[serde(default)]
    pub tls_fragment: bool,
}

#[derive(Debug, Deserialize, Clone, Default)]
pub struct UiConfig {
    pub listen: Option<String>,
    pub secret: Option<String>,
    pub serve_path: Option<String>,
}

impl Config {
    pub fn load(path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let base_dir = std::path::Path::new(path)
            .parent()
            .unwrap_or(std::path::Path::new("."));

        let mut config: Config = toml::from_str(&std::fs::read_to_string(path)?)?;

        // Resolve relative cert/key paths relative to the config file directory.
        for inbound in &mut config.inbounds {
            resolve_path(base_dir, &mut inbound.cert);
            resolve_path(base_dir, &mut inbound.key);
        }

        // Resolve outbound certificate paths the same way — inline PEM
        // content is left untouched.
        for outbound in &mut config.outbounds {
            let inline_pem = outbound
                .certificate
                .as_deref()
                .is_some_and(|c| c.contains("-----BEGIN"));
            if !inline_pem {
                resolve_path(base_dir, &mut outbound.certificate);
            }
        }

        // Resolve relative serve_path relative to the config file directory.
        resolve_path(base_dir, &mut config.ui.serve_path);

        Ok(config)
    }

    /// Parse config from an inline TOML string (used by Android JNI where
    /// no file system path is available).
    pub fn from_string(
        content: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let config: Config = toml::from_str(content)?;
        Ok(config)
    }

    pub fn outbounds_by_type(&self, type_name: &str) -> Vec<&OutboundConfig> {
        self.outbounds
            .iter()
            .filter(|o| o.type_ == type_name)
            .collect()
    }

    pub fn inbounds_by_type(&self, type_name: &str) -> Vec<&InboundConfig> {
        self.inbounds
            .iter()
            .filter(|i| i.type_ == type_name)
            .collect()
    }

    pub fn passwords(&self) -> Vec<String> {
        self.users.iter().map(|u| u.password.clone()).collect()
    }
}

impl InboundConfig {
    pub fn tag_or_default(&self, idx: usize) -> String {
        self.tag.clone().unwrap_or_else(|| format!("inbound-{idx}"))
    }
}

impl OutboundConfig {
    pub fn tag_or_default(&self, idx: usize) -> String {
        self.tag
            .clone()
            .unwrap_or_else(|| format!("outbound-{idx}"))
    }
}

/// Deserialize an `Option<Vec<String>>` from either a single string or an array
/// of strings.
fn deserialize_string_or_vec<'de, D>(
    d: D,
) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    use serde::de;

    struct Visitor;

    impl<'de> de::Visitor<'de> for Visitor {
        type Value = Option<Vec<String>>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a string or array of strings")
        }

        fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(Some(vec![v.to_string()]))
        }

        fn visit_seq<A: de::SeqAccess<'de>>(
            self, mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut v = Vec::new();
            while let Some(elem) = seq.next_element::<String>()? {
                v.push(elem);
            }
            if v.is_empty() { Ok(None) } else { Ok(Some(v)) }
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
    }

    d.deserialize_any(Visitor)
}
fn resolve_path(base: &std::path::Path, path: &mut Option<String>) {
    if let Some(p) = path {
        let p_path = std::path::Path::new(p.as_str());
        if p_path.is_relative() {
            *p = base.join(p_path).to_string_lossy().to_string();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Android per-app filter fields parse from the tun inbound and stay
    /// optional — every other platform's config has neither field.
    #[test]
    fn package_filter_fields_parse_from_tun_inbound() {
        let config = Config::from_string(
            "[[inbounds]]\n\
             type = \"tun\"\n\
             include_package = [\"com.example.app\", \"com.example.net\"]\n\
             [[inbounds]]\n\
             type = \"tun\"\n",
        )
        .unwrap();
        assert_eq!(config.inbounds.len(), 2);
        assert_eq!(
            config.inbounds[0].include_package.as_deref(),
            Some(&["com.example.app".to_string(), "com.example.net".to_string()][..])
        );
        assert!(config.inbounds[0].exclude_package.is_none());
        // A tun inbound without the fields (every non-Android config) parses
        // with both unset.
        assert!(config.inbounds[1].include_package.is_none());
        assert!(config.inbounds[1].exclude_package.is_none());
    }
}
