use async_trait::async_trait;
use base64::Engine as _;
use std::collections::HashMap;
use std::sync::Arc;

use crate::config::Config;
use crate::config::InboundConfig;
use crate::config::OutboundConfig;
use crate::inbound::Destination;
use crate::outbound::OutboundClient;
use crate::outbound::anytls::AnyTlsOutboundClient;
use crate::outbound::direct::DirectOutboundClient;
use crate::outbound::mless::MlessOutboundClient;
use crate::outbound::p2p::SharedOutboundLookup;
use crate::outbound::quic::QuicOutboundClient;
use crate::outbound::shadowsocks::ShadowsocksOutboundClient;
use crate::outbound::ssh::SshOutboundClient;
use crate::outbound::urltest::UrlTestOutboundClient;
use crate::outbound::urltest::UrlTestState;
use crate::outbound::urltest::{self, SelectMode};
use crate::outbound::vless::VlessOutboundClient;
use crate::relay::PacketRelay;
use crate::relay::StreamRelay;

/// A config-validation failure with a **stable machine-readable key**.
///
/// The web UI is multilingual: it maps `key` to a localized message and may
/// render `detail` (server-side English, parameterized) as the fallback or
/// secondary line. Keys are part of the UI contract — never reword them,
/// only ever ADD new ones. Current keys:
///
/// - `outbound_missing_tag` — an `[[outbounds]]` entry has no `tag`
/// - `outbound_duplicate_tag` — two entries share a tag
/// - `urltest_child_not_found` — a urltest/select child references a tag
///   that is not defined anywhere
/// - `urltest_group_cycle` — group children (which may reference other
///   urltest/select groups) form a cycle
/// - `p2p_password_required` — a `p2p` outbound has no `password`
/// - `p2p_signal_required` — a `p2p` outbound has neither `signal_url`
///   nor `candidates`
/// - `p2p_signal_fields_required` — a `p2p` `signal_url` is missing
///   `punch_token` / `device` / `peer_device`
/// - `p2p_peer_device_required` — a `p2p` `candidates` list has no
///   `peer_device`
/// - `p2p_fallback_not_found` — a `p2p` `fallback` tag is not defined
/// - `p2p_fallback_not_allowed` — a `p2p` `fallback` tag points at a p2p
///   outbound (itself or another) — fallback chains are rejected so the
///   reference graph stays a star
/// - `masque_server_required` — a `masque` outbound has no `server`
/// - `masque_udp_path_template_invalid` — a `masque` `udp_path_template`
///   is set but lacks `{target_host}` or `{target_port}`
/// - `p2p_hub_candidates_require_signal_url` — `[inbounds.p2p_hub]`
///   `candidates` are set without `signal_url` (static external
///   candidates are published through signaling; with no signaling they
///   would never reach a leaf)
/// - `p2p_hub_upnp_require_signal_url` — `[inbounds.p2p_hub]` `upnp = true`
///   without `signal_url` (the gateway assigns a random external port at
///   runtime; only signaling can publish it to a leaf — static-candidate
///   mode cannot know the address in advance)
///
/// The UI layer adds transport-level keys around these (`config_parse_error`,
/// `config_read_error`, `config_write_error`, `no_config_path`,
/// `force_required`, `restart_failed`).
#[derive(Debug)]
pub struct ConfigError {
    /// Stable i18n key, e.g. `urltest_child_not_found`.
    pub key: &'static str,
    /// Human-readable English fallback with the parameters spelled out.
    pub detail: String,
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

impl std::error::Error for ConfigError {}

/// Holds outbound clients keyed by configured tag.
pub struct OutboundRegistry {
    clients: Arc<HashMap<String, Arc<dyn OutboundClient>>>,
    /// Per-group shared states for UI access (all group types unified).
    pub urltest_states: HashMap<String, Arc<UrlTestState>>,
    /// JoinHandles of urltest background test loops. Aborted on in-process
    /// reload so the outbound clients they hold (esp. mless/vless mux
    /// persistent connections) are released before the next run() iteration.
    test_loop_handles: Arc<std::sync::Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl OutboundRegistry {
    fn tag(config: &OutboundConfig) -> Result<&str, Box<dyn std::error::Error>> {
        config
            .tag
            .as_deref()
            .ok_or_else(|| "outbound missing tag".into())
    }

    fn validate_tags(
        configs: &[OutboundConfig],
    ) -> Result<(), ConfigError> {
        let mut seen: std::collections::HashSet<&str> =
            std::collections::HashSet::with_capacity(configs.len());
        for config in configs {
            let tag = Self::tag(config).map_err(|e| ConfigError {
                key: "outbound_missing_tag",
                detail: format!("outbound without a tag: {e}"),
            })?;
            // Uniqueness matters as much as presence: the registry is a
            // tag→client HashMap, so a duplicate would silently overwrite
            // the first outbound and everything routed to the hidden one
            // would land on its twin.
            if !seen.insert(tag) {
                return Err(ConfigError {
                    key: "outbound_duplicate_tag",
                    detail: format!(
                        "duplicate outbound tag '{tag}' — tags must be unique"
                    ),
                });
            }
        }
        Ok(())
    }

    /// Definition-level urltest child check: every child tag must reference
    /// a configured outbound (or the implicit auto-inserted `direct`).
    ///
    /// Deliberately definition-only, and deliberately NOT part of the
    /// web-UI save path's leniency: a typo'd child tag would leave the
    /// group unable to resolve a child and every rule routed to it dead,
    /// with only per-connection warnings to show for it (2026-11-10 field
    /// report: `outbounds = ["CF"]` with no CF outbound defined). What IS
    /// tolerated is a defined child whose construction fails at startup —
    /// the registry holds it as a deferred client (see
    /// DeferredOutboundClient) and the urltest probe cycle is what revives
    /// it, which is also why the Android placeholder template starts.
    fn check_urltest_children(
        outbounds: &[OutboundConfig],
    ) -> Result<(), ConfigError> {
        let configured: std::collections::HashSet<String> = outbounds
            .iter()
            .filter_map(|o| Self::tag(o).ok().map(str::to_string))
            .chain(["direct".to_string()])
            .collect();
        for cfg in outbounds
            .iter()
            .filter(|o| o.type_ == "urltest" || o.type_ == "select")
        {
            let tag = Self::tag(cfg).map_err(|e| ConfigError {
                key: "outbound_missing_tag",
                detail: format!("outbound without a tag: {e}"),
            })?;
            let Some(child_tags) = cfg.outbounds.as_ref() else {
                continue; // missing field: warn-and-skip in from_config
            };
            let missing: Vec<&str> = child_tags
                .iter()
                .filter(|t| !configured.contains(t.as_str()))
                .map(String::as_str)
                .collect();
            if !missing.is_empty() {
                return Err(ConfigError {
                    key: "urltest_child_not_found",
                    detail: format!(
                        "{} '{tag}': child {} not found among configured outbound tags",
                        cfg.type_,
                        missing
                            .iter()
                            .map(|t| format!("'{t}'"))
                            .collect::<Vec<_>>()
                            .join(", "),
                    ),
                });
            }
        }
        Ok(())
    }

    /// The one config-integrity gate, shared verbatim by all three entry
    /// points — engine startup ([`Self::from_config`]), the web-UI save
    /// path, and `anywhere -t`. Outbound tags must be present and unique,
    /// and urltest children must reference defined outbounds; anything
    /// failing here refuses to start (startup), is rejected with 400
    /// (save), or is reported by `-t`.
    ///
    /// Deliberately tolerated: a defined child whose construction fails at
    /// startup (the Android placeholder template) — see
    /// DeferredOutboundClient.
    pub fn validate_config_refs(config: &Config) -> Result<(), ConfigError> {
        Self::validate_tags(&config.outbounds)?;
        Self::check_urltest_children(&config.outbounds)?;
        Self::check_group_cycles(&config.outbounds)?;
        Self::check_p2p_refs(&config.outbounds)?;
        Self::check_masque_refs(&config.outbounds)?;
        Self::check_tls_baseline(&config.outbounds)?;
        Self::check_p2p_hub_refs(&config.inbounds)?;
        Ok(())
    }

    /// TLS baseline for the outbounds whose confidentiality rests entirely
    /// on their TLS layer: vless and mless. Both proxy raw bytes through
    /// their transport, so a plaintext transport ships the protocol (and
    /// every tunneled connection) in the clear — the same stance the
    /// reality×insecure validator takes for REALITY's custom crypto. Such
    /// configs are rejected here (startup / web-UI save / `anywhere -t`)
    /// instead of silently degrading.
    ///
    /// Scope, from the per-type TLS determination in the outbound sources:
    /// - vless ws / mless ws: the ONLY plaintext shape is an empty SNI —
    ///   `build_ws_async` treats an empty `tls_server` as "no TLS"
    ///   (vless/mod.rs); `sni` unset resolves to the server hostname, and an IP
    ///   server without `sni` already fails `resolve_sni` at construction. So:
    ///   ws transport + `sni = ""` → reject.
    /// - vless/mless xhttp: the rustls h2/h1 dial always performs a TLS
    ///   handshake (transport/xhttp/h2.rs::connect) and Http3 rides QUIC
    ///   (always encrypted) — no plaintext shape, nothing to check. The rustls
    ///   PQ knob itself is wired by the xhttp/rustls task.
    /// - anytls: unconditionally dials `create_tls_stream` — always TLS, no
    ///   plaintext shape, nothing to check.
    /// - reality: TLS by definition.
    ///
    /// Everything else (shadowsocks SS2022, carrier, ssh, xdns/xicmp,
    /// quic/masque) has its own crypto or is QUIC-based and is
    /// deliberately outside the TLS baseline (docs/pq-tls-audit.md §5).
    fn check_tls_baseline(
        outbounds: &[OutboundConfig],
    ) -> Result<(), ConfigError> {
        for cfg in outbounds
            .iter()
            .filter(|o| o.type_ == "vless" || o.type_ == "mless")
        {
            let tag = Self::tag(cfg).map_err(|e| ConfigError {
                key: "outbound_missing_tag",
                detail: format!("outbound without a tag: {e}"),
            })?;
            let plain_ws =
                cfg.transport.as_ref().is_some_and(|t| t.type_ == "ws")
                    && matches!(cfg.sni.as_deref(), Some(s) if s.is_empty());
            if plain_ws {
                return Err(ConfigError {
                    key: "tls_baseline_plaintext",
                    detail: format!(
                        "{type_} '{tag}': ws transport with an empty sni runs \
                         plaintext — plaintext transport without TLS is not \
                         allowed (TLS is mandatory); set sni to enable TLS or \
                         switch to a TLS/REALITY transport",
                        type_ = cfg.type_
                    ),
                });
            }
        }
        Ok(())
    }

    /// MASQUE outbound integrity: the `server` field (the wrapped QUIC+H3
    /// transport dials it before any CONNECT-UDP request can be sent) and,
    /// when set, the `udp_path_template` shape — both `{target_host}` and
    /// `{target_port}` must be present, the same contract
    /// `masque::build_udp_path` enforces at dial time. Shared verbatim by
    /// startup, the web-UI save path, and `anywhere -t` like the rest of
    /// validate_config_refs.
    ///
    /// There is deliberately no shared "requires server" gate for quic-like
    /// outbounds: their missing-server failure surfaces at construction as a
    /// deferred client that retries per dial (fault recovery). Masque is
    /// checked here anyway so the two failure modes users hit in practice —
    /// a placeholder config and a hand-edited template — fail at
    /// `-t` / web-UI-save time instead of on the first dial.
    fn check_masque_refs(
        outbounds: &[OutboundConfig],
    ) -> Result<(), ConfigError> {
        for cfg in outbounds.iter().filter(|o| o.type_ == "masque") {
            let tag = Self::tag(cfg).map_err(|e| ConfigError {
                key: "outbound_missing_tag",
                detail: format!("outbound without a tag: {e}"),
            })?;
            if cfg
                .server
                .as_deref()
                .map(str::trim)
                .unwrap_or_default()
                .is_empty()
            {
                return Err(ConfigError {
                    key: "masque_server_required",
                    detail: format!(
                        "masque '{tag}': server (host:port) is required"
                    ),
                });
            }
            if let Some(template) = cfg.udp_path_template.as_deref()
                && (!template.contains("{target_host}")
                    || !template.contains("{target_port}"))
            {
                return Err(ConfigError {
                    key: "masque_udp_path_template_invalid",
                    detail: format!(
                        "masque '{tag}': udp_path_template must contain \
                         {{target_host}} and {{target_port}}"
                    ),
                });
            }
        }
        Ok(())
    }

    /// P2P outbound integrity (the flat p2p fields): the anywhere-auth
    /// password, a signaling shape (hermes `signal_url` or static
    /// `candidates` — exactly one is required), its dependent fields, and
    /// the fallback star-graph rule. Shared verbatim by startup, the web-UI
    /// save path, and `anywhere -t` like the rest of validate_config_refs.
    fn check_p2p_refs(
        outbounds: &[OutboundConfig],
    ) -> Result<(), ConfigError> {
        for cfg in outbounds.iter().filter(|o| o.type_ == "p2p") {
            let tag = Self::tag(cfg).map_err(|e| ConfigError {
                key: "outbound_missing_tag",
                detail: format!("outbound without a tag: {e}"),
            })?;
            if cfg
                .password
                .as_deref()
                .map(str::trim)
                .unwrap_or_default()
                .is_empty()
            {
                return Err(ConfigError {
                    key: "p2p_password_required",
                    detail: format!(
                        "p2p '{tag}': password (anywhere-auth) is required"
                    ),
                });
            }

            let has_signal = cfg
                .signal_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_some();
            let has_candidates = cfg
                .candidates
                .as_ref()
                .is_some_and(|c| !c.is_empty());
            if !has_signal && !has_candidates {
                return Err(ConfigError {
                    key: "p2p_signal_required",
                    detail: format!(
                        "p2p '{tag}': requires signal_url or candidates"
                    ),
                });
            }

            if has_signal {
                let missing: Vec<&str> = [
                    (
                        "punch_token",
                        cfg.punch_token
                            .as_deref()
                            .map(|s| !s.trim().is_empty())
                            .unwrap_or(false),
                    ),
                    (
                        "device",
                        cfg.device
                            .as_deref()
                            .map(|s| !s.trim().is_empty())
                            .unwrap_or(false),
                    ),
                    (
                        "peer_device",
                        cfg.peer_device
                            .as_deref()
                            .map(|s| !s.trim().is_empty())
                            .unwrap_or(false),
                    ),
                ]
                .iter()
                .filter(|(_, present)| !present)
                .map(|(name, _)| *name)
                .collect();
                if !missing.is_empty() {
                    return Err(ConfigError {
                        key: "p2p_signal_fields_required",
                        detail: format!(
                            "p2p '{tag}': signal_url requires {}",
                            missing.join(", ")
                        ),
                    });
                }
            }

            if has_candidates
                && cfg
                    .peer_device
                    .as_deref()
                    .map(|s| s.trim().is_empty())
                    .unwrap_or(true)
            {
                return Err(ConfigError {
                    key: "p2p_peer_device_required",
                    detail: format!(
                        "p2p '{tag}': candidates require peer_device"
                    ),
                });
            }

            if let Some(fb) = cfg
                .fallback
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let Some(target) = outbounds
                    .iter()
                    .find(|o| Self::tag(o).ok() == Some(fb))
                else {
                    return Err(ConfigError {
                        key: "p2p_fallback_not_found",
                        detail: format!(
                            "p2p '{tag}': fallback '{fb}' not found among \
                             configured outbound tags"
                        ),
                    });
                };
                // Self-fallback is covered by the same rule: the target is
                // a p2p outbound either way.
                if target.type_ == "p2p" {
                    return Err(ConfigError {
                        key: "p2p_fallback_not_allowed",
                        detail: format!(
                            "p2p '{tag}': fallback '{fb}' is a p2p outbound — \
                             fallback chains are not allowed (the graph must \
                             stay a star)"
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    /// P2P hub inbound integrity: `[inbounds.p2p_hub]` `candidates` (the
    /// user-asserted DNAT/DDNS external addresses) and `upnp` (the
    /// automatic NAT-PMP/PCP/IGD mapping) are published through signaling,
    /// so they only make sense when `signal_url` is set — a hub without it
    /// runs no punch engine at all, and a dynamic mapping's randomly
    /// assigned external port has no other way to reach a leaf. Deliberately
    /// NOT checked here: the candidate strings themselves (hostnames are
    /// legal; resolution is per-epoch and skip+warn). Shared verbatim by
    /// startup, the web-UI save path, and `anywhere -t` like the rest of
    /// validate_config_refs.
    fn check_p2p_hub_refs(
        inbounds: &[InboundConfig],
    ) -> Result<(), ConfigError> {
        for inbound in inbounds.iter().filter(|i| i.p2p_hub.is_some()) {
            let Some(hub) = inbound.p2p_hub.as_ref() else {
                continue;
            };
            let has_candidates =
                hub.candidates.as_ref().is_some_and(|c| !c.is_empty());
            let has_signal = hub
                .signal_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_some();
            if !has_signal {
                let name = inbound
                    .tag
                    .as_deref()
                    .filter(|t| !t.is_empty())
                    .unwrap_or("quic");
                if has_candidates {
                    return Err(ConfigError {
                        key: "p2p_hub_candidates_require_signal_url",
                        detail: format!(
                            "p2p_hub inbound '{name}': candidates require \
                             signal_url (static external candidates are \
                             published through signaling; without it they \
                             would never reach a leaf)"
                        ),
                    });
                }
                if hub.upnp {
                    return Err(ConfigError {
                        key: "p2p_hub_upnp_require_signal_url",
                        detail: format!(
                            "p2p_hub inbound '{name}': upnp = true \
                             requires signal_url (the gateway assigns a \
                             random external port at runtime; only \
                             signaling can publish it to a leaf)"
                        ),
                    });
                }
            }
        }
        Ok(())
    }

    /// Groups may reference other groups (urltest/select children that are
    /// themselves urltest/select). The reference graph must stay acyclic:
    /// `UrlTestOutboundClient::test_latency` recurses into group children,
    /// so A -> B -> A would recurse forever on the first health-check
    /// cycle. DFS from every group, rejecting on back-edge, with the path
    /// spelled out sing-box style (`circular outbound dependency: A -> B -> A`).
    fn check_group_cycles(
        outbounds: &[OutboundConfig],
    ) -> Result<(), ConfigError> {
        use std::collections::HashMap;

        let group_children: HashMap<&str, &[String]> = outbounds
            .iter()
            .filter(|o| Self::is_group_type(&o.type_))
            .filter_map(|o| {
                let tag = Self::tag(o).ok()?;
                Some((tag, o.outbounds.as_deref()?))
            })
            .collect();

        // 0 = unvisited, 1 = on the current DFS path, 2 = fully explored.
        fn visit<'a>(
            tag: &'a str, group_children: &HashMap<&'a str, &'a [String]>,
            state: &mut HashMap<&'a str, u8>, path: &mut Vec<&'a str>,
        ) -> Result<(), Vec<&'a str>> {
            match state.get(tag) {
                Some(&1) => {
                    // Back-edge: slice the path from the first occurrence of
                    // `tag` so the error shows the actual loop, not the
                    // whole walk.
                    let start =
                        path.iter().position(|t| *t == tag).unwrap_or(0);
                    let mut cycle: Vec<&str> = path[start..].to_vec();
                    cycle.push(tag);
                    return Err(cycle);
                },
                Some(&2) => return Ok(()),
                _ => {},
            }
            state.insert(tag, 1);
            path.push(tag);
            if let Some(children) = group_children.get(tag) {
                for child in children.iter() {
                    if group_children.contains_key(child.as_str()) {
                        visit(child, group_children, state, path)?;
                    }
                }
            }
            path.pop();
            state.insert(tag, 2);
            Ok(())
        }

        let mut state: HashMap<&str, u8> = HashMap::new();
        for tag in group_children.keys() {
            let mut path = Vec::new();
            if let Err(cycle) = visit(tag, &group_children, &mut state, &mut path)
            {
                // `visit` already closes the loop: the path ends where it
                // started (A -> B -> A).
                return Err(ConfigError {
                    key: "urltest_group_cycle",
                    detail: format!(
                        "circular group dependency: {}",
                        cycle
                            .iter()
                            .map(|t| format!("'{t}'"))
                            .collect::<Vec<_>>()
                            .join(" -> ")
                    ),
                });
            }
        }
        Ok(())
    }
    /// Resolve `ech = true` into a concrete ECHConfigList for the TLS
    /// outbounds that anywhere itself is the TLS client of (quic / anytls /
    /// vless-over-ws-tls). Explicit `ech_config` (base64) always wins; with
    /// only `ech = true` the config is acquired from the outbound host's DNS
    /// HTTPS record through the `[dns].direct` upstreams (DoH first).
    /// Acquisition failure disables ECH for that outbound with a warning —
    /// the handshake path remains fail-closed on ECH rejection regardless
    /// (see `ech::ensure_ech_accepted`). REALITY outbounds are skipped:
    /// their borrowed-target SNI is the camouflage, and
    /// `vless::validate_vless_config` rejects the combination anyway.
    async fn resolve_outbound_ech(
        cfg: &OutboundConfig, dns_direct: &[String],
    ) -> OutboundConfig {
        if !cfg.ech || cfg.ech_config.is_some() || cfg.reality.is_some() {
            return cfg.clone();
        }
        if cfg.type_ != "vless"
            && cfg.type_ != "anytls"
            && cfg.type_ != "quic"
            && cfg.type_ != "masque"
        {
            return cfg.clone();
        }
        let host = match crate::outbound::common::resolve_sni(cfg) {
            Ok(host) => host,
            Err(_) => return cfg.clone(),
        };
        match crate::ech::acquire_outbound_config(
            &host, true, None, dns_direct,
        )
        .await
        {
            Some(bytes) => {
                let mut resolved = cfg.clone();
                resolved.ech_config = Some(
                    base64::engine::general_purpose::STANDARD.encode(bytes),
                );
                resolved
            },
            None => cfg.clone(),
        }
    }

    /// Group outbound types: built by the dedicated urltest pass in
    /// [`Self::from_config`] (which needs the full leaf registry to resolve
    /// children), never by the leaf factory. Startup loops must skip these
    /// like they skip `direct`.
    fn is_group_type(type_: &str) -> bool {
        type_ == "urltest" || type_ == "select"
    }

    /// Construct a single outbound client from its config. The one
    /// construction path shared by startup ([`Self::from_config`]'s loop)
    /// and the deferred retry path ([`DeferredOutboundClient::ensure`]) —
    /// mless pool keepalives register their handles here so both paths get
    /// the same lifecycle.
    ///
    /// `fallback_map` is the registry's shared late-bound tag→client slot
    /// the p2p outbound's `fallback` resolver reads at dial time (set once
    /// all outbounds exist — see `from_config`).
    async fn construct_outbound(
        cfg: &OutboundConfig, dns_direct: &[String],
        tls_fragment: Option<crate::tlsfragment::FragmentConfig>,
        loop_handles: &std::sync::Mutex<Vec<tokio::task::AbortHandle>>,
        fallback_map: &SharedOutboundLookup,
    ) -> Result<Arc<dyn OutboundClient>, Box<dyn std::error::Error>> {
        let client = match cfg.type_.as_str() {
            "quic" => {
                let cfg = Self::resolve_outbound_ech(cfg, dns_direct).await;
                Arc::new(QuicOutboundClient::from_config(vec![&cfg]).await?)
                    as Arc<dyn OutboundClient>
            },
            // MASQUE rides the same QUIC+H3 transport as `quic`, so its
            // `ech = true` resolves through DNS HTTPS records the same way.
            "masque" => {
                let cfg = Self::resolve_outbound_ech(cfg, dns_direct).await;
                Arc::new(
                    crate::outbound::masque::MasqueOutboundClient::from_config(
                        vec![&cfg],
                    )
                    .await?,
                ) as Arc<dyn OutboundClient>
            },
            // The p2p outbound is deliberately NOT routed through
            // resolve_outbound_ech: its handshake usually has no hostname
            // (SNI defaults to the peer's IP), so DNS HTTPS-record ECH
            // acquisition would be meaningless. Explicit `ech_config` is
            // still honored by the client itself.
            "p2p" => Arc::new(
                crate::outbound::p2p::P2pOutboundClient::from_config(
                    cfg,
                    Arc::clone(fallback_map),
                )
                .await?,
            ) as Arc<dyn OutboundClient>,
            "anytls" => {
                let cfg = Self::resolve_outbound_ech(cfg, dns_direct).await;
                Arc::new(AnyTlsOutboundClient::from_config(vec![&cfg]).await?)
                    as Arc<dyn OutboundClient>
            },
            "vless" => Arc::new(
                VlessOutboundClient::from_config(vec![cfg]).await?,
            ) as Arc<dyn OutboundClient>,
            "ssh" => Arc::new(SshOutboundClient::from_config(cfg).await?)
                as Arc<dyn OutboundClient>,
            "mless" => {
                MlessOutboundClient::from_config(vec![cfg]).await?
                    as Arc<dyn OutboundClient>
            },
            "shadowsocks" => Arc::new(
                ShadowsocksOutboundClient::from_config(cfg).await?,
            ) as Arc<dyn OutboundClient>,
            "xdns" => Arc::new(crate::outbound::xdns::XdnsOutboundClient::from_config(
                vec![cfg],
            )?) as Arc<dyn OutboundClient>,
            "xicmp" => Arc::new(crate::outbound::xicmp::XicmpOutboundClient::from_config(
                vec![cfg],
            )?) as Arc<dyn OutboundClient>,
            "direct" => Arc::new(DirectOutboundClient::new(tls_fragment))
                as Arc<dyn OutboundClient>,
            t if Self::is_group_type(t) => {
                // Reached only when a caller forgot to skip group types;
                // naming the pass beats a misleading "unknown type".
                return Err("group outbound is built by the urltest pass, \
                            not the leaf factory"
                    .into());
            },
            other => {
                return Err(format!("unknown outbound type '{other}'").into());
            },
        };
        Self::register_background_handles(&client, loop_handles);
        Ok(client)
    }

    /// Collect whatever background loops the constructed client spawned
    /// (mless pool keepalive). Generic on purpose: the factory carries no
    /// per-type knowledge, and the deferred retry path gets the same
    /// registration for free.
    fn register_background_handles(
        client: &Arc<dyn OutboundClient>,
        loop_handles: &std::sync::Mutex<Vec<tokio::task::AbortHandle>>,
    ) {
        for handle in client.background_abort_handles() {
            loop_handles.lock().expect("loop handles poisoned").push(handle);
        }
    }

    fn clients_from_direct_configs(
        configs: &[OutboundConfig],
        tls_fragment: Option<crate::tlsfragment::FragmentConfig>,
    ) -> Result<
        HashMap<String, Arc<dyn OutboundClient>>,
        Box<dyn std::error::Error>,
    > {
        let mut clients: HashMap<String, Arc<dyn OutboundClient>> =
            HashMap::new();

        for config in configs.iter().filter(|c| c.type_ == "direct") {
            clients.insert(
                Self::tag(config)?.to_string(),
                Arc::new(DirectOutboundClient::new(tls_fragment.clone())),
            );
        }

        Ok(clients)
    }

    /// Build registry from config. Connects QUIC clients etc. during
    /// construction. A "direct" outbound is always available — if not
    /// configured, one is auto-inserted.
    pub async fn from_config(
        config: &Config,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        // Same aggregate the web-UI save path and `anywhere -t` run — one
        // body, so a check added there automatically applies to startup
        // too. It tolerates defined-but-unstartable urltest children on
        // purpose: they come back as deferred clients (see
        // DeferredOutboundClient).
        Self::validate_config_refs(config)?;
        let tls_fragment = if config.common.tls_fragment {
            Some(crate::tlsfragment::FragmentConfig::default())
        } else {
            None
        };
        let mut clients: HashMap<String, Arc<dyn OutboundClient>> =
            Self::clients_from_direct_configs(
                &config.outbounds,
                tls_fragment.clone(),
            )?;

        // The implicit `direct` must exist before urltest children resolve.
        clients.entry("direct".to_string()).or_insert_with(|| {
            Arc::new(DirectOutboundClient::new(tls_fragment.clone()))
                as Arc<dyn OutboundClient>
        });

        // Shared with deferred outbounds so a construction that eventually
        // succeeds registers its background loops with the same lifecycle
        // `shutdown_test_loops` aborts on in-process reload.
        let test_loop_handles: Arc<
            std::sync::Mutex<Vec<tokio::task::AbortHandle>>,
        > = Arc::new(std::sync::Mutex::new(Vec::new()));

        // Late-bound tag→client slot for the p2p `fallback` resolvers. The
        // map does not exist until every outbound is constructed (and
        // construction order is user-defined), so p2p clients capture THIS
        // slot at build time and read it at dial time; it is published
        // right before the registry is returned, after the urltest group
        // pass has filled in group clients.
        let fallback_map: SharedOutboundLookup =
            Arc::new(std::sync::OnceLock::new());

        // Mode-scoped direct upstreams for ECH/HTTPS bootstrap: a v6-primary
        // tunnel must bootstrap via public v6 resolvers (the v4 ones are
        // unreachable from the bypass sockets).
        let dns_direct_effective =
            crate::dns::effective_direct(&config.dns, crate::dns::tun_v4_plane(config));
        for cfg in config
            .outbounds
            .iter()
            .filter(|o| o.type_ != "direct" && !Self::is_group_type(&o.type_))
        {
            let tag = Self::tag(cfg)?.to_string();
            match Self::construct_outbound(
                cfg,
                &dns_direct_effective,
                tls_fragment.clone(),
                &test_loop_handles,
                &fallback_map,
            )
            .await
            {
                Ok(client) => {
                    clients.insert(tag, client);
                },
                Err(e) => {
                    log::error!(
                        "failed to init outbound '{tag}' ({}): {e}",
                        cfg.type_,
                    );
                },
            }
        }

        // The registry carries every DEFINED node: a construction failure
        // becomes a deferred client that retries on each dial / urltest
        // probe (fault recovery), instead of vanishing until the next
        // engine restart.
        // Mode-scoped direct upstreams for ECH/HTTPS bootstrap: a v6-primary
        // tunnel must bootstrap via public v6 resolvers (the v4 ones are
        // unreachable from the bypass sockets).
        let dns_direct_effective =
            crate::dns::effective_direct(&config.dns, crate::dns::tun_v4_plane(config));
        for cfg in config
            .outbounds
            .iter()
            .filter(|o| o.type_ != "direct" && !Self::is_group_type(&o.type_))
        {
            let tag = Self::tag(cfg)?.to_string();
            clients.entry(tag).or_insert_with(|| {
                Arc::new(DeferredOutboundClient::new(
                    cfg.clone(),
                    dns_direct_effective.clone(),
                    tls_fragment.clone(),
                    Arc::clone(&test_loop_handles),
                    Arc::clone(&fallback_map),
                )) as Arc<dyn OutboundClient>
            });
        }

        // --- urltest outbounds (must come after all referenced outbounds are
        // registered) ---
        // Handles both `type = "urltest"` and legacy `type = "select"`.
        // `select` is treated as `urltest` with `mode = "select"`.
        // The health-check loop is only spawned when `needs_health_check()`
        // is true (i.e. mode is latency or seq, not select).
        let mut urltest_states: HashMap<String, Arc<UrlTestState>> =
            HashMap::new();

        for cfg in config
            .outbounds
            .iter()
            .filter(|o| o.type_ == "urltest" || o.type_ == "select")
        {
            let tag = Self::tag(cfg)?.to_string();
            let Some(child_tags) = cfg.outbounds.clone() else {
                log::error!(
                    "{} '{tag}': missing 'outbounds' field, skipping urltest",
                    cfg.type_,
                );
                continue;
            };
            // Every child is defined (check_urltest_children) and backed by
            // a registry entry — a live client or a deferred one that
            // retries construction on each probe. A group whose children
            // are all still deferred is kept: the probe cycle is what
            // revives them.
            let valid_children = child_tags.clone();

            // Resolve mode: `type = "select"` implies Select mode;
            // `type = "urltest"` uses the `mode` field (default Latency).
            let mode = if cfg.type_ == "select" {
                urltest::SelectMode::Select
            } else {
                use std::str::FromStr;
                cfg.mode
                    .as_deref()
                    .map(|s| urltest::SelectMode::from_str(s).unwrap_or_default())
                    .unwrap_or_default()
            };

            let test_url = cfg
                .url
                .clone()
                .unwrap_or_else(|| "www.google.com".to_string());
            let interval = cfg.interval.unwrap_or(300);

            let client = UrlTestOutboundClient::new(
                valid_children,
                &clients,
                test_url,
                mode,
            );
            let state = client.state.clone();
            let test_url_for_loop = client.test_url.clone();

            urltest_states.insert(tag.clone(), state.clone());

            let client_arc = Arc::new(client) as Arc<dyn OutboundClient>;

            // Only spawn the health-check loop for modes that need it.
            if mode.needs_health_check() {
                test_loop_handles.lock().expect("loop handles poisoned").push(urltest::spawn_test_loop(
                    Arc::clone(&client_arc),
                    test_url_for_loop,
                    interval,
                ).abort_handle());
            }

            clients.insert(tag.clone(), client_arc);
        }

        // Ensure a "direct" outbound is always available (used by built-in
        // private rules).
        clients.entry("direct".to_string()).or_insert_with(|| {
            Arc::new(DirectOutboundClient::new(tls_fragment))
                as Arc<dyn OutboundClient>
        });

        // --- GLOBAL group ---
        // Auto-created urltest(mode=seq) containing every outbound: leaves
        // AND groups (urltest/select alike — `select` is a urltest mode, so
        // both nest identically; GLOBAL is built last, after every group
        // exists in `clients`). Dialing and probing through a group child
        // transparently resolves to that group's current selection, matching
        // sing-box's RealTag semantics. In GLOBAL mode the rules engine
        // routes all non-builtin traffic here. Seq mode gives automatic
        // failover by default; the user can pin a specific node or group
        // via PUT /proxies/GLOBAL.
        //
        // Skip auto-creation if the user already configured an outbound
        // named "GLOBAL" — theirs wins.
        if !clients.contains_key("GLOBAL") {
            let global_children: Vec<String> = config
                .outbounds
                .iter()
                .enumerate()
                .map(|(i, c)| c.tag_or_default(i))
                .filter(|tag| tag != "direct" && tag != "reject")
                .filter(|tag| clients.contains_key(tag))
                .collect();

            if !global_children.is_empty() {
                let global_client = UrlTestOutboundClient::new(
                    global_children,
                    &clients,
                    "www.google.com".to_string(),
                    SelectMode::Seq,
                );

                // Derive pin from the last user rule (MATCH/catch-all).
                // If its outbound is one of GLOBAL's children — leaf proxy
                // or urltest/select group — pin to it.
                let pin_tag = config.rules.iter().rev().find_map(|r| {
                    let is_catch_all = r.domain.is_none()
                        && r.domain_suffix.is_none()
                        && r.domain_keyword.is_none()
                        && r.ip_cidr.is_none()
                        && r.port.is_none()
                        && r.port_range.is_none()
                        && r.network.is_none()
                        && r.protocol.is_none()
                        && r.geo_url.is_none();
                    if is_catch_all {
                        Some(r.outbound.clone())
                    } else {
                        None
                    }
                });
                if let Some(ref pin) = pin_tag {
                    if global_client.state.set_fixed_by_name(pin) {
                        log::info!(
                            "GLOBAL: pinned to '{pin}' (from catch-all rule)"
                        );
                    } else {
                        log::warn!(
                            "GLOBAL: catch-all rule outbound '{pin}' is not a child, not pinning"
                        );
                    }
                }

                urltest_states
                    .insert("GLOBAL".to_string(), global_client.state.clone());
                let global_arc =
                    Arc::new(global_client) as Arc<dyn OutboundClient>;
                test_loop_handles.lock().expect("loop handles poisoned").push(urltest::spawn_test_loop(
                    Arc::clone(&global_arc),
                    "www.google.com".to_string(),
                    300,
                ).abort_handle());
                clients.insert("GLOBAL".to_string(), global_arc);
            }
        } // end if !clients.contains_key("GLOBAL")

        // Publish the finished tag→client map for the p2p fallback
        // resolvers. This slot is fresh per from_config call, so set cannot
        // collide; a stale value would only mean a bug in that guarantee.
        let clients = Arc::new(clients);
        let _ = fallback_map.set(Arc::clone(&clients));

        Ok(Self {
            clients,
            urltest_states,
            test_loop_handles: Arc::clone(&test_loop_handles),
        })
    }

    /// Get a client by configured tag.
    pub fn get(&self, tag: &str) -> Option<&Arc<dyn OutboundClient>> {
        self.clients.get(tag)
    }

    /// Shared handle to the underlying tag->client map. Used by DnsHijack
    /// to dispatch DNS queries through the same outbound pool.
    pub fn clients_arc(&self) -> Arc<HashMap<String, Arc<dyn OutboundClient>>> {
        self.clients.clone()
    }

    /// Abort all urltest background test loops so the outbound clients they
    /// reference (esp. mless/vless mux persistent connections) are released.
    /// Called during in-process reload shutdown.
    pub fn shutdown_test_loops(&self) {
        let handles = self
            .test_loop_handles
            .lock()
            .expect("test_loop_handles poisoned")
            .drain(..)
            .collect::<Vec<_>>();
        for h in handles {
            h.abort();
        }
    }
}

/// Exponential retry gate for [`DeferredOutboundClient`]: counts consecutive
/// construction failures and records the earliest instant the next attempt
/// may run. Without it, a urltest probe cycle every few seconds turned one
/// failing outbound into an unthrottled stream of fresh TLS connections.
#[derive(Default)]
struct RetryGate {
    fails: u32,
    next_at: Option<std::time::Instant>,
}

impl RetryGate {
    /// Allow an attempt at `now`, or return the remaining cooldown.
    fn check(
        &self, now: std::time::Instant,
    ) -> Result<(), std::time::Duration> {
        match self.next_at {
            Some(at) if at > now => Err(at - now),
            _ => Ok(()),
        }
    }

    fn record_success(&mut self) {
        self.fails = 0;
        self.next_at = None;
    }

    /// Count a failed attempt and return the cooldown just scheduled.
    fn record_failure(
        &mut self, now: std::time::Instant,
    ) -> std::time::Duration {
        self.fails = self.fails.saturating_add(1);
        let delay = deferred_retry_backoff(self.fails);
        self.next_at = Some(now + delay);
        delay
    }
}

/// Backoff after `fails` consecutive construction failures:
/// `min(2^(fails-1) * 2s, 30s)` -> 2s, 4s, 8s, 16s, 30s, 30s, ...
fn deferred_retry_backoff(fails: u32) -> std::time::Duration {
    let exp = fails.saturating_sub(1).min(4);
    let secs = 2u64.saturating_mul(1u64 << exp).min(30);
    std::time::Duration::from_secs(secs)
}

/// An outbound that is defined in the config but whose construction failed
/// at startup (the placeholder server in the Android template, transient
/// DNS on one node of many). The registry holds it so urltest groups keep
/// referencing the node; **every dial or latency probe retries
/// construction** — the first success replaces the inner client
/// permanently, which makes the urltest probe cycle the fault-recovery
/// mechanism the user asked for. Failed attempts are backed off
/// exponentially (see [`RetryGate`]) so a probe loop cannot amplify an
/// outage.
struct DeferredOutboundClient {
    cfg: OutboundConfig,
    /// `dns.direct` upstreams, needed by ECH resolution for
    /// anytls/vless/quic constructions.
    dns_direct: Vec<String>,
    tls_fragment: Option<crate::tlsfragment::FragmentConfig>,
    loop_handles: Arc<std::sync::Mutex<Vec<tokio::task::AbortHandle>>>,
    /// Shared late-bound tag→client slot for p2p `fallback` resolvers.
    fallback_map: SharedOutboundLookup,
    /// Serializes construction retries (DNS/TLS take seconds — a tokio
    /// mutex, so probes don't block the executor while waiting).
    constructing: tokio::sync::Mutex<()>,
    /// Consecutive-failure backoff gate (std mutex: never held across an
    /// await).
    retry_gate: std::sync::Mutex<RetryGate>,
    inner: std::sync::RwLock<Option<Arc<dyn OutboundClient>>>,
}

impl DeferredOutboundClient {
    fn new(
        cfg: OutboundConfig, dns_direct: Vec<String>,
        tls_fragment: Option<crate::tlsfragment::FragmentConfig>,
        loop_handles: Arc<
            std::sync::Mutex<Vec<tokio::task::AbortHandle>>,
        >, fallback_map: SharedOutboundLookup,
    ) -> Self {
        Self {
            cfg,
            dns_direct,
            tls_fragment,
            loop_handles,
            fallback_map,
            constructing: tokio::sync::Mutex::new(()),
            retry_gate: std::sync::Mutex::new(RetryGate::default()),
            inner: std::sync::RwLock::new(None),
        }
    }

    fn cooldown_error(&self, remaining: std::time::Duration) -> String {
        format!(
            "outbound '{}' ({}) deferred init backing off: retry in {}s",
            self.cfg.tag.as_deref().unwrap_or("?"),
            self.cfg.type_,
            remaining.as_secs().max(1),
        )
    }

    async fn ensure(
        &self,
    ) -> Result<Arc<dyn OutboundClient>, String> {
        if let Some(client) = self.inner.read().unwrap().clone() {
            return Ok(client);
        }
        // Fast path before the async lock: during cooldown, probes and dials
        // are rejected without constructing or queueing on the lock.
        if let Err(remaining) =
            self.retry_gate.lock().unwrap().check(std::time::Instant::now())
        {
            let msg = self.cooldown_error(remaining);
            log::debug!("{msg}");
            return Err(msg);
        }
        let _guard = self.constructing.lock().await;
        // Double-check: another task may have constructed while we waited.
        if let Some(client) = self.inner.read().unwrap().clone() {
            return Ok(client);
        }
        // Re-check after acquiring the lock: a concurrent caller may have
        // failed and started the cooldown while we waited.
        if let Err(remaining) =
            self.retry_gate.lock().unwrap().check(std::time::Instant::now())
        {
            let msg = self.cooldown_error(remaining);
            log::debug!("{msg}");
            return Err(msg);
        }
        let result = OutboundRegistry::construct_outbound(
            &self.cfg,
            &self.dns_direct,
            self.tls_fragment.clone(),
            &self.loop_handles,
            &self.fallback_map,
        )
        .await;
        let client = match result {
            Ok(client) => client,
            Err(e) => {
                let delay = self
                    .retry_gate
                    .lock()
                    .unwrap()
                    .record_failure(std::time::Instant::now());
                log::warn!(
                    "outbound '{}' ({}): deferred init retry failed: {e} \
                     (next retry in {}s)",
                    self.cfg.tag.as_deref().unwrap_or("?"),
                    self.cfg.type_,
                    delay.as_secs(),
                );
                return Err(e.to_string());
            },
        };
        self.retry_gate.lock().unwrap().record_success();
        log::info!(
            "outbound '{}' ({}) initialized on retry",
            self.cfg.tag.as_deref().unwrap_or("?"),
            self.cfg.type_,
        );
        *self.inner.write().unwrap() = Some(Arc::clone(&client));
        Ok(client)
    }
}

#[async_trait]
impl OutboundClient for DeferredOutboundClient {
    async fn dial(
        &self, dest: &Destination,
    ) -> Result<Box<dyn StreamRelay>, Box<dyn std::error::Error>> {
        // Split statements: the ensure() future (whose error path is not
        // Send) must be dropped before the inner dial's await point.
        let client =
            self.ensure().await.map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        client.dial(dest).await
    }

    async fn dial_udp(
        &self, initial_dest: &Destination,
    ) -> Result<Box<dyn PacketRelay>, Box<dyn std::error::Error>> {
        let client =
            self.ensure().await.map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        client.dial_udp(initial_dest).await
    }

    // test_latency: inherited default — it dials via Self::dial, which
    // retries construction; the probe timeout bounds each attempt, so a
    // node whose server is still down just fails its probe and is retried
    // on the next urltest cycle.
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::OutboundConfig;

    fn outbound(type_: &str, tag: Option<&str>) -> OutboundConfig {
        OutboundConfig {
            type_: type_.to_string(),
            tag: tag.map(str::to_string),
            server: None,
            password: None,
            method: None,
            plugin: None,
            plugin_opts: None,
            cmd: None,
            proxy_type: None,
            sni: None,
            fp: false,
            ech_config: None,
            outbounds: None,
            interval: None,
            url: None,
            insecure: false,
            pq_tls: false,
            idle_session_check_interval: None,
            idle_session_timeout: None,
            min_idle_session: None,
            xmux: None,
            wss_fronts: None,
            wss_fallback: None,
            transport: None,
            flow: None,
            reality: None,
            ech: false,
            tls_fragment: false,
            tls_fragment_config: None,
            uot: false,
            mode: None,
            certificate: None,
            certificate_pin: None,
            xdns_domains: Vec::new(),
            xdns_resolvers: Vec::new(),
            xdns_extra_poll: 0,
            xicmp_dgram: false,
            xicmp_ips: Vec::new(),
            punch_token: None,
            device: None,
            peer_device: None,
            signal_url: None,
            stun_servers: None,
            candidates: None,
            punch_timeout_secs: None,
            fallback: None,
            exclude_ifaces: None,
            udp_path_template: None,
        }
    }

    #[test]
    fn indexes_direct_outbound_by_configured_tag() {
        let outbounds = vec![outbound("direct", Some("direct-1"))];
        let clients =
            OutboundRegistry::clients_from_direct_configs(&outbounds, None)
                .unwrap();

        assert!(clients.contains_key("direct-1"));
        assert!(!clients.contains_key("direct"));
    }

    #[test]
    fn rejects_outbound_without_tag() {
        let outbounds = vec![outbound("direct", None)];

        assert!(
            OutboundRegistry::clients_from_direct_configs(&outbounds, None)
                .is_err()
        );
    }

    #[test]
    fn validates_tags_for_all_outbound_types() {
        let outbounds = vec![outbound("quic", None)];

        assert!(OutboundRegistry::validate_tags(&outbounds).is_err());
    }

    #[test]
    fn rejects_duplicate_outbound_tags() {
        let outbounds = vec![
            outbound("direct", Some("dup")),
            outbound("mless", Some("dup")),
        ];

        let err = OutboundRegistry::validate_tags(&outbounds).unwrap_err();
        assert_eq!(err.key, "outbound_duplicate_tag");
        assert!(
            err.to_string().contains("duplicate outbound tag 'dup'"),
            "error should name the duplicated tag: {err}"
        );
    }

    /// Regression pin for the 2026-11-10 policy decision: a urltest child
    /// referencing an unknown/unstartable outbound is a WARNING at startup,
    /// never a config error. The Android default config is an
    /// intentionally-incomplete template (placeholder mless server that
    /// cannot initialize) — the engine must start with it so the Web UI is
    /// reachable for the user to fill in their real server.
    #[test]
    fn urltest_with_unknown_children_still_passes_config_validation() {
        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"mless\"\n\
             tag = \"CF\"\n\
             server = \"REDACTED\"\n\
             \n\
             [[outbounds]]\n\
             type = \"urltest\"\n\
             tag = \"auto\"\n\
             outbounds = [\"CF\"]\n\
             \n\
             [[rules]]\n\
             outbound = \"auto\"\n",
        )
        .unwrap();

        assert!(OutboundRegistry::validate_config_refs(&config).is_ok());
    }

    #[test]
    fn urltest_child_with_undefined_tag_is_fatal() {
        // Definition-level check: 'typo' is not defined anywhere — the
        // group could never resolve it, so the save (and the engine start)
        // is rejected. Contrast with the test above, where the child IS
        // defined but merely cannot initialize.
        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"direct\"\n\
             tag = \"direct-1\"\n\
             \n\
             [[outbounds]]\n\
             type = \"urltest\"\n\
             tag = \"auto\"\n\
             outbounds = [\"typo\"]\n",
        )
        .unwrap();

        let err = OutboundRegistry::validate_config_refs(&config)
            .unwrap_err();
        assert_eq!(err.key, "urltest_child_not_found");
        assert!(
            err.to_string().contains("'typo'"),
            "error should name the undefined child: {err}"
        );
    }

    #[tokio::test]
    async fn registry_holds_defined_nodes_even_when_init_fails() {
        // The Android template scenario: 'flaky' is defined with a
        // placeholder server (construction fails — unresolvable host),
        // 'healthy' initializes. Both must be present in the registry —
        // the failed one as a deferred client that retries construction
        // on each dial / urltest probe (fault recovery) — and the group
        // references both.
        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"direct\"\n\
             tag = \"healthy\"\n\
             \n\
             [[outbounds]]\n\
             type = \"mless\"\n\
             tag = \"flaky\"\n\
             server = \"REDACTED\"\n\
             \n\
             [[outbounds]]\n\
             type = \"urltest\"\n\
             tag = \"auto\"\n\
             outbounds = [\"flaky\", \"healthy\"]\n",
        )
        .unwrap();

        let registry = OutboundRegistry::from_config(&config).await.unwrap();

        assert!(registry.get("healthy").is_some());
        assert!(
            registry.get("flaky").is_some(),
            "a defined node whose init failed must stay in the registry"
        );
        assert!(registry.get("auto").is_some());

        // The deferred client retries construction on dial and surfaces
        // the failure to the caller (bounded: unresolvable host).
        let flaky = registry.get("flaky").unwrap();
        let dest: crate::inbound::Destination =
            "REDACTED:2096".parse().unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            flaky.dial(&dest),
        )
        .await
        .expect("deferred dial must not hang");
        assert!(
            result.is_err(),
            "placeholder server cannot initialize — dial must surface the error"
        );
    }

    #[tokio::test]
    async fn global_children_include_select_and_urltest_groups() {
        // GLOBAL is the built-in top-level group: its children must contain
        // every outbound — leaves and groups alike. `select` is urltest with
        // mode=select, so both nest identically; the old filter dropped
        // urltest groups while letting select ones leak in.
        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"direct\"\n\
             tag = \"leaf-1\"\n\
             \n\
             [[outbounds]]\n\
             type = \"urltest\"\n\
             tag = \"auto\"\n\
             outbounds = [\"leaf-1\"]\n\
             \n\
             [[outbounds]]\n\
             type = \"select\"\n\
             tag = \"manual\"\n\
             outbounds = [\"leaf-1\"]\n",
        )
        .unwrap();

        let registry = OutboundRegistry::from_config(&config).await.unwrap();

        let global = registry
            .urltest_states
            .get("GLOBAL")
            .expect("GLOBAL must be auto-created");
        for tag in ["leaf-1", "auto", "manual"] {
            assert!(
                global.children.iter().any(|c| c == tag),
                "GLOBAL children must contain '{tag}': {:?}",
                global.children
            );
        }
        assert!(
            !global.children.iter().any(|c| c == "GLOBAL"),
            "GLOBAL must not contain itself"
        );
    }

    #[tokio::test]
    async fn global_pins_to_urltest_group_from_catch_all_rule() {
        // Catch-all rules commonly target a group ('auto'). With groups as
        // GLOBAL children, the derived pin must accept them instead of
        // warning "not a child, not pinning".
        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"direct\"\n\
             tag = \"leaf-1\"\n\
             \n\
             [[outbounds]]\n\
             type = \"urltest\"\n\
             tag = \"auto\"\n\
             outbounds = [\"leaf-1\"]\n\
             \n\
             [[rules]]\n\
             outbound = \"auto\"\n",
        )
        .unwrap();

        let registry = OutboundRegistry::from_config(&config).await.unwrap();

        let global = registry.urltest_states.get("GLOBAL").unwrap();
        assert_eq!(
            global.fixed_name(),
            "auto",
            "catch-all → 'auto' must pin GLOBAL to the group"
        );
    }

    #[test]
    fn circular_group_dependency_is_rejected() {
        // Group nesting is allowed, but a reference cycle would recurse
        // forever in UrlTestOutboundClient::test_latency (each level tests
        // its group children). Rejected at the shared config gate.
        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"direct\"\n\
             tag = \"leaf-1\"\n\
             \n\
             [[outbounds]]\n\
             type = \"urltest\"\n\
             tag = \"outer\"\n\
             outbounds = [\"inner\"]\n\
             \n\
             [[outbounds]]\n\
             type = \"select\"\n\
             tag = \"inner\"\n\
             outbounds = [\"outer\"]\n",
        )
        .unwrap();

        let err =
            OutboundRegistry::validate_config_refs(&config).unwrap_err();
        assert_eq!(err.key, "urltest_group_cycle");
        assert!(
            err.to_string().contains("circular group dependency"),
            "error should name the cycle: {err}"
        );
    }

    #[test]
    fn self_referencing_group_is_rejected() {
        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"direct\"\n\
             tag = \"leaf-1\"\n\
             \n\
             [[outbounds]]\n\
             type = \"urltest\"\n\
             tag = \"auto\"\n\
             outbounds = [\"leaf-1\", \"auto\"]\n",
        )
        .unwrap();

        let err =
            OutboundRegistry::validate_config_refs(&config).unwrap_err();
        assert_eq!(err.key, "urltest_group_cycle");
    }

    // --- p2p validation keys ---

    fn p2p_config(extra: &str) -> Config {
        Config::from_string(&format!(
            "[[outbounds]]\n\
             type = \"p2p\"\n\
             tag = \"p2p\"\n\
             password = \"pw\"\n\
             candidates = [\"127.0.0.1:9000\"]\n\
             peer_device = \"hub\"\n\
             {extra}\n\
             [[outbounds]]\n\
             type = \"direct\"\n\
             tag = \"direct\"\n"
        ))
        .unwrap()
    }

    #[test]
    fn valid_p2p_config_passes() {
        assert!(OutboundRegistry::validate_config_refs(&p2p_config("")).is_ok());
    }

    #[test]
    fn p2p_without_password_is_rejected() {
        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"p2p\"\n\
             tag = \"p2p\"\n\
             candidates = [\"127.0.0.1:9000\"]\n\
             peer_device = \"hub\"\n",
        )
        .unwrap();
        let err =
            OutboundRegistry::validate_config_refs(&config).unwrap_err();
        assert_eq!(err.key, "p2p_password_required", "{err}");
        assert!(err.to_string().contains("p2p"), "{err}");
    }

    #[test]
    fn p2p_without_signal_or_candidates_is_rejected() {
        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"p2p\"\n\
             tag = \"p2p\"\n\
             password = \"pw\"\n",
        )
        .unwrap();
        let err =
            OutboundRegistry::validate_config_refs(&config).unwrap_err();
        assert_eq!(err.key, "p2p_signal_required", "{err}");
    }

    #[test]
    fn p2p_signal_url_requires_token_device_and_peer_device() {
        // Each partial drops one of the three required fields (no static
        // candidates in the config — the hermes shape must be complete).
        let partials = [
            "signal_url = \"https://hermes.example.com\"\n",
            "signal_url = \"https://hermes.example.com\"\n\
             punch_token = \"tok\"\n",
            "signal_url = \"https://hermes.example.com\"\n\
             punch_token = \"tok\"\n\
             device = \"phone\"\n",
        ];
        for partial in partials {
            let config = Config::from_string(&format!(
                "[[outbounds]]\n\
                 type = \"p2p\"\n\
                 tag = \"p2p\"\n\
                 password = \"pw\"\n\
                 {partial}\n"
            ))
            .unwrap();
            let err = OutboundRegistry::validate_config_refs(&config)
                .unwrap_err();
            assert_eq!(err.key, "p2p_signal_fields_required", "{err}");
        }
        // Complete set passes.
        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"p2p\"\n\
             tag = \"p2p\"\n\
             password = \"pw\"\n\
             signal_url = \"https://hermes.example.com\"\n\
             punch_token = \"tok\"\n\
             device = \"phone\"\n\
             peer_device = \"hub\"\n",
        )
        .unwrap();
        assert!(OutboundRegistry::validate_config_refs(&config).is_ok());
    }

    #[test]
    fn p2p_candidates_require_peer_device() {
        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"p2p\"\n\
             tag = \"p2p\"\n\
             password = \"pw\"\n\
             candidates = [\"127.0.0.1:9000\"]\n",
        )
        .unwrap();
        let err =
            OutboundRegistry::validate_config_refs(&config).unwrap_err();
        assert_eq!(err.key, "p2p_peer_device_required", "{err}");
    }

    #[test]
    fn p2p_fallback_to_unknown_tag_is_rejected() {
        let config = p2p_config("fallback = \"missing\"\n");
        let err =
            OutboundRegistry::validate_config_refs(&config).unwrap_err();
        assert_eq!(err.key, "p2p_fallback_not_found", "{err}");
        assert!(err.to_string().contains("'missing'"), "{err}");
    }

    #[test]
    fn p2p_fallback_to_itself_or_p2p_is_rejected() {
        // Self-fallback is the same rule: the target is a p2p outbound.
        let self_fb = p2p_config("fallback = \"p2p\"\n");
        let err =
            OutboundRegistry::validate_config_refs(&self_fb).unwrap_err();
        assert_eq!(err.key, "p2p_fallback_not_allowed", "{err}");

        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"p2p\"\n\
             tag = \"p2p-a\"\n\
             password = \"pw\"\n\
             candidates = [\"127.0.0.1:9000\"]\n\
             peer_device = \"hub\"\n\
             fallback = \"p2p-b\"\n\
             \n\
             [[outbounds]]\n\
             type = \"p2p\"\n\
             tag = \"p2p-b\"\n\
             password = \"pw\"\n\
             candidates = [\"127.0.0.1:9001\"]\n\
             peer_device = \"hub\"\n",
        )
        .unwrap();
        let err =
            OutboundRegistry::validate_config_refs(&config).unwrap_err();
        assert_eq!(err.key, "p2p_fallback_not_allowed", "{err}");
    }

    #[test]
    fn p2p_fallback_to_non_p2p_target_is_allowed() {
        let config = p2p_config("fallback = \"direct\"\n");
        assert!(OutboundRegistry::validate_config_refs(&config).is_ok());
    }

    // --- p2p hub inbound validation keys ---

    #[test]
    fn p2p_hub_candidates_without_signal_url_is_rejected() {
        // Static external candidates are published through signaling; a
        // hub without signal_url runs no punch engine and the candidates
        // would never reach a leaf.
        let config = Config::from_string(
            "[[inbounds]]\n\
             type = \"quic\"\n\
             listen = \"[::]:4433\"\n\
             [inbounds.p2p_hub]\n\
             candidates = [\"home.example.com:4433\"]\n",
        )
        .unwrap();
        let err =
            OutboundRegistry::validate_config_refs(&config).unwrap_err();
        assert_eq!(
            err.key, "p2p_hub_candidates_require_signal_url",
            "{err}"
        );
        assert!(err.to_string().contains("signal_url"), "{err}");
    }

    #[test]
    fn p2p_hub_candidates_with_signal_url_passes_and_hostnames_are_legal() {
        // Hostnames are legal candidates — validation never parses them.
        let config = Config::from_string(
            "[[inbounds]]\n\
             type = \"quic\"\n\
             listen = \"[::]:4433\"\n\
             [inbounds.p2p_hub]\n\
             signal_url = \"https://hermes.example.com\"\n\
             candidates = [\"home.example.com:4433\", \"[2001:db8::1]:4433\"]\n",
        )
        .unwrap();
        assert!(OutboundRegistry::validate_config_refs(&config).is_ok());
    }

    #[test]
    fn p2p_hub_upnp_requires_signal_url() {
        // upnp = true without signal_url: the gateway assigns a RANDOM
        // external port at runtime, so static-candidate mode has no way to
        // publish the mapping (only signaling reaches the leaf).
        let config = Config::from_string(
            "[[inbounds]]\n\
             type = \"quic\"\n\
             listen = \"[::]:4433\"\n\
             [inbounds.p2p_hub]\n\
             upnp = true\n",
        )
        .unwrap();
        let err =
            OutboundRegistry::validate_config_refs(&config).unwrap_err();
        assert_eq!(err.key, "p2p_hub_upnp_require_signal_url", "{err}");
        assert!(err.to_string().contains("random external port"), "{err}");

        // With signal_url the flag is accepted (the happy path; also with
        // an explicit lease).
        let config = Config::from_string(
            "[[inbounds]]\n\
             type = \"quic\"\n\
             listen = \"[::]:4433\"\n\
             [inbounds.p2p_hub]\n\
             signal_url = \"https://hermes.example.com\"\n\
             upnp = true\n\
             upnp_lease_secs = 600\n",
        )
        .unwrap();
        assert!(OutboundRegistry::validate_config_refs(&config).is_ok());

        // Candidates + upnp without signal_url: the candidates check wins
        // (same root cause, first-listed key).
        let config = Config::from_string(
            "[[inbounds]]\n\
             type = \"quic\"\n\
             listen = \"[::]:4433\"\n\
             [inbounds.p2p_hub]\n\
             upnp = true\n\
             candidates = [\"home.example.com:4433\"]\n",
        )
        .unwrap();
        let err =
            OutboundRegistry::validate_config_refs(&config).unwrap_err();
        assert_eq!(
            err.key, "p2p_hub_candidates_require_signal_url",
            "{err}"
        );
    }

    #[test]
    fn p2p_hub_without_candidates_needs_no_signal_url() {
        // signal_url-less p2p_hub = plain QUIC serving; that is only an
        // error once candidates are configured (no consumer otherwise).
        let config = Config::from_string(
            "[[inbounds]]\n\
             type = \"quic\"\n\
             listen = \"[::]:4433\"\n\
             [inbounds.p2p_hub]\n\
             punch_token = \"tok\"\n",
        )
        .unwrap();
        assert!(OutboundRegistry::validate_config_refs(&config).is_ok());
    }

    // --- masque validation keys ---

    fn masque_config(extra: &str) -> Config {
        Config::from_string(&format!(
            "[[outbounds]]\n\
             type = \"masque\"\n\
             tag = \"masque\"\n\
             server = \"masque.example.com:443\"\n\
             {extra}\n\
             [[outbounds]]\n\
             type = \"direct\"\n\
             tag = \"direct\"\n"
        ))
        .unwrap()
    }

    #[test]
    fn valid_masque_config_passes() {
        assert!(
            OutboundRegistry::validate_config_refs(&masque_config("")).is_ok()
        );
    }

    #[test]
    fn masque_without_server_is_rejected() {
        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"masque\"\n\
             tag = \"masque\"\n",
        )
        .unwrap();
        let err =
            OutboundRegistry::validate_config_refs(&config).unwrap_err();
        assert_eq!(err.key, "masque_server_required", "{err}");
        assert!(err.to_string().contains("masque"), "{err}");
    }

    #[test]
    fn masque_blank_server_is_rejected() {
        // Same key as omitted: a whitespace-only placeholder server is no
        // server. Mirrors the trim logic of the p2p password check.
        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"masque\"\n\
             tag = \"masque\"\n\
             server = \"   \"\n",
        )
        .unwrap();
        let err =
            OutboundRegistry::validate_config_refs(&config).unwrap_err();
        assert_eq!(err.key, "masque_server_required", "{err}");
    }

    #[test]
    fn masque_template_missing_placeholders_is_rejected() {
        // Each partial drops one of the two placeholders — the same contract
        // masque::build_udp_path enforces at dial time, surfaced here so
        // `-t` and the web-UI save path reject it up front.
        let partials = [
            "udp_path_template = \"/static/path\"\n",
            "udp_path_template = \"/udp/{target_host}\"\n",
            "udp_path_template = \"/udp/{target_port}\"\n",
        ];
        for partial in partials {
            let config = masque_config(partial);
            let err = OutboundRegistry::validate_config_refs(&config)
                .unwrap_err();
            assert_eq!(err.key, "masque_udp_path_template_invalid", "{err}");
            assert!(
                err.to_string().contains("udp_path_template"),
                "error should name the field: {err}"
            );
        }
    }

    #[test]
    fn masque_custom_template_with_both_placeholders_passes() {
        // Exotic shapes are allowed: the anywhere server half only parses
        // the default template shape (a warning at construction), but
        // against third-party servers a custom segment order is legitimate.
        let config = masque_config(
            "udp_path_template = \"/udp/{target_port}/{target_host}\"\n",
        );
        assert!(OutboundRegistry::validate_config_refs(&config).is_ok());
    }

    // --- TLS baseline (plaintext transport) validation ---

    /// A vless ws transport with `sni = ""` is exactly the plaintext shape
    /// `build_ws_async` dials without TLS (empty tls_server = plain WS):
    /// rejected at validation instead of silently shipping cleartext.
    #[test]
    fn plaintext_vless_ws_is_rejected() {
        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"vless\"\n\
             tag = \"plain\"\n\
             server = \"node.example.com:443\"\n\
             password = \"b831381d-6324-4d53-ad4f-8cda48b30811\"\n\
             sni = \"\"\n\
             [outbounds.transport]\n\
             type = \"ws\"\n\
             [outbounds.transport.ws]\n\
             path = \"/ws\"\n",
        )
        .unwrap();
        let err = OutboundRegistry::validate_config_refs(&config).unwrap_err();
        assert_eq!(err.key, "tls_baseline_plaintext", "{err}");
        let msg = err.to_string();
        assert!(
            msg.contains("plaintext transport without TLS is not allowed"),
            "error must state the TLS baseline: {msg}"
        );
        assert!(msg.contains("'plain'"), "error must name the tag: {msg}");
    }

    /// mless rides the same build_ws_async dial, so the same plaintext
    /// shape exists and the same baseline applies.
    #[test]
    fn plaintext_mless_ws_is_rejected() {
        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"mless\"\n\
             tag = \"plain\"\n\
             server = \"node.example.com:443\"\n\
             password = \"b831381d-6324-4d53-ad4f-8cda48b30811\"\n\
             sni = \"\"\n\
             [outbounds.transport]\n\
             type = \"ws\"\n\
             [outbounds.transport.ws]\n\
             path = \"/ws\"\n",
        )
        .unwrap();
        let err = OutboundRegistry::validate_config_refs(&config).unwrap_err();
        assert_eq!(err.key, "tls_baseline_plaintext", "{err}");
    }

    /// The TLS shapes pass: sni unset resolves to the server hostname
    /// (WSS), a REALITY outbound is TLS by definition, and xhttp always
    /// handshakes TLS rustls-side — none of them has a plaintext mode.
    #[test]
    fn tls_shaped_vless_and_mless_pass_baseline() {
        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"vless\"\n\
             tag = \"wss\"\n\
             server = \"node.example.com:443\"\n\
             password = \"b831381d-6324-4d53-ad4f-8cda48b30811\"\n\
             [outbounds.transport]\n\
             type = \"ws\"\n\
             [outbounds.transport.ws]\n\
             path = \"/ws\"\n\
             \n\
             [[outbounds]]\n\
             type = \"vless\"\n\
             tag = \"reality\"\n\
             server = \"node.example.com:443\"\n\
             password = \"b831381d-6324-4d53-ad4f-8cda48b30811\"\n\
             sni = \"\"\n\
             [outbounds.reality]\n\
             public_key = \"pbk\"\n\
             short_id = \"01\"\n\
             \n\
             [[outbounds]]\n\
             type = \"mless\"\n\
             tag = \"xhttp\"\n\
             server = \"node.example.com:443\"\n\
             password = \"b831381d-6324-4d53-ad4f-8cda48b30811\"\n\
             sni = \"\"\n\
             [outbounds.transport]\n\
             type = \"xhttp\"\n",
        )
        .unwrap();
        assert!(OutboundRegistry::validate_config_refs(&config).is_ok());
    }

    /// Self-crypto / QUIC protocols are deliberately outside the TLS
    /// baseline (docs/pq-tls-audit.md §5): shadowsocks SS2022 and carrier
    /// bring their own AEAD, quic/masque ride always-encrypted QUIC, ssh
    /// shells out to OpenSSH — none may be rejected for lacking TLS.
    #[test]
    fn self_crypto_and_quic_outbounds_pass_baseline() {
        let config = Config::from_string(
            "[[outbounds]]\n\
             type = \"shadowsocks\"\n\
             tag = \"ss\"\n\
             server = \"ss.example.com:8388\"\n\
             password = \"pw\"\n\
             method = \"2022-blake3-aes-256-gcm\"\n\
             \n\
             [[outbounds]]\n\
             type = \"quic\"\n\
             tag = \"q\"\n\
             server = \"q.example.com:443\"\n",
        )
        .unwrap();
        assert!(OutboundRegistry::validate_config_refs(&config).is_ok());
    }

    /// `pq_tls` is an independent knob (NOT bound to `insecure`): absent =
    /// false (warn-only), and both explicit values parse.
    #[test]
    fn pq_tls_field_parses_from_toml() {
        let absent =
            Config::from_string("[[outbounds]]\ntype = \"vless\"\n").unwrap();
        let absent = &absent.outbounds[0];
        assert!(!absent.pq_tls, "absent pq_tls defaults to warn-only");
        assert!(!absent.insecure, "pq_tls must not drag insecure along");

        let explicit = Config::from_string(
            "[[outbounds]]\n\
             type = \"vless\"\n\
             insecure = true\n\
             pq_tls = true\n",
        )
        .unwrap();
        let explicit = &explicit.outbounds[0];
        assert!(explicit.pq_tls);
        assert!(explicit.insecure, "the two knobs stay independent");
    }

    #[test]
    fn deferred_retry_backoff_schedule_is_exponential_capped() {
        let schedule: Vec<u64> = (1..=6)
            .map(|fails| deferred_retry_backoff(fails).as_secs())
            .collect();
        assert_eq!(schedule, vec![2, 4, 8, 16, 30, 30]);
    }

    #[test]
    fn retry_gate_blocks_until_next_at_and_resets_on_success() {
        let t0 = std::time::Instant::now();
        let mut gate = RetryGate::default();

        assert!(gate.check(t0).is_ok());
        assert_eq!(
            gate.record_failure(t0),
            std::time::Duration::from_secs(2)
        );
        // Still inside the 2s cooldown: rejected with the remaining time.
        assert_eq!(
            gate.check(t0 + std::time::Duration::from_millis(500))
                .unwrap_err(),
            std::time::Duration::from_millis(1500)
        );
        // Cooldown elapsed: allowed again, and a second failure escalates.
        assert!(gate.check(t0 + std::time::Duration::from_secs(2)).is_ok());
        assert_eq!(
            gate.record_failure(t0 + std::time::Duration::from_secs(2)),
            std::time::Duration::from_secs(4)
        );

        gate.record_success();
        assert!(gate.check(t0).is_ok());
        assert_eq!(gate.fails, 0);
        assert!(gate.next_at.is_none());
    }

    /// A failing deferred client must reject a second `ensure()` during the
    /// cooldown without constructing again (no lock wait, no network). The
    /// unknown outbound type fails construction deterministically and
    /// instantly, isolating the gate behavior.
    #[tokio::test]
    async fn deferred_retry_during_cooldown_fails_fast_without_constructing() {
        let deferred = DeferredOutboundClient::new(
            outbound("nonexistent-type", Some("flaky")),
            Vec::new(),
            None,
            Arc::new(std::sync::Mutex::new(Vec::new())),
            Arc::new(std::sync::OnceLock::new()),
        );

        let first = deferred.ensure().await.err().expect("first attempt fails");
        assert!(
            first.contains("unknown outbound type 'nonexistent-type'"),
            "first attempt should surface the construction error: {first}"
        );
        {
            let gate = deferred.retry_gate.lock().unwrap();
            assert_eq!(gate.fails, 1);
            assert!(gate.next_at.is_some());
        }

        let started = std::time::Instant::now();
        let second =
            deferred.ensure().await.err().expect("second attempt fails");
        let elapsed = started.elapsed();
        assert!(
            second.contains("backing off") && second.contains("retry in"),
            "second attempt should report the cooldown: {second}"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(200),
            "cooldown rejection must not construct: {elapsed:?}"
        );
        // A rejected probe is not a new failure: the schedule must not
        // advance until the cooldown expires.
        assert_eq!(deferred.retry_gate.lock().unwrap().fails, 1);
        assert!(deferred.inner.read().unwrap().is_none());
    }
}
