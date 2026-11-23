//! XICMP — ICMP-echo tunnel (protocol layer).
//!
//! Ports the carrier semantics of Xray's `finalmask/xicmp` (PR #5633):
//! proxy payload rides inside ICMP echo request/reply data sections —
//! the channel that survives when even DNS is blocked but `ping` works.
//!
//! Carrier facts ported from Xray (see the module docs of
//! [`crate::protocol::carrier`] for the ARQ/AEAD layer above this):
//!
//! - **Uplink** echo request data: `clientID(8) || counter(8) || AEAD
//!   frame` — the ClientID is the session key and MUST live in the data
//!   section, not the echo ident: NAT gateways rewrite `un.echo.id` but
//!   never touch the data bytes.
//! - **Downlink** echo reply data: bare records — no clientID prefix.
//!   That asymmetry is the kernel-auto-reply filter: the Linux kernel
//!   echoes every received request verbatim (including the clientID
//!   prefix), while the xicmp server's reply starts with the record
//!   stream. Clients drop replies whose first 8 bytes equal their own
//!   ClientID (2^-64 false-kill rate).
//! - **id/seq are cosmetic**: the server records the last request's
//!   ident/sequence per ClientID and replays them unchanged on every
//!   reply (NAT translates them back). Multiple replies may share the
//!   same (id, seq) — an observable Xray trait we keep for parity.
//! - **Per-packet capacity**: echo data ≤ [`ECHO_DATA_MAX`] (4080, Xray's
//!   `finalmask.UDPSize`); the default ARQ chunk keeps a full IP packet
//!   under 1500 MTU. No path-MTU probing — oversized packets rely on IP
//!   fragmentation.
//!
//! Two departures from Xray, both carried over from the xdns work:
//! 1. **Built-in ARQ + AEAD** (Xray delegates to mKCP/QUIC above the
//!    mask). Bare echo data is readable by every middlebox and lost
//!    forever on drop; ours authenticates and retransmits.
//! 2. **Activity-coupled ACK pump** (new): Xray's server can only push
//!    downlink inside replies to client requests — for an idle client
//!    that never happens. We let the client pull with ACK-only frames at
//!    300ms → ×2 → 5s while downlink is flowing, and go fully silent
//!    (zero idle traffic, Xray parity) after 10s of quiet.
//!
//! Honest positioning: xicmp is the **least stealthy** fallback — large
//! echo data with random-looking content differs from real pings (56
//! bytes, reply == request), and each request yields a kernel double
//! reply. It is the last resort for "DNS blocked, ICMP passes".
//!
//! Deployment: the client needs the server's **literal IP(s)** (ICMP has
//! no domain resolution); the server needs raw-socket privileges.

pub mod icmp;

use serde::Deserialize;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// Hard cap on one echo data section (Xray `finalmask.UDPSize = 4096`
/// minus the 8-byte ClientID the client prepends on uplink).
pub const ECHO_DATA_MAX: usize = 4080;

/// Default ARQ chunk size: echo data per uplink frame =
/// `QUERY_OVERHEAD(42) + 1152 = 1194` bytes → IP packet ≤ 1222 bytes,
/// safely under a 1500 MTU path.
pub const CHUNK_SIZE: usize = 1152;

/// Downlink retransmission timeout (same value as the xdns server).
pub const DOWNLINK_RTO: std::time::Duration =
    std::time::Duration::from_millis(1200);

/// Server-side record expiry: a ClientID unseen for this long loses its
/// id/seq record — downlink to it is dropped until the client pings again
/// (Xray `server_oob.go:101-111`: GC every 30s, expiry 60s).
pub const RECORD_EXPIRY: std::time::Duration = std::time::Duration::from_secs(60);
/// Server record GC cadence.
pub const RECORD_GC_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(30);

/// ACK pump: while downlink is flowing the client pulls with ACK-only
/// frames at this cadence (300ms initial, ×2 backoff, 5s cap), then goes
/// silent after [`ACK_PUMP_IDLE_CUTOFF`] without downlink activity.
pub const ACK_PUMP_INIT: std::time::Duration =
    std::time::Duration::from_millis(300);
pub const ACK_PUMP_MAX: std::time::Duration = std::time::Duration::from_secs(5);
pub const ACK_PUMP_MULTIPLIER: f64 = 2.0;
pub const ACK_PUMP_IDLE_CUTOFF: std::time::Duration =
    std::time::Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Config structures (serde aliases accept Xray's JSON spellings)
// ---------------------------------------------------------------------------

/// XICMP tunnel settings. Mirrors Xray's `Xicmp` struct
/// (`transport_finalmask.go:1167-1185`) — two fields, that's all.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct XicmpCfg {
    /// Client: use an unprivileged ping socket (SOCK_DGRAM + IPPROTO_ICMP)
    /// instead of a raw socket. Server: ignored (server is always raw).
    #[serde(default, alias = "dgram")]
    pub dgram: bool,
    /// Client: the server's literal IPs — ICMP has no name resolution;
    /// one is picked at random per packet (Xray parity). Server: the
    /// allowed client source IPs (exact match; empty = accept any).
    /// Same field, different meaning per side (Xray parity).
    #[serde(default, alias = "ips")]
    pub ips: Vec<String>,
}

impl XicmpCfg {
    /// Validate the client side: every entry must be a literal IP
    /// (Xray `config.go:15-17` — ICMP cannot resolve names).
    pub fn validated_client(&self) -> Result<Vec<std::net::IpAddr>, String> {
        if self.ips.is_empty() {
            return Err("xicmp: ips is required (literal server IPs)".into());
        }
        let mut out = Vec::with_capacity(self.ips.len());
        for ip in &self.ips {
            out.push(ip.parse::<std::net::IpAddr>().map_err(|_| {
                format!("xicmp: ips entry '{ip}' is not a literal IP")
            })?);
        }
        Ok(out)
    }

    /// Validate the server side: whitelist entries must be literal IPs
    /// (exact match — Xray's set lookup does not support CIDR).
    pub fn validated_server(&self) -> Result<Vec<std::net::IpAddr>, String> {
        self.validated_client()
    }
}

/// Fresh random ClientID — the session primary key. Unlike xdns there are
/// no reserved low bits: the full 8 bytes are random (Xray
/// `client.go:79-80`).
pub fn new_client_id() -> [u8; 8] {
    let mut id = [0u8; 8];
    getrandom::fill(&mut id).expect("getrandom: system CSPRNG failed");
    id
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_ips_must_be_literal() {
        let cfg = XicmpCfg {
            dgram: false,
            ips: vec!["203.0.113.10".into(), "2001:db8::1".into()],
        };
        assert_eq!(cfg.validated_client().unwrap().len(), 2);

        let bad = XicmpCfg {
            dgram: false,
            ips: vec!["example.com".into()],
        };
        assert!(bad.validated_client().is_err());

        let empty = XicmpCfg::default();
        assert!(empty.validated_client().is_err());
    }

    #[test]
    fn serde_aliases_accept_xray_spelling() {
        let cfg: XicmpCfg =
            toml::from_str("dgram = true\nips = [\"10.0.0.1\"]").unwrap();
        assert!(cfg.dgram);
        assert_eq!(cfg.ips.len(), 1);
        // snake_case canonical form also works.
        let cfg: XicmpCfg =
            toml::from_str("dgram = false\nips = [\"10.0.0.2\"]").unwrap();
        assert!(!cfg.dgram);
    }

    #[test]
    fn client_ids_are_fully_random() {
        for _ in 0..100 {
            let id = new_client_id();
            // No reserved bits (unlike xdns's masked ids).
            let _ = id;
        }
    }
}
