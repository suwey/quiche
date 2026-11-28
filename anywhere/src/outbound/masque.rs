// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! MASQUE outbound: RFC 9298 CONNECT-UDP over HTTP/3.
//!
//! [`MasqueOutboundClient`] wraps a [`QuicOutboundClient`] (the same TLS,
//! cert-pin, insecure, fp and ECH machinery as the `quic` outbound) and
//! extends the request surface with RFC 9298 extended-CONNECT requests:
//!
//! - **UDP** ([`OutboundClient::dial_udp`]): a CONNECT-UDP request
//!   (`:method: CONNECT`, `:protocol: connect-udp`, `:scheme: https`,
//!   `:authority: <server>`, `:path: <template-expanded>`), answered 2xx,
//!   after which the bidirectional stream carries RFC 9297 capsule framing
//!   (`protocol/capsule.rs`). Capsules over the request stream — NOT QUIC
//!   datagrams (RFC 9221, deferred) — for the same reason UDP-over-TCP rides
//!   a byte stream: it works against any RFC 9298 server without requiring
//!   QUIC-datagram support.
//! - **TCP** ([`OutboundClient::dial`]): delegated to the inner client's
//!   plain H3 CONNECT path unchanged. Note this only works against servers
//!   that support plain CONNECT — self-hosted anywhere servers do; generic
//!   third-party MASQUE servers (e.g. a bare RFC 9298 proxy) may accept
//!   CONNECT-UDP only.
//! - **Auth**: `anywhere-auth` is sent ONLY when a `password` is configured,
//!   so the same client works against third-party MASQUE servers (which
//!   know nothing of that header) and against anywhere servers (which
//!   require it). The capsule-protocol response check is deliberately
//!   lenient: a server that answers 2xx without the header gets a warning
//!   and the session proceeds (quirky servers exist; a missing header means
//!   we cannot distinguish "no capsule support" from "forgot the header",
//!   and the capsule traffic itself decides that).
//!
//! The CONNECT-UDP request path is built from `udp_path_template`
//! ([`OutboundConfig::udp_path_template`], default
//! [`DEFAULT_UDP_PATH_TEMPLATE`]): `{target_host}` / `{target_port}` are
//! substituted per dial, IPv6 hosts render bracketed (`[2001:db8::1]`).
//! The session is path-bound — the server enforces its own path target, so
//! per-packet destinations are advisory ([`CapsulePacketRelay`] warns once
//! and proceeds on a mismatch).
//!
//! Deferred: Cloudflare WARP as an upstream (needs registration-token
//! automation) and RFC 9221 QUIC-datagram transport. Template validation
//! lives in `check_masque_refs` (`masque_udp_path_template_invalid`).

use std::io;
use std::net::Ipv6Addr;
use std::str::FromStr;

use async_trait::async_trait;
use quiche::h3::Header;

use crate::config::OutboundConfig;
use crate::inbound::Address;
use crate::inbound::Destination;
use crate::outbound::OutboundClient;
use crate::outbound::quic::QuicOutboundClient;
use crate::protocol::capsule::CapsulePacketRelay;
use crate::relay::PacketRelay;
use crate::relay::StreamRelay;

/// Default CONNECT-UDP request path template (the RFC 9298 §3.2 example
/// shape). The anywhere server half parses exactly this shape — see
/// [`parse_udp_path_target`]; custom templates are a client-side concern
/// against third-party servers.
pub const DEFAULT_UDP_PATH_TEMPLATE: &str =
    "/.well-known/masque/udp/{target_host}/{target_port}/";

/// A MASQUE client: QUIC + H3 transport, RFC 9298 CONNECT-UDP sessions and
/// plain CONNECT streams.
pub struct MasqueOutboundClient {
    /// QUIC + H3 transport (connection, event loop, reconnect machinery).
    inner: QuicOutboundClient,
    /// anywhere-auth password; empty = send no auth header (third-party
    /// servers).
    password: String,
    /// Server authority for the CONNECT-UDP `:authority` header — the
    /// configured `server` value verbatim ("host:port").
    server_authority: String,
    /// CONNECT-UDP `:path` template.
    udp_path_template: String,
}

impl MasqueOutboundClient {
    /// Creates a new [`MasqueOutboundClient`] by connecting to the first
    /// masque outbound server in `configs`.
    ///
    /// Construction is delegated to [`QuicOutboundClient::from_config`]
    /// wholesale — same `server`/`password`/`certificate`/`certificate_pin`/
    /// `insecure`/`fp`/`ech` handling, and the inner client already sends
    /// `anywhere-auth` only when a password is configured, so the plain
    /// CONNECT (TCP) path keeps its auth behavior by construction. The only
    /// masque-specific knobs are the password copy (for the CONNECT-UDP
    /// header list) and the path template.
    pub async fn from_config(
        configs: Vec<&OutboundConfig>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let config = configs.first().ok_or("no masque outbound config")?;
        let server = config
            .server
            .as_ref()
            .ok_or("masque outbound missing server")?
            .clone();
        let password = config.password.clone().unwrap_or_default();
        let udp_path_template = config
            .udp_path_template
            .clone()
            .unwrap_or_else(|| DEFAULT_UDP_PATH_TEMPLATE.to_string());
        if config.udp_path_template.is_some() {
            log::info!(
                "masque: custom udp_path_template — the anywhere server half \
                 only parses the default template shape"
            );
        }

        let inner = QuicOutboundClient::from_config(configs).await?;
        Ok(Self {
            inner,
            password,
            server_authority: server,
            udp_path_template,
        })
    }
}

/// Build the CONNECT-UDP request path from `template` for `dest`.
///
/// `{target_host}` and `{target_port}` are substituted per dial; IPv6
/// hosts render bracketed (`[2001:db8::1]`), domains and IPv4 as-is.
pub fn build_udp_path(
    template: &str, dest: &Destination,
) -> io::Result<String> {
    if !template.contains("{target_host}")
        || !template.contains("{target_port}")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "udp_path_template must contain {target_host} and {target_port}",
        ));
    }
    let host = match &dest.address {
        Address::Ipv6(o) => format!("[{}]", Ipv6Addr::from(*o)),
        other => other.to_string(),
    };
    Ok(template
        .replace("{target_host}", &host)
        .replace("{target_port}", &dest.port.to_string()))
}

/// Parse a CONNECT-UDP request path into its target [`Destination`]
/// (server half of [`build_udp_path`]).
///
/// Robust parse of the RFC 9298 default template shape: any path of the
/// form `<prefix>{host}/{port}</?>` — the last two non-empty segments are
/// host and port, a trailing slash is tolerated, and the host segment is
/// percent-decoded. Exotic templates are a client-side concern (the
/// anywhere client sends the default shape; a third-party client pointed
/// at an anywhere server does too).
pub fn parse_udp_path_target(path: &str) -> io::Result<Destination> {
    let segments: Vec<&str> =
        path.split('/').filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("connect-udp path too short: {path:?}"),
        ));
    }
    let port_seg = segments[segments.len() - 1];
    let host_seg = segments[segments.len() - 2];
    let port: u16 = port_seg.parse().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("connect-udp bad port {port_seg:?}"),
        )
    })?;
    let host = urlencoding::decode(host_seg)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "connect-udp bad percent-encoding in host",
            )
        })?
        .into_owned();
    Destination::from_str(&format!("{host}:{port}")).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("connect-udp bad target {host}:{port}: {e}"),
        )
    })
}

#[async_trait]
impl OutboundClient for MasqueOutboundClient {
    /// TCP over MASQUE: delegate to the inner client's plain H3 CONNECT
    /// path (identical header contract and auth behavior by construction).
    async fn dial(
        &self, dest: &Destination,
    ) -> Result<Box<dyn StreamRelay>, Box<dyn std::error::Error>> {
        self.inner.dial(dest).await
    }

    /// UDP over MASQUE: RFC 9298 CONNECT-UDP, then RFC 9297 capsule framing
    /// on the request's bidirectional stream (see [`CapsulePacketRelay`]).
    ///
    /// The quarter stream id is the request stream id / 4 (client-initiated
    /// bidirectional streams are `4n`); it rides in every DATAGRAM capsule
    /// and the server half echoes it back unchanged.
    async fn dial_udp(
        &self, initial_dest: &Destination,
    ) -> Result<Box<dyn PacketRelay>, Box<dyn std::error::Error>> {
        let path = build_udp_path(&self.udp_path_template, initial_dest)?;
        let mut headers = vec![
            Header::new(b":method", b"CONNECT"),
            Header::new(b":protocol", b"connect-udp"),
            Header::new(b":scheme", b"https"),
            Header::new(b":authority", self.server_authority.as_bytes()),
            Header::new(b":path", path.as_bytes()),
            Header::new(b"capsule-protocol", b"?1"),
        ];
        if !self.password.is_empty() {
            headers.push(Header::new(
                b"anywhere-auth",
                self.password.as_bytes(),
            ));
        }

        log::info!("masque: CONNECT-UDP {path}");
        let relay = self.inner.connect_extended(headers).await?;
        log::info!(
            "masque: CONNECT-UDP session established (stream {:?})",
            relay.stream_id()
        );

        // RFC 9298 §3.2: the server SHOULD include `capsule-protocol: ?1` in
        // the response. Present-and-wrong → error; absent → warn and
        // proceed (lenient for quirky servers).
        match relay.response_header(b"capsule-protocol") {
            Some(b"?1") => {},
            Some(other) => {
                return Err(format!(
                    "masque server refused capsule protocol: {:?}",
                    String::from_utf8_lossy(other)
                )
                .into());
            },
            None => {
                log::warn!(
                    "masque server sent no capsule-protocol response header \
                     — proceeding (lenient)"
                );
            },
        }

        let stream_id = relay
            .stream_id()
            .ok_or("masque: response stream id missing")?;
        Ok(Box::new(CapsulePacketRelay::new(
            relay,
            stream_id / 4,
            initial_dest.clone(),
        )))
    }

    /// Latency probe: same answer as the inner quic client (None — the
    /// probe target dial would need a CONNECT-UDP-capable server on the
    /// other end anyway; urltest decides via group semantics).
    async fn test_latency(&self, url: &str) -> Option<u64> {
        self.inner.test_latency(url).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dest(host: &str, port: u16) -> Destination {
        Destination::from_str(&format!("{host}:{port}")).unwrap()
    }

    #[test]
    fn default_template_substitutes_ipv4_and_domain() {
        let path = build_udp_path(DEFAULT_UDP_PATH_TEMPLATE, &dest("1.2.3.4", 53))
            .unwrap();
        assert_eq!(path, "/.well-known/masque/udp/1.2.3.4/53/");

        let path =
            build_udp_path(DEFAULT_UDP_PATH_TEMPLATE, &dest("example.com", 443))
                .unwrap();
        assert_eq!(path, "/.well-known/masque/udp/example.com/443/");
    }

    #[test]
    fn ipv6_target_renders_bracketed_in_path() {
        // IPv6 must appear bracketed so the path stays segment-structured
        // (`.../udp/[2001:db8::1]/443/`) and the server can split host/port.
        let path = build_udp_path(
            DEFAULT_UDP_PATH_TEMPLATE,
            &dest("2001:db8::1", 443),
        )
        .unwrap();
        assert_eq!(path, "/.well-known/masque/udp/[2001:db8::1]/443/");
    }

    #[test]
    fn custom_template_substitution() {
        let path = build_udp_path(
            "/udp/{target_port}/{target_host}",
            &dest("example.com", 993),
        )
        .unwrap();
        assert_eq!(path, "/udp/993/example.com");
    }

    #[test]
    fn template_without_placeholders_rejected() {
        let err = build_udp_path("/static/path", &dest("example.com", 443))
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        let err =
            build_udp_path("/only/{target_host}", &dest("example.com", 443))
                .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn parse_round_trips_build() {
        for (host, port) in
            [("1.2.3.4", 53u16), ("example.com", 443), ("2001:db8::1", 443)]
        {
            let d = dest(host, port);
            let path =
                build_udp_path(DEFAULT_UDP_PATH_TEMPLATE, &d).unwrap();
            assert_eq!(parse_udp_path_target(&path).unwrap(), d);
        }
    }

    #[test]
    fn parse_tolerates_prefix_trailing_slash_and_encoding() {
        // Same last-two-segments shape with a different prefix...
        let d = parse_udp_path_target("/other/prefix/example.com/8080")
            .unwrap();
        assert_eq!(d, dest("example.com", 8080));

        // ...double slashes...
        let d =
            parse_udp_path_target("//.well-known/masque/udp/example.com/80")
                .unwrap();
        assert_eq!(d, dest("example.com", 80));

        // ...and a percent-encoded host (%2E = '.').
        let d = parse_udp_path_target(
            "/.well-known/masque/udp/ex%2Eample%2Ecom/443",
        )
        .unwrap();
        assert_eq!(d, dest("ex.ample.com", 443));
    }

    #[test]
    fn parse_rejects_short_paths_and_bad_ports() {
        assert!(parse_udp_path_target("/only-host-segment").is_err());
        assert!(parse_udp_path_target("/host/notaport").is_err());
        assert!(parse_udp_path_target("/").is_err());
    }
}
