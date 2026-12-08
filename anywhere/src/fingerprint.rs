use std::sync::Arc;

use boring::ssl::SslContextBuilder;
use boring::ssl::SslRef;
use foreign_types_shared::ForeignTypeRef;
use tokio_quiche::quic::ConnectionHook;
use tokio_quiche::settings::TlsCertificatePaths;

use crate::outbound::common::apply_fingerprint_to_ctx;

// ---------------------------------------------------------------------------
// FingerprintHook – Chrome TLS fingerprint mimicry
// ---------------------------------------------------------------------------

/// PQ-first key exchange group list for QUIC links without a Chrome
/// fingerprint ctx (mirrors `apply_fingerprint_to_ctx`'s order; see
/// `docs/pq-tls-audit.md` §2). Without it, plain QUIC dials would offer
/// BoringSSL's compiled-in defaults and negotiate PQ only by luck.
const QUIC_PQ_FIRST_CURVES: &str = "X25519MLKEM768:X25519:P-256:P-384";

/// [`ConnectionHook`] that implements Chrome TLS fingerprint mimicry.
///
/// Configures cipher suites, signature algorithms, certificate compression,
/// ALPS, and (optionally) ECH to match Chrome's TLS ClientHello as closely as
/// possible.
pub struct FingerprintHook {
    /// Optional base64-encoded ECH config list for the server.
    pub ech_config: Option<Vec<u8>>,
    /// Offer a GREASE ECH extension when no real config is available, so
    /// "carries an ECH extension" is not a client distinguisher.
    pub ech_grease: bool,
}

impl FingerprintHook {
    /// Creates a new [`FingerprintHook`], optionally decoding a base64 ECH
    /// config.
    pub fn new(ech_config_b64: Option<String>, ech_grease: bool) -> Self {
        let ech_config = ech_config_b64.and_then(|s| {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .decode(s.as_bytes())
                .inspect_err(|e| log::warn!("Failed to decode ECH config: {e:?}"))
                .ok()
        });

        Self { ech_config, ech_grease }
    }

    /// Boxes this hook into an optional [`Arc`] suitable for
    /// [`Hooks`](tokio_quiche::settings::Hooks).
    pub fn into_arc_option(
        fp: bool, ech_config: Option<String>, ech: bool,
    ) -> Option<Arc<dyn ConnectionHook + Send + Sync + 'static>> {
        if fp || ech {
            Some(Arc::new(Self::new(ech_config, ech)))
        } else {
            None
        }
    }
}

impl ConnectionHook for FingerprintHook {
    fn create_custom_ssl_context_builder(
        &self, _settings: Option<TlsCertificatePaths<'_>>,
    ) -> Option<SslContextBuilder> {
        let mut builder = SslContextBuilder::new(boring::ssl::SslMethod::tls())
            .expect("failed to create SslContextBuilder");
        apply_fingerprint_to_ctx(&mut builder);
        Some(builder)
    }

    fn configure_ssl(&self, ssl: &mut SslRef) {
        // ALPS (Application-Layer Protocol Settings) for HTTP/3.
        // Chrome sends this extension in the ClientHello.
        let alpn_h3 = b"h3";
        let settings: &[u8] = &[];
        unsafe {
            boring_sys::SSL_add_application_settings(
                ssl.as_ptr() as *mut boring_sys::SSL,
                alpn_h3.as_ptr(),
                alpn_h3.len(),
                settings.as_ptr(),
                settings.len(),
            );
        }

        // ECH (Encrypted Client Hello).
        if self.ech_grease && self.ech_config.is_none() {
            // No published config: send a grease offer so "carries ECH" is
            // not a client distinguisher (Chrome does the same).
            ssl.set_enable_ech_grease(true);
        }
        if let Some(ref ech) = self.ech_config
            && let Err(e) = ssl.set_ech_config_list(ech) {
                log::warn!("Failed to set ECH config list: {e:?}");
            }
    }
}

/// Builds the QUIC client `ConnectionHook` for the given TLS knobs.
///
/// `pq_tls` drives the post-handshake PQ detection
/// ([`crate::crypto::pq::check_negotiated_group`], enforce = fail the
/// handshake on a non-PQ negotiated group) and, together with the missing
/// Chrome fingerprint, the explicit PQ-first curve list set in
/// [`QuicTlsHook::configure_ssl`].
pub fn quic_connection_hook(
    fp: bool, ech_config: Option<String>, ech: bool, pq_tls: bool,
    insecure: bool, trust: Option<&crate::certpin::TrustConfig>,
    server_name: &str,
) -> Option<Arc<dyn ConnectionHook + Send + Sync + 'static>> {
    let inner = FingerprintHook::into_arc_option(fp, ech_config, ech);
    let trust = if insecure { None } else { trust.cloned() };
    let ip_literal = server_name.parse::<std::net::IpAddr>().is_ok();
    if inner.is_none() &&
        trust.is_none() &&
        !pq_tls &&
        (insecure || !ip_literal)
    {
        return None;
    }
    Some(Arc::new(QuicTlsHook {
        inner,
        insecure,
        trust,
        server_name: server_name.to_string(),
        pq_tls,
    }))
}

/// [`ConnectionHook`] for the QUIC server inbound (`inbound::quic`):
/// explicit PQ-first curve list + warn-only post-handshake PQ detection.
///
/// The server has no `pq_tls` config knob — the negotiated group is chosen
/// by the client's offer against our curve list, so enforcement would be a
/// per-client-policy decision we deliberately don't make (warn-only keeps
/// the gray rollout form; see `docs/pq-tls-audit.md` §7).
pub fn quic_server_connection_hook()
-> Arc<dyn ConnectionHook + Send + Sync + 'static> {
    Arc::new(QuicServerPqHook)
}

struct QuicServerPqHook;

impl ConnectionHook for QuicServerPqHook {
    // No custom SSL context: returning `None` keeps tokio-quiche's default
    // config, which loads the certificate/key via `TlsCertificatePaths`.
    fn create_custom_ssl_context_builder(
        &self, _settings: Option<TlsCertificatePaths<'_>>,
    ) -> Option<SslContextBuilder> {
        None
    }

    fn configure_ssl(&self, ssl: &mut SslRef) {
        if let Err(e) = ssl.set_curves_list(QUIC_PQ_FIRST_CURVES) {
            log::warn!("Failed to set PQ-first curves list: {e:?}");
        }
    }

    fn on_handshake_completed(&self, ssl: &mut SslRef) -> std::io::Result<()> {
        crate::crypto::pq::check_negotiated_group(
            "quic-server",
            ssl.curve_name(),
            false, // warn-only: no pq_tls knob on the server side
        )
    }
}

struct QuicTlsHook {
    inner: Option<Arc<dyn ConnectionHook + Send + Sync>>,
    insecure: bool,
    trust: Option<crate::certpin::TrustConfig>,
    server_name: String,
    /// Enforce post-quantum key exchange after the handshake
    /// (`OutboundConfig::pq_tls`).
    pq_tls: bool,
}

impl ConnectionHook for QuicTlsHook {
    fn create_custom_ssl_context_builder(
        &self, settings: Option<TlsCertificatePaths<'_>>,
    ) -> Option<SslContextBuilder> {
        let mut builder = self
            .inner
            .as_ref()
            .and_then(|hook| hook.create_custom_ssl_context_builder(settings))
            .unwrap_or_else(|| {
                SslContextBuilder::new(boring::ssl::SslMethod::tls())
                    .expect("failed to create SslContextBuilder")
            });
        if self.insecure {
            builder.set_verify(boring::ssl::SslVerifyMode::NONE);
        } else {
            builder.set_verify(boring::ssl::SslVerifyMode::PEER);
            if let Err(e) = builder.set_default_verify_paths() {
                log::debug!("failed to load default QUIC trust roots: {e}");
            }
            #[cfg(any(target_os = "android", target_os = "windows"))]
            crate::outbound::common::load_platform_system_roots(&mut builder);
            if let Some(trust) = &self.trust {
                crate::certpin::apply_to_builder(
                    &mut builder,
                    &self.server_name,
                    trust,
                )
                .expect("failed to apply QUIC certificate trust");
            }
        }
        Some(builder)
    }

    fn configure_ssl(&self, ssl: &mut SslRef) {
        if let Some(inner) = &self.inner {
            inner.configure_ssl(ssl);
        }
        // PQ-first key exchange groups on the non-fingerprint path: the
        // Chrome-fingerprint ctx builder already carries this list via
        // `apply_fingerprint_to_ctx`, so only plain QUIC dials need it here.
        if self.inner.is_none()
            && let Err(e) = ssl.set_curves_list(QUIC_PQ_FIRST_CURVES)
        {
            log::warn!("Failed to set PQ-first curves list: {e:?}");
        }
        if !self.insecure
            && let Ok(ip) = self.server_name.parse::<std::net::IpAddr>()
        {
            let _ = ssl.param_mut().set_ip(ip);
        }
    }

    fn on_handshake_completed(&self, ssl: &mut SslRef) -> std::io::Result<()> {
        // enforce (`pq_tls = true`) fails the handshake via the
        // tokio-quiche io worker; warn-only keeps the link alive.
        crate::crypto::pq::check_negotiated_group(
            &self.server_name,
            ssl.curve_name(),
            self.pq_tls,
        )
    }
}

// ---------------------------------------------------------------------------
// Outbound HTTP User-Agent library
// ---------------------------------------------------------------------------
//
// Every User-Agent this binary ever puts on the wire is built here, next to
// the TLS fingerprint: DPI correlates TLS ClientHello shape with HTTP header
// style, so header text must not drift per call site (cf. Xray #5658 — one
// Chrome UA for all process-internal outbound HTTP).

use std::sync::LazyLock;

/// Plausible desktop-Chrome User-Agent, randomized once per process.
///
/// Constant for the process lifetime (every first-party fetch — geodata,
/// geo rules, relay directory — shares one fingerprint), but different
/// between runs so a frozen version string is not itself a distinguisher.
/// Desktop UA even on Android: the OS segment is uncorrelatable by DPI and
/// a mobile UA would require a real device model, which fingerprints worse.
pub fn chrome_ua() -> &'static str {
    static UA: LazyLock<String> = LazyLock::new(|| {
        let mut r = [0u8; 3];
        getrandom::fill(&mut r).expect("getrandom: system CSPRNG failed");
        let os = match std::env::consts::OS {
            "macos" => "Macintosh; Intel Mac OS X 10_15_7",
            "windows" => "Windows NT 10.0; Win64; x64",
            // Linux and Android: Chrome's desktop Linux UA.
            _ => "X11; Linux x86_64",
        };
        format!(
            "Mozilla/5.0 ({os}) AppleWebKit/537.36 (KHTML, like Gecko) \
             Chrome/{}.0.{}.{} Safari/537.36",
            140 + (r[0] % 16) as u32, // recent Chrome majors
            5000 + (r[1] as u32) * 8, // plausible 4-digit build
            61 + (r[2] % 160) as u32, // plausible patch
        )
    });
    UA.as_str()
}

/// Default User-Agent for subscription fetching.
///
/// Deliberately NOT the Chrome UA: many airport backends gate the returned
/// format on a known proxy-client UA (clash / sing-box / v2ray), so the
/// default poses as a mainstream Clash GUI. Per-invocation `--sub-ua`
/// overrides this.
pub fn subscription_ua() -> String {
    format!(
        "clash-verge/v{} Platform/{}",
        "20.0.0",
        std::env::consts::OS
    )
}

/// Random plausible curl version for probe-style HTTP (ss obfs plugin's
/// websocket handshake). Intentionally NOT a browser UA: that handshake
/// looks like a scripted tool, matching what a real plugin install does.
pub fn curl_ua() -> String {
    let mut ua = [0u8; 2];
    getrandom::fill(&mut ua).expect("getrandom: system CSPRNG failed");
    format!("curl/7.{}.{}", ua[0] % 54, ua[1] % 2)
}
