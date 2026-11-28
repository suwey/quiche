// SPDX-License-Identifier: BSD-2-Clause
// Copyright © The anywhere project contributors.

//! Outbound TLS certificate pinning (xray `pinned_certificate` analogue).
//!
//! Two optional, combinable knobs on outbounds:
//!
//! - `certificate` — inline PEM or PEM file path of a CA/leaf certificate
//!   added as a trust anchor on top of the system roots.
//! - `certificate_pin` — SHA-256 pin(s) of the leaf certificate's DER,
//!   hex or base64 (`openssl x509 -fingerprint -sha256` generates the hex
//!   form). With pins set, a handshake requires chain validation to pass
//!   AND the leaf to match one of the pins.
//!
//! Covered paths: boring (vless/mless ws, anytls, quic) and rustls (xhttp h2).
//! REALITY does its own authentication — the config validator rejects the
//! combination. QUIC/H3 uses the boring trust path through a connection hook.
//!
//! Session resumption caveat: a resumed session skips certificate
//! verification entirely (no cert flight), so the tlsresume cache key
//! must include [`TrustConfig::resume_identity`] — otherwise a changed
//! pin would silently keep accepting a server whose certificate no
//! longer matches.

use std::io;
use std::sync::Arc;

use base64::Engine;
use boring::x509::X509;
use sha2::{Digest, Sha256};

/// Parsed outbound trust configuration: extra anchors + leaf pins.
#[derive(Debug, Clone, Default)]
pub struct TrustConfig {
    /// Extra trust anchors (inline CA / leaf PEM) added on top of the
    /// system roots.
    pub extra_certs: Vec<X509>,
    /// SHA-256 pins over the leaf certificate DER.
    pub pins: Vec<[u8; 32]>,
}

impl TrustConfig {
    /// Build from the outbound config fields. Returns `None` when neither
    /// knob is configured. `certificate` is inline PEM when it contains a
    /// `-----BEGIN` block, otherwise a PEM file path (relative paths
    /// resolve against the process CWD; `Config::load` pre-resolves them
    /// against the config file directory).
    pub fn from_config(
        certificate: Option<&str>, pins: Option<&[String]>,
    ) -> io::Result<Option<Self>> {
        let mut extra_certs = Vec::new();
        if let Some(cert) = certificate.map(str::trim).filter(|c| !c.is_empty())
        {
            let pem = if cert.contains("-----BEGIN") {
                cert.to_string()
            } else {
                std::fs::read_to_string(cert).map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!("certificate: read {cert}: {e}"),
                    )
                })?
            };
            extra_certs = parse_pem_bundle(&pem)?;
        }

        let mut parsed_pins = Vec::new();
        for pin in pins.into_iter().flatten() {
            parsed_pins.push(parse_pin(pin)?);
        }

        if extra_certs.is_empty() && parsed_pins.is_empty() {
            return Ok(None);
        }
        Ok(Some(Self {
            extra_certs,
            pins: parsed_pins,
        }))
    }

    pub fn is_empty(&self) -> bool {
        self.extra_certs.is_empty() && self.pins.is_empty()
    }

    /// Has_pin: whether any pin is configured — callers warn when pins are
    /// paired with a transport that cannot honor them (h3) yet.
    pub fn has_pins(&self) -> bool {
        !self.pins.is_empty()
    }

    /// Identity string for tlsresume cache keys (see module docs).
    pub fn resume_identity(&self) -> String {
        if self.is_empty() {
            return String::new();
        }
        let mut hasher = Sha256::new();
        for cert in &self.extra_certs {
            hasher.update(cert.to_der().unwrap_or_default());
        }
        for pin in &self.pins {
            hasher.update(pin);
        }
        to_hex(&hasher.finalize())
    }

    /// True when the leaf DER hashes to one of the pins.
    pub fn leaf_matches(&self, cert_der: &[u8]) -> bool {
        pin_matches(&self.pins, cert_der)
    }
}

/// Parse a PEM bundle (one or more `CERTIFICATE` blocks) into X509s.
fn parse_pem_bundle(pem: &str) -> io::Result<Vec<X509>> {
    let certs = X509::stack_from_pem(pem.as_bytes()).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("certificate: parse PEM: {e}"),
        )
    })?;
    if certs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "certificate: no CERTIFICATE block found in PEM input",
        ));
    }
    Ok(certs)
}

/// Parse one pin: 64 hex chars or base64 (std/url-safe, padding optional)
/// decoding to exactly 32 bytes. Colons and whitespace are stripped before
/// parsing — `openssl x509 -fingerprint -sha256` prints the hex form
/// colon-separated, and that output pastes in as-is.
pub fn parse_pin(s: &str) -> io::Result<[u8; 32]> {
    let s: String = s
        .trim()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    let bytes: Vec<u8> = if s.len() == 64
        && s.chars().all(|c| c.is_ascii_hexdigit())
    {
        decode_hex(&s).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "certificate_pin: invalid hex",
            )
        })?
    } else {
        base64::engine::general_purpose::STANDARD
            .decode(&s)
            .or_else(|_| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&s)
            })
            .or_else(|_| {
                base64::engine::general_purpose::URL_SAFE.decode(&s)
            })
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("certificate_pin: not hex or base64: {e}"),
                )
            })?
    };
    bytes.try_into().map_err(|b: Vec<u8>| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "certificate_pin: expected 32 bytes (SHA-256), got {}",
                b.len()
            ),
        )
    })
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}

fn to_hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// SHA-256 over the leaf certificate DER.
fn pin_matches(pins: &[[u8; 32]], cert_der: &[u8]) -> bool {
    if pins.is_empty() {
        return true;
    }
    let digest: [u8; 32] = Sha256::digest(cert_der).into();
    pins.iter().any(|pin| pin == &digest)
}

// ---------------------------------------------------------------------------
// boring application (vless/mless ws, anytls)
// ---------------------------------------------------------------------------

/// Apply the trust config to a boring context/connector builder.
///
/// Without pins: extra anchors join the builder's cert store and the
/// built-in verification runs against system roots + anchors (the async
/// connector already opts into `PEER` verification; the sync path must
/// first — see `outbound::common::create_tls_stream`).
///
/// With pins: a custom verify callback replaces the built-in verifier with
/// chain verification (system roots + extra anchors, host = `sni`)
/// followed by the pin check. The anchors ride the closure because the
/// callback only sees the `SslRef`, not the builder's store.
pub fn apply_to_builder(
    builder: &mut boring::ssl::SslContextBuilder, sni: &str,
    trust: &TrustConfig,
) -> io::Result<()> {
    if trust.has_pins() {
        let pins = trust.pins.clone();
        let anchors = trust.extra_certs.clone();
        let sni_owned = sni.to_string();
        builder.set_custom_verify_callback(
            boring::ssl::SslVerifyMode::PEER,
            move |ssl_ref| {
                verify_chain_and_pins(ssl_ref, &sni_owned, &anchors, &pins)
            },
        );
    } else if !trust.extra_certs.is_empty() {
        let store = builder.cert_store_mut();
        for cert in &trust.extra_certs {
            store.add_cert(cert.clone()).map_err(io::Error::other)?;
        }
    }
    Ok(())
}

/// Chain verification (system roots + extra anchors) followed by the leaf
/// pin check — the boring custom-verify callback body.
fn verify_chain_and_pins(
    ssl_ref: &mut boring::ssl::SslRef, sni: &str, anchors: &[X509],
    pins: &[[u8; 32]],
) -> Result<(), boring::ssl::SslVerifyError> {
    use boring::ssl::SslVerifyError;
    use boring::stack::Stack;
    use boring::x509::store::X509StoreBuilder;
    use boring::x509::X509StoreContext;

    let fail = || SslVerifyError::Invalid(boring::ssl::SslAlert::HANDSHAKE_FAILURE);

    let leaf = ssl_ref.peer_certificate().ok_or_else(fail)?;

    // Chain verification, mirroring reality.rs's ca_verify: system roots
    // plus our extra anchors, intermediates from the peer chain minus the
    // leaf, and the configured SNI as the expected leaf DNS name.
    let mut builder = X509StoreBuilder::new().map_err(|_| fail())?;
    builder.set_default_paths().map_err(|_| fail())?;
    for cert in anchors {
        builder.add_cert(cert.clone()).map_err(|_| fail())?;
    }
    if let Ok(ip) = sni.parse::<std::net::IpAddr>() {
        builder.verify_param_mut().set_ip(ip).map_err(|_| fail())?;
    } else {
        builder.verify_param_mut().set_host(sni).map_err(|_| fail())?;
    }
    let store = builder.build();

    let mut intermediates = Stack::new().map_err(|_| fail())?;
    if let Some(chain) = ssl_ref.peer_cert_chain() {
        for cert in chain.iter().skip(1) {
            intermediates.push(cert.to_owned()).map_err(|_| fail())?;
        }
    }
    let mut ctx = X509StoreContext::new().map_err(|_| fail())?;
    // verify_cert returns Ok(bool): Ok(false) means verification FAILED
    // (X509_verify_cert returned 0) — the bool must be checked, is_ok()
    // alone is meaningless.
    if !ctx
        .init(&store, &leaf, &intermediates, |ctx| ctx.verify_cert())
        .map_err(|_| fail())?
    {
        log::debug!("certpin: chain verification failed");
        return Err(fail());
    }

    // Pin check on the leaf DER.
    let der = leaf.to_der().map_err(|_| fail())?;
    if !pin_matches(pins, &der) {
        log::warn!("certpin: leaf certificate does not match any pin");
        return Err(fail());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// rustls application (xhttp h2)
// ---------------------------------------------------------------------------

/// Append the extra anchors to a rustls root store.
pub fn add_rustls_roots(
    roots: &mut tokio_rustls::rustls::RootCertStore, trust: &TrustConfig,
) -> io::Result<()> {
    use tokio_rustls::rustls::pki_types::CertificateDer;
    for cert in &trust.extra_certs {
        let der = cert.to_der().map_err(io::Error::other)?;
        roots
            .add(CertificateDer::from(der))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    }
    Ok(())
}

/// A rustls `ServerCertVerifier` that delegates chain validation to
/// `WebPkiServerVerifier` (system webpki roots + extra anchors) and then
/// applies the leaf pin check.
#[derive(Debug)]
pub(crate) struct PinningVerifier {
    inner: Arc<tokio_rustls::rustls::client::WebPkiServerVerifier>,
    pins: Vec<[u8; 32]>,
}

impl PinningVerifier {
    pub(crate) fn new(
        roots: tokio_rustls::rustls::RootCertStore, pins: Vec<[u8; 32]>,
    ) -> io::Result<Arc<Self>> {
        // Explicit provider: builder() would consult the process-level
        // default, which is ambiguous when multiple rustls crypto features
        // are enabled.
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let inner =
            tokio_rustls::rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build()
            .map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidData, e.to_string())
            })?;
        Ok(Arc::new(Self { inner, pins }))
    }
}

impl tokio_rustls::rustls::client::danger::ServerCertVerifier for PinningVerifier {
    fn verify_server_cert(
        &self, end_entity: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        intermediates: &[tokio_rustls::rustls::pki_types::CertificateDer<'_>],
        server_name: &tokio_rustls::rustls::pki_types::ServerName<'_>,
        ocsp_response: &[u8], now: tokio_rustls::rustls::pki_types::UnixTime,
    ) -> Result<tokio_rustls::rustls::client::danger::ServerCertVerified, tokio_rustls::rustls::Error>
    {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        if !pin_matches(&self.pins, end_entity.as_ref()) {
            return Err(tokio_rustls::rustls::Error::General(
                "certificate pin mismatch".to_string(),
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self, message: &[u8], cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<tokio_rustls::rustls::client::danger::HandshakeSignatureValid, tokio_rustls::rustls::Error>
    {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self, message: &[u8], cert: &tokio_rustls::rustls::pki_types::CertificateDer<'_>,
        dss: &tokio_rustls::rustls::DigitallySignedStruct,
    ) -> Result<tokio_rustls::rustls::client::danger::HandshakeSignatureValid, tokio_rustls::rustls::Error>
    {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<tokio_rustls::rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_pin_accepts_hex_and_base64() {
        // 64 hex chars.
        let hex_pin = "ab".repeat(32);
        assert_eq!(parse_pin(&hex_pin).unwrap(), [0xab; 32]);

        // Base64 of 32 bytes (44 chars, padded).
        let b64 = base64::engine::general_purpose::STANDARD
            .encode([0x5a; 32]);
        assert_eq!(parse_pin(&b64).unwrap(), [0x5a; 32]);

        // URL-safe no-pad.
        let url = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode([0x5a; 32]);
        assert_eq!(parse_pin(&url).unwrap(), [0x5a; 32]);

        // openssl x509 -fingerprint -sha256 prints colon-separated hex —
        // the separator (and stray whitespace) must not break the paste.
        let openssl = hex_pin
            .as_bytes()
            .chunks(2)
            .map(|c| String::from_utf8(c.to_vec()).unwrap())
            .collect::<Vec<_>>()
            .join(":");
        assert_eq!(openssl.len(), 95);
        assert_eq!(parse_pin(&openssl).unwrap(), [0xab; 32]);
        assert_eq!(parse_pin(&format!("  {openssl} ")).unwrap(), [0xab; 32]);
    }

    #[test]
    fn parse_pin_rejects_bad_input() {
        // Not hex, not base64.
        assert!(parse_pin("zzzz").is_err());
        // Hex-ish but wrong length.
        assert!(parse_pin(&"ab".repeat(31)).is_err());
        // Valid base64 but not 32 bytes.
        let short = base64::engine::general_purpose::STANDARD
            .encode([0u8; 16]);
        assert!(parse_pin(&short).is_err());
    }

    #[test]
    fn leaf_matches_sha256_of_der() {
        let der = vec![0x30u8, 0x82, 0x01, 0x00, 0xaa, 0xbb];
        let digest: [u8; 32] = Sha256::digest(&der).into();
        let trust = TrustConfig {
            extra_certs: Vec::new(),
            pins: vec![digest],
        };
        assert!(trust.leaf_matches(&der));
        assert!(!trust.leaf_matches(&der[..der.len() - 1]));
    }

    #[test]
    fn from_config_none_when_unset() {
        assert!(TrustConfig::from_config(None, None).unwrap().is_none());
        assert!(
            TrustConfig::from_config(Some(""), Some(&[]))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn from_config_accepts_inline_pem() {
        // Minimal well-formed PEM body (boring parses the block structure;
        // an invalid DER fails loudly rather than silently).
        let pem = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let result = TrustConfig::from_config(Some(pem), None);
        // "AAAA" is not valid DER — expect a parse error, not "no block".
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("parse PEM"));
    }

    #[test]
    fn parse_pem_bundle_handles_openssl_output() {
        let dir = std::env::temp_dir().join(format!(
            "anywhere-certpin-pem-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("cert.pem");
        let out = std::process::Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-subj", "/CN=127.0.0.1", "-days", "2",
                "-keyout", dir.join("k.pem").to_str().unwrap(),
                "-out", cert.to_str().unwrap(),
            ])
            .output()
            .expect("spawn openssl");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let pem = std::fs::read_to_string(&cert).unwrap();
        let certs = parse_pem_bundle(&pem)
            .unwrap_or_else(|e| panic!("parse failed: {e}; pem head: {:?}", &pem[..pem.len().min(80)]));
        assert_eq!(certs.len(), 1);
        assert!(certs[0].to_der().is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chain_verify_rejects_self_signed_without_anchor() {
        // Isolated X509StoreContext semantics: a self-signed leaf against
        // default paths only must NOT verify.
        let dir = std::env::temp_dir().join(format!(
            "anywhere-certpin-chainverify-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let out = std::process::Command::new("openssl")
            .args([
                "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-subj", "/CN=127.0.0.1", "-days", "2",
                "-keyout", dir.join("k.pem").to_str().unwrap(),
                "-out", dir.join("c.pem").to_str().unwrap(),
            ])
            .output()
            .unwrap();
        assert!(out.status.success());
        let leaf = X509::stack_from_pem(
            std::fs::read(dir.join("c.pem")).unwrap().as_slice(),
        )
        .unwrap()
        .remove(0);

        use boring::stack::Stack;
        use boring::x509::store::X509StoreBuilder;
        use boring::x509::X509StoreContext;
        let mut builder = X509StoreBuilder::new().unwrap();
        builder.set_default_paths().unwrap();
        builder.verify_param_mut().set_host("localhost").unwrap();
        let store = builder.build();
        let intermediates = Stack::new().unwrap();
        let mut ctx = X509StoreContext::new().unwrap();
        // Ok(false) = verification failed (see verify_chain_and_pins).
        let verified = ctx
            .init(&store, &leaf, &intermediates, |c| c.verify_cert())
            .unwrap();
        println!("isolated chain_verify verified={verified}");
        assert!(
            !verified,
            "self-signed must fail against system roots only"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resume_identity_changes_with_pins() {
        let empty = TrustConfig::default();
        assert_eq!(empty.resume_identity(), "");
        let a = TrustConfig {
            extra_certs: Vec::new(),
            pins: vec![[1u8; 32]],
        };
        let b = TrustConfig {
            extra_certs: Vec::new(),
            pins: vec![[2u8; 32]],
        };
        assert_ne!(a.resume_identity(), b.resume_identity());
    }
}
