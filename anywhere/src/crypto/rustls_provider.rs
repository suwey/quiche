//! Selection of the rustls CryptoProvider (the single process-wide entry point).
//!
//! Everything goes through aws-lc-rs: it is the default backend for rustls 0.23, and since 0.23.48 it
//! **unconditionally** puts `X25519MLKEM768` first in the client key exchange (no longer depending on
//! the `prefer-post-quantum` feature), so DoH, subscription pulls, broker tickets and xhttp links
//! carried by rustls can genuinely negotiate a post-quantum group — beyond the PQ capabilities of the
//! boring and quiche stacks, the rustls chain is no longer the non-PQ weak link. See
//! `docs/pq-tls-audit.md`.
//!
//! Why not ring: rustls 0.23.48 deprecated its provider because ring has no
//! ML-KEM — a direct conflict with this project's pq_tls goal.
//! Why not rustls-pure: pure Rust and no cmake, but TLS 1.3-only and it can only verify
//! ECDSA/Ed25519 certs (a server with an RSA cert fails the handshake outright); see the experimental
//! branch conclusions in `docs/pq-tls-audit.md` §7.1.

use std::sync::Arc;

use tokio_rustls::rustls::crypto::CryptoProvider;

/// Unified CryptoProvider for the rustls chain (aws-lc-rs, PQ-first).
///
/// Six call sites (certpin / doh / http_client / geo / xhttp h2 / wssfront)
/// share this one: the provider is decided here only, so no chain can miss the backend configuration.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(tokio_rustls::rustls::crypto::aws_lc_rs::default_provider())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_rustls::rustls::NamedGroup;

    /// The rustls links must be able to offer the PQ hybrid group; otherwise
    /// `pq_tls = true` would reject every connection (the pre-switch ring
    /// behavior). This asserts the provider actually carries it.
    #[test]
    fn provider_offers_mlkem_key_exchange() {
        let p = provider();
        let has_mlkem = p
            .kx_groups
            .iter()
            .any(|g| g.name() == NamedGroup::X25519MLKEM768);
        assert!(has_mlkem, "provider kx groups must include X25519MLKEM768");
        // PQ-first: rustls 0.23.48 prefers the hybrid group for clients.
        assert_eq!(p.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    }
}
