//! TLS post-quantum (PQ) negotiation result detection (boring-chain helper).
//!
//! Whether a link is post-quantum depends on the **key exchange group** (named group), not the symmetric cipher:
//! AES-256 / ChaCha20 only halve their effective strength against Grover, so they are not a criterion. boring-sys
//! pq-experimental patch provides hybrid groups such as `X25519MLKEM768`, so the criterion is that the
//! negotiated group name contains `MLKEM` / `Kyber` (full group list and link inventory in
//! `docs/pq-tls-audit.md`).
//!
//! PQ status is only known after the handshake (`SslRef::curve_name()`), so "forcing PQ"
//! surfaces as a connection failure (enforce) while "not forcing" is a `log::warn!` observation —
//! see the semantic-change proposal in section 5 of the audit doc.

/// A group name containing `MLKEM` / `Kyber` means PQ.
///
/// `None` (handshake incomplete, query unsupported, or otherwise no group name available) is always
/// treated as non-PQ: detection must fail closed, never treat "unknown" as safe.
pub fn is_pq_group(name: Option<&str>) -> bool {
    let Some(name) = name else { return false };
    name.contains("MLKEM") || name.contains("Kyber")
}

/// Unified detect-and-report entry point: called after the handshake completes (after ECH validation).
///
/// - `pq_tls = true` (enforce): non-PQ (including unknown group) -> `Err`, so the caller aborts
///   the connection with an `io::Error`; the error carries the host and the actually negotiated group.
/// - `pq_tls = false` (warn-only): non-PQ only triggers `log::warn!` (with host, group,
///   and a "this link is not post-quantum" note); the link stays usable — the ramp-up shape before the
///   enforced switch is rolled out.
pub fn check_negotiated_group(
    host: &str, group: Option<&str>, pq_tls: bool,
) -> std::io::Result<()> {
    match group {
        Some(name) if is_pq_group(Some(name)) => {
            log::info!("TLS/PQ: {host} negotiated PQ group {name}");
            Ok(())
        },
        other => {
            let seen = other.unwrap_or("unknown");
            if pq_tls {
                Err(std::io::Error::other(format!(
                    "PQ TLS required but {host} negotiated non-PQ key \
                     exchange group '{seen}'"
                )))
            } else {
                log::warn!(
                    "TLS/PQ: {host} negotiated '{seen}' — this link is \
                     NOT post-quantum (enable pq_tls to enforce)"
                );
                Ok(())
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All PQ group names provided by the boring-sys pq-experimental patch must match.
    #[test]
    fn pq_group_names_are_detected() {
        for name in [
            "X25519MLKEM768",
            "X25519Kyber768Draft00",
            "X25519Kyber512Draft00",
            "P256Kyber768Draft00",
        ] {
            assert!(is_pq_group(Some(name)), "{name} must be PQ");
        }
    }

    /// Classical groups and symmetric cipher names are not criteria; no group name (None) is non-PQ.
    #[test]
    fn classical_groups_and_unknown_are_not_pq() {
        for name in ["X25519", "P-256", "P-384", "P-521"] {
            assert!(!is_pq_group(Some(name)), "{name} must not be PQ");
        }
        assert!(!is_pq_group(Some("TLS_AES_128_GCM_SHA256")));
        assert!(!is_pq_group(None));
    }

    /// enforce mode: non-PQ (including unknown group) must error, with the error carrying host
    /// and group name for per-node ramp-up troubleshooting.
    #[test]
    fn enforce_fails_on_non_pq_with_host_and_group() {
        let err =
            check_negotiated_group("node.example:443", Some("X25519"), true)
                .expect_err("non-PQ must fail under enforce");
        let msg = err.to_string();
        assert!(
            msg.contains("node.example:443"),
            "error must name host: {msg}"
        );
        assert!(msg.contains("X25519"), "error must name group: {msg}");

        let err = check_negotiated_group("node.example:443", None, true)
            .expect_err("unknown group must fail closed under enforce");
        assert!(err.to_string().contains("node.example:443"));
    }

    /// warn-only mode: neither non-PQ nor unknown group blocks the connection; only a warning.
    #[test]
    fn warn_only_keeps_non_pq_links_alive() {
        check_negotiated_group("node.example:443", Some("X25519"), false)
            .expect("warn-only must not fail the dial");
        check_negotiated_group("node.example:443", None, false)
            .expect("warn-only must not fail the dial");
    }

    /// PQ groups are allowed in both modes.
    #[test]
    fn pq_group_passes_in_both_modes() {
        check_negotiated_group("cf.example", Some("X25519MLKEM768"), true)
            .expect("PQ group must pass under enforce");
        check_negotiated_group("cf.example", Some("X25519MLKEM768"), false)
            .expect("PQ group must pass under warn-only");
    }
}
