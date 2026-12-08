//! TLS 抗量子（PQ）协商结果检测（boring 链路助手）。
//!
//! 链路是否抗量子取决于**密钥交换组**（named group），而不是对称套件：
//! AES-256 / ChaCha20 对 Grover 只降一半有效强度，不构成判据。boring-sys
//! 的 pq-experimental 补丁提供 `X25519MLKEM768` 等混合组，因此判据是
//! 协商组名含 `MLKEM` / `Kyber`（完整组清单与链路盘点见
//! `docs/pq-tls-audit.md`）。
//!
//! PQ 与否只能握手后才知道（`SslRef::curve_name()`），所以"强制 PQ"
//! 表现为建链失败（enforce），"不强制"表现为 `log::warn!` 的灰度观察 —
//! 见 audit 文档第 5 节的语义变更提案。

/// 组名含 `MLKEM` / `Kyber` 即 PQ。
///
/// `None`（握手未完成、查询不受支持等导致拿不到组名）一律按非 PQ
/// 处理：检测必须 fail-closed，不能把"未知"当作安全。
pub fn is_pq_group(name: Option<&str>) -> bool {
    let Some(name) = name else { return false };
    name.contains("MLKEM") || name.contains("Kyber")
}

/// 统一的检测+报告入口：握手完成后（ECH 校验之后）调用。
///
/// - `pq_tls = true`（enforce）：非 PQ（含组名未知）→ `Err`，让调用方 以
///   `io::Error` 终止建链；错误信息携带 host 与实际协商到的组名。
/// - `pq_tls = false`（warn-only）：非 PQ 仅 `log::warn!`（含 host、组名
///   与"该链接非抗量子"提示），链接保持可用 —— 这是强制开关铺开前的 灰度形态。
/// - 协商到 PQ 组：`log::info!` 记录组名，便于确认 PQ-first 生效。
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

    /// boring-sys pq-experimental 补丁提供的全部 PQ 组名都必须命中。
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

    /// 经典组与对称套件名不是判据；拿不到组名（None）按非 PQ。
    #[test]
    fn classical_groups_and_unknown_are_not_pq() {
        for name in ["X25519", "P-256", "P-384", "P-521"] {
            assert!(!is_pq_group(Some(name)), "{name} must not be PQ");
        }
        assert!(!is_pq_group(Some("TLS_AES_128_GCM_SHA256")));
        assert!(!is_pq_group(None));
    }

    /// enforce 模式：非 PQ（含组名未知）必须报错，且错误信息带 host
    /// 与组名，供逐节点灰度排查。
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

    /// warn-only 模式：非 PQ 与组名未知都不阻断建链，仅告警。
    #[test]
    fn warn_only_keeps_non_pq_links_alive() {
        check_negotiated_group("node.example:443", Some("X25519"), false)
            .expect("warn-only must not fail the dial");
        check_negotiated_group("node.example:443", None, false)
            .expect("warn-only must not fail the dial");
    }

    /// PQ 组在两种模式下都放行。
    #[test]
    fn pq_group_passes_in_both_modes() {
        check_negotiated_group("cf.example", Some("X25519MLKEM768"), true)
            .expect("PQ group must pass under enforce");
        check_negotiated_group("cf.example", Some("X25519MLKEM768"), false)
            .expect("PQ group must pass under warn-only");
    }
}
