//! rustls 的 CryptoProvider 选择（进程级唯一入口）。
//!
//! 统一走 aws-lc-rs：它是 rustls 0.23 的默认后端，自 0.23.48 起**无条件**
//! 把 `X25519MLKEM768` 放在客户端密钥交换首位（不再依赖
//! `prefer-post-quantum` feature），因此 rustls 承载的 DoH、订阅拉取、
//! broker ticket、xhttp 链路能真正协商出抗量子组 —— boring 与 quiche 两条
//! 栈的 PQ 能力之外，rustls 链路不再是非 PQ 短板。详见
//! `docs/pq-tls-audit.md`。
//!
//! 为什么不是 ring：rustls 0.23.48 已弃用其 provider，原因是 ring 没有
//! ML-KEM —— 与本项目的 pq_tls 目标直接冲突。
//! 为什么不是 rustls-pure：纯 Rust、无 cmake，但 TLS 1.3-only 且只能验证
//! ECDSA/Ed25519 证书（RSA 证书服务器直接握手失败），实验分支结论见
//! `docs/pq-tls-audit.md` §7.1。

use std::sync::Arc;

use tokio_rustls::rustls::crypto::CryptoProvider;

/// rustls 链路统一的 CryptoProvider（aws-lc-rs，PQ-first）。
///
/// 六个调用点（certpin / doh / http_client / geo / xhttp h2 / wssfront）
/// 共用此处：provider 只在这一处决定，不会出现某条链路漏配后端的情况。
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
