# anywhere TLS 抗量子（PQ）链路审计

> 2026-12-08 盘点。范围：anywhere 全部 TLS 链路的后端归属、协商结果可检测性、
> 当前 PQ 能力、以及 `insecure` 配置项语义分析。**仅分析，未改代码。**

## 1. 判定标准

- TLS 链路"抗量子与否"取决于**密钥交换组**（named group），不是对称套件。
- PQ 组（boring-sys `boring-pq.patch` / Cloudflare 补丁提供）：
  `X25519MLKEM768 (0x11ec)`、`X25519Kyber768Draft00 (0x6399 / 旧码点 0xfe31)`、
  `X25519Kyber512Draft00 (0xfe30)`、`P256Kyber768Draft00 (0xfe32)`。
- 判据：协商组名含 `MLKEM` / `Kyber` 即 PQ。AES/ChaCha 对称套件不受 Grover
  实质威胁（AES-256 剩 128-bit 安全强度），不是判据。证书签名算法（RSA/ECDSA）
  目前仍非 PQ，属另一维度。

## 2. TLS 后端三条栈与检测能力

| 栈 | 使用方 | 检测协商结果 | 当前 PQ 能力 |
|---|---|---|---|
| rustls（tokio-rustls 0.26，ring provider） | doh、http_client（rustls 路径）、wssfront ticket 请求、transport/xhttp/h2、rules/geo | `ClientConnection::negotiated_key_exchange_group()` + `negotiated_cipher_suite()`，握手后可取 | ❌ ring 无 ML-KEM → **永远非 PQ**；需换 aws-lc-rs provider |
| boring（tokio-boring 4.22 + vendored boring-sys + `boring-pq.patch`） | outbound/common、vless、mless、anytls、wssfront 主隧道、入站 vless/mless/anytls、reality_server、ech、fingerprint、tlsresume | `SslRef::curve_name()` + `current_cipher().name()`，握手后可取 | ✅ `pq-experimental` 已启用（anywhere Cargo.toml:30），X25519MLKEM768 已编译进 |
| quiche（tokio-quiche，boringssl） | outbound/quic、masque、p2p、inbound/quic | ⚠️ quiche 仅暴露 `tls::Context::cipher()`（对称算法）；协商组未暴露，需给 quiche 补 API（如 `Connection::negotiated_group()` 透传 `SSL_get_curve_name`） | 底层同一 boring-sys，PQ 代码可用；客户端是否首选 PQ 取决于曲线列表设置 |

### 关键事实

1. `outbound/common.rs::apply_fingerprint_to_ctx`（Chrome 指纹）已设
   `set_curves_list("X25519MLKEM768:X25519:P-256:P-384")` → 应用指纹的
   boring 出站 ClientHello **首选 PQ 组**，服务器支持即协商 PQ。
2. boring crate 有 `kx-safe-default` feature 控制"安全默认曲线"；
   anywhere 未启用 → 未走指纹路径的 boring 拨号用 BoringSSL 原生默认
   （是否含 ML-KEM 取决于 vendored BoringSSL 版本，建议显式
   `set_curves_list` 固化）。
3. rustls 全部 ring provider → xhttp/h2（代理流量载体）、DoH 等
   rustls 链路目前 100% 非 PQ。

## 3. 链路清单（按敏感度分级）

### 🔴 重要 —— 承载代理流量，值得做 PQ 检测

| 链路 | 后端 | 备注 |
|---|---|---|
| outbound vless / mless / anytls（wss） | boring | `create_tls_stream(_async)`，指纹路径已 PQ-first |
| wssfront 主隧道 | boring | NoSni 路径 |
| transport/xhttp/h2 | rustls | ⚠️ 代理流量却用 ring，非 PQ 矛盾点最大 |
| outbound/quic、masque、p2p（QUIC） | quiche | 需补 quiche 检测 API |
| inbound/quic | quiche | 服务端 |
| inbound vless / mless / anytls、reality_server | boring | 服务端曲线列表需显式确认 |

### 🟡 元数据级 —— 可选检测

| 链路 | 后端 |
|---|---|
| dns/doh.rs（DoH） | rustls |
| wssfront broker ticket 请求 | rustls |
| http_client 订阅拉取 / p2p 信令（非 ECH 路径） | rustls |
| http_client ECH 路径 | boring |

### 🟢 低敏 —— 可不检测

- rules/geo.rs geoip/geosite 下载（rustls）
- 非 TLS 链路：ssh.rs（调系统 ssh）、carrier（自研 AEAD）、
  shadowsocks SS2022（自带 AEAD）、xdns/xicmp —— 不适用 TLS PQ 判定

## 4. `insecure` 当前语义

**现有含义：跳过服务器证书校验**（不是"关闭 TLS"）。

实现位置：

| 路径 | insecure=true 行为 |
|---|---|
| `outbound/common.rs::create_tls_stream(_async)`（boring） | `SslVerifyMode::NONE`，不校验链与主机名；`certificate`/`certificate_pin` 被忽略并警告 |
| `transport/xhttp/h2.rs::build_tls_config`（rustls） | `dangerous().with_custom_certificate_verifier(NoCertVerifier)` 接受任意证书 |
| `outbound/quic.rs`（quiche） | `quic_settings.verify_peer = false` |

配套规则（已存在）：
- `insecure=false`（默认）→ 完整校验：系统根 + 主机名匹配；配了
  `certificate`/`certificate_pin` 则加信任锚/Pin 校验。
- `reality` 与 `insecure=true` 互斥（vless/mod.rs 拒绝）。
- `insecure` 参与会话恢复缓存 key（tlsresume::cache_key）。
- 入站不受此 flag 影响（服务端总是要证书/REALITY）。
- 明文传输（plain WS / 无 TLS）目前是允许的：vless 空 SNI = 纯 WS
  （vless/mod.rs:2025, 2072），**与 `insecure` 无关**。

## 5. 语义变更提案（已按"方案 A"实施，见第 7 节）

用户意向：
1. `insecure=false` → 协商出非 PQ 加密时拒绝启动/拒绝建链。
2. 底线必须是 TLS：明文传输即使 `insecure=true` 也不启动。

分析要点：

- **"拒绝启动"的可行形态**：PQ 与否只能握手后才知道，启动时只能做
  配置校验（曲线列表是否含 PQ 组、provider 是否支持）；逐节点强制
  只能落在**首次握手**：协商组非 PQ → 出站标记失败/不启用，同时
  `log::warn!`。
- **现实约束**：订阅里的公共节点大多尚未支持 ML-KEM；强制会大面积
  失联。需要灰度：先 warn（一段时间）再 enforce，或按 outbound
  单独开关。
- **语义绑定建议**：`insecure` 目前语义单一清晰（跳过证书校验），
  把 PQ 强制绑上去属于语义过载；更清晰是新增独立配置项
  （如 `pq_tls = true` / `require_pq`），`insecure=false` 下默认仅警告。
  （若坚持复用 `insecure`，则 false = 严格模式：证书校验 + PQ 强制，
  true = 宽松：仍强制 TLS 但允许非 PQ 与跳过校验 —— 语义可自洽但
  是破坏性变更。）
- **TLS 底线**：可行且建议做 —— 对 vless/mless/anytls/xhttp 这类
  以 TLS 为安全前提的协议，配置校验阶段拒绝无 TLS 的明文出站
  （当前 plain WS 是允许的）。注意排除自带加密的协议
  （shadowsocks SS2022、carrier、ssh、xdns/xicmp），它们不适用
  TLS 底线。

## 6. 改动点备忘（如果实施）

1. boring 链路：握手后 `stream.ssl().curve_name()` 检测 + `log::warn!`；
   非指纹路径显式 `set_curves_list("X25519MLKEM768:X25519:P-256:P-384")`。
2. rustls 链路：`negotiated_key_exchange_group()` 检测；如需 PQ 能力，
   provider 换 `aws-lc-rs`（tokio-rustls 0.26 feature）。
3. quiche：fork 内补协商组查询 API（本仓库即 quiche 源码）。
4. 配置层：新增 PQ 开关 + 启动期校验（明文出站拒绝、reality×insecure
   已有的校验风格一致）。

## 7. 实施进展（T1–T5 全部完成）

> 状态汇总：boring / rustls / QUIC 三条栈检测全部落地；
> `pq_tls` 独立开关 + TLS 底线校验生效；验证 cargo check 通过、
> anywhere 905 / quiche 1016 / tokio-quiche 45 测试 0 失败（2026-12-08）。

- **T1**：`src/crypto/pq.rs` 提供 `is_pq_group` / `check_negotiated_group`
  统一入口（enforce 报错终止建链 / warn-only 灰度告警），boring 链路已接。
- **T2**：`OutboundConfig` 新增 `pq_tls`（默认 false，独立开关，不绑定
  `insecure`），经 vless/mless 回填到 `XhttpConfig::pq_tls`（serde skip）。
- **T3（本次）**：rustls 链路接入检测 ——
  - xhttp h2（`transport/xhttp/h2.rs::connect`，代理流量载体）：握手后
    `negotiated_key_exchange_group()` 检测，`pq_tls` 从 XhttpConfig 穿线
    传入，enforce 失败即建链报错；
  - 元数据级 warn-only（硬编码 `pq_tls=false`）：dns/doh.rs（DoH）、
    http_client.rs（订阅/信令 rustls 路径）、wssfront.rs broker ticket。
- **ring 限制（现状代价）**：rustls 全链路仍是 ring provider，不支持
  ML-KEM → rustls 链路当前**协商不出 PQ 组**，检测永远报告非 PQ。
  `pq_tls = true` 会使 xhttp h2 建链**始终失败** —— 这是"配置开启才
  生效"的明确代价，默认 false 不影响现网。要获得真正的 rustls PQ 能力
  需换 aws-lc-rs provider（tokio-rustls 0.26 feature）；注意本机无
  cmake，aws-lc-rs 会破坏构建，待具备构建条件后再切换。
- **T4（本次）**：QUIC 链路（quiche fork + tokio-quiche + anywhere
  outbound/quic、masque、p2p、inbound/quic、xhttp h3）接入检测 ——
  - quiche fork：`tls::Handshake::curve_name()`（boringssl.rs，借用
    BoringSSL 静态组名表，不分配）+ `Connection::negotiated_group_name()`
    （lib.rs，`boringssl-boring-crate` feature，握手未完成返回 `None`）。
    `Context` 层无协商组（握手前），不加只读 API。
  - tokio-quiche：`ConnectionHook` 新增
    `on_handshake_completed(&mut SslRef) -> io::Result<()>`（默认 Ok）。
    选型说明：anywhere 拿不到 `quiche::Connection` 裸指针（H3Driver 在
    io worker 内持有），且 tokio-quiche 无现成握手完成事件流可注入
    应用回调 —— 因此走 hook 方案：hook Arc 经内部 `Config` →
    `QuicConnectionParams` → `IoWorkerParams` 穿到 io worker，在
    `IoWorker::on_conn_established`（handshake_duration_us == -1 的
    首次建立时刻、driver 回调之前）调用；hook 返回 Err 即握手失败、
    连接拆除 —— enforce 语义天然成立。
  - anywhere：`QuicTlsHook`（fingerprint.rs）实现该回调，统一走
    `crypto::pq::check_negotiated_group`；`quic_connection_hook` 增加
    `pq_tls` 参数（`pq_tls = true` 时即使无指纹/信任配置也强制挂
    hook）；非指纹路径显式
    `set_curves_list("X25519MLKEM768:X25519:P-256:P-384")`
    （`configure_ssl` 内，指纹路径 ctx builder 已有同列表）。
    `QuicClientParams`/`QuicOutboundClient`/p2p 增加 `pq_tls` 字段，
    `from_config` 读 `OutboundConfig::pq_tls`；masque 经
    `QuicOutboundClient::from_config` 自动继承，registry.rs 无需改动。
  - inbound/quic（服务端）：挂 `quic_server_connection_hook` ——
    `configure_ssl` 设 PQ-first 曲线列表（服务端按客户端 offer 选组，
    列表放开 PQ 即可协商），`on_handshake_completed` warn-only 检测
    （服务端无 `pq_tls` 配置位，enforce 属逐客户端策略，暂不做）。
  - xhttp h3 传输（transport/xhttp/h3.rs）也传入 `XhttpConfig::pq_tls`
    （T2 已有字段），h3 QUIC 路径获得同款 enforce。

## 7.2 rustls provider：ring → aws-lc-rs（落地）

- 单一入口 `src/crypto/rustls_provider.rs::provider()`，六个调用点
  （certpin / doh / http_client / geo / xhttp h2 / wssfront）共用；
  `#[allow(deprecated)]` 与 ring 时代遗物全部移除。
- `tokio-rustls` features 改为 `["aws_lc_rs"]`，ring 不再出现在 anywhere
  的依赖图中（`cargo tree -p anywhere -i ring` 为空）。
- rustls 0.23.48 的 aws-lc-rs 后端无条件优先 `X25519MLKEM768`（见其
  release notes），因此 rustls 链路**真正具备 PQ 协商能力**：
  `pq_tls = false`（默认）仅在服务器选经典组时告警，`pq_tls = true`
  在 rustls 链路上从"必然失败"变为"真正的要求"。
- 回归测试：`crypto::rustls_provider::tests::provider_offers_mlkem_key_exchange`
  断言 provider 的 kx 组含 `X25519MLKEM768` 且居首。
- 交叉编译验证：`scripts/build_on_mac.sh --all` 全绿（mac-arm64 /
  linux-aarch64-musl / linux-x64-musl / windows-x64-gnu / android-arm64 +
  APK）。anywhere 源码警告 0、弃用警告 0、错误 0。APK 14M → 15M
  （aws-lc-rs 带来的体积增量）。
- 备注：早期判断"aws-lc-rs 需要 cmake 会破坏构建"已被实测推翻——
  aws-lc-sys 0.47 在 5 个 target 上均可编译（含 musl 交叉与 Android NDK）。
  因此 `rustls-pure` 实验分支（§7.1）不再是唯一无 cmake 方案，其激进
  取舍（TLS1.3-only、仅 ECDSA/Ed25519）不再需要。
