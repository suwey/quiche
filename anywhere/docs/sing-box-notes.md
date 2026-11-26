# sing-box / xray 对齐笔记（决策与互通知识存档）

> 原《sing-box 对齐调整计划》的 §1 实施项（REALITY `min_client_ver` 默认放开、
> anytls `CMD_UPDATE_PADDING_SCHEME` 下发）**均已实现**（计划原文与验收记录见
> git 历史 `docs/sing-box-alignment-plan.md`，删除于 2026-11-10）。本文件保留
> 决策记录与易失的互通知识。依据源码：xray-core、metacubex/utls（本地
> ~/xray-core、~/workspaces/go/pkg/mod/...），代码内注释含 file:line。

## 0. 已决议事项

### 0.1 boring-sys 补丁追认（`reality-server-sigalg.patch`）

**结论：保留。** 关键事实（已逐字节验证）：

- REALITY 生态服务端（xray 的 xtls/reality fork、sing-box 的 metacubex/utls RealityConfig）都强制用
  Ed25519 签 CertificateVerify，无视客户端通告（utls `reality.go:258`）。
- 两家客户端的 utls chrome 指纹 sigalgs **逐字节一致且都不含 ed25519**（metacubex/utls v1.8.4 与
  refraction-networking/utls v1.8.3 的 `u_common.go:296`，均无 0x0807）。
- 因此不打补丁时：anywhere 自家客户端可连（显式通告 ed25519，`reality.rs:230-241`），
  **xray 与 sing-box 客户端握手必死于 NO_COMMON_SIGNATURE_ALGORITHMS**（xray 已实证）。
- 替代方案不成立：一次性证书是 Ed25519 格式 + HMAC 覆写尾部，三家客户端验证逻辑均硬编码；
  手动记录层握手是"阶段 3"量级。
- 补丁风险面：per-SSL 标志、默认关闭、仅 REALITY 服务端路径；对 anytls / 普通 TLS / QUIC 零影响。
  被绕过的"客户端 sigalgs 交集"在 REALITY 信任模型中不承担安全职责（身份由 session_id AEAD
  认证 + 证书 HMAC 绑定建立）。

### 0.2 xicmp socket 复用（已实现，2026-11-25）

**结论：一个 xicmp outbound client 共享一组 ICMP socket**，不再每个 dial 一组
（Xray 形态）。与 xdns 同构：xdns 是一个 `ResolverPool`
（`src/outbound/xdns/resolver.rs:122`）+ 按 ClientID 分发的 dispatcher
（`src/outbound/xdns/mod.rs:132`）；xicmp 是 `EchoHub`
（`src/outbound/xicmp/mod.rs:194`）+ 按 echo seq 分发的 dispatcher。

- **分发键只能是 echo seq**：服务端回复的数据段以 ACK 块开头，**不含 ClientID**
  （`src/inbound/xicmp.rs:154`），不像 xdns 的回显 QNAME 自带 ClientID。
  ident 全 client 共用一个（raw 模式仍作 `IcmpCarrier` 的 `own_id` 过滤，
  dgram 模式由内核改写）；NAT 改 ident 不改 seq，ping socket 透传 seq
  （`net/ipv4/ping.c`），所以 seq 是唯一可用的路由键。
- 路由注册**先于**发送（`src/outbound/xicmp/mod.rs:256`）：回复可能比
  `send_to` 返回更早到。seq 全局递增 mod 65536，回绕直接覆盖旧路由；迟到的
  旧会话回复过不了新会话的 AEAD 校验，被丢弃（不会串话）。
- dispatcher 用 `try_send` 而非 `send().await`：一条会话停止读取不能拖住其他
  会话；被丢弃的回复由服务端 RTO 重传补（1.2s）。
- 路由表**不能在投递后删除**：内核自动回复与服务端回复共用同一个 seq，
  先到的双包会把真回复的路由删掉（等于系统性丢一半下行）。因此表项留到
  seq 回绕覆盖或会话通道关闭，上限 65536 项（约 2–3 MB/客户端）。
- **已知边界**：若中间设备改写 echo seq，回复无法路由。raw 模式下 ident 被改写
  本来就不通（`own_id` 过滤），不算新增脆弱面；"dgram + 改写 seq 的设备"是新增
  失效场景，未实测。
- 验证：`tests/xicmp_loopback.rs::concurrent_sessions_share_one_carrier`
  （两条并发会话各自跑 4KB 往返 + 会话结束后再 dial，断言 carrier 只构造 1 次），
  7/7 绿。真实 raw socket 路径需 root，未跑。

### 0.3 xicmp：纯 ACK 回复被误丢 + ACK pump 静默致聋（已修，2026-11-25）

两个**既有**缺陷（HEAD 即有），在做 §0.2 的丢包回归时暴露，互相掩盖：

1. **5 字节纯 ACK 回复被当成非法帧丢弃**。客户端 `decode()` 的守卫是
   `data.len() < 8 || data[..8] == client_id`，本意是过滤内核自动回复，
   但服务端无记录可发时的回复就是 5 字节 ACK 块
   （`DownlinkBatch::from_bytes` 明确接受 ≥5）。后果：上行永远收不到 ACK，
   每 2s 一次 RTO 重传。实测：写 2 字节后 16s 内 23 个上行帧，其中 8 组重传。
   修法：守卫改为 `len >= 8 && prefix == client_id`（内核自动回复是请求的
   逐字节回显，≥42B，照样被过滤）。
2. **pump 静默后客户端变聋**。`ACK_PUMP_IDLE_CUTOFF`（10s 无记录）一到就
   停拉取，而 ICMP 是请求/回复信道——服务端只能在回复里说话。于是开着的
   会话再也收不到任何服务端主动数据，丢包时也会卡住传输尾巴。
   实测（修①之后，重传这个"意外心跳"消失，②变成确定性失败）：服务端 15s
   后推 21 字节，客户端 30s 读超时；30% 双向丢包测试约 1/4 概率 60s 读超时。
   修法：删掉 cutoff，退避到 5s 上限后**持续拉取直到会话结束**。

**代价（明说）**：放弃"空闲零流量"。每条开着的会话约 12 echo/分钟
（xdns 是 10s 上限 ≈ 6 查询/分钟）。正确性优先：静默的信道收不到服务端推送。
顺带删除 `Pull::Skip`（不再有"跳过"语义），`on_pull_due` 直接返回 `Duration`。

**验证**：新增 `server_push_arrives_while_idle`（12s 后服务端主动推数据；
同时断言写入后无 DATA 重传，把①也钉住）；
`ack_pump_backs_off_to_cap_and_keeps_pulling` 取代原来的静默断言。

## 1. 延后项（已决策，记录在案）

### 1.1 vless command 0x03（XUDP / multiplex）——决策：延后

sing-box 客户端默认 UDP 走 xudp(0x03)、multiplex 也走 0x03，anywhere 仅实现 0x02。
**临时互通约束（写入 vless-server.toml 注释）**：sing-box 客户端侧需配置
`packet_encoding = "packetaddr"`（走 0x02）且不启用 multiplex。
实现 XUDP 为独立立项（量级：帧格式 + 会话管理 + 与 mux 的关系梳理）。
仅当"sing-box 客户端零配置接入"成为产品目标时再排期。

### 1.2 UoT `isConnect=true` 流模式——决策：不做

sing `common/uot/client.go:51-77` 的流模式（TCP over UoT）anywhere 服务端不支持；
自家客户端只用 associate 模式，sing 生态客户端亦可用 associate 模式互通。无实际收益。

### 1.3 回退限速（utls LimitFallback）——决策：不做

回退路径只转发到固定 dest，非开放代理；滥用面仅限带宽占用与 dest 端信誉风险。
如需加固，优先考虑更简单的每 IP 连接数限制。

### 1.4 阶段 3：REALITY 字节保真——可选，排最后

ServerHello 借用 / 逐记录长度填充 / 假 NST 合成（utls `conn.go:532-549`）。
不影响互通与主动探测防御（已实现），只影响被动 DPI 在持有该 SNI 正常流量基线时的
指纹区分能力（GFW 级对手才有此能力）。若立项，顺带补 NO_TICKET 的 NST 缺口。

### 1.5 xdns/xicmp 上的 mux——决策：延后（先做 socket 复用，见 §0.2）

会话层已经 carrier-blind（客户端 `src/outbound/carrier_session.rs` 400 行、
服务端 `src/inbound/carrier_server.rs` 627 行，xdns/xicmp 各自只剩 carrier 实现），
所以 mux 技术上已解锁，但**性价比排在 socket 复用之后**，后者已落地。

**收益（真实但有限）**：N 条连接合成 1 个 ClientID / 1 条 ARQ 流。

- **空闲心跳**：每条开着的会话都要自己拉取——xdns 500ms → ×2 → 10s
  （`src/protocol/xdns/mod.rs:97-100`，≈6 查询/分钟），xicmp 300ms → ×2 → 5s
  （≈12 echo/分钟，见 §0.3）。mux 后 N 条会话只剩一份心跳，这是目前最实际的收益。
- socket 复用（§0.2）已经消掉了每连接的 fd / 内核 ping 端口成本，
  所以 mux 不再省 socket，只省心跳与握手往返。

**代价**：

1. **队头阻塞**：ARQ 按序交付（`src/protocol/carrier.rs:551` →
   `SeqReorderBuffer`）。现在丢一帧只卡一条会话，mux 后卡住全部流——而
   DNS/ICMP 承载恰恰是高丢包信道。
2. **新线格式**：要么 anywhere-only（仓库已有 `yamux = "0.14"`，
   `src/wssfront.rs` 在用），要么 Xray mux.cool（换互通，但它自带流控，
   会与 ARQ 叠成两层重传/流控）。
3. 服务端会话映射与 ACK 语义要重做（`ServerSession::handle` 现在按
   ClientID 建会话）。

**重新排期的触发条件**：① 确认服务端形态（只服务自家客户端，还是要兼容
Xray/sing-box 客户端）；② 出现"大量并发短连接走 DNS 隧道、轮询流量占主导"的
实际场景。UDP 多目的地已由 UoT 复用，不需要 mux。

## 2. 知识存档（易失的互通结论）

- anytls：帧/认证/SETTINGS/SYNACK/padding 算法与 sing-anytls 一致，双向互通；
  服务端 dial 失败无错误通知（行为差异，P3）。
- vless TCP/vision：请求头、响应头位置、Vision 帧与 xray/sing-box 三方一致，双向互通。
- vless UDP：anywhere(0x02) ↔ sing-box(0x02 packetaddr) 互通。
- REALITY：session_id 认证布局/KDF/AAD、一次性证书 HMAC、校验顺序与两家客户端一致；
  sing-box 客户端反而删掉了 MLKEM768 share 只留 x25519（`reality_client.go:146-158`），
  anywhere 两分支都支持。
- anywhere REALITY 回退比生态多 30s peek 超时 + 64KB 上限（加固项）；回退限速缺失（P3）。
- mless：自有协议，内层 vless 请求头与 sing-box 逐字节一致；帧/混淆层自有。
- 已知理论弱点（与 xray 相同）：Vision 首 UUID 帧门要求请求头后首个解密块 ≥21B 且以
  UUID 开头，依赖客户端 header+首帧同 record 写出。
