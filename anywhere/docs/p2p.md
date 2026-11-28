# anywhere P2P 打洞（UDP hole punching）

> leaf（手机/随身设备）↔ hub（家里）直连 UDP 路径，打不穿自动落中转。
> 依据源码：`anywhere/src/p2p/`（engine/signal/stun/candidate/sock/
> natmap）、`src/outbound/p2p.rs`、`src/inbound/quic.rs`
> （`bypass` + `p2p_hub`）、`deploy/hermes/src/punch.ts`。
> 示例配置：`config/p2p-hub.toml`、`config/p2p-leaf.toml`。

## 1. 拓扑

```
   手机 leaf                                家 hub（koolshare/桌面）
  ┌─────────────┐   信令: hermes Worker   ┌──────────────────────┐
  │ p2p outbound │ ──POST /punch/register──▶ │ [inbounds.p2p_hub]  │
  │  tag="home"  │ ◀─GET /punch/peer/<dev>── │  (quic inbound)     │
  └──────┬──────┘      （仅交换候选，     └──────────▲───────────┘
         │            不走数据）                    │ phase A 探测
         │  数据: QUIC/H3 over punched UDP        │ （probe = ANYP01+8B tag）
         ╰═════════════════════════════════════════╝
            H3 CONNECT (TCP) + UoT v2 (UDP) 流
```

- **信令路径**：hermes Worker（`deploy/hermes/`）只做候选交换 +
  保活注册，永不接触数据面；挂了不影响已建立的打洞路径。
- **数据路径**：QUIC 握手 + 全部流量跑在被击穿的那对 UDP socket 上。
  打洞确认后的 socket 直接 `connect()` 交给 QUIC（`p2p.rs`
  `establish_session`）——重绑 = 新 NAT 映射 = 白打。
- hub 与 leaf 之间没有第三种"中转"形态：中转是另一条独立路径
  （`fallback` 指向的 vless/quic 等常规出站），打洞失败时才走。

## 2. 设计要点

1. **v6 优先**。候选分类 `CandidateKind::rank`：`V6Direct(0) <
   V4External(1) < V4Lan(2) < V4Reflexive(3)`（`p2p/candidate.rs`）。全球
   单播 v6 端点中间没有 NAT，不需要针孔；`V4External` 是用户/网关断言的
   外部可达 v4（手动 DNAT 端口转发 + DDNS；UPnP/NAT-PMP 自动映射复用
   同一 kind，见 3.5）——它的保证来自转发规则而非探测，地址无关（对
   endpoint-dependent 的 hub NAT 同样成立），所以排在反射地址之前；
   LAN 仍高于反射（同 LAN leaf 场景）。探测竞速与静态候选的排序都按
   此 rank。
2. **hub 先探后听（probe-before-Initials）**。v6 有状态防火墙：入站
   包若无出站流对应项则丢弃，而叶子的 QUIC Initial 恰是它在打洞
   socket 上的第一批出站包。`tokio_quiche::listen` 会吃掉 socket，
   所以 hub 是两阶段：phase A（`p2p/engine/hub.rs`）保住 socket，
   发布候选 + 以 `hub_probe_interval` 探测叶子候选，直到
   - 收到 ≥1200B 非探测包（叶子已在握手）→ 立即移交；或
   - `hub_probe_window` 到期 → 尽力移交（Initial 会重传，吞一个
     Initial 可容忍）。
   之后才 `listen`。phase A 失败只是警告，降级为普通 QUIC 服务。
3. **所有走数据的 socket 都是 bypass socket**。punch socket 一律经
   `outbound::common::bind_udp_bypass` 创建（macOS 源绑定 +
   `IP_BOUND_IF` / Linux `SO_MARK` / Android `protect()` / Windows
   `IP_UNICAST_IF`）。裸 bind 会顺着系统路由表进自家 TUN（
   2026-11-16 自 DDoS retry storm）。因此打洞 socket 永不进 TUN，
   与 TUN-inbound 的 `stun → reject` 规则互不相干——该规则拦的是
   应用层 WebRTC 的 STUN，**保留**。
4. **STUN 跑在 punch socket 本身**。Binding 发现与探测共用稍后承载
   QUIC 的那条未 connect 的 socket（"shared-socket discipline"，
   `p2p/sock.rs`）——反射映射就是数据 socket 的映射，不存在"打洞
   打的是 A 映射、数据走的是 B 映射"的错位。收包循环严格按
   transaction id / probe magic 过滤，其余静默丢弃。
5. **QUIC 骑在打洞路径上**。会话内 NAT 重绑定（端口漂移）由 quiche
   的被动迁移处理；本地地址集变化（WiFi↔蜂窝、接口增删）由 monitor
   bump epoch → 出站的 epoch watcher 丢会话 → 下次拨号在新候选集上
   重打（`p2p.rs::spawn_epoch_watcher`，5s 轮询）。
6. **UDP = UoT over H3 流**。hub 侧 `udp = true` + 叶子侧 UoT magic
   authority（`sp.v2.udp-over-tcp.arpa`）建立 v2 UDP 会话，与 anytls/quic
   对的约定一致。
7. **失败阶梯**：`leaf_punch`（竞速 + 确认）失败 → `try_next` 一次
   （续竞速 → 确认对耗尽后按 rank 走未确认 connect，握手即裁判）→
   仍失败 → `fallback` 出站。QUIC 会话中途死亡（inner dial 失败）
   先重打一次（T4 会停靠竞速 socket，同 NAT 映射可复用）再落回退。
8. **hub 不需要服务器 IP**。候选经 hermes 信令交换（`POST
   /punch/register` / `GET /punch/peer/<device>`）或写死在 `candidates`
   里；被观测到的探测源地址才是对端映射地址的真值（注册候选可能
   被 NAT 改写）。

## 3. 部署

### 3.1 信令 worker（hermes）

- **引导 token**：`PUNCH_TOKENS` 环境变量（逗号分隔的 secret 清单），
  走 dashboard / `wrangler secret put`；本地 dev 放 `.dev.vars`
  （已 gitignore）。admin 追加的 token 持久化在 DO KV 的
  `punch:tokens` 键里；env 引导 token 只作兜底，接口不回显完整值。
- **token 管理**（cookie 鉴权与 `/admin` 相同）：

  ```sh
  curl -s https://hermes.example.com/admin/punch/tokens -H "Cookie: auth=..."   # 列出
  curl -s -X POST https://hermes.example.com/admin/punch/tokens \
    -H "Cookie: auth=..." -H 'Content-Type: application/json' \
    -d '{"token":"new-punch-token"}'                                            # 追加
  ```

- **信令 API**（与 `scripts/punch-smoke.mjs` 等价的 curl 序列）：

  ```sh
  T=<punch-token>
  curl -s -X POST https://hermes.example.com/punch/register \
    -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
    -d '{"device":"phone","candidates":[{"addr":"192.168.1.20:4242","kind":"v4_lan"}],"epoch":1}'
  curl -s https://hermes.example.com/punch/peer/home -H "Authorization: Bearer $T"
  ```

  语义：缺 token 401、错 token 403、坏 body 400；注册是幂等 upsert；
  `ttl_secs` 过期为惰性删除（默认 TTL 由 keepalive re-register 续）。
- **部署/冒烟**：`npx wrangler deploy`（只上传 index.js，
  `upload_source_maps = false`）。本地冒烟（21 项检查）：

  ```sh
  npx wrangler dev --local-protocol http --port 8788   # 终端 A（读 .dev.vars）
  node scripts/punch-smoke.mjs http://127.0.0.1:8788   # 终端 B
  ```

### 3.2 hub（config/p2p-hub.toml 走读）

1. **证书**：自签一对即可（叶子端 `certificate` 信任它）：

   ```sh
   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
     -keyout key.pem -out cert.pem -days 3650 -nodes -subj "/CN=anywhere-hub"
   ```

2. **监听**：`listen = "[::]:4433"` 单 socket 双栈（Linux/macOS 默认
   v4-mapped 同端口可达；Windows 默认 V6ONLY，v4 侧改
   `0.0.0.0:4433`——quic inbound 只取第一个 quic 段）。
   **防火墙**：v4 需放行入站 UDP 4433（家用路由做 UDP 4433 端口
   转发）；v6 无需针孔，有状态防火墙由 hub phase A 探测打开。
3. **密码**：顶层 `[[users]]` 的 password 即 anywhere-auth，叶子端
   p2p 出站的 `password` 填同一条。
4. **`[inbounds.p2p_hub]`**：`signal_url` / `punch_token` / `device` /
   `peer_device` / `stun_servers`；信令挂了 hub 照常服务普通 QUIC。
5. **`bypass = true`** 让监听 socket 走 `bind_udp_bypass` 绑定（macOS
   源绑定致命语义、Linux `SO_MARK` 等）。当前 runner 在配置了 TUN
   inbound 时会跳过一切 quic inbound（互斥），所以 hub 侧这个开关
   平时无用武之地，保持 false；它存在是为 TUN 共存路径放开后的
   防 DDoS 兜底（macOS 上无物理网卡时 bypass bind 会致命失败）。

### 3.3 leaf（config/p2p-leaf.toml 走读）

1. `[[outbounds]] type="p2p"`：`password`（hub anywhere-auth）、
   信令二选一——`signal_url`（hermes，需 `punch_token`/`device`/
   `peer_device`）或静态 `candidates`（需 `peer_device`）；都配置时
   `signal_url` 优先。
2. `punch_timeout_secs = 8`（默认）竞速预算；`fallback` 指向中转
   出站（**不能**指向另一个 p2p，星型图 = `p2p_fallback_not_allowed`）。
   建议 fallback 选支持 UDP 的出站；direct 兜底只通 TCP（UDP 拨号
   报 `ERR_UDP_NOT_SUPPORTED`）。
3. 自签证书走 `certificate`（信任锚）或 `certificate_pin`（DER 的
   SHA-256）；QUIC 握手对端是 IP 字面量，`sni` 一般不配。
4. **TUN 共存**：TUN 保持开启，规则把流量指到 p2p tag；punch socket
   走 bypass 出物理网卡。TUN 在机时把 TUN 接口名写进
   `exclude_ifaces`（引擎不自动补——TUN 名在 inbound 构造后才确定）。

### 3.4 手动 DNAT + DDNS 模式

路由器能做端口转发（koolshare 等家用固件的常态）+ 有 DDNS 域名时，hub
可以把「保证可达的外部地址」通过信令直接告诉 leaf——leaf 不需要写死
静态 `candidates`，保持信令模式即可（对比旧行为：leaf 侧静态候选只收
IP 字面量，DDNS 无处可填）。这是有公网 v4（或 DNAT 过的 v4）家庭宽带
最省事的组法。

步骤：

1. **路由器 DNAT**：WAN UDP 4433 → hub 的 LAN ip:4433（QUIC 只走一个
   UDP socket，TCP 不需要转发）。
2. **DDNS**：把家里公网 IP 绑到域名，如 `home.example.com`。
3. **hub 配置**（`config/p2p-hub.toml`）：`[inbounds.p2p_hub]` 在信令
   字段之外加一行

   ```toml
   candidates = ["home.example.com:4433"]
   ```

   v6 用户直接写 `"[240e:xx::xx]:4433"`；公网 IP 字面量同样合法。
4. **leaf**：保持 3.3 的 `signal_url` 信令模式，`candidates` 留空。

机制与注意事项：

- 该候选以 `v4_external` kind（解析出 v6 则 `v6_direct`）并入 hub 发布
  的候选集，同地址去重时静态条目优先（用户的 DNAT 视角是权威的外部
  视图）；leaf 探测竞速时它排在反射地址之前（rank 见设计要点 1）。
- **DDNS 重新解析**：hub 侧每个 keepalive 周期（默认 30 s）重新解析
  `candidates`，解析出的地址集有增删即重发布；leaf 侧静态 `candidates`
  同样支持 DDNS 主机名，每个打洞 epoch 重新解析（缓存 60 s，1 s 轮询
  循环不会每 tick 打 DNS）。两者都走系统解析器——与 quic/masque 出站
  `server` 字段同一先例与注意事项；解析失败仅告警跳过，不影响发布，
  下个周期自愈。
- **koolshare 推荐**：hub 就跑在路由器上，DNAT 目标是路由器自身——
  多数固件上"WAN → 本机"的转发直接生效；固件 UI 不支持转发到自身时
  手写 iptables 即可（`iptables -t nat -A PREROUTING -p udp --dport
  4433 -j DNAT --to-destination :4433`）。
- 校验：`p2p_hub.candidates` 配了但没配 `signal_url` 会被
  `p2p_hub_candidates_require_signal_url` 拒绝（没有信令就没有消费者）。

### 3.5 UPnP/NAT-PMP 自动映射（可选）

v4 hub 侧针孔的第三种来路（前两种是 3.4 的手动 DNAT 和 reflexive）：
hub 主动向家用路由器请求 UDP 端口映射，把网关分配的外部地址作为
`v4_external` 候选发布——零手工配置，地址无关（对 endpoint-dependent
的 hub NAT 同样成立）。`p2p/natmap.rs` 实现，hub 侧 only，opt-in，
纯增量（失败 = 一条 warn，打洞行为与不开时完全一致）。

```toml
[inbounds.p2p_hub]
signal_url = "https://hermes.example.com"   # 必须信令模式（见下）
upnp = true
upnp_lease_secs = 300                        # 可选，默认 300
```

机制与默认值：

- **协议尝试顺序**：NAT-PMP（RFC 6886，2s）→ PCP MAP（RFC 6887，
  opcode 1，2s）→ UPnP IGD（SSDP M-SEARCH `WANIPConnection:2` → `:1` →
  `WANPPPConnection:1` + SOAP，8s）。UDP 重传为压缩的 250/500/1000ms
  三发（与 STUN 客户端同一 interactive 预算哲学）；IGD 的 SOAP 请求遇
  718（端口冲突）换随机端口重试一次，遇 725（仅永久租约）改租约 0 重试。
- **与 phase A 并发**：映射请求是独立任务（整体预算 10s），不阻塞
  STUN/注册；映射落地经 watch 通道回 monitor → 立即重发布（epoch 不变，
  候选集多一条 `v4_external` 网关WAN:端口）。同地址去重时映射条目优先
  （它是对活网关刚创建的，最权威）。
- **租约语义**：请求租约钳位 [30s, 86400s]；网关实批多少就认多少，
  **lease/2** 时 monitor 续租（2 次重试、间隔 1s）；续租成功 → 顺延；
  网关换了外部地址 → 用新地址重发布；3 次全败 → 丢弃映射并重发布
  **不带** upnp 候选（DNAT 可能已过期，残留候选只会浪费叶子探测）。
- **关闭清理**：monitor 观察到 shutdown 取消时尽力删除映射
  （NAT-PMP lifetime-0 / PCP MAP lifetime 0 / IGD DeletePortMapping，
  3s 预算封顶）；进程被 abort 砍掉时无清理，靠租约自然过期兜底
  （与 H1 monitor 的 shutdown 观察语义一致）。
- **安全默认**：外部端口随机（NAT-PMP/PCP 请求端口 0 由网关选；
  IGD 在 40000–60000 随机，避开固定端口扫描特征）；仅 UDP、无通配
  DNAT（`NewInternalClient` = hub 实际 LAN 地址）；短租约 + 关闭删除。
- **网关流量全走 bypass**（macOS 源绑定 + `IP_BOUND_IF` / Linux
  `SO_MARK` / Windows `IP_UNICAST_IF`）——映射流量进自家 TUN 就成了
  自 DDoS 形态，与 punch socket 同一纪律。
- **默认网关发现**：macOS `route -n get default`、Linux
  `/proc/net/route`、Windows `GetIpForwardTable` 0.0.0.0/0 行；
  Android 未实现（跳过映射并 warn）。
- **必须信令模式**：网关在运行时分配**随机**外部端口，静态 candidates
  模式无法预知；`upnp = true` 而无 `signal_url` 会被
  `p2p_hub_upnp_require_signal_url` 拒绝。
- **限界**：路由器重启/换 WAN 后映射丢失只会在续租失败时降级为普通
  打洞，hub 进程重启（或下次 listener 启动）才会重新请求映射；双侧
  CGNAT（网关报私网 WAN 地址）会 warn 但仍发布——叶子探测自己分辨。

### 3.6 Android

零应用改动，纯 TOML 透传：`ProxyVpnService` 把 `filesDir/anywhere.toml`
读成字符串经 `EngineBridge.startEngine(config, tunFd, …)` 交给 Rust
`Config::from_string`，新出站类型与新字段都是 serde 层的事。在 web UI
编辑 anywhere.toml，把 p2p-leaf.toml 的 p2p 出站段并进默认配置即可。
注意 Android 上 `exclude_ifaces = ["tun0"]` 必须配（默认 TUN 名），
punch socket 已由 `bind_udp_bypass` 的 Android 分支自动 `protect()`。

## 4. 故障排查

- **对端没上线 / 信令不通**（`PunchError::NoPeer`）：
  `p2p: no peer in signaling within the punch budget`——检查 hub 是否
  在线、token/device/peer_device 是否对上、worker 是否可达。
- **候选换到了但打不穿**（`PunchError::Timeout`）：
  `p2p: race deadline hit with no confirmation`——两侧 NAT 过滤策略
  对不上（v4 双侧 symmetric 就是设计上打不穿，直接看 fallback 日志）。
  `try_next` 续竞速 + 未确认阶梯（握手即裁判）后仍失败才报
  `p2p: candidate ladder exhausted`。
- **成功路径的日志序列**：
  - leaf：`p2p: leaf punch starting (device phone, epoch N)` →
    `p2p: leaf racing N peer candidate(s) from home` →
    `p2p: confirmed pair — inbound probe from <addr> (socket family V6)` →
    `p2p: punched path ready <local> → <peer> (confirmed = true)`。
  - hub：`p2p: hub phase A starting on [::]:4433` →
    `p2p: hub probing N leaf candidate(s)` →
    `p2p: hub saw a 12xx-byte datagram from <addr> — leaf is handshaking,
    handing the socket to the listener` →
    `p2p: hub phase A done — socket handed off`。
- **落回退**：`p2p punch failed, falling back to 'CF'`（每次失败突发
  只打一行；成功重建会话后复位）。
- **网络切换（WiFi↔蜂窝）**：monitor 每 10s 比对本地候选签名，变化即
  `p2p: local candidates changed, signaling re-punch` →
  `p2p: monitor published re-punch (epoch N+1)`；出站侧 5s 内看到
  `p2p: punch epoch N → N+1 — dropping the session; the next dial
  re-punches`。会话被丢弃而非迁移——已建立的 QUIC 连接自己会尝试
  被动迁移，两条机制互补。
- **macOS 无物理网卡**（leaf 在一台没有 en0/默认路由物理接口的
  Mac 上）：bypass bind 是**致命**语义（commit 231961d1——不绑源
  地址/不 pin 接口的 socket 会顺路由表回到 TUN）。用户看到的精确
  报错二选一：
  - `p2p punch failed: p2p punch socket: macOS UDP bypass: no physical
    IPv4 — an unbound-source socket would loop back into the TUN`
  - `p2p punch failed: p2p punch socket: macOS UDP bypass: no
    default-route physical interface — an unbound socket would loop
    back into the TUN`

  然后按配置落 `fallback`。workaround：接上 Wi-Fi/以太网让默认路由
  挂在物理接口上；默认路由挂在 utun（例如另一层 VPN）的机器无解，
  这是防环路的刻意设计。hub 监听侧同理：bypass=true 时
  `QuicInbound: failed to bypass-bind UDP socket on <addr>: …` 后监听
  不启动。monitor 的周期性 refresh bind 失败只是 debug 日志，不致命。
- **hub 降级**：`QuicInbound: p2p hub phase A failed: …` 只出现在
  socket 级错误（信令失败不产生 Err）；此前会先看到
  `QuicInbound: p2p_hub set without signal_url — serving plain QUIC`。
- **UPnP 自动映射（3.5）的日志序列**（真机回环 fake 网关实测）：
  - 成功：`p2p: upnp mapping starting (gateway 192.168.1.1, internal
    192.168.1.7:4433, lease 300s)` →
    `p2p: upnp mapping acquired via NAT-PMP — external 203.0.113.1:54321
    → 192.168.1.7:4433 (lease 3600s, renewed at lease/2)` →
    `p2p: upnp mapping published as v4_external 203.0.113.1:54321
    (device hub, epoch 0)`。
  - 全部协议失败（一条 warn，继续普通打洞）：
    `p2p: upnp mapping unavailable — tried NAT-PMP, PCP, UPnP IGD: …`；
    网关发现失败先看到
    `p2p: upnp mapping skipped — no default gateway: …`。
  - 续租：`p2p: upnp mapping renewal due (via NAT-PMP, external …)` →
    `p2p: upnp mapping renewed via NAT-PMP (lease 3600s, next attempt at
    lease/2)`；失败三次后
    `p2p: upnp mapping renewal failed after 3 attempts — dropping the
    mapping and republishing without the upnp candidate (the DNAT may
    have expired)`。
  - 关闭：`p2p: deleting the upnp mapping on shutdown (via NAT-PMP,
    external …)` → `p2p: upnp mapping delete sent (via NAT-PMP, …)`；
    3s 预算超时则
    `p2p: upnp mapping delete exceeded the 3s shutdown budget — the
    router will expire it with the lease`。

## 5. 真机验证清单

1. **真 NAT 双侧**：笔记本 hub 放家里，手机 leaf 走蜂窝。预期
   v6-direct 确认（`confirmed pair … V6`），`confirmed = true`，
   测速显著优于中转路径。
2. **v4 场景**：hub 家宽有公网 v4（或 UDP 4433 端口转发），手机关
   v6。hub NAT 是 endpoint-independent 时探测确认成立；双侧
   symmetric → 按设计落 fallback，属预期而非 bug。
3. **信令摘除**：停掉 worker / 断网。leaf punch 报 NoPeer → 拨号
   自动走 `fallback = "CF"`，TCP 不断流；UDP 依赖 fallback 出站的
   UDP 能力（direct 兜底则 UDP 报 `ERR_UDP_NOT_SUPPORTED`，符合
   3.3.2 的选型提醒）。
4. **TUN 下的 stun → reject 仍生效**：手机 TUN + 默认配置里
   `protocol = "stun"` → reject 规则在位；WebRTC 应用（如浏览器
   泄漏测试页）拿不到 STUN 应答，而打洞本身的 STUN 在 bypass socket
   上照常工作。
5. **WiFi↔蜂窝切换**：打洞会话存活时切网，5–15s 内看到 epoch bump
   + 会话丢弃；下次拨号在新候选集上重打并恢复（`confirmed = true`）。

## 6. 已知边界 / deferred

- **hub phase B 缺席**：`listen` 吃掉 socket 后 hub 不再主动探测；
  路径级 NAT 重绑定靠 quiche 被动迁移兜，恢复手段 = 重打 epoch。
  leaf→hub 方向的重打靠 monitor 重注册 + 下次拨号。
- **UPnP/NAT-PMP 自动映射已实现（3.5）**：opt-in（`upnp = true`）、
  仅信令模式；映射丢失（路由器重启/租约到期且续租失败）即降级为普通
  打洞，重新请求要等 hub 进程重启/下次 listener 启动——运行期不自动
  重请求是刻意的（避免失败循环）；手动 DNAT 场景仍可用 3.4 的
  `candidates`。
- **QUIC datagram（RFC 9221）未启用**：UDP 现走 UoT v2 over H3 流
  （可靠流 + 会话语义），datagram 帧路径留给后续版本。
- **p2p fallback 链不存在**：星型图由校验强制
  （`p2p_fallback_not_allowed`），一跳中转即终点。
- **conformance.py 未扩展 p2p**：harness 逐节点注入单机出站，p2p 需要
  hub/leaf 双角色协同，扩展推迟；打洞回路现由
  `punch_engine_loopback` / `p2p_e2e_loopback` 覆盖。
