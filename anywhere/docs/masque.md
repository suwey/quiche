# anywhere MASQUE（RFC 9298 CONNECT-UDP）

> UDP 骑标准化的 HTTP/3 extended CONNECT（`:protocol: connect-udp`）+
> RFC 9297 capsule 封装。依据源码：`anywhere/src/outbound/masque.rs`、
> `src/protocol/capsule.rs`、`src/inbound/quic.rs`（connect-udp 分支）、
> `src/outbound/quic.rs`（`connect_extended`）。示例配置：
> `config/masque-leaf.toml`。既有 UDP 隧道（UoT v2）对照见
> `docs/anytls/uot.md`。

## 1. MASQUE 买到了什么

- **标准化**：UDP-over-H3 是 RFC 9298 定义的公开协议——请求形状
  （extended CONNECT + `capsule-protocol`）、路径模板、capsule 封装都是
  别家客户端/服务器能对上的线协议，不再是 anywhere 私有的 UoT magic
  address 约定（`sp.v2.udp-over-tcp.arpa`）。
- **伪装**：从握手到数据全是普通形状的 H3 流——一条 extended CONNECT
  加一路 capsule 帧，中间观察者看到的与任何应用发起的 H3 请求无异，
  可被 CDN 前置；TLS 层沿用 quic 出站既有的 fp/ECH 旋钮。
- **第三方互通**：出站可指向任何实现 RFC 9298 的服务器——不认识
  anywhere-auth 的就省略 password（该头只在配置了 password 时发送），
  证书用 `certificate` / `certificate_pin` 固定对方的。

**能力对齐的明确声明**：MASQUE 带来的是标准化 + 伪装 + 互通，不是新的
传输能力。它搬运 UDP 的方式（capsule 骑 H3 双向流）与既有隧道的 UDP
管道（relay 的 PacketRelay / UoT v2，见 docs/anytls/uot.md）在能力上
完全同级——同样的可靠有序字节流、同样的会话语义。没有 QUIC datagram
的低开销路径（见第 5 节）。选 MASQUE 的理由是"对面是标准服务器"或
"要长得像 H3"，不是"更快/更强"。

## 2. 线协议摘要

一次 CONNECT-UDP 会话 = 一条客户端双向流：

1. **请求**（`outbound/masque.rs` `dial_udp`）：`:method: CONNECT` +
   `:protocol: connect-udp` + `:scheme: https` +
   `:authority: <server>` + `:path: <模板展开>` + `capsule-protocol: ?1`；
   配了 password 时附加 `anywhere-auth`。
2. **应答**：200 + `capsule-protocol: ?1`（RFC 9298 §3.2）。客户端校验
   刻意宽松：头缺失只警告并继续（怪服务器存在；缺头无法区分"不支持
   capsule"与"忘带头"，capsule 流量本身会裁决），出现但值不是 `?1`
   才报错。
3. **数据**：RFC 9297 capsule（`[type:varint][length:varint][payload]`）。
   CONNECT-UDP DATAGRAM capsule（type 0x00）payload =
   `[quarter_stream_id:varint][udp_payload]`，quarter stream id = 请求流
   id / 4（客户端双向流恒为 4n），服务器端原样回显同一个值。读侧遇到
   不认识的 capsule 类型按 RFC 9297 §2.2 跳过（扩展兼容）。
4. **传输**：v1 把 capsule 骑在请求流本身——可靠、有序，与 UDP-over-TCP
   骑字节流同理：任何 RFC 9298 服务器都能用，不要求 RFC 9221 QUIC
   datagram 支持（推迟，见第 5 节）。
5. **结束**：FIN = 会话结束（与 UoT 隧道同一约定）。CLOSE capsule
   （0x03）v1 从不发送，但对端发来时照常结束会话。

**路径模板**：默认 `/.well-known/masque/udp/{target_host}/{target_port}/`
（RFC 9298 §3.2 的示例形状），IPv6 目标渲染成带括号的段
（`.../udp/[2001:db8::1]/443/`）以保持段结构。会话是路径绑定的——
服务器端只认自己从 `:path` 解析出的目标，之后每包携带的目标地址仅供
参考（`CapsulePacketRelay` 对不一致的写目标警告一次并继续）。

## 3. 部署

### 3.1 自托管（anywhere 服务器 ↔ anywhere 叶子）

服务器端就是既有 quic inbound 加一个开关（与 p2p/普通 quic 客户端
共存同一 inbound）：

```toml
[[users]]
name = "leaf"
password = "change-me-masque-password"

[[inbounds]]
type = "quic"
listen = "[::]:4433"
cert = "cert.pem"
key = "key.pem"
udp = true
```

- `udp = true` 同时打开 UoT v2 与 CONNECT-UDP 两条 UDP 路径；
  `udp = false` 时 connect-udp 一律 400 拒绝（TCP CONNECT 不受影响）。
- anywhere-auth 门与普通 CONNECT 完全同一道：顶层 `[[users]]` 的
  password，叶子端 masque 出站的 `password` 填同一条。
- 叶子端 `config/masque-leaf.toml`：masque 出站填服务器地址 + password；
  自签证书配 `certificate`（内联 PEM 或路径的信任锚）或
  `certificate_pin`（DER 的 SHA-256）。
- 自签证书一行生成（同 p2p-hub）：

  ```sh
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -keyout key.pem -out cert.pem -days 3650 -nodes -subj "/CN=anywhere-masque"
  ```

### 3.2 第三方 RFC 9298 服务器

- `password` 省略——anywhere-auth 只在配置了 password 时才发送，对方
  看不见这个头。
- 证书按对方的来：通常 `sni` 对齐其域名 + `certificate_pin` 固定其叶子
  证书（`certificate` 内联/路径 PEM 亦可）。
- `udp_path_template` 可自定义——客户端只要求含 `{target_host}` 与
  `{target_port}` 两个占位符（缺任一 = `masque_udp_path_template_invalid`
  校验错误，`-t` / Web UI 保存时即拒）；anywhere 服务器端只解析默认
  形状，自定义模板对它无用。
- **TCP 注意**：TCP 走的是普通 H3 CONNECT（与 quic 出站同一实现路径）。
  anywhere 服务器支持它；纯 RFC 9298 的第三方代理可能只接受
  CONNECT-UDP，其上 TCP 拨号可能失败——这是文档化的注意项，不是 bug。

### 3.3 WARP 作为上游：明确推迟

Cloudflare WARP 的 MASQUE 端点需要注册 token 自动化（设备注册、token
轮换）才能当上游用，v1 未实现。需要 MASQUE 时走 3.1 自托管或 3.2 的
第三方服务器。

## 4. 故障排查

- **成功路径的日志序列**：
  - 叶子：`masque: CONNECT-UDP /.well-known/masque/udp/<host>/<port>/`
    → `masque: CONNECT-UDP session established (stream Some(N))`。
  - 服务器：`stream N CONNECT-UDP capsule session to <dest> (qsid N)`
    （N = 请求流 id / 4，两侧看到同一个值）。
- **服务器 `udp = false`**：叶子的 UDP 拨号立即失败
  （`rejected: Some("400")`）；服务器日志
  `stream N rejected: connect-udp requested but inbound udp is disabled`
  （400 + FIN，与普通 CONNECT 拒绝同形）。修法：服务器端 quic inbound
  加 `udp = true`。
- **capsule-protocol 缺失警告**：
  `masque server sent no capsule-protocol response header — proceeding
  (lenient)`——服务器答了 2xx 但没带该头。不是错误：会话继续，capsule
  流量本身裁决对面到底支不支持；持续不通再怀疑服务器实现。出现但值
  不是 `?1` 才是硬错误：`masque server refused capsule protocol: <value>`。
- **模板错误在 `-t` / Web UI 保存时**（registry 校验，不用等第一次
  拨号）：

  ```sh
  $ anywhere -t anywhere/config/masque-leaf.toml
  config OK: anywhere/config/masque-leaf.toml
  $ anywhere -t broken.toml        # masque 出站漏了 server
  config error: masque 'masque': server (host:port) is required
  $ anywhere -t broken2.toml       # 模板缺占位符
  config error: masque 'masque': udp_path_template must contain {target_host}
  and {target_port}
  ```

- **自定义模板警告**（构造时打一次）：
  `masque: custom udp_path_template — the anywhere server half only
  parses the default template shape`——提醒自定义模板只对第三方服务器
  有意义；打 anywhere 服务器请保持默认模板。
- **写目标与路径不一致**：
  `capsule session is path-bound to <dest> — ignoring write to <dest2>
  (server enforces its own path target)`——每会话警告一次，非错误（
  会话按 `:path` 的目标走）。
- **鉴权失败**：与普通 CONNECT 同一门。password 不匹配时服务器日志
  `stream N rejected: is_connect=true auth_ok=false has_authority=true`
  并回 403；客户端拨号报 `rejected: Some("403")`。

## 5. 已知边界 / deferred

- **capsule 骑流，无 QUIC datagram 模式**：RFC 9221 DATAGRAM 帧路径
  推迟。M1 决策：流传输对任何 RFC 9298 服务器可用，且语义与 UoT 一致；
  datagram 帧路径留给后续版本。
- **服务器端路径模板只认默认形状**：`parse_udp_path_target` 接受任意
  前缀的"最后两段 = host/port"形状（宽容尾斜杠、百分号编码），但不
  支持任意自定义模板布局；自定义模板是客户端出站对第三方服务器的选项。
- **无 CONNECT-IP（RFC 9484）**：IP 层代理（整条 IP 流进隧道）未实现，
  只有 CONNECT-UDP。
- **WARP 上游未实现**：注册 token 自动化缺席（见 3.3）。
- **无 fallback/urltest 特化**：masque 出站在组里与其他叶子同等对待
  （`test_latency` 透传内层 quic 客户端），没有专门的探测/回退逻辑。
- **TCP 依赖对面支持普通 CONNECT**：见 3.2 注意项。
