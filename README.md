# rxray — Rust 自研 Xray 兼容内核（客户端 / 服务端）

独立仓库，不影响 `v2rayN` 主项目。目标：用自写 Rust 实现官方 Go 版 Xray 的可观察行为（配置兼容、协议互通），而不是包装官方二进制。

## 仓库内容说明

仓库只放源码、配置样例、脚本与文档，以下内容**不入库**（`.gitignore` 已排除，本地保留）：

- `artifacts/`：批次日志、取证记录、探针脚本、源码包等中间产物，属于本地工作记录，不随仓库分发；
- `testenv/bin/`：官方 Xray 对照二进制，需自行放置（目录结构见 `testenv/run.sh` 与 `testenv/configs/`）；
- `target/`、`dist/`：构建产物。

## 当前批次与门禁

当前批次：**b473**（对齐基线：官方 Xray 26.11.9，HEAD 提交见 `git log -1`）。

每批四项门禁，全部为实测结果：

| 门禁 | 口径 | 当前值 |
|---|---|---|
| 单元测试 | `cargo test` | 819 passed / 0 failed / 13 ignored |
| 差分对拍 | 官方与 rxray 配置-行为差分库 | 927 / 927 |
| 配置构建 | settingsbuild 用例 | 189 / 189 |
| 端到端 | 全量 e2e 用例（本地并行跑批） | 182 / 182 |

对齐基线是官方 release **v26.11.9**（2026-11-09）。官方 master 此后已前进 49 个提交（最新 2026-11-30），其中 #7505 移除各出站 legacy 嵌套配置格式属破坏性变更；是否把基线迁到 master 尚在评估，不影响上表口径。

## 当前进度

| 能力 | 状态 | 证据 |
|---|---|---|
| Xray JSON 配置解析（socks/vless 入站、vless 出站、tcp、reality/tls） | ✅ | `src/config.rs` |
| SOCKS5 入站（CONNECT，域名/IPv4/IPv6） | ✅ | `src/socks.rs` |
| VLESS 客户端请求头 / 响应头 | ✅ | `src/vless.rs` |
| 自写 TLS 1.3 **客户端**（ClientHello、X25519、HKDF 密钥调度、Finished） | ✅ | `src/tls13.rs` |
| 套件 1301/1302/1303（AES-128-GCM/AES-256-GCM/ChaCha20，SHA-256/SHA-384 双 HKDF） | ✅ | `src/suite.rs`，官方客户端三种套件均 200 |
| REALITY **客户端**（session_id 密封） | ✅ | `src/tls13.rs` |
| REALITY **服务端**（session_id 解封校验、time window、shortId、serverName） | ✅ | `src/tls13_server.rs` |
| REALITY **客户端校验**（证书 HMAC-SHA512 + CertificateVerify ed25519，公钥配错即拒连） | ✅ | `src/tls13.rs` |
| REALITY **伪装证书**（rcgen 生成 ed25519 自签 DER + `HMAC-SHA512(authKey, pubkey)` 签名） | ✅ | `src/cert.rs` |
| TLS 1.3 **服务端**（ServerHello/EE/Cert/CertVerify/Finished） | ✅ | `src/tls13_server.rs` |
| 未通过认证的流量**回落 dest**（含纯 HTTP 探测） | ✅ | `src/tls13_server.rs` |
| VLESS **服务端**入站 + TCP 转发 | ✅ | `src/vless_server.rs` |
| `X25519MLKEM768 (0x11ec)` 混合 key share（双向） | ✅ | `src/tls13.rs` / `src/tls13_server.rs`，官方服务端日志 `is using X25519MLKEM768 ... true` |
| Vision（`xtls-rprx-vision`） | ✅ 双向 padding 编解码：上行服务端 unpad（UUID 前缀 + 5 字节块头状态机），下行客户端 unpad；与官方 vision 客户端/服务端互通 | 双向实测 200 |
| WebSocket（`network: "ws"`，RFC 6455 帧、掩码、ping/pong） | ✅ 双向 | `src/ws.rs`，官方两端互测 200 |
| HTTPUpgrade（`network: "httpupgrade"`） | ✅ 双向 | 同上，握手后裸流转发 |
| XHTTP `stream-one`（HTTP/1.1，chunked 双工） | ✅ 双向 | `src/xhttp.rs`，官方两端互测 200 |
| XHTTP `packet-up`（HTTP/1.1：每包一条 POST + 单条 GET 下行，按 session 聚合） | ✅ 双向 | `XhttpHub`，官方两端互测 200 |
| XHTTP `stream-up`（HTTP/1.1：POST 长 body 上行 + GET 下行，按 session 聚合） | ✅ 双向 | 同上 |
| XHTTP h2（REALITY/TLS 之上，HTTP/2 双工） | ✅ 双向 | `src/http2.rs`，官方两端互测 200 |
| XHTTP h3（TLS + QUIC，ALPN `h3`，支持 `pinnedPeerCertSha256`） | ✅ 双向 | `src/http3.rs`（quinn + rustls + h3），官方两端互测 200 |
| Mux（`common/mux` MuxCool，VLESS `command=3`，帧编解码 + per-session relay） | ✅ 双向 | `src/mux.rs`，官方两端互测 200 |
| UDP（`command=2` 数据报 + mux/UDP 会话 + SOCKS5 UDP ASSOCIATE） | ✅ 双向 | `src/udp.rs`、`src/mux.rs`，PING 回显 OK |
| gRPC（`network: "grpc"`/`"gun"`，h2c 与 TLS/REALITY 之上，`/<service>/Tun` + Hunk 帧 + trailers） | ✅ 双向 | `src/grpc.rs`，官方两端互测 200 |
| Hysteria（入站 `src/hysteria_server.rs`、出站 `src/hysteria_proxy.rs`、UDP 转发优化同官方 v2.14.0） | ✅ 已实现 | 定点 e2e 双端日志与数据面对照 |
| MASQUE（HTTP/2、HTTP/3，`src/masque*.rs`，含 Basic Auth 与 rejected 日志） | ✅ 已实现 | 定点 e2e 对照 |
| trojan 出站 / 入站（`src/trojan.rs`、`src/trojan_server.rs`） | ✅ 已实现 | 与官方 trojan 服务端/客户端互通 |
| Shadowsocks AEAD 与 SS2022（`src/shadowsocks.rs`、`src/ss2022*.rs`） | ✅ 已实现 | 三种密文族互通 200 |
| WireGuard 出站（`src/wireguard_out.rs`） | ✅ 已实现 | 定点 e2e |
| mKCP（`src/kcp.rs`，含独立重传/ack/RTO 状态机） | ✅ 双向 | 官方两端互测 200 |
| 可观测性（`src/metrics.rs`、`src/stats.rs`、`src/api*.rs`） | ✅ 已实现 | 差分对拍覆盖 |

| XHTTP `xmux`（跨隧道连接复用） | ✅ h2 + h3 已实现 | — |
| 路由 `routing.rules` + 多 vnext 轮询 | ✅ 已实现 | — |
| DNS（`dns.servers` + `domainStrategy`） | ✅ IPIfNonMatch / UseIP 已实现 | — |
| 统计 API / 路由 / DNS / 多用户策略 | ⬜ 未实现 | 后续 |

## 互通矩阵（实测，官方 Xray 26.11.9 / 2026-12-05，批次 b473）

下表是最早一批手工矩阵（57 条 HTTP 链路全部 `200 / 27 B`，响应体 md5 与直连一致：`55d45a1997c7a23060fbe0961691bae7`；另有 2 面 UDP `PING` 回显 OK）。此后回归已改为自动化门禁：端到端 182 条、差分 927 条、单测 819 条，见上文「当前批次与门禁」。

| 传输 | 链路面 | 结果 |
|---|---|---|
| plain（nof） | GOp↔GOp、RX↔GOp、GOp↔RX、RX↔RX | 200 / 27 B |
| Vision | GOv↔GOv、GOv↔RX、RX↔GOv | 200 / 27 B |
| WebSocket | GOp↔GOp、RX↔GOp、GOp↔RX | 200 / 27 B |
| HTTPUpgrade | 同上三面 | 200 / 27 B |
| XHTTP h1.1 `stream-one` | 同上三面 | 200 / 27 B |
| XHTTP h2（REALITY） | 同上三面 | 200 / 27 B |
| XHTTP h3（TLS+QUIC） | GOp↔GOp、RX↔GOp、GOp↔RX、RX↔RX | 200 / 27 B |
| gRPC（h2c） | GOp↔GOp、RX↔GOp、GOp↔RX | 200 / 27 B |
| gRPC（REALITY） | RX↔GOp、GOp↔RX | 200 / 27 B |
| XHTTP `packet-up`（h1.1） | GOp↔GOp、RX↔GOp、GOp↔RX | 200 / 27 B |
| XHTTP `stream-up`（h1.1） | GOp↔GOp、RX↔GOp、GOp↔RX | 200 / 27 B |
| XHTTP `packet-up`（h2+REALITY） | RX↔GOp、GOp↔RX | 200 / 27 B |
| XHTTP `stream-up`（h2+REALITY） | RX↔GOp、GOp↔RX | 200 / 27 B |
| XHTTP `packet-up`（h3+QUIC） | RX↔GOp、GOp↔RX | 200 / 27 B |
| XHTTP `stream-up`（h3+QUIC） | RX↔GOp、GOp↔RX | 200 / 27 B |
| XHTTP 自定义 placement（session/seq=header + `tokenish` padding） | RX↔GOp、GOp↔RX | 200 / 27 B |
| XHTTP 自定义 placement（全部 cookie + `repeat-x` padding） | RX↔GOp、GOp↔RX | 200 / 27 B |
| XHTTP `uplinkDataPlacement=header` + `uplinkHTTPMethod=GET` | RX↔GOp、GOp↔RX | 200 / 27 B |
| mKCP（`header: none`） | RX↔GOp、GOp↔RX | 200 / 27 B |
| Mux（`common/mux` MuxCool，VLESS `command=3`） | RX↔GOp、GOp↔RX | 200 / 27 B |
| UDP（`command=2` / mux `network=2`，SOCKS5 UDP ASSOCIATE） | GOp→RX（mux/UDP）、RX→GOp（`command=2`） | PING 回显 OK |

额外验证：

* **回落**：`dest` 指向本地 HTTP 服务，未认证/非 TLS 流量被原样转发，端口表现得像普通网站。
* **单元测试**：`cargo test` → 819 passed / 13 ignored（证书 DER + HMAC-SHA512 用 x509-parser 解析校验；session_id 密封/解封用真实 ECDH+HKDF+AES-GCM 往返；addons 按 protobuf 构造；各批次回归用例）。
* **复现实验台**：`testenv/`（`./run.sh up|down|test`）做单链路手工复现；全量回归用本地并行跑批脚本（端口租约 + 并发 + 失败串行复跑，不随仓库分发），当前 182 条。

## xpadding 与 session/seq placement（`xPadding*` / `sessionPlacement`）

`src/xpadding.rs` 内嵌 RFC 7541 Appendix B 的 256 项 Huffman 位长表，实现官方的
`hpack.HuffmanEncodeLength` 语义：`tokenish` 方法先生成长度落在 `xPaddingBytes`
区间内的 base62 串，再逐轮调整到「Huffman 编码后长度」命中目标（±容差），
`is_valid` 用同一口径校验。`XhttpConfig` 支持 query / header / cookie / path 四种
session 与 seq 放置、`uplinkDataPlacement`、`xPaddingKey/Header/Placement/Method`，
h1.1 / h2 / h3 三条客户端与 h2 / h3 / hub 三个服务端共用同一套
`build_target` / `apply_meta` / `extract_meta`。

对齐中发现一个**命名差异**：官方上游源码（v1.260327.0）里字段是
`sessionPlacement` / `sessionKey`，而实测的官方二进制 26.11.9 只认
`sessionIDPlacement` / `sessionIDKey`（老字段被忽略 → 静默退回 path，服务端回
`400` 且日志只写 `stream-one mode is not allowed`）。rxray 的配置解析对两套名字
都接受（`serde alias`），`testenv/configs/*place*|*cookie*` 用官方二进制认的名字。

## uplink payload 放在 header / cookie（`uplinkDataPlacement`）

官方 `FillPacketRequest` 在非 `body` 放置时把整包 base64url 后按 `uplinkChunkSize`
切成 `X-Data-0/1/…`（header）或 `x_data_0/1/…`（cookie），请求体为空；
`uplinkHTTPMethod` 还可把 packet-up 的上行改成 `GET`。rxray 侧对应
`build_packet_target` / `extract_payload`：h1.1、h2、h3 三条客户端与服务端一致，
`GET` 且带 seq 的请求按上行包处理（无 seq 的 GET 仍是下行流）。
默认 chunk：header 3000–4000、cookie 2048–3072、body 走 `scMaxEachPostBytes`。

## mKCP 传输（`src/kcp.rs`）

按官方 `transport/internet/kcp` 移植：4 字节 `conv/cmd/opt` 头 + data 18 B、
ack 17 B + N×4、cmd 16 B 三种段格式；发送窗口（`snd_nxt`/`snd_una`、
`firstUnacknowledged`、按 TTI 重传、`transmit/timeout`）、接收窗口（乱序缓存 +
`rcv_nxt` 连续上抛）、ack list 按 RTO/2（≥20 ms）节流、RFC 6298 风格 RTT/RTO
估计、每 3 s ping、30 s 无包自动 `ReadyToClose`、close/terminate 状态机都照搬。
`congestion: true` 时的丢包率窗口调整（15%/5% 阈值，3/4 与 +1/4）也实现了。

服务端一条 UDP socket 上按 `(peer, conv)` 分流到各自 `KcpConn`，客户端用
connected UDP socket。当前对拍用 `header: none`；官方 26.11.9 已把老的
`fec` 配置整体移除，故无 FEC 可移植（README 的 `已知限制` 同步注明）。

## Mux（`src/mux.rs`）

按官方 `common/mux`（MuxCool）移植。帧格式 `[meta_len u16][session u16][status u8][option u8]`，
`New` 帧追加 `[network u8][port u16][addr_type+addr]`（官方地址解析是 PortThenAddress，
端口在前），带数据的帧再追加 `[data_len u16][data]` 且 `option |= 0x01`。
status 1/2/3/4（New/Keep/End/KeepAlive）、option 1/2（Data/Error）照搬。

关键细节：**官方 VLESS 的 mux 请求用 `command = 3`，且不带 port/address**，
服务端把目标直接当成 `v1.mux.cool`（9527）。rxray 的 `write_mux_request` 与
`read_request` 都按这条走；VLESS 响应头 `00 00` 必须在 mux 帧之前写/剥。

客户端 `MuxClient` 每条 SOCKS 连接一个 session（首帧 New，之后 Keep，8 KiB 分块）；
服务端 `mux::serve` 按 session 各自 spawn TCP relay、共享互斥写端，KeepAlive 丢 payload。
对拍：官方 mux 客户端 → rxray 服务端、rxray mux 客户端 → 官方服务端双向 200。

## XHTTP 配置项补齐（Headers / sc* 系列）

本轮补的字段与官方 `splithttp/config.go` 对齐：

- `headers`：客户端请求带上自定义头（h1.1/h2/h3 共用 `http_request` / `h1_head`）。
- `noGRPCHeader`：为真时不再发 `Content-Type: application/grpc`（stream-one/stream-up）。
- `noSSEHeader`：h1.1 下行改成 `application/octet-stream`（原来固定 `text/event-stream`）。
- `scMaxEachPostBytes`：packet-up 的每个 POST 上限（默认 1 MB），客户端按区间随机取长度切分。
- `scMinPostsIntervalMs`：packet-up 相邻 POST 的间隔（默认 30 ms），按区间随机。
- `scMaxBufferedPosts` / `scStreamUpServerSecs` / `serverMaxHeaderBytes`：已解析进配置，
  rxray 目前不做队列/心跳/头部上限强制（只保证不因未知字段拒绝配置）。

对拍新增四面：h1.1 的 `RX->GOp(xhttp/knobs)`、`GOp->RX(xhttp/knobs)`，h2 的
`RX->GOp(xhttp/h2/knobs)`、`GOp->RX(xhttp/h2/knobs)`，配置同时打开
`headers`+`noGRPCHeader`+`scMaxEachPostBytes 100-200`+`scMinPostsIntervalMs 20-40`，
双向 200。

`scMaxEachPostBytes` / `scMinPostsIntervalMs` 的分片与节流现在 h1.1、h2、h3 的
packet-up 都生效（三条客户端各自在 POST 循环里按区间切分 + 睡眠）；
mux 客户端现在按 `mux.concurrency` 做**连接池复用**：同一 outbound 的多个 socks 连接共享一条 VLESS mux 流，
每个连接对应一个 session id（NEW 帧带目标、KEEP 帧带数据、结束发 END 帧），worker 活跃 session 达到
`concurrency` 或超过 300 s 才新开连接。实测 8 条并发隧道只建立 2 条 worker 连接（`RXRAY_DBG=1` 可看到
`mux: new worker connection` / `mux: reuse worker (active=n/N)`）。


### 客户端路由（`routing.rules`）

支持官方 `routing` 的字段匹配与 `block` / `direct` / 指定 outbound 三种动作，第一条命中即生效：

- `domain`：`example.com`（等价 `domain:`，匹配域及其子域）、`full:`、`keyword:`、`regexp:`（真正的正则）。
- `ip`：`1.2.3.4` 与 CIDR（`10.0.0.0/8`，v4/v6 都支持）。
- `port`：`80`、`443,8080`、`1000-2000`。
- `network`（tcp/udp）、`inboundTag`（按 inbound tag 过滤）。
- 规则全部不命中时走第一个 vless outbound（与 xray 默认 outbound 一致）。

动作语义：`outboundTag: "block"` 直接回 SOCKS 拒绝码 `0x02`；`"direct"`（或 `protocol: "freedom"` 的 outbound）用真实 socket 直连，
TCP 走 `copy_bidirectional`、UDP ASSOCIATE 走每目标一条 connected UDP socket；其余 tag 按名字找到对应 outbound 并走代理。

多 `settings.vnext` 的 outbound 按轮询（round-robin）选服务器，一条连接一个 vnext。实测把上游代理停掉后，
`direct` 规则目标仍 200、`proxy` 规则目标 000，证明直连确实没走代理；`block` 规则目标被拒。

未做：`balancerTag`（负载均衡器对象）与 `domainStrategy` 仅解析不生效；`observatory` 未做。


### DNS 与 `domainStrategy`

`dns.servers` 支持 `"1.1.1.1"`、`"1.1.1.1:53"` 与对象形式（取其 `address`）；`localhost` / `fakedns` /
`https://` 等非 UDP 地址目前忽略。客户端内置一个最小 DNS 解析器（UDP、A/AAAA、压缩指针、TTL 缓存，4 s 超时）。

`routing.domainStrategy`：

- `AsIs`（默认）：只按原样域名匹配，不解析。
- `IPIfNonMatch`：域名规则没命中时解析成 IP，再拿 IP 重跑一遍规则；命中 `direct` 时改用解析出的 IP 直连。
- `IPOnDemand`：同上（本项目里与 `IPIfNonMatch` 行为一致）。
- `UseIP` / `UseIPv4` / `UseIPv6`：规则仍不命中时，把发往代理的目标从域名换成解析出的 IP。

实测：`route.test` 由测试 DNS 解析到本机公网 IP；`IPIfNonMatch` 下命中 `ip` 规则走直连（服务端日志无该请求），
`UseIP` 下服务端日志显示 `accepted tcp:9.129.79.45:39182`，证明域名确实被换成了 IP。

注意：官方 freedom 会拦掉 `127.0.0.1` 之类的目标（`target blocked by a finalrule`），所以直连测试必须用非回环地址。

### XHTTP `xmux`（h2 跨隧道连接复用）

`xhttpSettings.xmux` 支持 `maxConcurrency`、`maxConnections`、`hMaxRequestTimes`、`hMaxReusableSecs`
（`cMaxReuseTimes`、`hKeepAlivePeriod` 解析但不强制）。语义与官方一致：

- 一次 `h2::client::handshake` 得到的会话被多条隧道共享，每条隧道只占自己的一对 h2 stream。
- `maxConcurrency`（默认 16）限制**同时活跃**的隧道数，满了才新开连接；`maxConnections` 限制连接总数，
配套 `maxConnections` 与 `maxConcurrency` 不能同时指定（官方同样报错，rxray 也拒绝加载）。
- `hMaxRequestTimes`（默认 600，0 = 不限）限制单连接承载的隧道次数，`hMaxReusableSecs`（默认 1800）限制连接寿命。
- 同 key 的建链用一把创建锁串行化，避免并发首连时各建各的。

实测（`xmux.maxConcurrency=4`）8 条并发隧道 → 2 条 h2 连接（`new h2 session` ×2、`reuse` ×6）；
`maxConnections=2` 时 8 条隧道全部复用 1 条连接。官方客户端开 `xmux` 打 rxray 服务端同样 8/8 200。

h3（QUIC）同样支持：`H3Conn` 只在池里建一条 QUIC 连接，多条隧道各开自己的一对双向 stream（stream-one 一个
POST，packet-up 一个 GET 下行 + 每包一个 POST），失效由 `conn.closed()` 监听。实测 `maxConcurrency=4` 时 6 条
并发隧道 → 2 条 QUIC 连接；h3 packet-up 6/6 200；官方客户端开 `xmux` 打 rxray h3 服务端 200。

## UDP（`src/udp.rs`）

VLESS 的 UDP 有两种线上形态，官方 26.11.9 默认走第二种：

1. `command = 2`：请求头带目标地址，流上每个数据报是 `[len u16][payload]`。
2. **mux + UDP**（官方默认，`cone` 为真）：VLESS 仍是 `command = 3`，mux 帧的
   `network = 2`、`New` 帧元数据里带真实目标，之后的 `Keep` 帧每帧一个数据报，
   同样 `[len][payload]`；服务端回 `Keep` 帧。官方把它叫 XUDP。

rxray 两种都实现了：`udp::serve`（服务端 `command=2`）、`mux::serve` 的 UDP 会话
（`network=2` 分支，每会话一条 connected UDP socket 双向转发）、以及
`udp::spawn_client` + SOCKS5 UDP ASSOCIATE（客户端把每个数据报按 `[len][payload]`
写进 `command=2` 的隧道，回包按 SOCKS5 UDP 头写回客户端）。

对拍：官方 dokodemo-door UDP 入站 → rxray 服务端（mux/UDP 路径，PING 回显 OK）、
rxray 客户端 SOCKS5 UDP ASSOCIATE → 官方服务端（`command=2` 路径，OK）；矩阵尾部
两条 `PING` 探测即为这两面。

注意：xray 的 socks 入站不支持 UDP ASSOCIATE（官方会回 `0x07`），所以官方客户端
侧的 UDP 面只能用 dokodemo-door 测。

## h2/h3 多流复用（跨栈才暴露）

官方客户端在 h2 / h3 上**复用一个连接跑多条隧道**：`grpc` 与 `xhttp/h2` 的 `stream-one`
第二条隧道会在旧连接上发新的 stream。原来的服务端只服务第一条 stream，其余一律回
`404`，官方客户端于是报 `unexpected HTTP status code received from server: 404`。
修复：`http2::serve_streams` / `grpc::serve_session` / `http3::serve_hub` 都改成
`accept → spawn(dispatch)` 的 per-stream 模型（`XhttpHub` 也按同一形状服务 pkt/sup）。

## 本轮修复的真实 bug（都是互通时才暴露的）

1. `build_client_hello`：`cipher_suites` 长度字段误填成“套件个数 3”，RFC 8446 要求字节数 6，导致后续所有字段错位（官方服务端 `decode error`）。
2. `connect`：用 `typ != 2` 判断 ServerHello，而握手记录类型实际是 22，永远报 `expected server hello`。
3. `parse_server_hello`：`off = 2 + 32` 少跳了 4 字节手握手头，legacy_version/random 全部错位。
4. `expand_label`：缺 HkdfLabel 的 2 字节 `length` 前缀；且对已是 PRK 的 secret 又做了一次 `Hkdf::new()` Extract（应为 `from_prk`），密钥调度与标准栈不同。
5. 收包循环按单条 record 解析握手消息，跨 record 的 Certificate（5.9 KB）被丢弃，transcript 缺字节 → Finished 不符。
6. **Finished 的 `verify_data` 长度写死成 12**（那是 SHA-384 的长度），SHA-256 应为 32；服务端校验与客户端发送两处都错，表现为 AEAD 全过、transcript hash 完全一致却报 `server finished mismatch`。
7. VLESS 请求头字段顺序写成 `cmd, atyp+addr, port`，官方是 `cmd, port(u16), atyp+addr` → 服务端报 `bad address type 9`。

## 第二轮互通修复（跨栈才暴露）

1. `derived` 的 HKDF **context 必须是 `Hash("")`**（不是空字节串）→ 否则整条密钥链全错。
2. TLS 1.3 记录层 AEAD 的 **AAD 是 5 字节记录头**（含密文长度），加密前就得把长度算好。
3. `HkdfLabel.length` 是 **uint16（2 字节）**（曾误改成 1 字节，已回滚）。
4. VLESS 请求头的 **version 必须是 `0x00`**（原来写 1，官方服务端直接 `invalid request version`）。
5. VLESS **响应头**：官方客户端永远先读 `version=0 / addonLen=0` 两字节，服务端必须在请求校验通过后立刻写；客户端也要按需剥离（仅在真是 `00 00` 时剥）。
6. Chrome/uTLS 的 ClientHello 会带**两个不同的 X25519 公钥**（独立 `x25519` share 与 `X25519MLKEM768` share 尾部）。选了混合组时 ECDHE 必须用混合 share 尾部的那个，否则 `shared` 不同 → `bad record MAC`。
7. TLS 1.3 `Certificate` 消息里 `certificate_list` 的长度是 **uint24 且必须计入每个 entry 末尾的 2 字节 extensions 长度**；少算 2 字节 → 官方客户端 `decode_error`。
8. 应用流量密钥的 transcript **到服务端 Finished 为止**（不含客户端 Finished）。
9. 零长度应用数据记录不能往上层转发（会被当成 EOF 提前拆链）。
10. 中转时不能 `select!`（任一方向结束就整个关连接）：curl 发完请求会半关闭上行，必须 `join!` 等两个方向都结束。

## 构建与运行

```bash
cargo build --release
cargo test                       # 8 个单元测试

# 客户端
./target/release/rxray run -c examples/client-reality-vision.json

# 服务端
./target/release/rxray run -c examples/server-reality-vision.json
```

`examples/*.json` 里的 UUID / 私钥 / shortId 是**测试专用**，上生产请重新生成：`xray x25519`。

## 实现要点（对齐官方源码）

1. **ClientHello 的 session_id**：`[ver 3B][0][ts 4B BE][shortId ≤8B][0…]`，前 16 字节为明文，固定偏移 `39..71`。
2. **authKey**：`HKDF-SHA256(ECDH, salt=random[:20], info="REALITY", 32)`；客户端 `ECDH(eph_client, server_static)`，服务端 `ECDH(server_static, client_share)`，两端结果相同。
3. **密封/解封**：AES-256-GCM，nonce = `random[20..32]`，AAD = `session_id` 置零的整条 ClientHello。
4. **服务端 TLS ECDHE 用新生成的临时密钥**（官方 `handshake_server_tls13.go` 也是 `generateECDHEKey`，不复用 REALITY 静态私钥），认证密钥与会话密钥是两套。
5. **伪装证书**：进程内随机 ed25519 密钥，证书由 `rcgen` 生成（`RemoteKeyPair` 适配 `ed25519-dalek`），每条连接把 DER 末尾 64 字节签名换成 `HMAC-SHA512(authKey, pubkey)`；`CertificateVerify` 用真实 ed25519 私钥签 transcript（64 个 0x20 + `"TLS 1.3, server CertificateVerify"` + 0x00 + transcript hash）。
6. **回落**：非 TLS 首字节、解析失败、认证失败、SNI 不在白名单，都会把已读字节原样写给 `dest` 后双向 splice。
7. VLESS addons 是 protobuf（`Addons{string flow=1}`），不是自定义 TLV。
8. Vision padding 双向实现（`src/vision.rs`）：服务端上行 unpad、客户端下行 unpad（先剥 `00 00` ack 再认 UUID 块首），`command` 0/1/2 语义齐。

## 已知限制（不藏着）

* 套件支持 `1301 / 1302 / 1303` 三套（服务端默认广播三套、客户端按序协商），`RXRAY_SUITE`/`RXRAY_CLIENT_SUITE` 可强制单套验证。
* 客户端 REALITY 服务端校验已完成：证书末尾 64 字节 `HMAC-SHA512(authKey, ed25519_pub)`、`CertificateVerify`（64 空格 + `"TLS 1.3, server CertificateVerify"` + 0x00 + transcript hash）都会验，公钥配错即拒连（回落站点证书会被判为“无 ed25519 公钥”）。
* 无普通 PKI 链校验（REALITY 不需要 CA，未知站点按上游语义回落真实站点的证书链校验失败即拒绝）。
* `X25519MLKEM768 (0x11ec)` 已实现双向（客户端发送 + 服务端组合出共享密钥），但与官方一样只作为“混合 key share”之一上报。
* Vision 未实现 early data / direct-copy 切换（`command=2` 后的 splice），其余 padding 语义与官方一致；XHTTP 已支持 `stream-one` + h1.1/h2/h3 与 h1.1 的 `packet-up`/`stream-up`，h2/h3 的这两种模式已实现；h2/h3 的 `xmux` 均已实现；gRPC 已支持。

* XHTTP 版本选择：官方 `decideHTTPVersion` 的逻辑是：无 TLS/REALITY → `1.1`；有 TLS 且 ALPN 是 `h2` → `2`；ALPN 只有 `["h3"]` → `3`；REALITY → `2`。配置里没有强制 h2 的开关，所以 h2 必须挂在 TLS/REALITY 上；h3 走 UDP + QUIC，TLS 在 QUIC 内自带。请求必须带 `x_padding`（默认 `range 100..1000`，从 `Referer` 的 query 或不带 `obfs` 的 URL query 取），缺失会被 400。h1.1 还必须带 `Connection: close`，否则 Go 侧会把 200 响应头一直缓冲、看起来像“服务端不回包”。
* h3 互通的三个坑：① rustls 0.23 不再允许多签证书的叶证书直接当信任锚（`CaUsedAsEndEntity`），所以实现了与官方同名的 `pinnedPeerCertSha256`（SHA-256 钉叶证书，签名仍由 ring provider 校验）；② `ClientConfig`/`ServerConfig` 必须显式设 ALPN `h3`，否则 QUIC 握手报 `alert 120 no_application_protocol`；③ 不能对 `h3::client::Connection` 调 `poll_close`（请求句柄一释放它就会主动关连接），也不要在上行半关闭时给请求体发 FIN——两者都会让 stream-one 的下行被提前掐断。
* 无 NewSessionTicket / 会话复用 / 0-RTT。
* `ws`/`httpupgrade` 目前只测了 `security: "none"`：官方 Xray 26.11 明确拒绝 `REALITY + ws`（"REALITY only supports RAW, XHTTP and gRPC"），真实 REALITY 组合要等 XHTTP（h2）移植后才能对齐。

## 路线

1. Vision 的 early data（`XtlsFilterTls` 前若干包 TLS 过滤）与 splice 直通（功能对、只剩性能）。
3. 统计 API、`balancerTag` 负载均衡器对象。
4. 多 vnext / 负载均衡、统计 API、路由、DNS。
5. 与 v2rayN 的适配器（`ECoreType.xrayRust`，`run -config {0}`），保留官方兜底。

已完成：Vision、ws、httpupgrade、XHTTP（h1.1/h2/h3，stream/packet/stream-up）、gRPC、
REALITY（服务端 + 客户端）、xpadding/placement、mKCP、Mux、UDP（`command=2` +
mux/UDP + SOCKS5 UDP ASSOCIATE）。

## HTTP 代理入站（protocol: http）

`"protocol": "http"` 与 socks 入站共用同一套分发器（`Ctx::resolve` + `Ctx::spawn_dispatch`），
支持 `CONNECT host:port` 隧道与 absolute-form（`GET http://host/path`）两种请求；absolute-form
会改写成 origin-form 并剥掉 `Proxy-Authorization` / `Proxy-Connection` 再上行。`settings.accounts`
里的 `user`/`pass` 走 Basic 认证，缺凭据回 `407`。

测例 `testenv/configs/rx-client-http.json`（25444，账号 u1/p1）：absolute-form、CONNECT、
无认证 407、以及按 port 规则直连到 39181，四条都是 200 / 407。

## dokodemo-door 入站

`"protocol": "dokodemo-door"` + `settings.address` / `settings.port` / `settings.network`：
`network` 含 `tcp` 时把整条连接直接投递到固定目标（走同一套路由/出站），含 `udp` 时按每个
客户端地址建一条 VLESS UDP 隧道，回包直接写回该客户端。UDP 这一路固定在第一条 vless 出站
（路由规则只作用于 TCP），这是当前已知的简化点。

测例 `testenv/configs/rx-client-dokodemo.json`：tcp 25445 → 公网 HTTP 目标（200），
udp 25446 → UDP echo（PING OK）。

## socks 认证与 freedom redirect

- socks 入站读 `settings.accounts`（`user`/`pass`）启用 RFC 1929 用户名口令认证，无凭据/错凭据分别回 `0xFF`、`01 01`。
- freedom 出站支持 `settings.redirect: "host:port"`：命中直连的流量改投该地址。
- 只有 freedom 出站、没有 vless 的配置现在也能启动（直连/重定向盒子）。

测例：`rx-client-socks-auth.json`（25447，u2/p2，好凭据 200、坏凭据拒绝）、
`rx-client-freedom-redirect.json`（25448，任意目标都被重定向到 39181，200）。

## trojan 出站

`protocol: "trojan"` + `settings.servers[{address,port,password}]`：按官方framing 发
`hex(sha224(password))` + `\r\n` + CONNECT + 地址 + 端口 + `\r\n`，随后直接跟载荷；
服务端回包无应答头。可与 `security: "tls"`（含 `allowInsecure`）/ `reality` / ws / xhttp 等
传输组合。

`allowInsecure` 现在真的生效（`tls13::connect_insecure` 跳过证书校验），
这是连自签 trojan/tls 服务端的前提。

测例 `rx-client-trojan-to-go.json`（25449）→ 官方 trojan 服务端（24660，自签证书）：
200 / 27 B。trojan **入站**还没做（需要先实现按配置加载服务端证书并签 CertificateVerify，
属于下一步）。

## 服务端证书与 trojan 入站

- `security: "tls"` 的服务端不再要求 `realitySettings.privateKey`，直接从 `tlsSettings.certificates[0]` 读取 PEM 证书链与私钥（`src/tls_cert.rs`），用 `ring` 按证书类型签 `CertificateVerify`（ECDSA P-256 / RSA-PSS / Ed25519）。
- 官方 26.11.9 已移除客户端 `allowInsecure`，自签服务端需改用 `tlsSettings.pinnedPeerCertSha256`（证书 DER 的 sha256）。
- trojan 入站（`src/trojan_server.rs`）：`protocol: "trojan"`，密码取自 `settings.clients[].password`（兼容 `id`），支持 `security: none / tls / reality`，仅 CONNECT。

## shadowsocks（legacy AEAD）

- 密文族：`aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`（`src/shadowsocks.rs`，AEAD 走 `ring`，主密钥 `EVP_BytesToKey(MD5)`，子密钥 `HKDF-SHA1(master, salt, "ss-subkey")`）。
- 双向各自带 salt：写方首次发送时先发 32/16 字节随机 salt，读方首次读取时先吃一个 salt 再取帧；每个方向一个 nonce 计数器，长度帧与负载帧共用并逐次递增。
- 入站 `protocol: "shadowsocks"`（`settings.method` / `settings.password`），解密出 SOCKS5 风格目标头后走完整路由（block / direct / vless 出站）。
- 出站 `protocol: "shadowsocks"`（`settings.servers[{address,port,method,password}]`）。
- 三条互操作全部对拍通过：官方客户端 → 我方服务端、我方客户端 → 官方服务端、我方互连；三种密文族均 200。

## VLESS-TLS 回落（fallbacks）

- `settings.fallbacks[{dest, xver}]`：TLS 握手成功但首个数据不是合法 VLESS（版本/UUID/命令不对）时，把已读字节回放并整体中继到 `dest`（`src/vless_server.rs::serve_with_fallback`，用 `Tee` 包装 reader 记录探测字节）。
- `xver: 1` 会在转发前写 PROXY protocol v1（需要 peer/local 地址），`xver: 2` 暂未实现。
- 实测：vless 客户端走正常路径 200/27；裸 TLS 客户端拿到回落 HTTP 页 `HTTP/1.0 200 OK`。

