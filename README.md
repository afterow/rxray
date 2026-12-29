<div align="center">

# rxray

用 Rust 重写的 Xray 内核，客户端和服务端都能跑。

![Rust](https://img.shields.io/badge/Rust-2021-ed6b3a?logo=rust&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-4a90d9)
![Upstream](https://img.shields.io/badge/upstream-v26.12.22-6f42c1)
![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)

</div>

## 这是什么

rxray 把 Xray-core 的可观察行为用 Rust 重新实现了一遍：同一份 JSON 解出同样的结构，报同样的错，打同样的日志，线上发出同样的字节。官方 Go 二进制只当对照用的 oracle，不参与运行。

对齐基线是官方 v26.12.22。判断「做完了」的标准是和官方逐字对齐，不是「看起来能跑」——每次改动都拿官方二进制做双侧对拍。

现在还是 alpha：协议、传输、路由这些主干已经和官方对齐，剩下的缺口集中在必须真机或缺凭据才能验收的几项（见「已知限制」）。适合塞进自己的 Rust 应用，或者在没有 Go 运行时的环境里跑代理；不建议直接替掉生产环境的官方内核。

## 能做什么

**协议**：VLESS（含 fallbacks 与 xver）、VMess、Trojan、Shadowsocks（legacy AEAD 与 2022）、SOCKS5、HTTP、Hysteria、MASQUE，WireGuard 只做了出站。

**传输**：tcp、ws、httpupgrade、grpc、mKCP、XHTTP（h1.1 / h2 / h3，stream-one、packet-up、stream-up，带 xmux 与 xpadding）、http h2c。

**安全层**：自己写的 TLS 1.3 客户端与服务端、REALITY 双端（session_id 密封、time window、shortId、证书 HMAC 校验）、Vision 的 padding、X25519MLKEM768 混合 key share。

**内核**：routing.rules 的全套匹配条件与 balancer、DNS（UDP / TCP / DoH / DoQ / fakedns / hosts / script）、Mux、流量统计、observatory，以及 api 子命令和 `-test` / `-dump` / `convert` 那套配置工具。

**透明与隧道**：tun 入站（Linux / Windows，含系统路由、DNS 接管与 Windows WFP 防泄漏）、xdrive（S3 / GDrive 承载）、xicmp 与 header-custom 这类包级伪装。

## 上手

需要 Rust 1.80+。

```bash
git clone https://github.com/afterow/rxray.git
cd rxray
cargo build --release      # 产物在 target/release/rxray
./target/release/rxray run -c config.json
```

只校验配置、不启动，错误链跟官方 `-test` 一样逐层往下打：

```bash
./target/release/rxray run -test -c config.json
```

JSON 与 protobuf 互转：

```bash
./target/release/rxray convert json -c config.json
./target/release/rxray convert pb   -c config.json
```

另外还有 `version`、`api`、`uuid`、`x25519`、`tls cert|hash|ping|ech`。

### 可选构建特性

默认构建用 ring 做 TLS 密码学后端。QUIC/h3/masque/hysteria 服务端（rustls 栈）要额外支持 ML-KEM 混合组 `X25519MLKEM768`(0x11ec) 与 `SecP256r1MLKEM768`(0x11eb) 时，启用可选 feature：

```bash
cargo build --release --features rustls-aws-lc-rs
```

该 feature 不进默认构建与发版产物；aws-lc-rs 同样不含纯 P-521(0x0019) 与 `SecP384r1MLKEM1024`(0x11ed)，这两组在 QUIC 栈上仍会被过滤并告警（自研 TCP TLS 栈不受此限，已支持全部七组）。

QUIC/rustls 服务端要额外支持纯 P-521（`secp521r1`，0x0019）时，启用可选 feature `rustls-p521`（复用已在依赖中的纯 Rust `p521` crate 实现自定义 `SupportedKxGroup`，无额外 C 编译）：

```bash
cargo build --release --features rustls-p521
# 可与 aws-lc-rs 叠加：cargo build --release --features rustls-aws-lc-rs,rustls-p521
```

该 feature 同样不进默认构建；仅当 `curvePreferences` 显式配置 `curvep521`（0x0019）时才会被选中，空偏好不会主动加入，默认行为零回归。`SecP384r1MLKEM1024`(0x11ed) 因 rustls `NamedGroup` 无对应变体（无法在 wire 编码）暂不支持。详见 [docs/未完成项.md](docs/未完成项.md) 第十二节。

### 一份最小配置

SOCKS 入站，VLESS + REALITY 出站：

```json
{
  "inbounds": [
    { "protocol": "socks", "port": 10808, "settings": { "auth": "noauth" }, "tag": "socks-in" }
  ],
  "outbounds": [
    {
      "protocol": "vless",
      "tag": "proxy",
      "settings": {
        "vnext": [
          { "address": "example.com", "port": 443, "users": [{ "id": "<uuid>", "encryption": "none" }] }
        ]
      },
      "streamSettings": {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
          "serverName": "example.com",
          "publicKey": "<pubkey>",
          "shortId": "0123abcd",
          "fingerprint": "chrome"
        }
      }
    }
  ]
}
```

更多样例见 [examples/](examples/)，按传输、协议、异常场景分类的配置在 [testenv/configs/](testenv/configs/)。

## 怎么测

| 想确认的事 | 命令 |
| --- | --- |
| 没有编译告警 | `cargo clippy --all-targets -- -D warnings` |
| 格式干净 | `cargo fmt --all --check` |
| 单测 | `cargo test --all-targets` |
| 可选 aws-lc-rs feature 编译与门控单测 | `cargo test --features rustls-aws-lc-rs --bin rxray tls_cert` |
| 可选 rustls-p521 feature 编译与门控单测（含 TCP 握手） | `cargo test --features rustls-p521 --bin rxray p521` |
| 本机自环冒烟 | `python3 testenv/smoke_loopback.py` |
| 与官方互通 | `python3 testenv/smoke_interop.py` |
| 端到端 | `python3 testenv/run_e2e.py -j 6` |
| 全部示例配置对拍（`-test`） | `python3 testenv/tools/configs_stdin_diff.py --rxray target/debug/rxray` |
| 同上，比 `-dump` 输出 | `python3 testenv/tools/configs_stdin_diff.py --rxray target/debug/rxray --mode dump` |
| 配置变异对拍（随机改字段/类型，含抖动重试） | `python3 testenv/tools/config_fuzz_diff.py --rxray target/debug/rxray --mode both --rounds 300 --seed 950001` |
| `-confdir` 目录边界对拍（不存在/是文件/空目录/扩展名/符号链接/权限） | `python3 testenv/tools/confdir_edge_diff.py` |
| 配置文件 I/O 与编码边界对拍（BOM/非 UTF-8/超长名/符号链接自环） | `python3 testenv/tools/io_edge_diff.py` |
| `-format` 取值边界对拍 | `python3 testenv/tools/format_edge_diff.py` |
| 生成类子命令结构对拍（UUID/密钥抹随机串后比结构） | `python3 testenv/tools/gencmd_diff.py --rxray target/debug/rxray` |
| 命令行参数随机组合对拍（rc 与输出） | `python3 testenv/tools/cli_fuzz_diff.py --rxray target/debug/rxray --rounds 150` |
| help / usage 文本逐字对拍 | `python3 testenv/tools/help_diff.py --rxray target/debug/rxray` |
| `convert pb` 的 wire 层边界与字节变异对拍 | `python3 testenv/tools/pb_wire_edge_diff.py --rxray target/debug/rxray` |
| `api` 子命令 CLI 面对拍（解析/参数/连接失败路径） | `python3 testenv/tools/api_cli_diff.py --rxray target/debug/rxray` |
| `tls` 子命令 CLI 面对拍（参数校验/错误文案/文件缺失） | `python3 testenv/tools/tls_cli_diff.py --rxray target/debug/rxray` |
| `base64` 子命令 CLI 面对拍（输入形式/`--`/`-gzip` 取值） | `python3 testenv/tools/base64_cli_diff.py --rxray target/debug/rxray` |
| 多配置与 run 开关组合对拍（重复 `-c`/`-confdir`/`-dump`+`-test`/`stdin:` 混用） | `python3 testenv/tools/flagcombo_diff.py --rxray target/debug/rxray` |
| 启动/运行日志与 `log` 配置对拍（级别/access/error/dnsLog/maskAddress/启动顺序/重试日志） | `python3 testenv/tools/logdiff_diff.py --rxray target/debug/rxray` |
| 启动失败路径对拍（端口被占/地址不可用/协议未知/证书错误/`metrics` 冲突/Unix socket `listen`） | `python3 testenv/tools/runfail_diff.py --rxray target/debug/rxray` |
| UDP 数据面对拍（socks5 UDP associate 回环/域名目标回封 ATYP/FRAG 丢弃/空载荷丢弃/大包/同目标多包/IPv6 目标、dokodemo udp 与 tcp,udp 双栈、dns 出站查询，12 条） | `python3 testenv/tools/udp_data_diff.py --rxray target/debug/rxray` |
| 日志文件与级别边界对拍（追加不截断 / 新文件 0600 / 目录不存在与只读文件报错文案 / `access=error` 同路径 / 相对路径 / `-loglevel` 覆盖 config，14 条） | `python3 testenv/tools/logfile_edge_diff.py --rxray target/debug/rxray` |
| shadowsocks 传统 AEAD UDP 数据面对拍（aes-256/128-gcm、chacha20-poly1305 回环/域名目标回封 ATYP/salt 长度/salt 过短丢弃/认证失败丢弃/口令不匹配丢弃/同目标多包/4000 字节载荷/`network` 变体/默认私网阻断，12 条） | `python3 testenv/tools/ss_udp_diff.py --rxray target/debug/rxray` |
| shadowsocks 2022 UDP 数据面对拍（aes-256/128-gcm、chacha20-poly1305 回环/域名目标回封 ATYP/PSK 不匹配丢弃/时间戳过旧丢弃/重复包 id 丢弃/带填充的包/同目标多包/换 sid 两会话/4000 字节载荷/`network` 变体/默认私网阻断，14 条） | `python3 testenv/tools/ss2022_udp_diff.py --rxray target/debug/rxray` |
| trojan 入站 UDP（cmd=0x03 UDP associate）数据面对拍（回环/域名目标回封 ATYP/同连接多帧/4000 字节/空载荷帧丢弃/口令错误/未定义 cmd/分片写/默认私网阻断，9 条） | `python3 testenv/tools/trojan_udp_diff.py --rxray target/debug/rxray` |
| VLESS 入站 UDP（command=0x02）数据面对拍（回环/同连接多帧/4000 字节/长度 0 的帧丢弃/分片写/未授权 uuid/未定义 cmd/默认私网阻断，8 条） | `python3 testenv/tools/vless_udp_diff.py --rxray target/debug/rxray` |
| trojan 入站 TCP 数据面对拍（回环/域名目标/200KB 双向/客户端半关/目标端口无人监听/默认私网阻断/明文 security none/握手头分三段写/首包 58 字节后再分段写/1MB 双向，10 条） | `python3 testenv/tools/trojan_tcp_diff.py --rxray target/debug/rxray` |
| VLESS 入站 TCP（command=0x01）数据面对拍（回环/域名目标/200KB 双向/100KB 单向下行/客户端半关/目标端口无人监听/未授权 uuid/默认私网阻断，8 条；含拨号失败后补发 2 字节响应头） | `python3 testenv/tools/vless_tcp_diff.py --rxray target/debug/rxray` |
| shadowsocks 传统 AEAD TCP 数据面对拍（三种方法回环/域名目标 ATYP=3/200KB 多分块/客户端半关/目标端口无人监听/密码错误/默认私网阻断/多用户表两种/长度帧与载荷帧分两次写，12 条） | `python3 testenv/tools/ss_tcp_diff.py --rxray target/debug/rxray` |
| VLESS 入站 TCP 互操作对拍（官方服务端+本仓客户端 与 本仓服务端+官方客户端 双向对称：回环/域名目标/200KB/mux 回环/1MB 双向/客户端半关/uuid 未授权/默认私网阻断，8 条） | `python3 testenv/tools/vless_tcp_interop.py --rxray target/debug/rxray` |
| shadowsocks-2022 入站 TCP 互操作对拍（官方服务端+本仓客户端 与 本仓服务端+官方客户端 双向对称：aes-128/256-gcm 与 chacha20 回环/域名目标/200KB/客户端半关/1MB 双向/chacha20 1MB/多用户表（EIH，客户端口令 serverPSK:userPSK）/多用户表 + 表外用户/mux 回环/口令不匹配/默认私网阻断，13 条） | `python3 testenv/tools/ss2022_tcp_interop.py --rxray target/debug/rxray` |
| VMess 入站 TCP 互操作对拍（官方服务端+本仓客户端 与 本仓服务端+官方客户端 双向对称：回环/域名目标/200KB/uuid 未授权/默认私网阻断/aes-128-gcm 加密/客户端半关/1MB 双向/mux 回环，9 条） | `python3 testenv/tools/vmess_tcp_interop.py --rxray target/debug/rxray` |
| socks/http 出站 TCP 互操作对拍（官方服务端+本仓客户端 与 本仓服务端+官方客户端 双向对称：回环/域名目标/200KB 下行/客户端半关/mux 回环/http 入站 mux 回环/mixed 入站 mux 回环/mixed 与 socks 入站 + http 出站 mux 回环，9 条） | `python3 testenv/tools/socks_tcp_interop.py --rxray target/debug/rxray` |
| trojan 入站 TCP 互操作对拍（官方服务端+本仓客户端 与 本仓服务端+官方客户端 双向对称：回环/域名目标/200KB/1MB/客户端半关/mux 回环/口令不匹配/默认私网阻断，8 条） | `python3 testenv/tools/trojan_tcp_interop.py --rxray target/debug/rxray` |
| VMess 入站 UDP 数据面互操作对拍（`command=0x02`；官方服务端+本仓客户端 与 本仓服务端+官方客户端 双向对称：udp 回环/域名目标/连续多包/4KB 大包/默认私网阻断，5 条） | `python3 testenv/tools/vmess_udp_interop.py --rxray target/debug/rxray` |
| trojan 入站 UDP 数据面互操作对拍（官方服务端+本仓客户端 与 本仓服务端+官方客户端 双向对称：udp 回环/域名目标/连续多包/4KB 大包/默认私网阻断，5 条） | `python3 testenv/tools/trojan_udp_interop.py --rxray target/debug/rxray` |
| VLESS 入站 UDP 数据面互操作对拍（`command=0x02`；官方服务端+本仓客户端 与 本仓服务端+官方客户端 双向对称：udp 回环/域名目标/连续多包/4KB 大包/uuid 未授权/默认私网阻断，6 条） | `python3 testenv/tools/vless_udp_interop.py --rxray target/debug/rxray` |
| shadowsocks（传统 AEAD 与 2022）入站 UDP 数据面互操作对拍（官方服务端+本仓客户端 与 本仓服务端+官方客户端 双向对称：aes-256-gcm/chacha20-ietf-poly1305/2022-blake3-aes-256-gcm/2022-blake3-chacha20 各跑 udp 回环/域名目标/连续多包/4KB 大包，另加默认私网阻断，17 条） | `python3 testenv/tools/ss_udp_interop.py --rxray target/debug/rxray` |
| shadowsocks（传统 AEAD）入站 TCP 互操作对拍（官方服务端+本仓客户端 与 本仓服务端+官方客户端 双向对称：aes-128/256-gcm 与 chacha20 回环/域名目标/200KB/1MB/chacha20 1MB/客户端半关/口令不匹配/mux 回环/默认私网阻断，11 条） | `python3 testenv/tools/ss_tcp_interop.py --rxray target/debug/rxray` |
| socks/http 出站 mux 复用对拍（官方服务端+官方客户端为基准、本仓客户端 + 官方服务端为被测：3 条顺序请求载波只建 1 条、子流逐请求开、客户端 mux 日志与官方一致，3 条） | `python3 testenv/tools/mux_outbound_interop.py --rxray target/devthin/rxray` |
| mux 出站载波复用与并发度对拍（握持型后端造长存活子流；socks/http/vless/vmess/ss/trojan 六种出站 concurrency=8 + 20 并发会话只用 1 条载波，socks/http concurrency=129 + 140 会话用 2 条，8 条） | `python3 testenv/tools/mux_concurrency_diff.py --rxray target/devthin/rxray` |
| xudp（UDP over mux）对拍（官方基线 / 本仓客户端 / 本仓服务端三方矩阵：`mux.enabled` 下 UDP 目标走载波上的 xudp 子流，含 xudpConcurrency:8、同会话多包、`xudpProxyUDP443` 的 reject/allow/skip 三态，6 条） | `python3 testenv/tools/xudp_diff.py --rxray target/devthin/rxray` |
| xudp 载波池归属对拍（`xudpConcurrency>0` 时 UDP 走独立的 xudp 载波池、上限用原值；顺序与并发两种节奏下 mux 池与 xudp 池各自的载波条数与官方一致，6 条） | `python3 testenv/tools/xudp_pool_diff.py --rxray target/devthin/rxray` |
| mux 载波建立的客户端两行对拍（vless/vmess/ss/ss2022/trojan：`transport/internet/tcp: dialing TCP to tcp:<server>` 与 `<pkg>: tunneling request to tcp:v1.mux.cool:9527 via <server>`，不带 session id；ss 的 via 带 `TCP:` 前缀、ss2022 的先后顺序相反。五协议数据面/载波数/日志一致，5 条） | `python3 testenv/tools/mux_carrier_log_diff.py --rxray target/devthin/rxray` |
| mux 出站子流半关对拍（客户端 `shutdown(SHUT_WR)` 后官方子流发 END 帧、服务端打 `session N ends.`；本仓原先 shutdown 是空实现，缺这一行。vless/vmess/ss/trojan 出站，4 条） | `python3 testenv/tools/mux_halfclose_log_diff.py --rxray target/devthin/rxray` |
| mux 载波被掐断后残留子流的收尾对拍（vless / vmess / ss / ss2022 / trojan 五协议：3 条存活子流各一行 `failed to fetch all input > ...` 全部一致；`failed to handler mux client connection` 那一行 vless / ss / ss2022 逐字一致，vmess 与 trojan 因载波帧先进内部写队列而缺失，登记为已知差异） | `python3 testenv/tools/mux_carrier_drop_diff.py --rxray target/devthin/rxray` |
| mux 配置面文案对拍（10 组出站 mux 参数边界：缺省/`enabled:false`/concurrency 0、-1、1、极大/`xudpConcurrency` -1、0/`xudpProxyUDP443` 非法/未知键，加 vless、vmess、trojan、shadowsocks 四个协议出站带 mux，各跑 `-test` 与 `-dump`，28 项全一致；官方 `-test` 成功退出时异步 logger 偶发丢 Info/Warning 行，比对失败会重试最多 4 次） | `python3 testenv/tools/mux_config_test_diff.py --rxray target/devthin/rxray` |
| socks / http 出站开 mux 后载波被掐断的收尾对拍（3 条存活子流：3 条 dispatching、3 条 `failed to fetch all input > read tcp <inbound>-><client>`、1 条 `failed to handler mux client connection > proxy/socks|proxy/http: connection ends > write tcp <carrier>-><upstream>`，数据面与 7 行日志全一致，2 条） | `python3 testenv/tools/mux_hop_carrier_drop_diff.py --rxray target/devthin/rxray` |
| mux 子流的大流量与分帧边界对拍（vless/vmess/ss/trojan × 1MB 与 8192 字节跨帧体上限，回显完整一致，8 条） | `python3 testenv/tools/mux_large_stream_diff.py --rxray target/devthin/rxray` |
| xudp 同一 socks 关联多目标对拍（5 个目标全部回显；数据面一致，但官方「首目标一条会话多目标复用」vs 本仓按 (host, port) 拆子流：服务端 received 1/5、new 1/1、hit 0/4，登记为已知差异） | `python3 testenv/tools/xudp_multi_target_diff.py --rxray target/devthin/rxray` |
| mux 载波跑在 ws / httpupgrade / grpc 传输上的对拍（各 3 条请求全回显、载波 1 条、两端日志 4 行一致；非裸 TCP 传输上官方不打 `dialing TCP` 行，本仓同样不打，3 条） | `python3 testenv/tools/mux_ws_transport_diff.py --rxray target/devthin/rxray` |
| xudp（UDP over mux）跑在 ws / httpupgrade / grpc 传输上的对拍（单目标回显、载波 1 条、客户端日志逐行一致，3 条；用单目标避开已登记的多目标拆流差异） | `python3 testenv/tools/xudp_ws_transport_diff.py --rxray target/devthin/rxray` |
| mux 入站侧互操作（官方 xray 当客户端、本仓当服务端：vless/vmess/ss/trojan 四种入站接官方 mux 载波，各 3 条请求全回显、服务端子流请求条数与官方一致；另含官方 xudp 客户端 → 本仓 vless 入站的 UDP 用例，5 条） | `python3 testenv/tools/mux_inbound_interop.py --rxray target/devthin/rxray` |
| 账号 id 的 UUID 规范化对拍（21 种 id 形态 × vless/vmess 入站出站四处：1..=30 字节短名按 UUIDv5 派生、32..=36 逐字节 hex、31/37/空串与 `urn:uuid:`/大括号/空白包裹报 `common/uuid: invalid UUID:`，含 `encoding/hex:` 非法字节与入站两层错误链；三种入口 convert / `-test` / `-dump` 各跑一遍，共 252 项全一致） | `python3 testenv/tools/uuid_normalize_diff.py --rxray target/devthin/rxray` |
| `xray uuid` 子命令 CLI 面（同一批 id 形态走 `-i`，外加缺值/未知 flag/多余位置参数/重复 `-i` 取末次/`-i` 的值为 `-i` 自身/`--help`；无 `-i` 与 `-i ""` 只比 UUIDv4 的 version·variant 位，共 31 项全一致） | `python3 testenv/tools/uuid_cli_diff.py --rxray target/devthin/rxray` |
| 出站拨号失败的重试节奏与错误链对拍（vless / vmess / shadowsocks / trojan 四个出站各指向一个没人监听的端口：`dialing TCP to` 与配套 Debug 行必须出现 5 次（官方把日志放在 `Dial` 内部，退避的每次尝试都打），末行错误链 `failed to find an available destination > common/retry: [..] > all retry attempts failed` 逐字一致；客户端整篇日志归一化后逐行一致，4 条） | `python3 testenv/tools/dial_retry_diff.py --rxray target/devthin/rxray` |
| balancer 的 roundRobin 选路对拍（socks 入站 + 两个 vless 成员：m1 真服务端、m2 死端口，规则全命中 balancerTag；4 次请求的 `taking detour` 序列严格 m1/m2 交替、成败模式一致、失败那次的错误链与 5 次 dialing 计数逐字一致，共 12 次 dialing） | `python3 testenv/tools/balancer_strategy_diff.py --rxray target/devthin/rxray` |
| socks/http 出站 + `mux.enabled` 的 UDP 对拍（官方把 UDP 也交给 `mux.Dispatch`：载波是到 `v1.mux.cool:9527` 的 socks/http CONNECT 隧道、xudp 子流跑在上面；mux 关闭时 socks 出站走独立 UDP ASSOCIATE、http 出站报 `UDP is not supported by HTTP outbound`。四组数据面/载波数/服务端与客户端日志一致，4 条） | `python3 testenv/tools/mux_udp_outbound_diff.py --rxray target/devthin/rxray` |
| mux 入站日志对拍（官方客户端开 `mux.concurrency=8` 打两条请求，官方服务端与本仓服务端各跑一遍：socks/ss/trojan/vless/vmess 五种入站的服务端 mux 日志内容与条数一致，含 `session N ends.` 行，5 条） | `python3 testenv/tools/mux_inbound_log_diff.py --rxray target/devthin/rxray` |
| 运行期非正常路径对拍（socks 方法协商/口令错/BIND/未知命令/非法 ATYP/版本号异常/UDP 未启用、`freedom` 拨号失败、域名解析失败、http 垃圾字节与 407、trojan 垃圾字节、`blackhole`，18 条） | `python3 testenv/tools/runtime_diff.py --rxray target/debug/rxray` |
| routing 规则 `process` / `localOS` e2e（26.12.22 新增的两个匹配字段：本仓此前完全没建模，写了就报 `this rule has no effective fields`。`process` 按 `sys.executable` 的真实路径/文件夹前缀/basename/`self/`/混合列表五种写法验证命中与不命中，`localOS` 验大小写不敏感的 GOOS 命中与永不命中，再加两者与逻辑共 11 条数据面；另有空列表与类型错 4 条报错面，两端逐字一致） | `python3 testenv/e2e/route_process_e2e.py` |
| ws 早期数据（`Sec-WebSocket-Protocol`）e2e（官方 `websocket.Config.Ed`：客户端首包塞进握手头、服务端解码后挂到读侧最前面并回显；本仓此前不认这个头，官方客户端配 `ed` 连本仓会整段丢首包。手工握手只发头不发帧验证回放、非法 base64 忽略且不回显、`/ws?x=1` 仍 101（官方比 `URL.Path`）、`?ed=` 配置剥离 + 四象限互操作，10 条。客户端侧的 `delayDialConn`（首次 Write 才拨号）未实现，本仓只保证数据面等价：握手不带早期数据、官方服务端照常接受，仅少一次往返优化，登记为已知差异） | `python3 testenv/e2e/ws_early_data_e2e.py` |
| balancer `leastPing` 空候选与 `fallbackTag` e2e（官方 `Balancer.PickOutbound`：策略返回空串时，配了 `fallbackTag` 就回落并打 `app/router: fallback to [<tag>], due to empty tag returned`（无 session id、access `->`）；没配则 dispatcher 打 `failed to pick route for <dest> > app/router: balancing strategy returns empty tag` + `default route for <dest>` 并改用 `outbounds[0]`、access `>>`。本仓原先在「全 dead」时随机挑成员、`fallbackTag` 不参与运行期，会随机把流量投给死成员。四个场景（全 dead 落默认出站 / 可达探活按 alive 选 / 出站顺序对调仍选 p1 / 回落 fallbackTag）各跑 rxray 与官方二进制，34 条断言全一致） | `python3 testenv/e2e/least_ping_route.py` |
| 单例 CLI 返回码 e2e | `python3 testenv/e2e/cli_rc_e2e.py` |

前四项提交前在本机跑一遍。端到端 295 条用例，`run_e2e.py` 按 `testenv/e2e_timings.json` 里的历史耗时从长到短派活，CI 上 24 路并行约 3 分钟（实测 135～181 秒，偶发单条并行抖动会 RETRY-PASS 把总时长拉长），串行要四十多分钟，日常只跑跟改动相关的那几条。

CI 只在打 `v*` tag 或手动触发时跑，push 不触发——私有仓库按分钟计费，一次全量十几分钟，每个提交都跑扛不住。要全量回归就去 Actions 里手动起一次。

跑 e2e 时跑器会替你做两件事，别手动拆掉：把 `XRAY_LOCATION_ASSET` 指向 `testenv/bin`（`geoip:cn` 这类规则建配置时就要读数据文件），以及清掉代理环境变量（不然自环请求会跑到真代理上，症状是莫名其妙的超时）。端口怎么在并行分片之间隔开、为什么每条用例要单独一个进程组，这些在 [docs/engineering-notes.md](docs/engineering-notes.md)。

## 国内网络下的镜像

拉依赖只在本地生效，不改仓库文件：往 `~/.cargo/config.toml` 加

```toml
[source.crates-io]
replace-with = "rsproxy-sparse"

[source.rsproxy-sparse]
registry = "sparse+https://rsproxy.cn/index/"

[net]
git-fetch-with-cli = true
```

回滚就是删掉这两段（`[net]` 可保留，它只是让 cargo 走系统 git）。实测（2026-12-26，本机直连）：rsproxy 稀疏索引 0.23 s、crates.io 官方索引 0.57 s、USTC 的 `crates.io-index` 0.22 s；TUNA 的 crates 索引返回 403。rustup 通道镜像（`RUSTUP_DIST_SERVER` 指向 rsproxy / TUNA / USTC）当前分别是 504 / 403 / 404，都不可用，装工具链直接用官方 rustup。

e2e 要用的官方二进制可以走 GitHub 代理下载，失败重试一次即可：

```bash
curl -fsSL -o /tmp/xray.zip \
  "https://gh-proxy.com/https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-64.zip"
```

实测 `gh-proxy.com` 0.92 s、直连 GitHub 1.08 s；`ghfast.top` 当前连不通。

CI 故意不用镜像：runner 在海外，绕到国内反而更慢，依赖已经由 `Swatinem/rust-cache` 缓存。

仓库本身只推 GitHub，没有 Gitee 之类的镜像仓库；要加的话得先有对应的账号与推送凭据。

## 已知限制

- wireguard 出站的用例需要先在 `testenv/wg_interop` 里 `go build` 一个对端出来，缺了会直接失败，这不是实现的问题。
- masque 出站隧道内的 MTU 固定 1280，跟官方 connect-ip 客户端一样；服务端的 MTU 下限也是 1280，所以本端不会发出超过它的包，也就不依赖对端回 ICMP PTB。
- `api adu/rmu` 对 vless、vmess、trojan、shadowsocks 真的生效（shadowsocks 含 UDP 侧的热更新，加人下一个包就通、删人下一个包被丢）。http 与 socks 没有运行期用户表，只改 API 快照。
- 入站用户表按官方的两张 `sync.Map` 复刻（vless/vmess 的键是 `ProcessUUID` 后的 UUID，trojan 是口令的 sha224）：同一个 UUID 挂两个 email 时，认证落在后加的那条上，`rmu` 删掉任一个会让这个 UUID 整条失效，另一个人仍留在 email 索引里被 `inbounduser` 看到、`inboundusercount` 仍算他——官方 26.11.9 实测就是这个行为。只在这两个字节上不同的 UUID（`ProcessUUID` 清掉版本/变体位）视为同一个人，两种写法都能登录。
- `dokodemo-door` 的 `followRedirect` 在 TCP 上完整可用；UDP 侧代码与 `cmsg` 单测都齐了，但要内核在 `REDIRECT` 后回填 `IP_ORIGDSTADDR` / `IPV6_ORIGDSTADDR`，托管 runner 与本机都只给到监听地址本身，所以那个 e2e 段会 SKIP。
- `tun` 的数据面已经接了（Linux 与 Windows 都是），运行时要 `/dev/net/tun` 和 root；`xdrive` 默认打真实 S3 / GDrive，CI 里用进程内的假服务。
- `base64 encode -gzip` / `convert` 里的 gzip 压缩体在**位级**上与官方不同：两边都是 level 9（gzip 头 XFL 都是 2）、解压后 payload 完全一致，但 Go 的 flate 与 flate2 在码长/块边界上的选择不同，压出来字节不等。要对拍就比解压后的内容，别比 base64 串。要位级一致需要移植 Go 的 flate 实现。
- 入站监听的 socket 选项按官方补齐：官方 `transport/internet/system_listener.go` 对每个入站监听无条件 `setReusePort`，所以同一端口可以被多个入站各绑一次（两个 socks 入站同端口，官方打两行 `listening tcp on` 并照常 started）。rxray 在 bind 前同样设 `SO_REUSEADDR` + `SO_REUSEPORT`；端口被**没有** SO_REUSEPORT 的进程占用时依旧是 `address already in use`，与官方一致。
- `listen` 写成绝对路径（或 `@` 开头）时，官方按 Unix Domain Socket 处理并把 `PortList` 置空，结果**没有任何监听、也不报错**（只打 started）；rxray 行为一致：跳过该入站。
- 证书/私钥配对失败（比如把证书同时填进 `keyFile`）官方只打 `[Warning] transport/internet/tls: ignoring invalid X509 key pair > …` 并跳过这对证书、进程照常启动，rxray 同样按 Warning 跳过；区别在后续握手：官方是「没有证书」，rxray 会退回 REALITY 证书路径，两边客户端都会握手失败。
- trojan 入站配 `settings.users` / `clients` 为空（例如只写了 `password` 这种官方不认的键）时，官方照样起监听、连接一律按 `invalid protocol or invalid user` 拒；rxray 早期会直接 `Failed to start: trojan inbound: no clients`，现在与官方一致。
- 弃用提示（`common/errors: The feature … is deprecated …`）按官方时机打在 `app/log: Logger started` **之前**（官方在 `infra/conf` 的 `Build` 里同步写出）。
- `app/log: Logger closing` 这条是官方自己抖的：`Close()` 里 `errors.LogDebug` 之后紧接着关日志句柄，落不落盘取决于异步写协程有没有抢到（实测 file 目标 1/6、Console 3/6 出现）。rxray 固定打一次，对拍工具按「可选行」剔除。
- socks 入站的认证方法只由 `settings.auth`（官方 `SocksServerConfig.AuthMethod`，`"noauth"` / `"password"`，其它值落 default 当免认证）决定，**与 `accounts` 是否配置无关**：只配账号而没写 `auth` 时，官方仍按免认证协商（客户端只提供 `0x02` 会收到 `0x05 0xff` 与 `no matching auth method`）。rxray 已按此对齐，同一个 `accounts` 上客户端把 `0x00` 也列进问候就能正常免认证转发。
- 运行期对拍（`runtime_diff.py`）里有三处按环境噪声归一化，不是实现差异：`freedom` 重试列表 `common/retry: [...]` 里官方会把「同一句解析失败但换了 nameserver」的平台各列一条（本机 `/etc/resolv.conf` 有多个 nameserver 时 2～5 条，rxray 只保留去重后的 1 条）；DNS 错误里的 `on <resolver>:53` 具体是哪台机器每次不同；access 行与带级别日志出自两个异步 logger，相互交错顺序不稳定（工具按多种集比较）。
- xicmp 在 Windows 上只能建 raw、发出去、剥 IP 头解包，无法单机自测：Windows 在 ICMP 层就消费掉 loopback 的 echo request，服务端 raw 收不到，真验收要两台机器。

## 仓库结构

```
src/        内核。proto 是协议，transport 是传输与伪装，conf 是配置解析与转换，
            net 是路由 / DNS / sockopt，obs 是可观测，util 是零碎工具，
            app 是运行期分层，main.rs 只剩模块声明和入口
testenv/    测试台：e2e 用例与探针、配置样例、证书、官方对照二进制的挂载点
docs/       官方文档快照，查字段语义用
examples/   能直接跑的示例配置
scripts/    排查脚本和几个 Go 写的参考实现
vendor/     锁住的依赖，支持离线构建
```

`artifacts/`、`target/`、`dist/`、`testenv/bin/` 是本地工作文件，不进仓库。

## 开发约定

一个改动一条语义化分支（`feat/balancer-roundrobin` 这种），提交即推送；门禁全绿后 `--no-ff` 合回 `master`，合完本地和远端的分支都删掉。

提交说明和文档用中文，代码注释用英文。说某处和官方不一样，得拿得出证据：官方源码的文件行号，或者带时间戳的双侧日志。

## 路线图

- [x] 传输矩阵、TLS 1.3 / REALITY、Vision、Mux、UDP、Hysteria、MASQUE
- [x] curvePreferences 全栈：自研 TCP TLS 支持 P-256/P-384/P-521/X25519 与三种 ML-KEM 混合组；rustls QUIC 栈默认 ring 覆盖经典三组，可选 `rustls-aws-lc-rs` 覆盖 0x11ec/0x11eb、可选 `rustls-p521` 覆盖纯 P-521(0x0019)（见「可选构建特性」）
- [x] socks 出站的原生 UDP ASSOCIATE
- [x] 六类入站与出站 transport 层的流量统计
- [x] vless / vmess / trojan / shadowsocks 的动态用户，以及 `RoutingService/TestRoute`
- [x] tun 与 xdrive 的数据面（Linux / Windows，含系统路由、DNS 接管、WFP 防泄漏）
- [x] `policy.levels` 的 `connIdle` 与 `handshake` 落到数据面
- [x] 同 UUID / 同口令多用户的覆盖与删除语义（后写覆盖认证、删一个连带整个键失效）
- [ ] 真机验收：xicmp 两端 Windows、dokodemo 的 UDP `followRedirect`、tun DNS 接 `systemd-resolved`、WireGuard 的 `warp` 端点（跑法与判定见 `docs/真机验收清单.md`；tun 数据面已由 `tun-smoke.yml` 在 runner 上验过，只剩 DNS 那一半）
- [x] 基线已迁到官方 `v26.12.22`（含出站扁平化 schema、`settings.multiplex`、新版 multiplex 帧协议与 `xudpProxyUDP443` 决策）；此前对 `v26.11.9` 的增量盘点留在 `docs/官方增量-26.11.9之后.md` 作历史记录

## 上游与许可

对齐基线是官方 v26.12.22（commit `cb0b20e`）。基线升级时同步迁了配置 schema、日志文案与数据面行为；后续上游再发新版仍按同样方式逐项对拍。

MIT OR Apache-2.0，见 `Cargo.toml` 的 `license` 字段。
