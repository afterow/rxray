<div align="center">

# rxray

**用 Rust 重写 Xray-core 的可观察行为** — 配置兼容、协议互通、日志逐行对拍，而不是包装官方二进制。

![Rust](https://img.shields.io/badge/Rust-2021-ed6b3a?logo=rust&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows-4a90d9)
![Tests](https://img.shields.io/badge/cargo%20test-879%20passed-2ea44f)
![E2E](https://img.shields.io/badge/e2e-223%20cases-2ea44f)
![Upstream](https://img.shields.io/badge/upstream-v26.11.9-6f42c1)
![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)

</div>

---

## 这是什么

rxray 是一个自研的 Xray 兼容内核，同时提供客户端与服务端。它**不调用官方 Go 二进制**，而是用 Rust 重新实现官方的**可观察行为**：同一份 JSON 配置解出同样的结构、同样的错误链、同样的日志行、同样的线上字节。

对齐对象是官方 **Xray-core v26.11.9**（2026-11-09 发布）。每批改动都要过四项门禁，并用官方二进制做双侧对照。

- 适合：把 Xray 内核嵌进自己的 Rust 应用、在没有 Go 运行时的环境里跑代理、需要可调试可改写的协议实现。
- 不适合：生产环境替代官方内核。当前仍是 alpha，部分行为覆盖仍有缺口。

## 特性

**协议**

| 协议 | 方向 | 说明 |
|---|---|---|
| VLESS | 入站 / 出站 | 含 `settings.fallbacks`、`xver` PROXY protocol |
| VMess | 入站 / 出站 | 标准 AEAD 头、流式分流 |
| Trojan | 入站 / 出站 | `security: none / tls / reality` |
| Shadowsocks | 入站 / 出站 | legacy AEAD 三族 + SS2022 |
| SOCKS5 | 入站 / 出站 | 双向 CONNECT + UDP ASSOCIATE |
| HTTP | 入站 | 明文 / TLS，含响应头改写 |
| Hysteria | 入站 / 出站 | QUIC 承载，UDP 转发语义对齐官方 v2.14.0 |
| MASQUE | 入站 / 出站 | HTTP/2、HTTP/3，含 Basic Auth |
| WireGuard | 出站 | — |

**传输**

`tcp` · `ws` · `httpupgrade` · `grpc` / `gun` · `mKCP` · `XHTTP`（h1.1 / h2 / h3，`stream-one` / `packet-up` / `stream-up`，含 `xmux`、`xpadding`、自定义 placement）· `http`（h2c）

**安全层**

- 自写 TLS 1.3 客户端与服务端（ClientHello、密钥调度、CertificateVerify、Finished 全链路）
- REALITY 双端：`session_id` 密封解封、time window、`shortId`、伪装证书、证书 HMAC 校验
- 套件 1301 / 1302 / 1303，`X25519MLKEM768 (0x11ec)` 混合 key share
- Vision（`xtls-rprx-vision`）双向 padding 编解码

**内核能力**

- 路由：`routing.rules`（domain / ip / port / network / inboundTag / attrs / ruleTag）、balancer、多 vnext 轮询
- DNS：`dns.servers`（UDP / `localhost` / `fakedns` / `tcp://` / `tcp+local://` / `https://` / `https+local://` / `h2c://` / `h2c+local://` / `quic+local://`）、`domainStrategy`（IPIfNonMatch / UseIP）、`dns.hosts`、`dns.script`；`tcp://` 按官方 `internet.Dial` 语义经默认出站拨号，`https://` / `h2c://` 与裸地址（UDP）按 `dispatcher.Dispatch` 走完整路由（带 `+local` 的一律直连）
- DNS 报文尾部的 OPT 与官方一致：`clientIp` 非空时挂 ECS（IPv4 /24、IPv6 /96）；**DoH（`https://` 与 `h2c://`）额外挂一条 EDNS0 padding（code 0xc，长度 `RandBetween(100, 300)` 即 100–299，数据全零）**，UDP / TCP / DoQ 三条上游的 padding 恒为 0（官方同样只有 DoH 填）
- DNS 已核对到的剩余差异（有意保留，未实现）：DoH 的 ClientHello 没有复刻 uTLS `HelloChrome_Auto` 指纹（用自研 TLS 1.3 的默认套件与扩展顺序）；UDP 上游经 dispatcher 时已接代理与 `socks` 出站，`http` 出站（本身无 UDP 语义）仍退回本地直连
- Mux（`common/mux` MuxCool，`command=3`）+ UDP（`command=2`）
- 可观测性：`api` 子命令、stats / metrics、observatory 探活
- 配置工具链：`-test` / `-dump` 解码期校验、`convert json|pb`、build 期 settings 校验

## 快速开始

需要 Rust 1.80+（edition 2021）。

```bash
git clone https://github.com/afterow/rxray.git
cd rxray
cargo build --release      # 产物：target/release/rxray
```

运行：

```bash
./target/release/rxray run -c config.json
```

只校验配置、不启动（与官方 `-test` 语义对齐，错误链逐层打印）：

```bash
./target/release/rxray run -test -c config.json
```

JSON / protobuf 互转：

```bash
./target/release/rxray convert json -c config.json
./target/release/rxray convert pb   -c config.json
```

其它子命令：`version`、`api`、`uuid`、`x25519`、`tls cert|hash|ping|ech`。

### 最小配置

客户端（SOCKS 入站 → VLESS + REALITY 出站）：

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

更多样例见 [examples/](examples/)；按传输、协议、异常场景分类的配置在 [testenv/configs/](testenv/configs/)。

## 质量门禁

本地改完先跑前四项，互操作冒烟按需，数值均为实测：

| 门禁 | 入口 | 规模 |
|---|---|---|
| 编译告警 | `cargo clippy --all-targets -- -D warnings` | 0 warning |
| 代码格式 | `cargo fmt --all --check` | 干净 |
| 单元测试 | `cargo test --all-targets` | 879 passed / 0 failed / 13 ignored |
| 本机回环冒烟 | `python3 testenv/smoke_loopback.py` | 20 / 20（协议：socks→freedom、vless、vmess、trojan、socks-udp、hysteria；传输/特性：vless+tls、vision、ws、ws-early、grpc、xhttp（stream-one/packet-up/stream-up/auto）、httpupgrade；出站链：socks-out、http-out；路由规则：freedom-allow、freedom-block） |
| masque 入站自测 | `bash testenv/scripts/masque_inbound_selfcheck.sh` | 9 / 9（分配、路由、UDP、TCP、ICMP4/6、分片、PTB、TTL） |
| 与官方互通 | `python3 testenv/smoke_interop.py` | 2 / 2（REALITY 双向） |
| 差分对拍 | 官方二进制与 rxray 同配置行为差分管线 | 927 / 927 |
| 配置构建校验 | settings 字段级错误链用例 | 189 / 189 |
| 端到端 | `python3 testenv/run_e2e.py -j 6`（223 条，六分片约 8 分钟；串行约 45 分钟） | 223 / 223（12-06 run 47665660339） |

前五项在提交前本机手工执行。GitHub Actions **只在发版（打 `v*` tag）或手动触发（Actions → CI → Run workflow）时跑**，日常 push 不再触发——私有仓库按分钟计费，一次全量约 12 runner 分钟，每个提交都跑扛不住。

触发后各 job 的分工：`gates` 先打开 `net.ipv4.ping_group_range`、按缓存或官方 release 准备 `xray` 与 geo 数据，再依次执行 fmt / clippy / test / build / smoke（约 3–4 分钟）；`e2e` 直接复用 `gates` 编好的 debug 二进制，六分片并行约 8 分钟，日志作为 artifact 留存；`build`（release 编译 + debuginfo 产物）只在手动触发时跑，发版走下面的 `release-build` 矩阵，不重复编一遍。缓存分三层：`Swatinem/rust-cache` 存依赖与 `target`（debug / release 两套键，只在 master 与 tag 上写）、`actions/cache` 存 `testenv/bin/{xray,geoip.dat,geosite.dat}`（gates 与 e2e 共用）、`setup-python` 按 `testenv/requirements-e2e.txt` 缓存 pip 包。打 `v*` tag 时 `release-build` 构建 linux-amd64 / linux-arm64 / macos-arm64 / windows-amd64 四个平台，`release` job 把产物上传到 GitHub Release。本地只跑单条 e2e 用例，互通冒烟依赖 `testenv/bin/xray` 与外网 REALITY 目标，只在本机跑。

对照基线是官方 release 二进制（放在 `testenv/bin/`，不入库）。差分不是"看起来一样"，而是逐行比对日志与线上字节。后三项的大型测试台依赖 `testenv/run.sh up` 拉起的数百个实例，需要多 GB 内存，不适合在 CI 里跑。

### 冒烟脚本的两个坑（改动 `smoke_loopback.py` 前务必读）

1. **`curl` 不能加 `--noproxy '*'`**：那是「所有主机都不用代理」，会把 `-x socks5h://…` 一起绕过去，请求直接打在本地 http.server 上，于是全部用例都会假阳性通过。脚本统一用 `--noproxy ''` 强制走代理。
2. **服务端 freedom 默认阻断私有地址**：与官方 `getDefaultFinalRule` 一致，服务端 relay 到 `127.0.0.1` 会被 blackhole 30–90 秒。自环配置必须显式 `finalRules: [{"action": "allow", "ip": ["127.0.0.0/8", …]}]`（脚本里是 `SELF_LOOP_ALLOW`）。

### 端到端脚本（`testenv/e2e`）怎么跑

`testenv/run_e2e.py` 跑 223 个独立用例，逐条打印 PASS / FAIL，日志落在 `testenv/artifacts/e2e-logs/`。默认串行（约 45 分钟），`-j 6` 六分片并行约 8 分钟。三条硬约束：

1. **必须注入 `XRAY_LOCATION_ASSET=testenv/bin`**（跑器已自动设）。`geoip:cn` 这类规则在配置构建期就要读 `geoip.dat`，默认找可执行文件同级目录，`target/debug/` 下没有，直接 `-test` 报 `failed to open geoip.dat`。
2. **跑前清掉代理环境变量**（跑器已自动清）。容器里的全局 `http_proxy` 会让脚本内自环的 HTTP 请求走到外部代理，表现成莫名其妙的超时。
3. **每条用例单独放进一个进程组，跑完整组回收**（跑器已自动做）。这些脚本用固定端口，上一条没退干净，下一条就报「监听失败」——这个假失败很迷惑，实际代码没问题。并行分片靠进程组隔离，不会互相误杀。

另外两条 DoH/DoQ 用例依赖 python 包：`doh_h2c_e2e.py` 要 `h2`，`doq_e2e.py` 要 `aioquic`，跑之前先 `pip install -r testenv/requirements-e2e.txt`（CI 也按这份清单装，并据此缓存 pip 包）。缺包时这两条会打印 SKIP 并以 0 退出，不会把 e2e 卡红。

并行跑（`-j N`）时的端口是这样隔开的，三层各管一类问题：

1. **分片窗口管「现取端口」**。绝大多数用例的 `free_port()` 是「`bind(..., 0)` 拿端口 → `close()` → 稍后再 bind」，内核会把刚释放的端口优先再分配给别的进程，`-j 4` 下两条用例经常拿到同一个号。跑器给每个分片注入 `E2E_PORT_BASE/E2E_PORT_SPAN`（27000 起、每片 350 个），`testenv/e2e_site/sitecustomize.py` 前置进 `PYTHONPATH` 后接管 `bind(..., 0)`，端口只在本片窗口内取；窗口内用 `$TMPDIR` 下的文件游标 + `flock` 分配，同一条用例起的几个 python 子进程也不会互相踩。不注入时行为完全不变。
2. **端口指纹管「写死端口」**。还有一大批用例的端口是常量（`masque*`/`xhttp*`/`hysteria*` 的 39xxx、`dns_log_e2e.py` 的 18533/15373）：跑器启动时扫出每条用例的固定端口集合（常量、5 位数实参、`E2E_PORTS` 区间），集合有交集的用例不同时跑，其余照常并行——223 条里 140 条完全不冲突，平均冲突度 1.34，实测没牺牲并行度。
3. **`ip_local_reserved_ports` 管「固定端口 vs 客户端源端口」**。用例固定端口几乎全在 32768–39999，正好落在内核临时端口池 32768–60999 里，并发一多，监听 bind 就会撞上某个已存在连接的源端口（`Address already in use`），串行复跑又好了。CI 的 `e2e` job 跑前 `sudo sysctl -w net.ipv4.ip_local_reserved_ports="32768-39999"` 把这段从临时池里保留出去（写不进去就退回把 `ip_local_port_range` 抬到 40000 起）；本地开发机 `/proc/sys` 只读时跑器会打一行警告，不影响跑。

层与层之间还补了两处容易漏的：

- **显式起点的 `free_port(start, span)`**：另外 31 条用例的 `free_port` 是「从固定起点往后扫」，`bind(..., 0)` 的窗口接管对它无效，各分片会扫到同一批端口。注入 `E2E_PORT_BASE` 时这些 `free_port` 改走 `bind(..., 0)`（落回本片窗口），串行时保持原逻辑。
- **启动等待改成等端口真的监听**：`time.sleep(1.5)` 这种固定等待在 4 并行下不够，官方二进制起慢一点就变成「连不上」——症状和端口撞车一样（并行 FAIL、串行复跑 PASS）。`testenv/e2e/_wait.py` 读 `/proc/net/{tcp,udp}` 看端口是否进 LISTEN/已绑定，不建立连接，所以不会往被测进程的访问日志里多写行、影响断言。

跑器仍保留「并行阶段失败就串行复跑一次」的兜底，但日志分开写：并行阶段 `<name>.log`、复跑 `<name>.retry.log`，不再出现复跑把真失败输出覆盖掉、只剩一片 PASS 的情况。

另有 16 个文件不参与：`dns_outbound/dns_server/tls_www/_ipv6_required/_local_ip` 是被 import 的公共模块，`fbprobe/fbtest/udp_echo/udp_echo_delay/udp_probe/vmess_replay/vmess_tee/ss_udp_reuse/xhttp_limits` 是需要外部 rig 或命令行参数的探针，`bisect_debug/cli_contract` 是交互式排查工具。

### 已知限制

- `wireguard` 出站用例需要先 `cd testenv/wg_interop && go build -o /tmp/wg_go_peer .`；缺这个外部对端时该条直接失败，不是实现问题。
- `testenv/run.sh up` 那套 243 实例的大测试台需要多 GB 内存，本机 3G 可用内存跑不动；日常回归用 `testenv/run_e2e.py` 即可。
- masque 出站隧道内的 MTU 固定 1280（与官方 connect-ip 客户端一致）。服务端 `masqueSettings.mtu` 下限也是 1280，本端发不出超过它的包，也就不依赖对端回 ICMP PTB —— smoltcp 不做 PMTUD。
- `api adu/rmu` 目前对 **vless / trojan / vmess** 入站接上了运行期用户表；shadowsocks 仍走「只改 API 快照」的旧路径，`adu` 打印成功但监听侧不生效（官方也实现了 `UserManager`）。要补的话按同一套注册表照搬即可，缺的是它的认证键（按 PSK）。
- 同一 UUID 挂多个用户的边界还没对齐：官方 vless/vmess 的 validator 按 uuid（vmess 是派生的 cmdkey）做认证索引，删掉其中一条时共用同一 uuid 的另一条也会一起失效；rxray 按 email 只删一条，另一条仍能通过。
- `dokodemo-door` 的 `followRedirect` 只解析、运行期不生效：官方会把它翻成 `receiverSettings.receiveOriginalDestination`，再给监听 socket 上 `IP_TRANSPARENT` + `SO_ORIGINAL_DST`（无 root 时官方只打一条 `failed to set IP_TRANSPARENT` 然后照常监听）。所以 `xray convert pb` 对含 `followRedirect` 的配置，rxray 的 `ReceiverConfig` 会少一个字段，`lsi` 也看不到它；这条要等透明代理整套（root/iptables 环境）再补，目前不动。

## 仓库结构

```
src/            内核实现，按功能分组的模块树（176 个 .rs 文件，main.rs 在根）
  proto/        代理协议：出入站编解码与数据面（30）
  transport/    传输与伪装：TLS/QUIC/H2/H3/WS/gRPC/KCP/XHTTP/MASQUE/finalmask（42）
  conf/         配置解析、格式转换、合并与 CLI 帮助（13）
  net/          路由、DNS、geo 数据、sockopt 与嗅探（13）
  obs/          流量统计、expvar、stats gRPC 与日志落地（6）
  util/         随机数、时长解析、KDF 与 session id（5）
  app/          运行期分层，从原单文件 main.rs 拆出（24，见下）
  main.rs       模块声明、全局预导入与 fn main()
testenv/        对照测试台（官方二进制 + 探针 + 互通台）
  e2e/          端到端用例与探针脚本（223 条用例的执行体）
  scripts/      独立验收脚本（masque 系列 *.sh）
  configs/      配置样例，按传输 / 协议 / 异常场景分类
  certs/        自签证书与密钥
  bin/          官方对照二进制挂载点（不入库）
  run.sh        互通台启动脚本（up / down）
  smoke_loopback.py  本机自环冒烟：20 条用例（协议 / 传输 / 出站链 / 路由规则），不依赖官方二进制
  smoke_interop.py   与官方 Xray 的双向 REALITY 互通冒烟
docs/           文档目录，只保留官方文档快照
  xray-docs-next/         官方文档快照，用于字段语义对照
scripts/        运维与调试脚本
  lab/          协议解码、二分与 one-shot 排查脚本（9 个 python）
  oracle/       密钥派生等算法的 Go 参考实现，用于对照取值
examples/       可直接使用的示例配置与 cargo example
assets/         protobuf schema 等静态资源
vendor/         vendored crate，支持离线构建
```

`artifacts/`（日志、探针、打包产物）、`target/`、`dist/`、`testenv/bin/` 是本地工作文件，已在 `.gitignore` 排除，不随仓库分发。

`src/app/` 的分层（`main.rs` 只保留模块声明、全局预导入与 `fn main()`）：

| 模块 | 职责 |
| --- | --- |
| `stream` | 传输流统一读写包装 |
| `log` | 日志级别、时间戳、监听行与告警队列 |
| `cli` / `loader` / `validate` | 命令行、配置加载与构建期校验 |
| `boot` / `run` / `runserver` | 启动、运行期总装配与服务端主循环 |
| `inbounds` / `dispatch` / `serve` | 入站服务端、连接分派与单连接入口 |
| `outbound` / `proxies` / `transport` / `udp` / `udpdirect` | 出站实例、传输拨号与 UDP 转发 |
| `router` / `socksout` / `observatory` / `dnsconf` | 路由上下文、socks 中继、健康观测与 DNS 配置 |
| `tests` | 单元测试（110 条） |


## 兼容性与上游跟踪

- 对齐基线：官方 **v26.11.9**。
- 上游动态：官方 master 已领先该 tag 49 个提交（最新 2026-11-30），其中 `#7505` 移除各出站 legacy 嵌套配置格式属破坏性变更。是否迁移基线仍在评估。

## 文档

| 文档 | 内容 |
|---|---|
| [docs/](docs/) | 文档总索引，先看这里 |
| [docs/xray-docs-next/](docs/xray-docs-next/) | 官方文档快照，用于字段语义对照 |

## 开发

```bash
cargo test                 # 单元测试
cargo build --release      # release 构建（差分对拍用）
cargo build                # debug 构建（e2e 依赖 target/debug）
```

约定：

- 一批改动 = 一个语义化分支（`<类型>/<范围>-<做什么>`，如 `feat/balancer-roundrobin`、`docs/readme-refresh`），提交即推送，门禁全绿后 `--no-ff` 合回 `master`，合完删掉分支（本地与远端都删）。
- 日常提交只在本机跑 fmt / clippy / 单测 / 冒烟 + 相关的那几条 e2e；CI 只在发版 tag 或手动 dispatch 时跑，需要全量回归就在 Actions 里手动起一次（六分片约 8 分钟）。
- `policy.levels.<level>` 的 `handshake` / `connIdle` / `uplinkOnly` / `downlinkOnly` / `bufferSize` 已能解析并按官方 `SessionDefault()`（60s / 300s / 1s / 1s / 512KB）取缺省；数据面只用了 `connIdle`（socks UDP 关联空闲回收）。TCP 隧道**故意**不加超时：官方把这些值交给 `signal.CancelAfterInactivity`，但取消 context 打断不了阻塞读，实测 `connIdle: 1` 下静置 2.5s 后照样收发（`testenv/e2e/policy_conn_idle_e2e.py` 双侧对照），多做一层「静置就断」反而不一致。
- API 两种写法都支持：rxray 扩展的 `api.listen`，以及官方写法（`dokodemo-door` 入站 + routing 把 `inboundTag` 指到 `outboundTag: "api"`，`api.tag` 可改名）。后者由内置 gRPC handler 直接接管该入站，不再走 dokodemo 拨号。
- 流量统计口径与官方一致：`inbound` 含协议握手/请求/成功应答字节（socks 一次 5 字节回环两侧都是 uplink 18 = 3+10+5、downlink 17 = 2+10+5），`outbound` 记 transport 层真实字节并实时累加（见下）；`api statsquery` 的零流量条目与 proto3 省略 `value` 也已对齐。`http` 入站也已对齐（一次 CONNECT + 5 字节回环两侧都是 64/44）。`vless` 入站也已对齐：明文 RAW 请求头 26 字节（IPv4 目标）计入 uplink，一次 5 字节回环两侧都是 31；官方下行因 `CopyRawConn` 的 splice 零拷贝路径不计（实测为 0），rxray 记 payload 5。`vmess` 入站也已对齐：uplink 从 16 字节 authID 起算，含长度密文(18) + nonce(8) + 密文请求头；downlink 含响应头。由于 vmess 客户端带随机 padding（header 0..15、`globalPadding` 时 body 每块 0..512），上行字节数天然不可精确预测，e2e 以「含协议头」为判据（`testenv/e2e/vmess_inbound_stats_e2e.py`）。`trojan` 入站也已对齐（请求头明文、长度确定：56 字节 hex 密码 + CRLF + cmd + atyp + addr + port + CRLF，IPv4 目标为 68 字节），一次 5 字节回环两侧都是 73/5。`shadowsocks` 入站也已对齐：它是加密协议，官方 `stat.CounterConnection` 记的是 socket 上的原始字节（salt、每块的长度字段与 AEAD tag、ss-2022 的随机 padding 全算），`2022-blake3-aes-128-gcm` 一次 5 字节回环 downlink 稳定 80、uplink 因客户端随机 padding 在 319～969 之间浮动（下界 salt 16 + 块 2+16+12+16 = 62）；legacy `aes-128-gcm` 上行确定 96，官方下行因 splice 为 0、rxray 记 55。rxray 在 socket 层按方向计数并在连接结束时入库，同时让 dispatcher 跳过这些 tag 的 payload 记账（`testenv/e2e/shadowsocks_inbound_stats_e2e.py`）。至此 socks / http / vless / vmess / trojan / shadowsocks 六类入站的统计口径都已与官方对齐。

- 出站统计口径（`outbound>>>tag>>>traffic>>>*`）也已对齐。官方在 dispatcher 的 `getLink` 上给连接套 `SizeStatWriter`，所以数值是**实时**的（长连接期间 `api statsquery` 就能看到），并且记的是 transport 层真实字节。rxray 原先在连接结束时一次性入库、只算明文 payload，导致三类代理出站的计数全是 0；现在 `vmess` / `shadowsocks` 把 `stats::outbound_meter` 包在拨号得到的 socket 上（写=uplink、读=downlink，每块立即入库），`trojan` / `vless` 的明文请求头长度确定，直接补记 68 / 26 字节（IPv4 目标），上下行循环按 socket 字节累加。对拍判据是「出站上行 == 服务端入站上行」的守恒关系：一次 5 字节回环 rxray 记 `trojan` 73/5、`vmess` 189/62、`ss-2022` 74～973/80，服务端看到的入站数字完全一致；官方自身因为上行 `CopyRawConn` splice 反而常记 0（trojan 就是 0/5），这点与官方自查一致（`testenv/e2e/outbound_stats_e2e.py`）。

- ss-2022 首包随机填充也已对齐。官方 `WriteTCPRequest` 在首批载荷不足 900 字节时，往可变头里塞 `IntN(900)+1`（1～900）字节**全零**填充；rxray 原先填的是 `16 + rand % 48`（16～63）且内容是随机字节，长度分布与内容都不对，抗审查时的首包长度指纹因此不同。现在按官方取值，一次 5 字节回环的上行变成 `73 + padLen` 即在 74～973 之间随机（12 条独立连接采样全部落在区间内、取值分散、且与服务端入站逐条守恒，见 `testenv/e2e/ss2022_padding_e2e.py`）。UDP 侧的规则不同：官方 `ClientUDPSession.EncodePacket` 只在**目标端口 53**（DNS）且载荷不足 900 时填 `IntN(900)+1` 字节全零，其余目标恒为 0，服务端回包的填充字段也恒为 0。rxray 原先 UDP 的 padlen 写死 0，现在按官方条件填充：payload 固定 12 字节时，非 53 目标的密文恒为 62 字节，53 目标落在 63～962（`testenv/e2e/ss2022_udp_dns_padding_e2e.py` 在客户端与服务端之间插 UDP 长度记录器，双侧 12 次采样都随机分布、跨度 > 300，非 DNS 目标两侧同为 62）。

- VLESS Encryption 出站的统计也改到 transport 层。`mlkem768x25519plus.*` 的记录层跑在后台 pump 里，对外只有一条明文 duplex，早先按「明文 payload + 26 字节请求头」记账，一条 5 字节回环只记 31/7，而服务端实际看到 3KB 级（ML-KEM 768 握手就有 4KB 量级）。现在 `outbound_meter` 包在握手之前，握手与每条记录的 5+16 字节开销一并计入，判据仍是「出站 uplink/downlink == 服务端入站」，两侧逐字节守恒（`testenv/e2e/vless_enc_outbound_stats_e2e.py`）。

- socks UDP ASSOCIATE 的统计按官方分成两层：**入站在 UDP socket 上计**（读到多少字节算多少，含 socks UDP 头 10 字节，控制连接的握手也记在同一条入站上），**出站只计载荷**（dispatcher 的 udp link 包在剥掉 socks 头之后）。一条 5 字节 `hello` 回环：入站 28/32、freedom 出站 5/10；多包按包累加（13 + 3×15 / 12 + 3×20），且计数跟着逐包路由走——UDP 目标被规则指到 `alt` 出站时，`outbound>>>alt` 有值、`direct` 保持 0（`testenv/e2e/socks_udp_stats_e2e.py`）。
- observatory 的 dead 行内层错误分两层，取决于请求**有没有写出去**。官方 `http.Client` 走 `persistConn`：请求已写出、之后读响应失败时，错误前面带 `net/http: HTTP/1.x transport connection broken: `（`readLoop` 的包装）；请求根本没写出去（对端已经关闭）时是裸的 `io: read/write on closed pipe`（`writeLoop` 直接返回）。rxray 原先两种都报裸文案，CI 上 masque 的 CONNECT-IP 隧道建立失败就少一层前缀。现在 `write_and_first_block` 把写阶段和读阶段分开上报，读阶段补前缀。这条链官方自身是竞态（本机 hysteria / ss / socks 是裸的，CI 的 masque 带前缀），所以两条用例在比对时把这层前缀归一化（`testenv/e2e/observatory_proxy_dead_e2e.py`、`testenv/e2e/observatory_proxy_e2e.py`）。

- `api router test`（`RoutingService/TestRoute`）也已实现。官方 `TestRoute` 直接调 `router.PickRoute`：命中规则回显上下文并带 `OutboundTag`，命中 `balancerTag` 时 `OutboundTag` 是轮转选出的**成员**（`OutboundGroupTags` 保持空），一条规则都没命中则返回 status 2 + `common: not enough information for making a decision`（无响应体），`FieldSelectors` 按前缀匹配字段名（`ip` 同时选中 ip_source/ip_target/ip_local）。官方 `routing.Context` 的 `TargetDomain` 与 `TargetIPs` 是两份独立字段，所以 Router 新增 `route_with_rule_ip`：普通连接路径两者同源、行为不变，只有 `TestRoute` 这类只带上下文的调用分别指定；`routing.script` 的 `target_domain` 也改成按 host 是否为 IP 判断（`testenv/e2e/api_testroute_e2e.py`，双侧 62 条断言）。

- `api` 的 `lsi` / `lso` / `lsrules` 与 `xray convert pb` 现在都跟官方逐字节一致，这条路径上补齐了三处：`freedom` 的 `fragment` 与 `noises` 之前在 pb 里根本没实现（配置里带一项，`xray convert pb` 就报 `freedom settings.fragment 暂未实现`）；`dokodemo-door` 不写 `network` 时官方 `NetworkList.Build()` 给 `[TCP]`，rxray 不写这个缺省，`lsi` 里就少 `allowedNetworks`；官方结构里已经删掉的键（http 的 `timeout`、socks 的 `clients`）Go 的 `json.Unmarshal` 直接忽略，rxray 的严格校验却当「未实现」报错。最后一条后果比单点报错重：`ApiState::from_raw` 靠 `build_config` 生成快照，一处失败就整体早退，`lsi`/`lso`/`lsrules` 全回 `{}`、`bi` 报 `cannot find tag`、`inboundusercount` 报 `handler not found`，全是没提示的空结果。`fragment` 的 `packets: "tlshello"` 固定成 `packetsTo=1`、`length`/`interval` 必填，`noises` 的 `rand`/`str`/`hex`/`base64` 四种 `type` 与 `applyTo` 归一（缺省 `ip`）都按官方 `ParseNoise`，报错文案逐字对齐（`testenv/e2e/api_list_e2e.py`，25 条断言）。

- `xray api adi` 现在真的会监听。官方 `handlerServer.AddInbound` 只做两件事：`AddHandler` 进 inbound manager，manager 立刻 `Start()` 该 handler，所以端口当场可连；rxray 早先只把条目塞进 API 快照（`lsi` 里能看到 `tag`，端口没人听），`adi` 等于写了个假的。现在 `run` 把启动时那段入站监听循环抽成 `spawn_inbound_listeners(ctx, cfg, inb, api_gateways, dynamic)`，`run` 与 api 两侧共用：socks / http / dokodemo 这类直接起监听任务，vless / vmess / trojan 走 `runserver::run_server` 子服务（要复制出站与路由，`ApiState` 因此多存一份 `Arc<Config>`）；`rmi` 会 `abort` 掉对应任务，端口真的释放，同 tag 可以重新 `adi`。配套两处对齐：`adi` 的参数是**文件**（`stdin:` 也行）而不是 JSON 字符串，`--server` 必须排在位置参数前面（Go `flag` 遇首个位置参数即停）；构建失败按官方两层包装 `infra/conf: failed to load inbound detour config for protocol <p> > ...` / `infra/conf: failed to build inbound handler for protocol <p> > ...`。另外 pb 里入站用户字段叫 `users`、配置文件里叫 `clients`，`config_from_pb` 之前把 `users` 原样吐回配置，导致 `adi` 一个带用户的 vless/vmess/trojan/ss 入站起来就报 `no valid clients`，现在四个入站解析器都输出 `clients`（`testenv/e2e/api_dynamic_inbound_e2e.py`，双侧 39 条断言）。

- `xray api adu/rmu` 对 **vmess** 入站也真的生效了（批次 474），顺带补了两处 API 输出。其一，`is_user_manager()` 之前只认 `proxySettings.users`，而 vmess 的 `inbound.Config` 里这个重复字段叫 `user`，于是 `adu` 一直被回成 `app/proxyman/command: proxy is not a UserManager`——现在两种键都认。其二，`inbounduser` 之前吐的是 `xray.proxy.vless.Account`；官方是 `vmess.MemoryAccount.ToProto()` 的形状：typed 名 `xray.proxy.vmess.Account`、必带 `securitySettings.type`、非空时带 `testsEnabled`。两个细节容易错：(a) `securitySettings.type` 不是配置原文，官方在 `AsAccount()` 里就按 `GetSecurityType()` 归一过，`auto`/`none`/`zero` 全部落到具体算法（x86_64 上 AES128_GCM，无 AES 硬件加速的架构 CHACHA20_POLY1305）；(b) `testsEnabled` 也不是原文透传，`AuthenticatedLength` 后面固定补一个 `|`，`NoTerminationSignal` 再追加。另外 vmess 的错误前缀是 `proxy/vmess/inbound:`（官方 `Handler.AddUser` 在 inbound 层），不是 `proxy/vmess:`。`testenv/e2e/api_vmess_user_e2e.py` 24 条断言，连通性用官方 xray 当客户端（socks 进、vmess 出）直接验「换个 UUID 还穿不穿得过去」。
- `xray api adu/rmu` 对 **trojan** 入站同样是真的生效（批次 473）。官方 `trojan.Validator` 也是 `UserManager`，内部是两个 `sync.Map`（按 password 的 `sha224` 做 key、按小写 email 建索引），`adu` 加完 password 当场能过认证、`rmu` 删完当场被 `proxy/trojan: not a valid user` 拒。rxray 照 vless 那套把 trojan 入站的用户表（`Arc<RwLock<Vec<TrojanUser>>>`）登记进进程级注册表，监听循环每条连接取快照。语义差异照抄官方：`Add` 只在 email 非空且重复时报 `User <email> already exists.`，email 为空照存不报错；`Del` 空 email 报 `Email must not be empty.`、找不到报 `User <email> not found.`；同 password 换 email 按 key 覆盖整条用户（原来的 level 也一并丢）。`GetAll`/`GetCount` 遍历的是 email map，所以**没有 email 的用户既不出现在 `inbounduser` 里、也不计入 `inboundusercount`**（这点与 vless 的 users map 不同）。错误前缀也按快照里的 typed 名精确到 `proxy/trojan:`（原来按形状猜会退化成 `proxy/inbound:`）。`testenv/e2e/api_trojan_user_e2e.py` 25 条断言（手写 trojan 请求头 `hex(sha224(password))` 直接验证「换个密码还能不能上去」，含 `adi` 动态入站与无 email 用户不计数）。
- `xray api adu/rmu`（`AlterInbound` 的 `AddUserOperation`/`RemoveUserOperation`）现在对 **vless** 入站真的生效。官方 `handlerServer.AlterInbound` 拿到 handler 后调 `UserManager.AddUser/RemoveUser`，改的是 validator，所以加完的用户当场能登录、删掉的当场被 `invalid request user id` 拒掉；rxray 早先只往 API 快照的 `proxySettings.users` 里塞一条，监听循环用的还是启动时那份 `Vec`，`adu` 打印「result: ok」却毫无作用。现在 vless 入站把自己的用户表（`Arc<RwLock<Vec<VlessUser>>>`）登记到进程级注册表，`run` 与 `adi` 两条路径都登记，监听循环每接一条连接取一次快照（读锁不跨 `await`，改表不影响进行中的连接）。连带把官方那层语义分开：`lsi` 读 handler 的静态 `ProxySettings`，`adu` 之后**看不到**新用户；`inbounduser`/`inboundusercount` 读 validator，**能**看到。rxray 原来两者共用一个快照，`adu` 一改就把 `lsi` 也带偏了。错误文案逐字对齐：`proxy/vless: User <email> already exists.` / `proxy/vless: User <email> not found.` / `proxy/vless: Email must not be empty.`（校验大小写不敏感，同 uuid 不同 email 按官方覆盖、不报错）。`testenv/e2e/api_alter_user_e2e.py` 25 条断言（手写 VLESS 明文请求头直接验证「换 UUID 还能不能上去」，含 `adi` 动态入站组合）。

- 行为差异必须有证据：官方源码位置或带时间戳的双侧日志。
- 提交说明与文档用中文，代码注释用英文。

## 路线图

- [x] 传输矩阵、TLS 1.3 / REALITY、Vision、Mux、UDP、Hysteria、MASQUE
- [x] socks 出站原生 UDP ASSOCIATE
- [x] 流量统计口径（socks / http / vless / vmess / trojan / shadowsocks 六类入站 + 出站 transport 层实时累加）
- [x] API 多用户策略（vless / vmess / trojan 的 `adi` / `adu` / `rmu`，`RoutingService/TestRoute`）
- [ ] 多用户策略长尾：shadowsocks 的 `adu` / `rmu`、同 UUID 多用户的删除语义
- [ ] `policy.levels` 其余超时字段落到数据面（TCP 隧道按官方实测有意不加）
- [ ] `tun` 用户态数据面（需 `/dev/net/tun`）、`xdrive` 数据面（需 Google 凭据）
- [ ] 官方 master 增量跟进（待基线与迁移决策）

## 许可

MIT OR Apache-2.0，见 `Cargo.toml` 的 `license` 字段。

---

**免责声明**：本项目用于协议实现研究与自有环境部署，请在符合当地法律法规的前提下使用。