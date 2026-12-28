# API 参考

rxray 是二进制 crate（`[[bin]] name = "rxray"`），没有对外库 API。真正稳定的接口只有三样：**命令行**、**配置文件**、**gRPC API**。本文按这三层列接口，最后给出源码模块索引和本地生成 rustdoc 的方法。

基线：`master`，对应提交 `c3837ae`。每个条目都回到源码核过，不是抄官方文档。

## 1. 命令行

入口在 `src/app/cli.rs` 的 `Command` 枚举，帮助文本逐字对齐官方 26.12.22，存在 `src/conf/cmdhelp.rs` 与 `src/conf/cmdhelp_api.rs`。

| 命令 | 参数 | 作用 |
| --- | --- | --- |
| `run` | `-c <file>`、`-confdir <dir>`、`-format <json\|jsonc\|yaml\|toml>`、`-test`、`-dump` | 启动代理。`-test` 只校验不启动，`-dump` 打印合并后的配置 |
| `version` | — | 版本号 |
| `convert pb` | `-outpbfile <file>`、`-debug`、`-type` | JSON 配置转 protobuf |
| `convert json` | `-type`、`[stdin:]` | protobuf 转回 JSON |
| `api` | `adi`/`ado`/`adu`/`rmi`/`rmo`/`rmu`/`lsi`/`lso`/`inbounduser`/`inboundusercount`/`sib`/`bi`/`bo`、`stats` 系列、`adrules`/`rmrules`/`lsrules`、`restartlogger` | 通过 gRPC 改运行中的实例（`src/obs/api_cli.rs`） |
| `uuid` | `-i <text>` | 生成或把字符串映射成 UUID |
| `x25519` | `-i <key>`、`--std-encoding` | 生成 X25519 密钥对 |
| `wg` | `-i <key>` | WireGuard 密钥派生 |
| `mlkem768` | `-i <seed>` | ML-KEM-768 密钥对（VLESS Encryption 用） |
| `mldsa65` | `-i <seed>` | ML-DSA-65 密钥对 |
| `vlessenc` | — | 生成 VLESS Encryption 的 `decryption` 串 |
| `tls cert` | `-domain`、`-name`、`-org`、`-ca`、`-json`、`-file`、`-expire` | 自签证书 |
| `tls ping` | `-ip <ip> <domain>` | 握手并打印证书链与 ALPN（带 Chrome 指纹） |
| `tls hash` | `-cert <cert.pem>` | 打印证书哈希 |
| `tls ech` | `--serverName`、`--pem`、`-i <keys>` | ECH 密钥 |
| `base64 encode` / `decode` | `-gzip`、`<file\|-\|stdin:>` | 标准 base64 编解码 |

`run` 不带 `-c` 时的查找顺序（`src/app/cli.rs` 的 `discover_config`，`run` 与 `-test` 会打印 `Using …` 行到 stderr，`-dump` 不打印）：`-confdir` 目录 → `$XRAY_LOCATION_CONFDIR` 目录 → 当前目录 `config.{json,jsonc,toml,yaml,yml}` → `$XRAY_LOCATION_CONFIG/config.json` → 都没有就从 stdin 读。`-confdir` 会把目录里所有配置文件合并（`src/conf/mergeconf.rs`）。

## 2. 配置文件

顶层键（`src/conf/config.rs` 的 `Config`）：

| 键 | 类型 | 说明 |
| --- | --- | --- |
| `inbounds` | 数组 | 入站。`null` / 元素为 `null` 按空处理 |
| `outbounds` | 数组 | 出站，同上 |
| `routing` | 对象 | 路由规则、balancer、`domainStrategy`。`routing.script` 走 Lua（`src/net/route_script.rs`） |
| `dns` | 对象 | DNS 服务器、hosts、`queryStrategy`。`dns.script` 走 Lua（`src/net/dns_script.rs`） |
| `api` | 对象 | 内置 gRPC 管理接口，`listen` + `services` |
| `metrics` | 对象 | expvar/HTTP 指标端点 |
| `stats` | 对象 | 出现即开启计数器；不写就只有实时数据、没有累计 |
| `policy` | 对象 | `levels` 超时与缓冲。当前只有 `connIdle` 落到数据面（DNS 出站） |
| `log` | 对象 | 只消费 `loglevel`，其余字段接受但不生效 |
| `observatory` / `burstObservatory` | 对象 | 被动/主动探测 |
| `reverse` | 对象 | 已移除特性，出现即报错 |
| `transport` | 对象 | 全局传输配置已移除，空对象放行、有键报错 |
| `version` | 对象 | `min` / `max` 核心版本门槛 |
| `fakeDns` | 对象或数组 | 假地址池，供 `dns.servers: ["fakedns"]` 与 `destOverride` 使用 |

格式：JSON、JSONC（带注释）、YAML、TOML，由 `-format` 或扩展名判断。配置里的 `"$schema"`、尾部逗号、`//` 注释都容忍。

校验与查看：`rxray run -test -c x.json` 只跑一遍构建期的全部检查；`rxray run -dump -c x.json` 打印合并/规范化后的配置。

protobuf 侧的支持面见 `src/conf/pb2conf.rs`，目前 `convert json` 明确拒转的写法还有 15 处，集中在 xdrive 的部分键与少数传输子项。

## 3. gRPC API

服务注册在 `src/obs/api.rs`，与方法名逐字对齐官方 proto。

| 服务 | 方法 |
| --- | --- |
| `xray.app.stats.command.StatsService` | `GetStats`、`QueryStats`、`GetStatsOnline`、`GetStatsOnlineIpList`、`GetAllOnlineUsers`、`GetUsersStats`、`GetSysStats` |
| `xray.app.proxyman.command.HandlerService` | `AddInbound`、`RemoveInbound`、`AlterInbound`、`ListInbounds`、`GetInboundUsers`、`GetInboundUsersCount`、`AddOutbound`、`RemoveOutbound`、`ListOutbounds` |
| `xray.app.router.command.RoutingService` | `ListRule`、`AddRule`、`RemoveRule`、`TestRoute`、`GetBalancerInfo`、`OverrideBalancerTarget` |
| `xray.app.log.command.LoggerService` | `RestartLogger` |

用户表的形状：vless 与 vmess 共用一张表（按注册时的协议标记形状），trojan 独立一张；shadowsocks 没有用户表，`GetInboundUsers` 返回空。

## 4. 源码模块

`src/` 下 198 个文件、约 16 万行，分七层。下表的「文件数/行数」是当前基线的实测值。

| 模块 | 文件 | 行数 | 职责 | 主要文件 |
| --- | --- | --- | --- | --- |
| `app` | 31 | 25.6k | 启动、配置装载、入站/出站装配、路由调度、DNS 客户端、校验 | `run.rs`、`runserver.rs`、`dispatch.rs`、`router.rs`、`validate.rs`、`dnsconf.rs`、`udp.rs` |
| `conf` | 14 | 34.6k | 配置结构、合并、格式解析、pb 双向转换、CLI 帮助 | `config.rs`、`mergeconf.rs`、`pb2conf.rs`、`confpb.rs`、`configfmt.rs` |
| `net` | 34 | 18.1k | 路由、DNS 解析、嗅探、sockopt、地理数据、进程查询、Lua 脚本 | `route.rs`、`dns.rs`、`sniff.rs`、`sockopt.rs`、`resolv.rs`、`geoip.rs`、`xdns/` |
| `obs` | 6 | 5.1k | gRPC 管理面、统计、日志汇聚、metrics | `api.rs`、`api_cli.rs`、`stats.rs`、`metrics.rs`、`logsink.rs` |
| `proto` | 31 | 25.8k | 各协议的编解码与服务端/客户端 | `vless_server.rs`、`vmess_server.rs`、`trojan_server.rs`、`shadowsocks.rs`、`l3stack.rs`、`mux.rs` |
| `transport` | 75 | 50.1k | TLS/REALITY、HTTP/2·3、QUIC、ws/grpc/xhttp/kcp、masque、xdrive、各类混淆 | `tls13.rs`、`http3.rs`、`xhttp.rs`、`grpc.rs`、`masque_h2.rs`、`hdr_custom.rs` |
| `util` | 6 | 2.1k | Go 语义兼容的小工具（时长解析、随机数、配置拉取） | `godur.rs`、`go_rand.rs`、`configfetch.rs` |

更细的文件清单用 rustdoc 看，别维护第二份。

## 5. 生成 rustdoc

```bash
export PATH=$HOME/.cargo/bin:$PATH
cargo doc --no-deps --document-private-items --offline
```

产物在 `target/doc/rxray/index.html`（`target/` 已在 `.gitignore` 里，不进仓库）。

因为是 bin crate，不加 `--document-private-items` 会出现一堆空模块页——`pub(crate)` 的项默认不生成文档。当前 7 条 warning，都是注释里的裸 URL 和一处未闭合的 `<addr>`。
