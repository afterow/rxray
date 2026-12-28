# 工程备注

README 放不下、但踩过一次就不想再踩第二次的东西。按主题归档，不是教程。

## e2e 并行时端口怎么隔开

CI 的 e2e 现在是 **6 分片挤 2 核**（`run_e2e.py -j 6 --timeout 240`）：本地同为 2 核实测
550s 全绿，runner 上 9 分 26 秒（`run 48309806501`），275 条零 FAIL 零 retry；此前「六分片
会挤到超时/串包」是下面两层隔离做完之前的结论。单条超时抬到 240s，是因为 CPU 竞争下慢用例
比串行时长约一倍。

`testenv/run_e2e.py -j N` 会把用例分片并发跑，端口冲突靠三层机制挡住，各管一类问题。

**第一层：分片窗口，管「现取端口」。** 多数用例的 `free_port()` 是「`bind(..., 0)` 拿个号 → 关掉 → 稍后再 bind」，内核会把刚释放的端口优先分给下一个进程，四路并行时两条用例经常撞在同一个号上。跑器给每片注入 `E2E_PORT_BASE` / `E2E_PORT_SPAN`（从 27000 起、每片不超过 200 个，且整段必须止于临时端口池之前——见下面并行度那节），`testenv/e2e_site/sitecustomize.py` 前置进 `PYTHONPATH` 后接管 `bind(..., 0)`，端口只在本片窗口里取。窗口内的分配用 `$TMPDIR` 下的文件游标加 `flock`，同一条用例起的几个 python 子进程也不会互相踩。不注入这两个变量时行为完全不变。

**第二层：端口指纹，管「写死端口」。** 还有一批用例的端口是常量。跑器启动时把每条用例的固定端口集合扫出来（常量、五位数实参、`E2E_PORTS` 区间），集合有交集的用例不同时跑，其余照常并行——两百多条里一百四十条完全不冲突，平均冲突度 1.34，并行度基本没损失。

**第三层：把固定端口搬出内核临时端口池。** 原来有一批用例把端口写死在 32xxx–39xxx，正好落在 `ip_local_port_range`（32768–60999）里，并发一多 bind 就撞上某个已存在连接的源端口，报 `Address already in use`，串行复跑又好了，很容易被当成代码问题。现在这 363 个端口全部搬到 **12346–12708**，用例端口一律小于 32768，不用再动 `sysctl`。

层与层之间还有两处容易漏的：

- `free_port(start, span)` 这种「从固定起点往后扫」的写法，`bind(..., 0)` 的窗口接管对它无效，各分片会扫到同一批端口。注入 `E2E_PORT_BASE` 时这些调用改走 `bind(..., 0)`，落回本片窗口；串行时保持原逻辑。
- 起进程后的固定 `sleep(1.5)` 在四路并行下不够，官方二进制起慢一点就变成「连不上」，症状和端口撞车一模一样（并行 FAIL、串行 PASS）。`testenv/e2e/_wait.py` 改成读 `/proc/net/{tcp,udp}` 看端口有没有进 LISTEN / 已绑定，不建立连接，所以不会往被测进程的访问日志里多写行、影响断言。抽象 Unix socket 例外：它没有文件可以 `stat`、也不在 `/proc/net` 里，只能真连一次（`config_remote_source_e2e.py` 就是这么等的）——少这一步会出现「rxray 比 server 先跑到、拿到 `connection refused`」的首轮失败，重试又好。

跑器仍保留「并行阶段失败就串行复跑一次」的兜底，但日志分开写：并行阶段 `<name>.log`、复跑 `<name>.retry.log`，避免复跑的重复输出把真失败覆盖掉、只看得到一片 PASS。

`testenv/e2e` 下另有 16 个文件不参与用例调度：`dns_outbound` / `dns_server` / `tls_www` / `_ipv6_required` / `_local_ip` 是被 import 的公共模块；`fbprobe` / `fbtest` / `udp_echo` / `udp_echo_delay` / `udp_probe` / `vmess_replay` / `vmess_tee` / `ss_udp_reuse` / `xhttp_limits` 是需要外部 rig 或命令行参数的探针；`bisect_debug` / `cli_contract` 是交互式排查工具。

## 两条统计/时序型断言的假失败

- `ss2022_padding_e2e.py` 的「平均上行接近均匀分布期望」：padLen 在 `[1,900]` 均匀，
  单条 uplink 的 sd ≈ 260，12 个样本时均值的 sd ≈ 75，原来的「350..700」只有 ±2.3σ，
  几百条用例反复跑迟早越界（`run 48278893628` 上是 `avg=703`）。样本提到 24、区间放宽到
  「330..720」，仍能挡住早先 `16..63` 的错误分布。
- `xdns_quic_config_e2e.py` 对拍只取 `-test` 输出的最后一行，而官方会在这之后异步打一条
  DNS 解析日志（`sub.long.example.com. 22`），把结论行挤掉。改成从后往前找
  `Failed to start` / `Configuration OK`。

## 提权起的子进程必须按配置路径补刀

用 `sudo -n <bin>` 起被测进程时，`proc.terminate()` 只打到 `sudo` 本身，真正的 `rxray` 会留成孤儿
继续占着端口。症状极具欺骗性：改完配置（比如把 xicmp 的 `ips` 改成不可达地址）再跑还是全绿，
因为客户端连到的是上一轮遗留的服务端。`masque_finalmask.py` 的 xicmp 段为此在 `finally` 里按
配置路径 `sudo pkill -9 -f <cfg>`，路径每次唯一，补完再 `ps` 确认没有残留。

## 自环冒烟的两个坑

改 `smoke_loopback.py` 之前先看这两条，都踩过。

1. **`curl` 不能加 `--noproxy '*'`。** 那是「所有主机都不用代理」，会把 `-x socks5h://…` 一起绕过去，请求直接打在本地 http.server 上，于是全部用例假阳性通过。脚本统一用 `--noproxy ''` 强制走代理。
2. **服务端 freedom 默认阻断私有地址。** 跟官方 `getDefaultFinalRule` 一致，relay 到 `127.0.0.1` 会被 blackhole 30–90 秒。自环配置必须显式给 `finalRules: [{"action": "allow", "ip": ["127.0.0.0/8", …]}]`，脚本里是 `SELF_LOOP_ALLOW`。

## 流量统计口径

入站和出站分开算：入站含协议握手/请求/成功应答字节，出站记 transport 层真实字节。

六类入站都已和官方对齐：socks、http、vless（明文请求头 26 字节计入上行）、vmess（从 16 字节 authID 起算）、trojan（56 字节 hex 密码 + 命令与地址，IPv4 目标合计 68）、shadowsocks（socket 上的原始字节，salt、长度字段、AEAD tag、2022 的随机 padding 全算）。对应 e2e 在 `testenv/e2e/*_inbound_stats_e2e.py`。

出站口径的关键是「实时」：官方在 dispatcher 的 `getLink` 上套 `SizeStatWriter`，长连接期间 `api statsquery` 就能看到数值。rxray 早先是连接结束时一次性入库、只算明文 payload，导致三类代理出站全记 0。现在 vmess / shadowsocks 把 `stats::outbound_meter` 包在拨号拿到的 socket 上（写算 uplink、读算 downlink，每块立即入库），trojan / vless 的明文请求头长度确定，直接补记。判据是守恒：出站上行等于服务端入站上行。官方自身因为上行走 `CopyRawConn` 的 splice 反而常记 0，这点和官方自查一致。

有几个特例值得单独记住：

- **ss-2022 首包 padding。** 官方 `WriteTCPRequest` 在首批载荷不足 900 字节时，往可变头塞 `IntN(900)+1` 字节全零填充。rxray 原来填 16–63 字节随机内容，长度分布和内容都不对，首包长度指纹因此不同。现在按官方取值，一条 5 字节回环上行落在 74–973。
- **ss-2022 UDP 的 padding 只对 DNS 填。** `ClientUDPSession.EncodePacket` 只在目标端口 53 且载荷不足 900 时填充，其余目标恒为 0，服务端回包字段也恒为 0。
- **VLESS Encryption 出站的 meter 要包在握手之前。** 记录层跑在后台 pump 里，对外只有一条明文 duplex；按明文记账会少算几 KB 的 ML-KEM 768 握手和每条记录的 5+16 字节开销。
- **socks UDP ASSOCIATE 分两层。** 入站在 UDP socket 上计（含 socks UDP 头 10 字节，控制连接的握手也记在同一条入站），出站只计载荷（dispatcher 的 udp link 已经剥掉头）。多包逐包累加，计数跟着逐包路由走。

## API 与动态用户

`adi` 是真的会起监听：官方 `handlerServer.AddInbound` 把 handler 交给 inbound manager 后立刻 `Start()`，端口当场可连。实现上把 `run` 里的入站监听循环抽成 `spawn_inbound_listeners(...)`，`run` 和 api 两侧共用；`rmi` 会 abort 对应任务、端口真释放，同 tag 可以重新 `adi`。两个易错点：`adi` 的参数是**文件**（`stdin:` 也行）不是 JSON 字符串，`--server` 必须排在位置参数前（Go `flag` 遇首个位置参数即停）；pb 里入站用户字段叫 `users`、配置文件里叫 `clients`，解析时要吐回 `clients`，否则带用户的入站起来就报 `no valid clients`。

`adu` / `rmu` 对 vless、vmess、trojan 是真生效的，不是只改快照。做法是把入站的用户表（`Arc<RwLock<Vec<_>>>`）登记进进程级注册表，监听循环每接一条连接取一次快照，读锁不跨 `await`。

这带来一个必须分清的语义：`lsi` 读 handler 的静态 `ProxySettings`，`adu` 之后**看不到**新用户；`inbounduser` / `inboundusercount` 读 validator，**能**看到。两者共用一个快照就会串味。

几个照抄官方的细节：

- vless / trojan / vmess 的错误前缀按 typed 名精确到 `proxy/vless:`、`proxy/trojan:`、`proxy/vmess/inbound:`（vmess 在 inbound 层）。
- vmess 的 `is_user_manager()` 认的是 `inbound.Config` 里的 `user`（重复字段），不是 `proxySettings.users`，只认后者会一直回 `proxy is not a UserManager`。
- `inbounduser` 对 vmess 吐的是 `vmess.MemoryAccount.ToProto()` 的形状：`securitySettings.type` 已经被 `GetSecurityType()` 归一过（`auto` / `none` / `zero` 都落到具体算法），`testsEnabled` 也不是原文透传（`AuthenticatedLength` 后固定补 `|`）。
- trojan 的 `GetAll` / `GetCount` 遍历 email map，所以没有 email 的用户既不出现在 `inbounduser` 里、也不计数——这点和 vless 的 users map 不同。
- 同 password 换 email 按 key 覆盖整条用户，原来的 level 一并丢，与官方一致。

`lsi` / `lso` / `lsrules` 与 `convert pb` 曾经因为一处校验过早返回而整片回 `{}`：`ApiState::from_raw` 靠 `build_config` 生成快照，任何一个字段校验失败就整体早退，连 `bi`、`inboundusercount` 都跟着报错。现在三处补齐：freedom 的 `fragment` / `noises` 在 pb 里实现；`dokodemo-door` 不写 `network` 时补 `[TCP]` 缺省；官方结构里已删的键（http 的 `timeout`、socks 的 `clients`）按 Go `json.Unmarshal` 的做法忽略，不再当「未实现」报错。

`api router test`（`RoutingService/TestRoute`）直接调 `router.PickRoute`：命中规则回显上下文并带 `OutboundTag`，命中 `balancerTag` 时 `OutboundTag` 是轮转选出的成员，一条都没命中返回 status 2 加 `common: not enough information for making a decision`。`FieldSelectors` 按前缀匹配字段名（`ip` 会同时选中 ip_source / ip_target / ip_local）。因为官方的 `routing.Context` 里 `TargetDomain` 和 `TargetIPs` 是两份独立字段，Router 另开了 `route_with_rule_ip`：普通连接路径两者同源、行为不变，只有 `TestRoute` 这种只带上下文的调用分别指定。

## 其余几处容易记错的

- **observatory 的 dead 行前缀分两层。** 官方 `http.Client` 走 `persistConn`：请求已写出、之后读响应失败，错误前面带 `net/http: HTTP/1.x transport connection broken: `；请求根本没写出去，就是裸的 `io: read/write on closed pipe`。rxray 原来两种都报裸文案，CI 上 masque 的 CONNECT-IP 隧道建立失败就少一层前缀。官方自身这条链是竞态的，所以用例比对时把这层前缀归一化。
- **DNS 报文的 OPT。** `clientIp` 非空时挂 ECS（IPv4 /24、IPv6 /96）。DoH（`https://` 与 `h2c://`）额外挂一条 EDNS0 padding（code 0xc，长度 `RandBetween(100, 300)` 即 100–299，数据全零），UDP / TCP / DoQ 三条上游的 padding 恒为 0——官方也只有 DoH 填。有意保留的差异是 DoH 的 ClientHello 没复刻 uTLS `HelloChrome_Auto` 指纹。
- **`policy.levels` 的 TCP 超时故意不生效。** 字段都能解析并按官方 `SessionDefault()` 取缺省（60s / 300s / 1s / 1s / 512KB），但数据面只用 `connIdle`（socks UDP 关联空闲回收）。官方把这些值交给 `signal.CancelAfterInactivity`，而取消 context 打断不了阻塞读，实测 `connIdle: 1` 下静置 2.5s 照样收发；多做一层「静置就断」反而不一致。
- **masque 出站隧道内 MTU 固定 1280**，和官方 connect-ip 客户端一致。服务端 `masqueSettings.mtu` 下限也是 1280，本端发不出超过它的包，所以不依赖对端回 ICMP PTB（smoltcp 不做 PMTUD）。
- **`dokodemo-door` 的 `followRedirect`** 只解析、运行期不生效。官方会把它翻成 `receiverSettings.receiveOriginalDestination`，再给监听 socket 上 `IP_TRANSPARENT` + `SO_ORIGINAL_DST`；无 root 时官方只打一条 `failed to set IP_TRANSPARENT` 然后照常监听。要补得等透明代理整套环境。
- **`testenv/run.sh up` 那套几百个实例的大测试台需要多 GB 内存**，本机可用内存小的时候跑不动，日常回归用 `testenv/run_e2e.py` 就够。DoH / DoQ 两条用例另需 `pip install -r testenv/requirements-e2e.txt`（`h2` 与 `aioquic`），缺包时打印 SKIP 并以 0 退出，不会把 e2e 卡红。

## Windows 的 raw ICMP：单机不是「两端」

给 xicmp 写 Windows 后端时最容易错的一步是想当然：以为 Linux 上能做的「同机两个 rxray 各持
raw socket 当隧道两端」，Windows 上照搬就行。实测（`.github/workflows/windows-icmp.yml` 里的
`testenv/windows/icmp_probe.py`，`run 48317648686`）刚好相反：

- 建 socket、发送都没问题：`IsUserAnAdmin()` 为真，`SOCK_RAW + IPPROTO_ICMP` 一次成功，
  `sendto` 到 `127.0.0.1` 发 13 字节回 13。
- 收也收得到，但收到的不是自己发的那条：raw 上唯一拿到的是内核替他回的 `type=0`，
  我们自己发的 `type=8` 一次都没出现。Windows 在 ICMP 层就把 loopback 的 echo 消费掉了
  （这正是它在单机上 `ping 127.0.0.1` 立刻有回应的原因），raw 分发拿不到请求。
- 收到的包**带** 20 字节 IPv4 头，首字节 `0x45`、TTL 128、总长 33，与 Linux 一致，
  `strip_ipv4_header` 剥完能正常解析。这组真实字节已经固化成单测，跑在 Linux 的 gates 里。

所以「Windows 上 xicmp 通不通」这件事，单机在原理上就验不了：服务端 raw 收不到客户端发来的
请求，隧道根本不会建立。冒烟脚本先做同一条自环探针（`icmp_self_echo_reach_raw`），request 到不了
raw 就打印 SKIP 退出——把平台限制和实现失败分开，免得下一个人又对着 `TimeoutError` 猜实现。
真验收要两台机器。

顺带一条写 Windows 侧冒烟的坑：pwsh 的 codepage 不是 UTF-8，脚本里第一条中文 `print` 就抛
`UnicodeEncodeError`（第一次跑就是这么红的）。脚本自己 `reconfigure(encoding="utf-8")`，
workflow 再补 `PYTHONIOENCODING=utf-8`，两边都写，任一处漏了都不会再红。

## IPv4 与 IPv6 的原始目的辅助数据是两套开关

`followRedirect` 的 UDP 依赖内核把「REDIRECT 之前的地址」塞进 cmsg：IPv4 是 `IP_RECVORIGDSTADDR`
(SOL_IP/20)，IPv6 是 `IPV6_RECVORIGDSTADDR` (SOL_IPV6/74)。两者**没有包含关系**，同一台机器经常
只填一边——这台 VM 就是 IPv4 的 cmsg 一次都没出现，IPv6 反而每个包都带（28 字节 `sockaddr_in6`，
`family=0x000a`、端口网络序、`::1` 在 `data[8:24]`）。

所以判断「这台机器能不能验」必须分族各探一次，不能拿 IPv4 的结论推断 IPv6；同理 socket 选项也要
按监听地址的族去设，双栈 socket 只有 IPv6 那条生效（IPv4 映射地址的包拿不到辅助数据）。
解析侧把 `sockaddr_in` / `sockaddr_in6` 的分支拆成独立函数、用构造字节做单测，这样内核不给数据的
机器上也能把「字节怎么解」锁住——本机的 IPv4 段就只能靠这个。

IPv6 的回环只有 `::1` 一个地址，做不了 IPv4 那种「127.0.0.2 当被重定向的原目的」，
e2e 里把原目的和回声服务放在 `::1` 的两个端口上，靠 `--dport` 区分。

## UDP 的 followRedirect 在两台「看起来该行」的内核上都不填辅助数据

`IP_ORIGDSTADDR` / `IPV6_ORIGDSTADDR` 不是设了选项就一定有的：它要 netfilter 的 REDIRECT 路径
把原目的写进 skb，内核版本和容器里的 netns 都可能不做。实测两处：

- 本地 VM：`iptables -t nat` 与 `ip6tables -t nat` 都打不开（缺 `CAP_NET_ADMIN`），只能 SKIP；
- GitHub ubuntu runner：nat 表能用、TCP 的 `SO_ORIGINAL_DST` 正常，但 UDP 探针 `recvmsg` 读到的
  28 字节 cmsg 里是**监听地址本身**（`::1` + `lp`），不是被 REDIRECT 掉的原目的。

所以「官方自己跑也超时」不是实现问题，是内核不回填。判断办法是段前探针：自己开一个 socket、设选项、
用同一条 iptables 规则、`recvmsg` 解 cmsg 比对原目的，拿不到就整段 SKIP。这样在会填的内核上这段
e2e 自动生效，不会因为环境差异把平台限制记成实现失败。

顺带一条：IPv4 与 IPv6 是两套独立开关，本机就是「IPv4 不填、IPv6 填」，runner 是两个都不填 ——
分族各探一次，别互相推断。

## header-custom 的 UDP 段要用「两端不一致」做否定实验

`masque_finalmask.py` 的 F 段给两端 QUIC socket 挂 `header-custom`（prefix 模式），序列分别是
client `[packet HC][rand 2]`、server `[packet SR][rand 3]`。只跑一次 PASS 说明不了问题：
如果实现是空操作，两侧都「加了个空前缀」，照样能通。

把客户端的 server 序列 `rand` 改成 4（服务端仍发 5 字节前缀、客户端按 6 字节剥），两条断言必须
FAIL（正文空、UDP 超时）。这一步做过，失败才落定「数据真经过前缀层」。

## 写死的绝对路径会让用例在 CI 上「静默 SKIP」

`xhttp_seq_stress_e2e.py` 里官方二进制是 `os.environ.get("XRAY_BIN") or
"/home/user/rxray/testenv/bin/xray"`：本机恰好命中，runner 上 checkout 在
`/home/runner/work/...`，于是官方对照每次都走 `SKIP 官方二进制不存在` 分支 —— 用例整体仍然
PASS（只跑了 rxray 一侧），回归报告里看不出来。这类「跑了但少跑一半」最麻烦：不红、不报错，
只是覆盖少了。

改法与其它用例统一：先认 `XRAY_OFFICIAL_BIN`、再认 `XRAY_BIN`，都没有就用
`<仓库>/testenv/bin/xray`（CI 的下载步骤就解在这里）。本地没有官方二进制时，把 `XRAY_BIN`
指到任一份官方构建即可，36 条断言（rxray 18 + 官方 18）全跑。

## 「PASS 但少跑一半」要靠审计兜

`xhttp_seq_stress_e2e.py` 的官方对照因为路径写死在 CI 上从来没跑过，而用例照样 PASS。
这类问题靠看回归结果发现不了，只能主动扫日志。`run_e2e.py` 现在在「全绿之后」多一步：
读本次所有 `.log` / `.retry.log`，把 `SKIP` 行和白名单 `SKIP_ALLOWED` 比对，白名单外有就报
「覆盖缺口」并在 CI 下返回 1。

白名单只放已经查清、且当前环境确实做不到的：dokodemo 的 UDP/IPv6 原始目的辅助数据（内核
不回填），以及本地开发常见的「没有免密 sudo / nat 表打不开」。要让某条新 SKIP 合法，得连原因
一起写进白名单——这样「为什么这块没跑」永远有据可查，不会变成没人知道的空白。

`SKIP [E]`（`E` = Environment）走另一条路：它是用例自己探测到的「这台机器缺能力」，例如
runner 的 ICMP 自环时通时不通。这类不算覆盖缺口，只打 `::warning::` 不判红 —— 否则 runner
的能力抖动会把一次 `278 passed / 0 failed` 的回归变成 failure（`48468191506` 正是这样红的：
e2e 全过，退出码却是 1，红在 `masque_finalmask.py` 的 ICMP 自环探测）。区别在于：白名单是
「已经查清、长期如此」，`[E]` 是「这台机器此刻不具备」，前者需要人写原因，后者由用例现场判断。

## e2e 并行调度：先派最慢的

六路并行时总时长被三条 60–80 秒的 masque 用例拖着（`masque_keepalive` 81.6s、
`masque_idle` 75.3s、`masque_udp_session_limit` 两个 63s），按名字字母序取任务时它们正好挤在
同一两个分片尾部。275 条用例串行合计 3096s，六路跑出 566s，理论是 516s，多出来的就是分片不均。

`run_e2e.py` 现在读 `testenv/e2e_timings.json`（从 CI 日志抓的一次耗时表），按耗时降序派活
（LPT）。表里没有的用例按名字排在后面；表过期也只是调度差一点，不影响正确性。

并行度实测（端口窗口 `27000 + slot*span`，span 由并行度现算：24 路是 200 个/片，共 27000–31800）：

| 并行度 | 总时长 | 备注 |
| --- | --- | --- |
| 2（改前） | 785s | 最早的口径 |
| 6（字母序） | 566s | 理论 516s，分片不均多出 50s |
| 10（LPT） | 317s | 理论 310s，基本贴住 |
| 12（LPT） | 270s | 理论 258s，零失败零重试 |
| 16（LPT） | 215s | 理论 194s，零失败零重试 |
| 24（LPT） | 167s | 理论 155s，零失败零重试 |
| 32（LPT，旧窗口） | 143s | 有 1 条 `udp_server_path_masque_out_e2e` 首轮 FAIL、串行复跑才过 |
| 32（LPT，窗口修好后） | **135s** | 180 个/片、共 27000–32760，零失败零重试 |

**24 路是当前保留值**（2026-12-10 定）。32 路试过两次：`135s` 零重试、`141s` 带一条
`RETRY-PASS`（`dns_script_e2e.py`，并行那次 `ALLDONE total=43 fail=1`，失败断言是运行期那条
Socks5 UDP 查询 `err timed out`——默认 6s 读不到回包）。省下来的 24 秒换一条随机 flaky，
不划算：GitHub 标准 runner 只有 2 个核，32 路意味着 60 多个进程抢 2 个核，超时敏感的断言
会以各种方式冒出来，只是这次撞在 DNS 上。那条查询的超时已经放宽到 20s（只改「多久算超时」，
不改它该答什么），但整体仍按 24 路跑。

24 路曾经也是零失败零重试，但 12-10 那天冒了两次
`RETRY-PASS`（`proxy_out_dial_log` / `startup_logs`），e2e 从 161s 拖到 203s。查下去不是并行度
的问题：窗口是按 65535 的上限算的（`27000 + slot*350`），24 路最高摸到 35400，踩进了
`ip_local_port_range`（默认 32768 起）——出站连接把窗口里的端口当源端口用掉，用例再监听就
`Address already in use`。改成按并行度现算、整段止于临时端口池之前之后就干净了：32 路
180 个/片、共 27000–32760，135s 零失败零重试。

再往上推（40 路以上）每片只剩 144 个端口，先把单条用例一轮实际取号数数清楚再说，别让游标
回绕。

这两条都只动调度，不动用例本身，失败时一眼能看出是竞争还是真问题（跑完仍有串行复跑兜底）。

## 已知的并行 flaky：都是「2 核 + 时序」

24 路定下来之后，全量回归的失败数是 0，但偶尔会有 1–2 条 `RETRY-PASS`（并行那次挂、串行复跑过）。
目前见过的，都是 runner 只有 2 个核、进程抢不到 CPU 导致的时序问题，不是实现差异：

| 用例 | 并行那次的症状 | 处理 |
| --- | --- | --- |
| `proxy_out_dial_log_e2e` / `startup_logs_e2e` | 端口 `Address already in use` | 真问题，已修（端口窗口止于 `ip_local_port_range` 之前） |
| `dns_script_e2e` | 运行期 Socks5 UDP 查询 `err timed out` | 那条查询超时 6s → 20s |
| `routing_script_lua_e2e` | `FindProcess` 场景 `Connection reset by peer`，脚本一行日志没打 | 该场景改成最多重连 4 次（无「必须一条连接」语义） |
| `log_target_e2e` | `Info 行数 official=1 rxray=5` | 准备窗口 5s → 15s：并行时官方进程 5s 内还没进 accept，连接失败、这一侧少打几行 Info。断言失败时仍会打印双方独有的 Info 行 + 当次 `E2E_JOBS` |
| `observatory_proxy_dead_e2e` | `ss 双端 dead 行: off=1 rx=0` | 探测窗口 5s 太短，并行时首次探测被推迟到窗口外；放到 15s/20s（出现即 break，只在真没出现时耗满） |
| `dns_server_types_e2e` | 官方侧 `tcp:// 有 DNS 拨号日志 lines=[]`（官方二进制刚起，access 行还没落盘） | 查询后等 access 文件里出现 ` from DNS ` 再收尾（只在 `tcp://` 这一档等，`tcp+local://` 本就期望没有这行） |
| `outbound_grpc_xhttp_error_e2e` | 并行那次 rxray 拿到 `connection refused`（假 gRPC 对端线程还没 bind，代理先拨号） | 起假对端线程后 `wait_port(port)` 等它 listen 再启动代理；本地连跑 3 次 18/18 |
| `api_socks_settings_e2e` | 并行那次 13 ok / 1 err：第三节 `run -test` 最后一行，官方停在 `Reading config`（启动早期被 24 路并行的 CPU/内存压力拖死或 OOM），rxray 已打出完整错误 | 第三节成对重试最多 3 轮（配置校验确定性），timeout 40→60s；外层串行复跑仍兜底 |
| `route_attrs_e2e` | `[http] 官方：attrs {":path":"^/blocked$"} 锚定后 /blocked/x 不命中` 却回了 503（60 条断言挂 2 条） | 子用例复用同一组端口，`killall()` 只 `wait()` 了进程、没等监听 socket 关干净，下一档 `wait_port` 可能连到上一档的残留实例（规则是上一档的）。补 `wait_port_closed` |
| `vmess_inbound_stats_e2e` | 并行那次 15 passed / 1 failed，串行 2.6s 全过（统计计数异步累加，1s 固定等待偶尔读到未落账的值） | 把 `sleep(1.0)` 换成「uplink 出现正数」轮询（最多 8s），读到就往下走 |
| `outbound_tls_error_e2e` | 官方侧 `close 文本` 不一致：官方这一格的文本会带 1～2 次底层错误（`[EOF]` / `[EOF read tcp … EOF]` / 两次拼接），次数取决于对端关得多快；CI 又抓到第四种：前两次读先撞 `connection reset by peer`、末次才 EOF，括号内容不以 `EOF` 开头 | **不是时序**：断言改成结构判定（`common/retry: [` 前缀 + `] > common/retry: all retry attempts failed` 后缀 + 内层含 `EOF`/`reset by peer` 关闭族关键词），不要求以 EOF 开头。另把日志改成写文件 + `wait_tcp_listen` + 等该行出现，耗时 30s → 14.5s。本地连跑多次全过 |
| `api_testroute_e2e` | `block 规则 status 一致 off=0 rx=2`，rxjs 回 `{}` 且带 `not enough information` | **不是纯 flaky**：api 入站比 `Ctx` 先开始服务，启动瞬间的 `TestRoute` 拿不到路由上下文。已修（见下一节） |
| `vmess_drain_e2e` | 两侧文本一个 `drained connection`、一个 `unable to drain > EOF` | **不是时序**：drain 字节数是随机 seed 决定（55～3384），固定发 200 字节踩在区间中间，两侧本来就会各掷一次硬币；拆成「发 4 KB 必读满」和「发 32 字节就关必 EOF」两个确定性场景 |

判断口径：**并行挂、串行过，且失败点是「日志行数 / 连接时序」的，先按 flaky 处理**；但只要
串行也挂，就是实现问题，不能记到这张表里。还有一种更隐蔽的：用例自己依赖了随机量
（`vmess_drain` 的 drain 长度、`ss2022_udp_dns_padding` 的填充长度），两侧各随机一次再比对
文本，串行能过只是因为概率上没撞上。detail 里出现「文本/行数不一致」而不是「超时/连不上」时，
先怀疑这一种，别急着多跑几次「确认稳定」。`run_e2e.py` 的串行复跑就是干这个的，所以复跑通过
的用例不会让 CI 红，只会把总时长拖到 200s 上下。

### 补记：`api_testroute` 的启动竞态（12-10 修）

rxjs 的 api 入站在 `run` 里先起服务、`Ctx` 建好才回填（`set_ctx`），官方那边是同一次装配，
没有这个窗口。表现就是「进程刚起来的第一发 `TestRoute` 返回 status 2 + `not enough
information for making a decision`」，隔几十毫秒再打就正常——e2e 里体现为并行那次挂、
串行复跑必过。

修法：`ApiState` 加 `ctx_expected` 标志，只有 `run` 路径置位；`TestRoute` 分派时若
`ctx` 为空且该标志为真，最多等 3s（25ms 一轮）等 `Ctx` 回填，等不到再按原样报错。
CLI 路径不置位，行为不变。

要减少这一类，方向是让用例等「期望的日志行出现」再收尾（而不是固定 `sleep` 后读），
而不是继续降低并行度——24 路已经是「省下的秒数」和「随机红」之间的平衡点。

## 回归绿的三道闸：失败、SKIP、用例数

只看「有没有 FAIL」不够，另外两种「绿」是假的：

1. **跑了但少跑一半**——`xhttp_seq_stress` 的官方对照因路径写死在 CI 上从没跑过。闸门是
   `run_e2e.py` 的 SKIP 审计：白名单外的 `SKIP` 一律算覆盖缺口，CI 下失败。
2. **用例被吃掉**——`collect()` 靠 `glob("*.py")` 加「`_` 开头算共享模块」过滤。哪天某个用例
   改成 `_` 开头、或挪进子目录，它就会从清单里消失，而剩下的用例照样全绿。闸门是
   `--min-cases 275`：低于基线直接失败，并说明「collect 可能坏了」。用例增加不用改这个数，
   只有真删除时才调低。
3. **断言变空壳**——这个闸门兜不住，只能靠否定实验（把配置改到该失败的样子，确认它真失败）。
   已做的几次：xicmp 改 `ips` 到不可达、header-custom 两端序列长度不一致、IPv6 段探针。

## 性能基准：回环数据面（2026-12-10 建）

工具：`testenv/tools/throughput_bench.py`（不进 CI，手动跑；回环排除外网抖动）。

本机 4GB 无 swap，release 编译必须低内存参数（否则 OOM）：

```
CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256 \
CARGO_PROFILE_RELEASE_DEBUG=false CARGO_BUILD_JOBS=1 cargo build --release --jobs 1
```

`python3 testenv/tools/throughput_bench.py --both --size-mb 32 --rounds 3`
（socks 入站 + freedom 出站，32MB 稀疏文件下载，1KB 小请求测延迟）

2026-12-10 基线（当前 master `b623bca` 的 release 二进制）：

| 实现 | 吞吐中位 | 延迟中位 |
| --- | --- | --- |
| rxray | 2538 MB/s | 1.84 ms |
| 官方 26.11.9 | 2524 MB/s | 1.88 ms |

**结论：裸 socks→freedom 回环路径两边都已到内存拷贝上限（~2.5GB/s），
调 copy 缓冲（tokio 默认 8KB）没有收益，不要在这条路径上做无测量的「优化」。**
注意早期用 04:48 的旧 release 二进制测出过 rxray 1319 vs 官方 1484，那是陈旧产物，
重新编译后差距消失——**性能数字必须用当前 master 重新编译的 release 二进制**。

### 2026-12-25 复测（thin LTO + 交错采样 + 内存口径）

本机负载比 12-10 那时更高（绝对值整体下滑），单跑「先 A 后 B」会明显偏向后者，
这次改用 `--interleave 4`（两版交替、每版 20 个样本）压顺序偏差，release 直接用
`Cargo.toml` 的 `lto = "thin"`（`CARGO_BUILD_JOBS=1 cargo build --release --jobs 1`，
本机 9m31s 通过，无 OOM）：

| 实现 | 吞吐中位 | 延迟中位 | 空闲 RSS | 负载 VmHWM | 启动到可连 |
| --- | --- | --- | --- | --- | --- |
| rxray | 1294.5 MB/s | 1.45 ms | 9.8 MB | 9.8 MB | 53.5 ms |
| 官方 26.11.9 | 1208.0 MB/s | 1.55 ms | 29.1 MB | 29.1 MB | 53.9 ms |
| 比值 | 1.07x | 0.94x | 0.33x | 0.33x | 0.99x |

同一天先用 **12-16 编的旧 release**（LTO 关闭那版）单跑，量到 rxray 1223 vs 官方 2222，
再单跑一次 1193 vs 1369——两次都没复现出 1.0x，换成交错采样才收敛到 1.07x。
结论不变：**结论方向由「当前 master 重编 + 交错采样」决定，单跑一次的相对值不可信**；
内存侧 rxray 常驻约为官方三分之一（Go 运行时 GC 预留 + 堆保留），启动耗时打平。

`--chain` 场景（vmess client→server→freedom，16MB×2 轮，数字噪声较大只看量级）：

| 实现 | 吞吐中位 |
| --- | --- |
| rxray-vmess | 1704 MB/s |
| 官方-vmess | 1717 MB/s |

加密链在本机回环也基本持平（AES-GCM 不是瓶颈，回环拷贝与协议封装占主导）。
**结论：本机回环上裸转发与 vmess 加密链都已与官方同量级，没有可测的吞吐差距；
继续在回环上「优化」属于无的放矢。** 真正可能有差异的场景是：高延迟链路的缓冲/并发、
多连接下的锁竞争与每连接内存、UDP 转发、REALITY 握手。这些需要专门的并发/长肥管道
基准，不能用回环吞吐代替。

### 并发连接基准（`--concurrency N`）

`python3 testenv/tools/throughput_bench.py --both --concurrency 32 --conc-size-mb 4`
（32 条并发 socks 下载，每条 4MB；HTTP 服务已换成 ThreadingHTTPServer，避免单线程瓶颈）

2026-12-10 本机（2 核 4GB）：

| 实现 | 聚合吞吐 | 中位延迟 | p95 | p99 | 错误 |
| --- | --- | --- | --- | --- | --- |
| rxray-c32 | 85.5 MB/s | 34.9 ms | 62.6 ms | 1043 ms | 0 |
| official-c32 | 85.5 MB/s | 67.0 ms | 1010.9 ms | 1035 ms | 0 |

32 并发下两边聚合吞吐相同、rxray 中位与 p95 反而更好，**没有看到锁竞争导致的退化**
（TCP 转发路径本来就没有每包全局锁，stats 只在连接结束时记一次）。

64 并发时 2 核被 curl 子进程 + python 线程服务打满，两边 p95/p99 都到 ~1s、
聚合吞吐反而降到 65–73 MB/s，数字主要反映本机调度饱和，**不能用来比较代理实现**。
要在更高并发下量锁竞争，需要：① 更大的机器/CI runner；② 换成进程内异步客户端
（当前每连接一个 curl 进程，开销占主导）。这两项都没做，先记着。

### 数据面静态审计（2026-12-10，配合基准结论）

回环基准持平后，对 TCP 转发热路径做了一遍静态核对，没有发现「白捡」的优化点：

- **TCP_NODELAY 已全覆盖**：入站（`app/inbounds.rs`、`app/runserver.rs`、`app/serve.rs`、
  `app/dispatch.rs`、`app/router.rs`）、出站（`app/socksout.rs`、`app/transport.rs` 三处、
  `app/run.rs`）、DNS/DoH 与 `net/sockopt.rs` 统一设置，不存在 Nagle 拖小请求的漏网点。
- **缓冲策略与官方对齐**：`app/policy.rs` 的 `pipe_capacity` / `buffer_size` 走
  `policy.levels.*.bufferSize` 与 `XRAY_RAY_BUFFER_SIZE`，默认值来自平台常量，
  与官方 `transport/pipe.OptionsFromContext` 同一套口径；没有写死的过小缓冲。
- **拷贝路径**：`app/outbound.rs` 三处 `tokio::io::copy_bidirectional`（普通、freedom fragment、
  HTTP 响应改写），stats 在拷贝结束后一次性 `add_inbound/add_outbound`，
  热路径上没有每包全局锁或每包统计。
- **socket 收发缓冲**：未显式设 `SO_SNDBUF/SO_RCVBUF`，依赖内核自动调优；
  回环 2.5GB/s 已到内存拷贝上限，显式调大在本机量不出收益，真实高 BDP 链路才可能相关，
  而本机无 `CAP_NET_ADMIN` 做 tc/netem，无法验证，故不盲改。

结论：**没有测量支撑前不改数据面**。剩余候选都卡在外部条件上：

1. UDP 数据面打流（ss2022/hysteria/wireguard）——官方 UDP 服务端在本机 4GB 无 swap 下常跑不通，
   可先用 rxray-only 的 dokodemo UDP→freedom→本地 UDP echo 做量级基线；
2. 高延迟长肥管道（tc/netem）——需要 `CAP_NET_ADMIN`，本机没有，可挪到 CI runner；
3. 高并发锁竞争——需要进程内异步客户端替代每连接 curl，或更大的 runner。

### UDP 数据面基线（`--udp`，2026-12-10 建）

`python3 testenv/tools/throughput_bench.py --udp --both --udp-count 20000 --udp-latency-n 300`

链路：客户端 UDP → dokodemo-door（固定目标，不依赖 IP_ORIGDSTADDR）→ freedom → 本地 python UDP echo。
突发模式用 128 在途窗口 + 回显序号确认（纯突发会被 python echo 单线程和 socket 缓冲打满，量不出转发能力）；
另有停等 RTT 采样。本机 2 核 4GB，连跑 3 轮 + 交换先后顺序，数字稳定：

| 实现 | 发送/接收/丢包 | 收包率 | 有效吞吐 | RTT 中位 / p95 |
| --- | --- | --- | --- | --- |
| rxray | 20000 / 19965 / 35 | ~4700 pps | 6.3 MB/s | 0.070 / 0.10 ms |
| official | 20000 / 19884 / 116 | ~1710 pps | 2.3 MB/s | 0.11 / 0.15 ms |

**口径与限制（别过度解读）**：

- python UDP echo 单线程是两边共同瓶颈，6.3 MB/s 远不是代理 UDP 转发上限；
  窗口式发送 + 回显确认把瓶颈压在 echo 与代理的交互上，比较的是同一套 echo 下的相对表现。
- 停等 RTT（每包等回显，无突发缓冲）是更干净的信号，rxray 约 0.07ms vs 官方约 0.11ms，
  但仍是回环、无丢包无抖动，**不能外推到公网/高 BDP**；真实 UDP 场景（QUIC、hysteria、
  wireguard）的瓶颈在加密与拥塞控制，不在这条 dokodemo→freedom 纯转发路径。
- 官方在本机做 QUIC/UDP 服务端（h3/xhttp/ss-udp）常跑不通（4GB 无 swap 多实例栈），
  但本链路是纯 UDP freedom，两边都稳定跑通，可作为 rxray UDP 转发的回归量级基线。
- 加密链基线见下节；hysteria/wireguard 等加密 UDP 仍未量，且不做无测量的 UDP 数据面改动。

### UDP 加密链基线（`--udp-chain`，2026-12-10 建）

`python3 testenv/tools/throughput_bench.py --udp-chain --both --udp-count 20000 --udp-latency-n 300`

链路：client dokodemo UDP → shadowsocks(aes-128-gcm) 出站 → server ss 入站 → freedom → UDP echo。
本机连跑多轮（含 rxray-only 与 `--both`）数字稳定：

| 实现 | 发送/接收/丢包 | 收包率 | 有效吞吐 | RTT 中位 / p95 |
| --- | --- | --- | --- | --- |
| rxray-ssudp | 20000 / 19952 / 48 | ~4600 pps | 6.2 MB/s | 0.15 / 0.21 ms |
| official-ssudp | 20000 / 19884 / 116 | ~1710 pps | 2.3 MB/s | 0.25 / 0.40 ms |

- 加密使停等 RTT 比纯转发升高（rxray 0.070 → 0.15ms），符合 AES-GCM + 隧道封装预期；
  突发吞吐仍被 python echo 单线程瓶颈压住，6.2 MB/s 不是加密链上限。
- 官方侧丢包固定 116（纯转发与加密链都是），疑似其 UDP 路径初始窗口/缓冲的确定性丢弃；
  rxray 为 35～48。该差异在回环合成环境下可复现，但**不能直接外推公网**，仅作回归量级。
- 官方 ss UDP 服务端在本机 4GB 无 swap 下偶发跑不通（CI 同用例 PASS）；`--both` 时
  readiness 失败会在结果里报 ERROR，rxray-only（默认）不受影响。
- hysteria / wireguard 等加密 UDP 链未量；真实高 BDP 与公网丢包场景仍需 CI runner 或 tc/netem。

### 进程内异步并发基准（`--async-concurrency N`，2026-12-10 建）

`python3 testenv/tools/throughput_bench.py --async-concurrency 32 --conc-size-mb 4 --both`

curl 并发模式每连接起一个 curl 子进程，32 并发时子进程调度开销主导（两边都 ~85 MB/s）。
`--async-concurrency` 改用 asyncio 原生 SOCKS5 客户端（无认证握手 + 按 Content-Length 收满即停），
N 个协程共用一个代理进程，量代理本身的高并发表现。本机 2 核 4GB，单独跑（排除先后顺序）：

| 实现 | 聚合吞吐 | 中位 | p95 | p99 | 错误 |
| --- | --- | --- | --- | --- | --- |
| rxray-a32 | 227.3 MB/s | 431.9 ms | 539.4 ms | 562.1 ms | 0 |
| official-a32 | 85.0 MB/s | 1116.4 ms | 1501.1 ms | 1502.8 ms | 0 |

`--both` 连跑三轮方向一致（rxray 125–196 MB/s、official 67–86 MB/s，噪声大但 rxray 聚合与尾延迟都更优）。

**实现坑（别再踩）**：异步客户端**必须按 Content-Length 收满就停，不能读到 EOF**。
官方 socks 全双工中继在上游关闭后不一定立刻关客户端方向，读到 EOF 会多等约 1s 空闲超时
（表现为 official-a8 中位 1026ms、聚合仅 15.5 MB/s；改成长度截断后立刻回到 222 MB/s）。
curl 靠 Content-Length 提前结束，所以旧 curl 模式没暴露这个问题。

**口径限制**：asyncio 客户端与 python ThreadingHTTPServer 在同一进程，GIL + 2 核是共同瓶颈，
VM 噪声大（rxray 三轮 125–227），这组数字只作本机相对回归，**不能外推公网或 CI runner**；
要下结论需在更大机器/CI runner 复跑。当前无错误、无丢包，且 TCP 数据面静态审计无白捡优化，
不据此改动数据面代码。

### 交替测量（`--interleave N`）与中继缓冲（2026-12-16 复测）

**先纠正一个测量方法错误。** 早前所有「rxray 比官方快 N 倍」的结论都来自 `--both`
（先跑完 rxray 再跑完官方）或反过来，这些都是「固定先后顺序」的测量。本机 2 vCPU、
进程会互相抢核，同一个官方二进制在不同次序里能测出 **1697 MB/s 与 3757 MB/s**，
差 2.2 倍。于是加 `--interleave N`：每轮把每个二进制各起一次进程、样本合并取中位，
把顺序偏差平摊到两边。**看两版谁快只能用这个模式，`--both` 的数字不要拿来下结论。**

改前/改后自我对照用 `--against PATH`（配合 `--interleave`），不再需要拿官方版当参照物：

```
python3 testenv/tools/throughput_bench.py --interleave 6 --size-mb 32 --rounds 2
python3 testenv/tools/throughput_bench.py --interleave 4 --size-mb 32 --rounds 1 \
    --binary target/release/rxray --label 新版 --against /tmp/rxray-旧版
```

2026-12-16 复测（master `c2ae279` 的 release 二进制，2 核 4GB，交替 6 轮 ×12 样本）：

| 场景 | rxray | 官方 26.11.9 | 比值 |
| --- | --- | --- | --- |
| 32MB 吞吐 | 2951.9 MB/s | 2977.3 MB/s | 0.99x |
| 64MB 吞吐 | 3286.2 MB/s | 3003.8 MB/s | 1.09x |
| 32MB / 64MB 延迟中位 | 1.01 / 1.05 ms | 1.03 / 1.05 ms | 持平 |
| `--chain` vmess 加密链 | 2899.4 MB/s | 2390.2 MB/s | 1.21x |
| `--udp` 收包 pps | ~4691 | ~1725 | 2.7x |
| `--async-concurrency 64` | 322.9 MB/s / 中位 501 ms | 95.1 MB/s / 1274 ms | 3.4x |

结论没变：裸转发与加密链都已和官方同量级，多连接与 UDP 转发反而更好。**「和 Go 差不多」这条线已经过了。**

**中继缓冲实验（8 KiB → 32 KiB）。** `tokio::io::copy_bidirectional` 内部固定 8 KiB，
每 8 KiB 一次 read + 一次 write 系统调用。新增 `app/stream.rs::copy_both`（走
`copy_bidirectional_with_sizes`，`RELAY_BUF = 32 * 1024`，与 Go `io.Copy` 默认值同量级），
把 outbound/router/hysteria/trojan/tls13 以及 vless、ss 入站的搬运统一到它。实测收益：
8 KiB 与 32 KiB 交替对比 32MB 为 **1.06x**、64MB 为 **1.01x**，都压在噪声里——
回环上瓶颈是内存拷贝而不是系统调用次数。也就是说**这个改动不是性能优化，是把口径和 Go 对齐**，
不要指望它带来吞吐提升。

**协议层的硬上限（踩过一次，务必记住）：**

- vmess 单个数据块上限 **16384 字节，且这个长度含 AEAD 开销与填充**
  （`proto/vmess.rs` 收侧校验 `size > 16384` 直接判 `chunk size` 错），
  所以 `serve.rs` 里 vmess 入站的上下行缓冲**不能**跟着放大，必须留在 8 KiB；
  放大后症状是链路卡死、`ray_buffer_size_e2e.py` 的 512KB 往返超时。
- ss（经典与 2022）写入侧自己按 `0x3FFF` / `MAX_CHUNK` 切块，vless 是裸流，两者放大安全。
- 通用结论：放大某个搬运缓冲前，先确认它下游的**协议帧长上限**，而不是只看 API 签名。

## 内存占用对比基线与 mem_bench 工具（2026-12-12 建）

工具：`testenv/tools/mem_bench.py`（不进 CI，手动跑；复用 `throughput_bench.py` 的配置/HTTP 服务/端口工具）。
同一套 socks→freedom 配置分别启动当前 master 的 release 与官方 `testenv/bin/xray`（26.11.9），
采集二进制体积、启动到监听耗时、空闲 RSS、负载峰值（20ms 轮询 `/proc/<pid>/status` VmRSS
+ 内核 VmHWM）、负载后回落 RSS；`--chain` 时 vmess client+server 两个进程 RSS 求和，
`--async N` 用进程内 asyncio SOCKS5 客户端替代 curl 子进程。

```
python3 testenv/tools/mem_bench.py --concurrency 16 --size-mb 16 --rounds 2      # 明文链 curl 并发
python3 testenv/tools/mem_bench.py --async 128 --size-mb 8 --rounds 2             # 明文链高并发
python3 testenv/tools/mem_bench.py --chain --async 64 --size-mb 8 --rounds 2      # vmess 加密链
```

2026-12-12 当前 master `fcd2791` release（低内存参数重建）对比官方 26.11.9，本机 2 核 4GB：

| 场景 | rxray 空闲/峰值 RSS | 官方空闲/峰值 RSS | rxray/官方峰值 |
| --- | --- | --- | --- |
| 明文 socks→freedom，curl 16×16MB | 11.5 / 11.5 MB | 28.8 / 28.8 MB | 0.40x |
| 明文 socks→freedom，asyncio 128×8MB | 14.0 / 21.4 MB | 28.6 / 34.1 MB | 0.63x |
| vmess 链（client+server），curl 16×16MB | 25.2 / 25.2 MB | 59.6 / 60.0 MB | 0.42x |
| vmess 链（client+server），asyncio 64×8MB | 33.0 / 108.1 MB | 61.9 / 132.4 MB | 0.82x |

启动到 socks 监听两边均约 50–56ms（冷启动偶发 136ms 为首次页缓存噪声）；二进制体积
rxray release 42.4MB（thin LTO + strip）vs 官方 33.8MB，磁盘体积不代表驻留内存。

同日干净重跑吞吐（`throughput_bench.py --both --direct --chain --size-mb 32 --rounds 3`）：

| 实现 | 吞吐中位 MB/s | 延迟中位 ms |
| --- | --- | --- |
| direct（python http.server，共同瓶颈） | 2052.3 | 0.55 |
| rxray socks→freedom | 2463.6 | 0.53 |
| 官方 socks→freedom | 2213.5 | 0.55 |
| rxray vmess 链 | 2398.3 | 0.57 |
| 官方 vmess 链 | 2366.9 | 0.54 |

**结论：回环吞吐/延迟与官方持平或略优（vmess 链差异在轮次噪声内），RSS 在空闲与高并发
场景均低于官方（空闲约 0.4–0.5x，加密链 64 并发峰值约 0.82x），没有可测的性能/内存缺口，
不做无测量支撑的分配器替换、缓冲调大或运行时改动。** 真实差距若存在，只可能在高 BDP 长肥
管道、公网丢包、长连接池与真机并发，需 CI runner / tc-netem / 真机复测，本机回环无法覆盖。

**工具修复（别再踩）**：

1. `write_chain_server_config` 原先不给 freedom 配 `finalRules`。rxray 按 **vmess 协议入站**
   对私网/保留地址做默认 finalRule 兜底阻断（对齐官方 `session.Inbound.Name=协议名` 口径，
   见 `src/app/run.rs` 的 `block_private` 与 `src/net/finalrule.rs`）；asyncio 客户端发
   ATYP=IPv4 的目标 `127.0.0.1` 会被黑洞 30–90s，表现为 asyncio 波次卡死、90s 超时。
   curl `socks5h://` 发的是域名型目标（ATYP=domain），服务端 IP 判定不命中，所以
   「curl 能跑、asyncio 卡死」。已在链服务端配置显式加 `finalRules: allow tcp 127.0.0.0/8,::1/128`，
   显式规则优先于默认兜底，官方 xray 同样识别，两边口径一致。
2. 跑基准前先 `pgrep -x rxray; pgrep -x xray` 清残留。2026-12-12 06:27 首次 `--chain` 数字
   被 12-10 旧会话残留进程占用硬编码端口 28400/28500 污染：新起进程日志只有 started、
   没有 accepted，curl 实际打到旧进程；清理后重跑才有效。`mem_bench.py` 的 asyncio 负载
   已加 90s 超时与错误计数，避免黑洞时无限挂起。
3. rxray 访问日志（`from ... accepted ...`）在 curl 客户端下不落盘、asyncio 客户端下正常，
   不能用「日志里有没有 accepted」判断 curl 流量是否经过代理；以 curl 返回码/速度与
   服务端 `blocked` 警告为准。

**口径限制**：回环转发极快，峰值 RSS 主要反映运行时基线与并发连接缓冲，不等于公网长连接
内存；Go 运行时倾向保留已分配堆（scavenge 慢），负载后回落 RSS 偏高不代表泄漏；
`VmHWM` 是内核记录的进程生命周期峰值，比 20ms 轮询更准，两值都打印便于交叉验证。

## rustls 可选 aws-lc-rs feature 与低内存编译（2026-12-11）

QUIC/h3/masque/hysteria 服务端的 rustls 栈默认用 ring（仅 X25519/P-256/P-384）。`Cargo.toml` 的可选
feature `rustls-aws-lc-rs = ["rustls/aws-lc-rs"]` 启用 aws-lc-rs provider，额外覆盖 ML-KEM 混合组
0x11ec（X25519MLKEM768）/0x11eb（SecP256r1MLKEM768）；0x0019（纯 P-521）与 0x11ed
（SecP384r1MLKEM1024）在 ring 与 aws-lc-rs 下都没有实现，仍被过滤并告警。组装逻辑在
`src/transport/tls_cert.rs` 的 `assemble_kx_provider` / `build_kx_provider`（按 `#[cfg(feature)]`
选 aws/ring 映射与 base provider），空偏好保持 provider 默认、全不支持时回退 base，保证零回归。

- **本机 4GB 无 swap 编译 aws-lc-sys（C 编译）有 OOM 风险**，用单 job + 关 debug 信息/增量：
  `CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_DEV_INCREMENTAL=false cargo check --features rustls-aws-lc-rs --all-targets`
  首次约 5m05s（aws-lc-sys 0.47 + aws-lc-rs 1.19），之后增量只重编 rxray；`cargo test`/`clippy`
  带该 feature 同样建议 `CARGO_BUILD_JOBS=1`。
- CI gates（`.github/workflows/ci.yml`）在默认 `cargo build` 后额外跑
  `cargo test --features rustls-aws-lc-rs --bin rxray tls_cert`，只验证 feature 可编译与 aws 门控映射；
  release 矩阵与默认发版产物不带该 feature，默认 ring 零回归。
- 本机 QUIC/UDP 服务端常跑不通，**不新增 QUIC 曲线 e2e**：feature 数据面正确性靠 aws 门控单测 +
  CI 既有 h3/masque/hysteria e2e 回归；真实 ML-KEM 混合握手的跨端互操作留待真机/对端。
- 自研 TCP TLS 栈（`tls13_server.rs` / `tls13.rs`）不受 rustls provider 限制，七组全支持，
  与 QUIC 栈的能力边界差异见 `docs/未完成项.md` 第十二节。

## rustls QUIC 栈曲线接线：方案 C（ring 默认）与方案 D（自定义 P-521）（2026-12-11）

方案 B 那节只覆盖可选 aws-lc-rs；其后 QUIC/h3/masque/hysteria 服务端 rustls 栈又补齐了两条线，
组装都收口在 `src/transport/tls_cert.rs` 的 `build_kx_provider` → `assemble_kx_provider`：

- **方案 C（默认 ring，无需 feature）**：`ring_kx_group_for_id` 映射 0x001d X25519 / 0x0017 P-256 /
  0x0018 P-384。ring 0.17 无 P-521 ECDH、也无 ML-KEM，故 0x0019/0x11ec/0x11eb/0x11ed 在默认 ring 下
  都被过滤并告警；`assemble_kx_provider` 按偏好顺序从 base provider 选组、保序指针去重、全不支持时
  回退 base，空偏好保持 provider 默认，保证零回归。
- **方案 D（可选 feature `rustls-p521`）**：`Cargo.toml` 加 `rustls-p521 = []`（p521 crate 本就是
  非 optional 依赖），新增 `src/transport/rustls_p521.rs`，用 p521 0.14.1 自定义
  `rustls::crypto::SupportedKxGroup`（`P521KxGroup` / `P521KeyExchange`）：`name()` 返回
  `NamedGroup::secp521r1`（wire 0x0019）；`start()` 输出 133 字节 SEC1 未压缩点（首字节 0x04）；
  `complete()` 先用 `PublicKey::from_sec1_bytes` 校验对端点再 `diffie_hellman`，共享密钥 66 字节，
  非法对端映射 `PeerMisbehaved::InvalidKeyShare`；`ffdhe_group()` 覆盖返回 `None`。`build_kx_provider`
  用组合闭包 map：先查 ring/aws 内置 `base_map`，都不识别且 id==0x0019 且 feature 开启时回退
  `super::rustls_p521::P521_KX_GROUP`。该 feature 可与 `rustls-aws-lc-rs` 叠加（三套 check 均过）。
- **0x11ed 是硬障碍**：rustls `NamedGroup` 没有 SecP384r1MLKEM1024 变体，自定义 `SupportedKxGroup`
  的 `name()` 无法在 wire 编码 0x11ed，除非 fork rustls；ring 与 aws-lc-rs provider 源码核实均无
  P-521/0x11ed。

**rustls 0.23.46 自定义组的几个 API 坑（升级 rustls 时先复核）**：

1. 该版本**未公开 `rustls::error` 模块**，`Error` / `NamedGroup` / `PeerMisbehaved` 都在 crate 根
   re-export，写 `use rustls::{Error, NamedGroup, PeerMisbehaved}`，不要写 `rustls::error::Error`。
2. `PrivateKeyDer::Pkcs8` 的字段是 `PrivatePkcs8KeyDer` newtype（`impl From<Vec<u8>>`），
   要写 `PrivateKeyDer::Pkcs8(key_der.into())`，不能直接塞 `Vec<u8>`。
3. 模块声明走项目扁平约定：在 `src/transport/mod.rs` 写
   `#[cfg(feature = "rustls-p521")] pub(crate) mod rustls_p521;`（`cargo fmt` 按字母序归位）；
   若在 `tls_cert.rs` 内写 `mod rustls_p521;`，Rust 2018 会去找 `tls_cert/rustls_p521.rs` 而非
   `src/transport/rustls_p521.rs`，报 E0583。

**本机 4GB 无 swap 验证法**：

- test profile 主 crate 链接期会被 SIGKILL（signal 9，RSS≈84%），**这是 OOM 不是代码错误**（日志无
  E 级错误）。先用低内存参数 `cargo check --tests` 排编译错，再用过滤集跑测试：
  `CARGO_BUILD_JOBS=1 CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_DEV_INCREMENTAL=false CARGO_PROFILE_DEV_CODEGEN_UNITS=256 cargo test --features rustls-p521 --bin rxray p521`。
- 本机 QUIC/UDP 服务端常跑不通但 CI 能过，故 P-521 数据面正确性用 **TCP loopback 真实 rustls
  TLS1.3 握手**绕开 UDP：rcgen 运行时自签 ECDSA P-256 叶证书，客户端 root store 信任，两端 provider
  都用 `build_kx_provider(&[0x0019])`，`StreamOwned` 回显 ping，断言
  `conn.negotiated_key_exchange_group()` 为 0x0019 且 `protocol_version()==TLSv1_3`。
- CI gates（`.github/workflows/ci.yml`）在 aws 步骤后新增 `cargo test (feature rustls-p521, p521)`
  （`cargo test --features rustls-p521 --bin rxray p521`）；默认发版产物不带该 feature，默认 ring 零回归。

## 配置口径对拍：`testenv/tools/config_diff.py`（2026-12-16 建）

单测能锁住「本仓自己认为对」的形状，但锁不住「和官方口径一致」。`config_diff.py` 补的正是这一层：
同一份配置分别喂 `rxray -test -c` 与官方 `testenv/bin/xray -test -c`，把输出归一化后逐行比对，
退出码也要一致（成功 0 / 配置错 23）。

用法：

```bash
python3 testenv/tools/config_diff.py                      # 内置 48 条用例，全量扫
python3 testenv/tools/config_diff.py -k wireguard          # 只跑名字含关键词的
python3 testenv/tools/config_diff.py --show-ok             # 连一致的也打印
python3 testenv/tools/config_diff.py --rxray target/debug/rxray   # 本地 dev 产物（默认是 release）
```

归一化只做三件事：去时间戳、临时目录换 `<tmp>`、丢版本横幅与 `[Info]` 行。`[Info]` 必须丢，
因为两边把 Info 写不同流（stdout/stderr），合并收集时顺序会抖动，制造假 DIFF。
用例可用 `known` 标注已知差异（只记录、不算失败）。当前 1736 条用例里 `-test` 模式约
1717 条一致、`known` 17~19 条，`-dump` 模式 1723 条一致、`known` 12~13 条，剩余 0 条不一致；其中 JSON 语法错的报错文案（serde 带行列号、Go 带非法字符）
是 `known` 的第一条，其余 `known` 见本文档「不可移植差异」各段。`known` 条数会小幅抖动，
是官方异步 logger 竞态造成的 FLAKY，不是回归。

开新维度时手写的一批样本用 `dir_diff.py` 批扫（不进内置用例集，只比「有意义的那几行」）：

```bash
python3 testenv/tools/dir_diff.py /tmp/samples              # 只扫 .json
python3 testenv/tools/dir_diff.py /tmp/samples --all        # 连 .yaml/.toml 一起
python3 testenv/tools/dir_diff.py /tmp/samples --dump       # 比 -dump 输出
```

它的归一化和 `config_diff.py` 同一套（时间戳含小数秒、`<tmp>`、asset 路径、版本横幅、
`[Info]` 行），额外比返回码。找到差异后再决定是修代码，还是固化成 `config_diff.py` 的用例。

**运行期日志的两条竞态（12-25 实测）**：`-test` 成功路径下，官方在打
`Configuration OK.` 之后立刻退出，异步 logger 队列里还没刷出的行常常直接丢掉：

| 行 | 触发条件 | 实测可见率 |
| --- | --- | --- |
| `[Warning] app/observatory/burst: health check interval is too small, 10s is applied` | `burstObservatory.pingConfig.interval` < 10s 且非 0（`10s`/`11s`/`0s` 都不打） | 2/10 |
| `[Debug] app/log: Logger started` | `log.loglevel` 为 debug | 6/8 |

两条在 `-dump` 下都不出现（dump 不走 logger 启动）。可见率这么低，稳定复刻反而会在多数
情况下与官方不一致，所以本仓不打这两类运行期日志，只在 `config_diff.py` 里登记为 known。

**协议弃用提示的位置（12-26 实测）**：官方 `ShadowsocksClientConfig.Build` /
`TrojanClientConfig.Build` 第一行就 `PrintNonRemovalDeprecatedFeatureWarning`，早于
`servers` 数量、address、port、password 的检查，所以 **handler 报错时这行 Warning 照样
出现**（用例 `shadowsocks network 为数字` 原先只有官方打、本仓漏打，已补）。反过来，
配置层构建通过、错误落到 `failed to create server`（如 ss2022 出站 PSK 不合法的
`proxy/shadowsocks_2022: invalid key`）时，官方进程立刻退出，这行提示基本刷不出来；
本仓是确定性输出，因此 `ss2022 出站 password *` 三条在 `config_diff.py` 里登记为 known。

toml 数字越界的**文案**已按 go-toml 复刻（剥掉 `_` 与 `0x/0o/0b` 前缀后交给 strconv，
负数 `ParseInt`、非负 `ParseUint`、前导 `+` 报 `invalid syntax`、浮点 `ParseFloat`，
列号指向字面量首字节）。仍存的行为差异只有一类：**超过 int64 但不超过 uint64 的整数**
（如 `x = 9223372036854775808`）官方用 `ParseUint` 存成 uint64 直接接受，本仓的
`toml_edit` 只有 i64，只能报越界；要复刻需换解析路径或加哨兵回填，暂不追。

另一类不可移植差异：go-toml 在「标量路径被表扩展」（`a = 1` 后写 `[a]`）时，
报错文案里用 `%#v` 回显内部结构，例如
`(2, 2): unknown type for path a (a): *toml.tomlValue (&toml.tomlValue{value:1, comment:"", ...})`。
本仓报 `(2, 2): duplicated tables`，位置一致、后半段不可移植，登记为已知。

**字段名大小写（12-27）**：官方 `encoding/json` 对 struct 字段先精确、再忽略大小写匹配，
所以 `"ID"`、`"ADDRESS"`、`"PORT"` 这些写法都合法。本仓 typed 结构是 serde derive（敏感），
已给 `User`/`VNext`/`TrojanServer` 的关键字段补了 `alias`（全大写与首字母大写两种写法），
覆盖 fuzz 里 `swapcase` 造出的主流形态；任意大小写（如 `iD`）仍未覆盖。
`confpb` 侧的 `build_vmess_account`/`build_vmess_outbound` 同时改用 `get_ci`。

**`inbounds[].port` 跨段累加（12-27）**：官方 `PortList.UnmarshalJSON` 每次 append，重复键
（含跨两段 `inbounds` 按下标合并的元素）都累加成 `"1080,1081"`；本仓在 `GoNode::merge` 里
按 `inbounds.port` 专门拼串，优先级高于 `replaces_instead_of_merges`。

**`finalmask xdns` 的 cap（12-27）**：官方 `XDNS.Build` 逐名字打
`[Info] infra/conf: <name>. <cap>`，`cap` 由 `lenLimit`/`labelLimit` 与 base32（NoPadding）
解码长度表推出（`cap < 17` 报错）。`-test` 走 `net/xdns`（早已实现），`convert pb` 走
`confpb::build_xdns_mask`，这次补上 `xdns_domain_cap` 与 Info 行，两侧实测一致。
已知残留：同一条 mask 链里 `xdns` 之后紧跟非法项时，官方是逐条 Build（Info 已刷出），
本仓的后续项形状错在 jsonspan 预检就短路，这行 Info 会丢；`REALITY` 的 Choosing 告警同理
（官方在 TLS Build 期就打印，本仓要等整条入站校验完才入队）。

**已知差异（12-26）**：畸形表数组头（`[[` 一族）。go-toml v1 的表数组键词法是个显式
状态机，同一个 `[[` 前缀下的几种畸形各自报不同文案与列号：
`[[` → `(1, 3): unexpected token unclosed table array key`、
`[[[` → `(1, 3): unexpected token table array key cannot contain ']'`、
`[[[]` → `(1, 3): unexpected token unclosed table array key`、
`[[ ]` → `(1, 3): invalid table array key: empty key`；
而 `toml_edit` 统一报 `(1, 2): invalid table array key: unexpected end of key`（或空键的
`(1, 4)`）。这些分支的判定条件（键内容是否为空、`]` 之后是否还有 `]`、行尾位置）互相
交织，复刻需要重写一遍词法；实测 4 种形态与「非空键的 `[[a]`」行为又不同（后者两侧
已经一致），投入产出比过低，登记为已知差异（`config_diff.py` 里 4 条 known）。
其余常见 toml 语法错（未闭合字符串、未闭合数组/内联表、重复键、非法数字、非法布尔）
抽样 12 条已全部逐字一致。

**已修（12-25）**：内联表内部的重复键（`log = {a = 1, a = 2}`、嵌套 `{y = {z = 1, z = 2}}`）
go-toml 取「后者覆盖」，toml_edit 直接报 duplicate key。现在解析报重复键时按层扫描 `{...}`
（跳过字符串与注释里的括号），把每个内联表里非最后出现的同键条目删掉后重试；字符串里的逗号
与花括号不参与切分。跨行/顶层重复键（`log = {...}` 写两次）仍按官方报
`The following key was defined twice`，不被放过。单测 `toml_inline_table_duplicate_keys_last_wins`，
config_diff 补 4 条用例（3 条覆盖 + 1 条仍报错）。

**已修（12-25）**：xhttp 顶层枚举校验的时机与字段集合。`seqPlacement` / `sessionIDPlacement` /
`mode` / `xPaddingPlacement` / `xPaddingMethod` / `uplinkDataPlacement` / `uplinkHTTPMethod`
非法时，官方在**建 stream settings 期**就报（早于协议 handler 的 settings 解析），本仓原先要等
到协议预检才报，会先冒出 `VLESS vnext: "users" should have one and only one member`。现在
`stream_build_for` 的 `xhttpSettings` 分支一进来就跑这套枚举校验，顺序与官方一致：
mode → xPaddingPlacement（缺省 `queryInHeader`）→ xPaddingMethod（缺省 `repeat-x`）→
uplinkDataPlacement → uplinkHTTPMethod → sessionIDPlacement → seqPlacement → maxHeaderBytes 负数。

顺带订正一处实测结论：**旧字段 `sessionPlacement` 官方完全不校验**，任意取值（`bogus`）都放行，
真正被校验的是 `sessionIDPlacement`（报的文案也是 `unsupported session placement`）；
`sessionKey` / `seqKey` / `httpVersion` 同样任意取值放行。另外这层枚举校验**不看 `network`**：
`network` 缺省或写 `tcp` 时，`xhttpSettings` 里的枚举照样报错。单测
`xhttp_top_enum_values_match_official`，config_diff 补 6 条用例。

**已修（12-25）**：未注册出站协议不解析 `settings`。官方 outbound 的 `settings` 是
`json.RawMessage`，只有按协议分派到具体 handler 时才二次反序列化；协议没注册（`null`、`nope`、
`xdrive`、`splithttp`、`mixed`、`dokodemo-door`、`tun` …）时连 settings 都不看，直接报
`failed to load outbound detour config for protocol X > infra/conf: unknown config id: X`。
本仓 `OutSettings` 是强类型 serde 结构，`settings` 写成 `"oops"` / `[1,2]` / `123` 会在解码期
先炸成 `failed to read config file > invalid type: ...`。现在在 outbound Build 探测里判一条：
`settings` 非对象且协议不在 `outbound_settings_type` 表里 → 直接报 `unknown config id`。
20 个协议 × 4 种 settings 形态实测逐字一致，单测
`unknown_outbound_protocol_settings_shape`，config_diff 补 2 条用例。

**新增 known（12-25）**：`-dump` 对 `routing.rules` 元素保留原文重复键。官方 elements 是
`json.RawMessage`，`-dump` 时原样回显，所以 `{"outboundTag":"direct","outboundTag":"blocked"}`
在 dump 里两行都出现（`-test` 侧取后者，两侧一致）；本仓 Value 解析后只剩最后一个键。
与「routing rule 数字指数大写 E / 不带加号」同源（RawMessage 原文保真），登记 known。

另补 10 条一致用例固化「各 transport 的 settings 写成非对象」：出站 tcp/ws/grpc/kcp/tls/sockopt、
`network` 缺省或不匹配时的 xhttp/tcp，以及入站 xhttp/ws。规律是解码期一律报
`cannot unmarshal string into Go struct field Config.outbounds.0.streamSettings.X of type conf.Y`，
且**不看 `network`**（`network: ws` 时 `tcpSettings: "oops"` 照样报）。

首轮扫出的真差异（都已修）：

| 差异 | 官方行为 | 本仓原行为 | 修法 |
| --- | --- | --- | --- |
| 客户端 peer 缺 `endpoint` | `-test` 报 `peer without endpoint`，rc=23 | `Configuration OK.` rc=0 | 校验前移到 `build_wireguard` 与 `validate.rs` 建 server 期 |
| 出站 wireguard 未写 `IsClient` | 按客户端处理（`NewClient`） | 按服务端产出 `users` | 出站恒为客户端语义（`build_wireguard_dir`） |
| `hysteria` 出站缺 `version` | 先报 `version != 2`（load 链） | 先报 `not hysteria transport`（create 链） | 传输绑定检查挪到协议构建之后 |
| `sockopt.domainStrategy` 非法 | 报 `unsupported domain strategy: x` | 放行 | 入站/出站各加一条校验，顺序先于 `addressPortStrategy` |
| `tun` 的 `mtu: 40` | 放行（Build 原样透传） | 报 `invalid MTU 40` | 删掉自造的 68..=65535 区间校验 |

一条方法论备注：`-test` 与 `run` 的输出**不是同一套可见性**。wireguard 的
`Using built-in TCP/IP stack` 在 `-test` 里官方会打（Build 期），`run` 里打在
`core: Xray … started` 之前；本仓原先只在 `-test` 排这条（create 期队列只在成功路径 flush），
`run` 里反而看不到。`run` 路径因此补了一次 `flush_create_phase_warnings()`。

## 性能对照先跑「自检」：`--self-check`（2026-12-16 加）

交替测量解决了「固定先后顺序」的偏差，但没解决「当时机器有多吵」。同一台机器上同一份官方
二进制跟自己交替对测，比值本来应该 ≈1.00；2026-12-16 在这台 4 vCPU 云主机上实测是
**0.87x / 0.92x**（A 槽位系统性偏慢 8~13%），说明单次 6 轮的噪声底就在 ±10% 量级。

所以读性能数字的顺序是：

1. `throughput_bench.py --self-check --binary <同一份二进制> --interleave 4`，先看噪声底。
2. 噪声底已知后再跑 `--binary target/release/rxray --against testenv/bin/xray --interleave 6`。
3. 落在噪声底内的差异一律按「持平」处理，不要拿 0.93x / 1.09x 这种数去论证优化有效。

同日复测（32/64 MB，交替 6 轮 ×18 样本）：rxray 3084.8 vs 官方 3326.7 = 0.93x，
延迟 1.06 vs 1.05 ms —— 在自检噪声底之内，结论仍是「与 Go 持平」。

## 本地 `cargo test` 为什么跑不动：是内存不是 debuginfo（2026-12-16 复验）

试过把 `[profile.dev] debug` 降成 `line-tables-only`（少一半 debuginfo），测试二进制的
**链接阶段照样把 4 GB 内存吃满**：`free -m` 里 available 掉到 13 MB，链接进程开始换页式
打转，单次 `cargo test --bin rxray <单个 filter>` 超过 15 分钟不出结果。也就是说瓶颈是
「单线程 GNU ld 把一个巨型 bin 拷进内存 + 无 swap」，跟调试信息量关系不大。

结论（沿用旧结论，理由更明确）：**不要在本地指望 `cargo test`**，单测结论一律以 CI 的
`cargo test` 阶段为准；本地只跑 `cargo clippy --all-targets`（编译期就能抓住类型/借用错误）
和 e2e 子集。想要本地可跑，得换成 `lld`/`mold` 并给机器加 swap 或内存，属于环境改造，
不在本仓范围内。

## CLI 报错文案的三行结构（2026-12-16 对齐）

官方 `main/commands` 用的是 Go `flag` + `cmd` 包，任何参数层错误都是**固定三行**、退出码 2：

```
<flag 报错行或 usage 行>
usage: xray <subcmd> [flags...]
Run 'xray help <subcmd>' for details.
```

上游细节（都已在 `src/app/cli.rs` 里复现）：

- **参数名归一**：`-bogus` / `--bogus` 都报 `flag provided but not defined: -bogus`
  （Go 只保留一个破折号）；但 `---bogus` 属于 `bad flag syntax: ---bogus`，原样回显。
- **参数名集合**：`run` 注册的是 `c` / `config` / `confdir` / `format` / `test` / `dump`，
  所以 `--c`、`-config` 都合法；生成器命令只注册 `i`（`--input` 是未定义 flag），
  `vlessenc` 一个参数都不收（`usage: xray vlessenc`）。
- **裸子命令**（`xray tls` / `xray convert` / `xray base64`）把完整 usage 打到 **stderr**、rc=2；
  未知子命令是 `xray <path>: unknown command` + `Run 'xray help[ <cmd>]' for usage.`
- **运行期错误仍是 rc=1 且只有一行**（`domain not specified`、`-outpbfile not specified`、
  `empty input list`），不能把这些也套上 usage 尾巴 —— 这是两边最容易混的一处。

`testenv/e2e/cli_parity_e2e.py` 把 37 组参数（顶层分发 / `run` / 生成器 / `base64` / `tls` /
`convert` / `api`）逐字对拍官方输出与退出码，`version` 只比结构（版本串必然不同）。

## `*StringList` 字段的单字符串形态（dump 归一化）

Xray 里有两类字符串列表：普通 `[]string` 与它自己的 `StringList`（`type StringList []string`，
带自定义 `UnmarshalJSON`）。只有后者吃裸字符串，所以「写字符串会不会报错」是区分二者的判据。

`-test` 实测（20 余个字段逐个试）：

| 字段 | 写字符串 | 写 `[...]` 含 `null` |
| --- | --- | --- |
| `tlsSettings.alpn` / `curvePreferences` | 接受 | 接受（`null` → `""`） |
| `sniffing.destOverride` / `domainsExcluded` / `ipsExcluded` | 接受 | 接受 |
| `dns.servers[].domains` / `expectIPs` / `unexpectedIPs` | 接受 | 接受 |
| `realitySettings.serverNames` / `shortIds` | 报 `unknown format of a string list` | 接受 |
| `httpSettings.trustedXForwardedFor` | 报错 | 接受 |
| `tls.certificates[].certificate` / `key` | 报错 | 接受 |
| `policy.levels[].address` / `expectedIPs` | 报错 | 接受 |

`-dump` 时前八个字段**按逗号原样切分**成数组，是 `strings.Split(s, ",")` 的直接结果：

- 不 trim：`"http, tls"` → `["http", " tls"]`（第二项带前导空格，`sniffing` 构建期会把它当
  非法协议报 `unknown protocol:  tls`，所以这条只能靠 `-dump` 看到）
- 不过滤空段：`""` → `[""]`，`"a,,b,"` → `["a", "", "b", ""]`
- 数组形态与普通 `[]string` 同规则：`null` 元素解成空串

实现上 `dumpnorm` 新增 `Kind::StrListCsv`（与 `StrListFlex` 的区别就在不 trim、不过滤空段），
八个字段从 `StrList` 改挂到它；`jsonspan` 里 `sniffing` 的两处字符串列表校验（入站顶层与
`vless.reverse.sniffing`）补上 `null` 元素容忍，与 `string_list_ok` 其它调用点一致。
`config_diff` 补 12 条（tls alpn ×3 / curvePreferences / sniffing ×3 / reality serverNames /
dns ×4），全量 1388 条。

## 出站 `settings` 的「官方根本没有这个键」

两头协议（wireguard / hysteria / masque）的 `settings` 结构体字段很少，官方 `json.Unmarshal`
对**结构体里不存在的键一律忽略**。本仓把出站 `settings` 统一解到扁平的 `OutSettings`
（ss/socks/http/freedom/dns 共用），于是共享字段的严格类型会把官方的「忽略」误报成
`invalid type: ... expected ...`。

实测（`-test`，字段写成明显错误的类型）：

| 协议 | 严格（会报类型错） | 忽略（写什么都不报） |
| --- | --- | --- |
| `masque` | `address`（`invalid address: <原值>`）、`port`（uint16）、`remoteDNS`（[]string） | `userName` / `password` / `privateKey` / `publicKey` / `level` / `email` / `udpIdleTimeout` / `masquerade` / `host` / `path` |
| `hysteria` | `version`（int32）、`address`、`port` | `auth` / `up` / `down` / `obfs` / `level` / `email` / `udpIdleTimeout` / `masquerade` / `network` |
| `wireguard` | `secretKey`（string）、`isClient` / `noKernelTun`（bool）、`address`、`mtu`（int32）、`peers`、`reserved`（[]uint8）、`remoteDNS` | `workers` / `domainStrategy` / `noise` |
| `freedom` | `domainStrategy` / `targetStrategy` / `redirect` / `noise`（`conf.Noise`） | `workers` / `network` |
| `dns` | `network`（`conf.Network`）、`port` / `level` / `nonIPQuery` / `blockTypes` | — |

处理方式：`OutSettings` 里 `password` / `network` / `workers` / `domainStrategy` 改成宽松解码
（非期望类型 → `None`），真实类型错交给 `jsonspan` 的预检按协议报原文案 —— 预检在 serde 之前跑，
所以 `freedom.domainStrategy` / `dns.network` / `ss.network` 的严格性不受影响。

另外 `freedom.noise` 的**报错时机**：`noise` 为数字 / 字符串 / 数组时官方在解码期就报
`json: cannot unmarshal X into Go struct field FreedomConfig.noise of type conf.Noise`；
只有对象（和 `null`）才进 Build 期报 removed feature。`jsonspan` 的 freedom 段补了这条非对象检查。

`masque` 的 `password` 还有个 dump 细节：既然官方不解析，`-dump` 就**原样回显**
（`"password": 1` / `{}` / `["x"]` 都照抄），本仓 `settings` 走 `Kind::Raw` 直接输出原始值，天然一致。

## 入站 `settings` 的未声明键与 wireguard 密钥长度

入站侧和出站侧是反过来的：`settings` 先按 `jsontext.Value` 收下，再按协议二次解码到各自的结构体，
所以**结构体里没有的键一律忽略**（`socks` 的 `{"udp":true,"bone":1}`、`dokodemo-door`、`vless`、
`vmess`、`trojan`、`shadowsocks`、`wireguard`、`hysteria` 都一样），但**已声明字段的类型错照旧报**
（`socks.auth` / `socks.udp` / `http.timeout` / `dokodemo-door.port` / `shadowsocks.method` /
`vless.decryption` 写错类型都报解码期类型错）。16 条样本实测与官方逐字一致，已固化进 `config_diff`。

`wireguard` 入站有个官方崩溃点：`secretKey` 解码后**不足 32 字节**时，官方在
`proxy/wireguard.NewServer` 里走 `common.Must2` 直接 panic（rc=2，`panic: proxy/wireguard: len(slice) != 32`），
本仓不复刻崩溃、按配置接受，登记为 KNOWN。正好 32 字节正常通过；空串 / 非法 base64 / 缺字段 / 超过两侧
长度都会先报 `invalid WireGuard secret key` + `illegal base64 data`，这几种与官方一致。

## 性能与内存基线（本机回环，2026-12）

`throughput_bench.py --both --interleave 3 --size-mb 128 --rounds 3`（交替 3 轮、每版 9 个样本）：

| 指标 | rxray | 官方 26.11.9 | 比值 |
| --- | --- | --- | --- |
| 吞吐中位 | 2012.9 MB/s | 1291.3 MB/s | 1.56x |
| 延迟中位 | 1.61 ms | 1.51 ms | 1.07x |
| p95 延迟 | 2.44 ms | 2.22 ms | 1.10x |

`mem_bench.py --concurrency 64 --size-mb 32 --rounds 2`（socks→freedom 明文链）：

| 指标 | rxray | 官方 | 比值 |
| --- | --- | --- | --- |
| 空闲 RSS | 9.6 MB | 28.5 MB | 0.34x |
| 峰值 VmHWM | 9.6 MB | 28.5 MB | 0.34x |
| 回落 RSS | 9.6 MB | 28.5 MB | 0.34x |
| 启动到可连 | 53.8 ms | 106.4 ms | 0.51x |

二进制体积 43.1 MB vs 33.8 MB，但本地为省内存用
`CARGO_PROFILE_RELEASE_LTO=false CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256` 构建（脚本推荐口径），
`Cargo.toml` 里 `lto = "thin"` + `strip = "symbols"` 的正式发布构建产物更小，这一项不作为结论。

### 复测（2026-12-25，与上面同口径）

`throughput_bench.py --both --interleave 3 --size-mb 128 --rounds 3`：吞吐中位
**856.6 / 836.1 MB/s = 1.02x**，延迟 1.92 / 1.72 ms，p95 2.40 / 2.34 ms。
绝对值远低于上面那轮是因为本次机器上还有别的负载（2 核 4GB），但**比值口径稳定在 1.0x 附近**。

`mem_bench.py --concurrency 64 --size-mb 32 --rounds 2`：空闲 / 峰值 / 回落 RSS 均
**9.2 MB vs 28.9 / 29.0 / 28.9 MB = 0.32x**，启动到可连 55.0 vs 55.4 ms。

### 第三方交叉验证：iperf3（`iperf3_bench.py`）

自研脚本量的是「代理 + Python HTTP 服务端」的整体，容易被自身开销掩盖差异。另加
`testenv/tools/iperf3_bench.py`：用 `dokodemo-door` 做 TCP 端口转发（iperf3 不支持 socks），
客户端直连代理端口，rxray 与官方跑同一份配置、交替多轮取中位。

```
sudo apt-get install -y iperf3
python3 testenv/tools/iperf3_bench.py --rounds 3 --duration 8 --interleave 1
```

实测（3 轮 × 8s）：rxray **1017.3 MB/s** vs 官方 **995.7 MB/s** = **1.02x**，与上面自研脚本
的 1.02x 吻合。注意单次样本方差很大（441 ~ 1078 MB/s，本机 2 核抢 CPU），所以只认中位与
「多轮交替」的结果，不看单次。

## 对拍口径：`null` 字段与官方运行期 Debug 日志

**`null` 字段**：官方 `json.Unmarshal` 把 `null` 写进结构体指针/切片/map 字段等于留零值，因此
`sniffing` / `streamSettings` / `mux` / 入站 `settings` / `tag` / 出站 `settings` / 出站
`streamSettings` / `dns` / `routing` / `log` / `inbounds` / `outbounds` / `sockopt` / `tlsSettings` /
`vmess.settings.clients` 写 `null` 都等价缺省，`-test` 与 `-dump` 都过。唯一例外是
`port: null`：官方报
`infra/conf: failed to build inbound config with tag  > infra/conf: Listen on AnyIP but no Port(s) set in InboundDetour.`
（`tag` 为空时两个空格里什么都没有）。16 条样本已固化进 `config_diff`。

**运行期 Debug 日志不可对拍**：`loglevel` 为 `debug` 时官方会打
`[Debug] app/log: Logger started` 和每个入站一条
`[Debug] app/proxyman/inbound: creating stream worker on <addr>:<port>`（缺省 listen 显示 `0.0.0.0`），
但这两行走异步 buffered logger，**进程退出时随机丢行、彼此顺序也随机**。同一份双入站配置连跑
5 次，`creating stream worker` 分别出现 2 / 2 / 1 / 2 / 1 条；`Logger started` 8 次里 6 次可见，
且位置会在 `[Warning]` 之前或之后漂移。本仓 `-test` 不实例化运行时、恒不打这两行，属不可稳定复刻。
因此 `dir_diff.py` 默认过滤 `[Debug]` 行（`--keep-debug` 可保留），并对不一致条目按 `--retry`
（默认 3）两侧重采样，输出集有交集即判 `FLAKY`（抖动），与真正的不一致分开计数。

按此口径扫 `testenv/configs` 299 条真实配置（`-test`）：一致 291 / 不一致 0 / 抖动 7，剩余抖动
全部是官方自身的异步日志丢行（vmess/ss 客户端、burst interval 警告）。

## 标量字段量级与类型口径（`port` 是 uint32）

`port` 在官方结构体里是 `uint32`（不是 `uint16`）：`port: 70000` 能通过 `-test`，不会报端口越界；
而 `port` 写成对象 / 数组 / 布尔 / 小数 / 负数时，先由 `PortRange.UnmarshalJSON` 回显原文，再附 Go 解码错：

```
infra/conf: invalid port: {"a": 1} > json: cannot unmarshal object into Go value of type uint32
```

顶层结构体字段写错类型则不带 `infra/conf:` 前缀，直接是
`json: cannot unmarshal <kind> into Go struct field Config.<路径> of type <Go 类型>`，
例如 `Config.policy.levels.0.handshake of type uint32`、`Config.dns of type conf.DNSConfig`、
`Config.routing of type conf.RouterConfig`。`listen` 走自己的 `invalid address: <原文>` 前缀。

两个反直觉点：`mux.concurrency` 写字符串（`"x"`）或负数都**不报错**（该字段不做类型/范围校验）；
`port: 70000` 同样接受。16 条样本实测与官方逐字一致（含 `char` 位置），已固化进 `config_diff`。

## `-dump` 路径的解码期差异（已清零）

`config_diff.py --dump` 会给每条用例都带上 `-dump`（官方可同时给 `-test -dump`），
把「配置能过」和「回显结构」两层一起比。按此口径全量 1477 条：**一致 1470 / 不一致 0 / 已知 7**。
（不带 `--dump` 时是 1463 / 0 / 14，所以剩余的 7 条已知差异都落在 `-dump` 侧的 RawMessage 保真与
toml 内部类型上。）

关键前提：官方 dump 与 `-test` 共用 `serial.DecodeJSONConfig`，**字段级自定义 `UnmarshalJSON`
在解码期就会报错**，dump 不是「宽松地只解 Value」。但反过来也不能在 dump 路径对整份配置做
typed 反序列化——本仓 `Config` 是严格 typed 结构，官方绝大多数字段是 `json.RawMessage` / `interface{}`，
试过 `serde_json::from_value::<Config>` 会让全量 dump 从 12 条差异炸成 161 条反向误报
（`routing rules` 元素为数字、`tcp fragment`、`udp noise`、顶层 `null` 等本仓 rc=23 而官方 rc=0）。
结论：**按字段定点补校验**，不做整体 typed 解析。

已修：

- **嵌套深度**：`-dump` 走 `mergeconf` 自己的 `serde_json::Deserializer`，过去没放开 serde 的
  128 层限制，200 层就报 `recursion limit exceeded`。现在与 `Config::load_text` 同口径：先按官方
  `maxNestingDepth = 10000` 预检（报 `failed to read config file at line L char C > exceeded max depth`），
  再 `disable_recursion_limit()` + `serde_stacker` 深链。200 / 9999 层通过、10000 层与官方同文案。
- **yaml / toml 文件头的 UTF-8 BOM**：过去没剥，`outbounds: []` 的键变成 `\u{feff}outbounds`，
  `-test` 看不出来（未知键本就被忽略），`-dump` 却因未知键被丢成 `{}`。现在两个转换器入口都先
  `strip_prefix('\u{feff}')`，与官方 `{"outbounds": []}` 一致。
- **`Int32Range` 字段的解码期校验**（6 条）：`jsonspan::int_range_decode_error` 按 8 个键
  （`xPaddingBytes` / `scMaxEachPostBytes` / `scMinPostsIntervalMs` / `cMaxReuseTimes` /
  `maxConcurrency` / `maxConnections` / `hMaxRequestTimes` / `hMaxReusableSecs`，大小写不敏感）
  走 AST walk 取原文值校验：字符串交 `parse_range_string`、数字判 i32 范围、对象/数组/布尔/浮点
  一律不合法，`null` 跳过。错误体与 `-test` 同文案，外层按 `failed to read config file > infra/conf: ...`
  包装（dump 错误链没有位置串）。15 个取值（数字/数字串/空串/区间/反序区间/null/i32 边界/超界/布尔/数组/对象/浮点）
  与官方逐字符一致。
- **observatory duration 与类型错的先后**：dump 路径补 `observatory_duration_span` 与
  `decode_span_error_pos` 的键序比较，保证 `burstObservatory timeout` 先于 `destination` 类型错报
  `invalid duration: ...`。
- **`Int32Range` 反序不再摆正**（1 条）：官方 `MarshalJSON` 按 `Left-Right` 原序输出，`"200-100"`
  的 dump 就是 `"200-100"`。`dumpnorm::norm_range` 去掉排序分支（上下界相等仍输出数字）。
- **超 float64 数字的原文与位置**（2 条）：随上面的 duration/解码期校验一起对齐（`1e999` 原文、
  `char 5`）。
- **`dns.servers[].expectedIPs` 逗号串**（1 条）：该字段是 `*StringList`，不是 `[]string`。
  `dumpnorm` 的 `DNS_SERVER` 表里把 `expectedIPs` 从 `Kind::StrList` 改成 `Kind::StrListCsv`，
  `"geoip:cn,geoip:us"` 现在 dump 成 `["geoip:cn","geoip:us"]`。

`routing.rules` 的原文保真（本轮）：官方 `RuleList` 是 `[]json.RawMessage`，dump 时整段
回显原始字节，只由 `json.Indent` 重排空白。`jsonspan` 新增 `reprint_pretty`（用 AST 的字节
span 原样输出每个 token，4 空格一级缩进）与 `routing_rules_reprint`；`mergeconf` 在逐文件
加载时记住**最后一次**出现的 `routing.rules` 原文，`dump_text` 把该数组换成占位串，序列化后
连同缩进替换回去。重复键、`1e999`、大写 `E`、字符串里的 `\u2028` 转义序列因此都能逐字符一致。

`inbounds[].port` 的重复键（本轮）：`port` 是 `PortList`，官方 `UnmarshalJSON` 对同名键
逐次 append 区间，而 Value 解析会把重复键折叠成最后一个值。`jsonspan::inbound_port_appends`
按 AST 原文重新合并（数字 `0` 不追加、空串 no-op、字符串按逗号展开、键名大小写不敏感），
`mergeconf` 在每份文件解码后把结果写回该入站元素。实测 9 组组合逐字符一致，包括
`"10800,10801"`、`"100-200,10800"`、`0 + 10801 → 10801`、两个空串 → `""`。

剩余 3 条已知（均在 `-dump` 侧）：toml 表语义（官方回显 Go 内部类型 `*toml.tomlValue`，
措辞与位置均不可移植）。

## 生成器命令的 base64 口径：Go 不校验末尾多余填充位（2026-12-25）

对拍 `x25519` / `wg` / `mlkem768` / `mldsa65` 的确定性输出时发现一个真实差异：

```
xray x25519 -i "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"   # 43 个 a
# 官方：PrivateKey: aKaaaa…
# 本仓（修前）：Invalid length of X25519 private key.
```

根因是编解码库的口径不同，不是长度判断写错：

- Go 的 `base64.RawURLEncoding.DecodeString` / `StdEncoding.DecodeString` **只校验字母表与
  长度**，最后一个字符的多余填充位（高位凑不满一个字节的部分）一律忽略。43 个 `a` 解出来
  就是 32 字节，末字符低位非零也无所谓。
- Rust `base64` crate 的预设引擎（`URL_SAFE_NO_PAD` / `STANDARD`）默认
  `decode_allow_trailing_bits = false`，同样的输入直接报 `InvalidLastSymbol`。

修法是给生成器命令单独配宽容引擎，而不是放松全局：

```rust
const LENIENT_RAWURL: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);
```

`LENIENT_STD` 同理，但 `decode_padding_mode` 用 `RequireCanonical`——Go 的 `StdEncoding`
**要求** padding，所以 `x25519 --std-encoding -i <43 字符无 padding>` 两边都报
`Invalid length of X25519 private key.`，这一条本来就一致。

坑点：只写 `with_encode_padding(false)` 不够。`encode_padding(false)` 不会连带改
`decode_padding_mode`，默认仍是 `RequireCanonical`，43 字符输入会变成 `InvalidPadding`；
必须显式设 `RequireNone`。这个细节先写进探针（`examples/b64probe.rs` 临时验证）才确认。

覆盖范围（都是 `curve25519_decoder` / `LENIENT_*` 走的口子）：

- `x25519`（RawURL / `--std-encoding` 走 Std）、`wg`（固定 Std）
- `mlkem768`（64 字节种子 → 86 字符）、`mldsa65`（32 字节种子 → 43 字符）
- `base64 decode` 的 `common/base64.Decode` 那条链也换成了 `LENIENT_STD`，
  所以 `aGFiY2RlZmdoaWox`（末尾填充位非零）与官方的解码结果一致

编码侧保持原预设，padding 形态不变（`x25519` 输出无 padding、`wg` 输出带 `=`）。

回归：`cli_parity_e2e.py` 从 64 条加到 82 条，新增的 18 条是**不做归一化**的确定性用例
（`run_raw`，直接逐字比 stdout+stderr），因为原有用例的正则会把 32 字符以上的密钥长串
统一替换成 `<rand>`，正好把这类差异吃掉。

## `convert pb` 对拍：官方会实体化默认值（2026-12-25）

新增维度：`convert pb`（JSON → 官方 conf 结构体 → ProtoBuf 二进制）。比 `-test`/`-dump`
多考一层——配置里没写的字段，官方在 pb 里会**补成默认值实体**，这些默认值文本对拍看不到。

脚本：`testenv/tools/convert_pb_diff.py`（对 `testenv/configs` 全量，逐字节比对）。
现状：**一致 297 / 不一致 0 / 双方都失败 2 / 共 299**（那 2 条是故意的非法配置，两边都应报错）。

这个维度第一次跑出两处真实差异，都已修：

### 1. 默浏览器 UA / Client-Hints 版本号

tcp `httpSettings` 没配 `headers` 时，官方用 `utils.ChromeUA` / `utils.ChromeUACH`；
它们不是常量，而是**按 CPU 指纹播种的 Go rand** 现算出来的：

- `common/utils/browser.go` 的 `GetRandomizer()` 用 `fnv.New64()`——注意是 **FNV-1**（先乘
  后异或），不是常见的 FNV-1a；哈希对象是 cpuid 六个字段拼成的十进制串
  （`family model physical_cores logical_cores cache_line threads_per_core`），
  再 `rand.New(rand.NewSource(int64(sum)))`。
- 包级 `var` 的声明顺序决定抽取顺序：`CurlVersion` → `FirefoxVersion` → `SafariVersion`
  → `ChromeVersion`，每个各取一次 `Float64()`；**Chrome 拿的是第 4 次**。少抽一次就错一代版本。
- `chrome_version = 144 + ((unixday - 20466 - 35) - floor(r²*105)) / 35`，所以同一台机器
  上「今天」算出来的版本号会随日期推进，本仓不能写死常量。

复刻在 `src/util/browser.rs`（`CpuFingerprint`/`fnv1_64`/各版本函数/`greased_ch_ua`/
`defaults()`），`src/conf/confpb.rs` 的 `chrome_*` 全部改为委托它。

核对方式（本机真值，AMD EPYC 9Y24，2 vCPU）：cpuid `family=25 model=17 phys=8 logical=16
cacheline=64 tpc=2` → 种子串 `"2517816642"` → FNV-1 `15607874731656162549`
（int64 `-2838869342053389067`）→ 四次 `Float64()` = `0.89275952846698881 /
0.50074203113430737 / 0.70226645682325783 / 0.87883355855881129` → `Chrome/150`、
`curl/8.20.0`、`rv:156.0`、`Version/27.1`。单测里把这些值写死，日期固定 day=20812。

踩过的坑：素数常量曾误写成 `0x1000_0000_01b3`（多两个 0），以及误用 FNV-1a，
两者都会让种子完全不对、版本号差好几代。

### 2. `h2Params` / xdrive `template` 写的是源文件原文

官方这两个字段是 `json.RawMessage`（`infra/conf/transport_method.go`），
`convert pb` 写进 pb 的是**配置源文件里的原始字节**，缩进、换行、空格一个不改；
单行源就输出单行。本仓原来用 `serde_json::to_string` 写紧凑形态，字节数就对不上
（`rx-xhttp-h2params.json`：官方 1102 / 本仓 1015）。

问题在于 serde 解析成 `Value` 后原文已丢。做法：加载期用 AST（`jsonspan`）扫出这些字段的
源切片，按「紧凑序列化 → 原文」登记到 `src/conf/rawjson.rs` 的全局表，构建 pb 时回查，
查不到才退回紧凑形态。两个入口都要挂：`mergeconf::load_merged_inner`（`-test`/`-dump`/run）
与 `configfmt::load_config_value`（`convert pb` 自己那条链）。

副产品：`rawjson` 的表是全局的，同一份紧凑文本对应多种缩进时以后登记者为准，
与官方「后文件覆盖前文件」的合并语义一致。

## 反向维度：`convert json`（pb → JSON）对拍（2026-12-25）

`convert pb` 绿了之后补反向链：脚本 `testenv/tools/convert_json_diff.py`，把一份 pb
包成 typedMessage（`{"type":"xray.core.Config","value":<base64>}`）喂给两边
`convert json`，比 stdout 字节。为了让差异只可能出在反序列化侧，**pb 统一由官方生成**。

现状：**一致 672 / 不一致 0**（336 条配置 × 不带 `-t` / 带 `-t` 各一遍；2 条故意非法的
配置在生成阶段就失败，两边一致）。这条链一次覆盖了 `pb2conf` 里所有字段的读回语义，
比原来 e2e 里手写的十几对 `.b64`/`.json` 素材宽得多。

两条链都进了 CI：`testenv/e2e/convert_pbjson_e2e.py`（`[cv-pb-bytes]` / `[cv-json-bytes]`）。
CI 里 `convert json` 只跑不带 `-t` 的一遍——`-t` 只是多注入 type 字段，反序列化主体相同，
两遍会把用例顶到 2.5 分钟；本地要连 `-t` 一起查就加 `--types both`。

## 第三个维度：protobuf 配置直读（`run -c x.pb -test`）对拍（2026-12-25）

脚本 `testenv/tools/pbconfig_diff.py`：把 `testenv/configs/*` 先用官方 `convert pb` 转成
pb，再让两边跑 `run -c x.pb -test`（`--modes dump` 可选）。这条链走的是
「pb → 官方 conf 结构体 → `core.New` 建 feature」，与 JSON 入口完全两套。

现状：**-test 297 一致 / 0 不一致 / 2 跳过**（跳过的是故意非法的配置，生成 pb 阶段就失败）。

它抓到的三件事：

### 1. `-test` 的 pb 分支原来只做两步检查，漏了整个创建期

原实现只复刻「wire 解码失败」与「类型 id 查不到」两类错误。实测官方 pb 通路的
创建期错误与 JSON 通路**文案逐字相同**（`proxy/hysteria: not hysteria transport`、
`app/dns: … first parse segment in URL cannot contain colon`），所以现在 pb 分支把
pb 翻译成同一份内部结构后，复用 JSON 通路的 `create_phase_checks`
（log mask → masque → dns → router，顺序与 `core.New` 一致）。`CREATE*` 标记的错误
要走 `wrap_validate_err` 落成 `main: failed to create server > …`，不能套 load 前缀。

### 2. DNS 规则 `qType` 的口径错了（JSON 侧的真实 bug）

官方 `qType` 是 `PortList`：逗号串合法，**整数数组反而被拒**（`cannot unmarshal array
into Go value of type uint32`）。我们原来的 `dns_qtype_string_ok` 只认单值与 `a-b`，
于是 `"qType": "28,65"` 本仓报错、官方 `Configuration OK`。

实测口径（`xray run -test`，18 组输入逐个对拍）：

| 输入 | 官方输出 |
|---|---|
| `""` / `" "` / `"1,,2"` | 合法（空段跳过） |
| `"28,65"` / `"1, 2"` | 合法（段间 trim） |
| `"1.5"` / `"1e3"` / `"4294967296"` | `invalid port: <原串> > json: cannot unmarshal number <原串> into Go value of type uint32` |
| `"65536"` | `invalid port: 65536 > common/net: invalid port range: 65536` |
| `"abc"` / `"2x"` | `invalid port: … > invalid character 'a' looking for beginning of value` / `… 'x' after top-level value` |
| `"1-70000"` | `invalid port range: 1-70000 > common/net: invalid port range: 70000` |
| `"1-2-3"` | `invalid port range: 1-2-3 > common/net: invalid port range: 2-3` |
| `"-5"` / `"1-"` | `invalid port range: … > common/net: invalid port range: `（末尾带空格） |
| `"1 - 2"` | `invalid port range: 1 - 2 > common/net: invalid port range: 1 `（区间端点**不** trim） |

对应实现换成 `jsonspan::dns_qtype_string_error`（逗号切分 + 三类失败文案），
`pb2conf` 的 dns 出站规则也把 pb 里的整数列表写回逗号串（数组会被自己拒掉）。

### 3. 官方 `[Debug]` 与 burst observatory 告警是观测噪声

官方 `[Debug] app/log: Logger started`、`[Debug] app/proxyman/inbound: creating stream
worker on …` 走异步 buffered logger，进程退出时可能来不及刷；`[Warning] app/observatory/burst:
health check interval is too small` 由创建期 goroutine 打，同一份配置两次结果不同。
脚本默认过滤（`--keep-debug` 才比），与 `dir_diff.py` 同口径。

CI 里跑不动 300 条，所以只挑了三条「只在创建期才会报错」的配置进 e2e
（`testenv/e2e/pbconfig_e2e.py`：hysteria/masque 传输校验、dns nameserver 解析、
dns `qType` 口径），1.5 秒跑完，正好钉住这次修的分支。

注意：`-dump` 对 pb 输入没有意义——官方与两边都输出 `{}`（pb 没有 JSON 原文可回显），
所以这条维度的有效模式是 `-test`。

## 客户端浏览器指纹：运行时生成，不写死版本号

官方 `common/utils/browser.go` 的 `TryDefaultHeadersWith` 是所有出站传输的默认头来源，
指纹由「CPU 指纹种子 + 当天日期」算出来（2026-12-25：Chrome/150、CH 品牌
`"Not;A=Brand";v="8"`）。本仓原来在 `ws`/`httpupgrade`/`xhttp` 三处写死 `Chrome/152`，
且 httpupgrade 干脆只发 Host/Upgrade/Connection —— 与官方抓包完全不同。

现在 `util::browser::apply_masqueraded_headers` / `try_default_headers_with` 照抄官方语义：

- 配置没写 UA → 按 Chrome 铺全套（`Sec-CH-UA` 三件套、DNT、Accept-Language、`Sec-Fetch-*`）；
- UA 写成 `chrome`/`firefox`/`safari`/`edge`/`curl`/`golang` 这类特殊值 → 按对应浏览器铺；
  `golang` 是「删掉 UA 交给 net/http」（= `Go-http-client/1.1`），`curl` 直接提前返回不再补场景头；
- 写具体 UA 串 → 一个字都不加。

三个传输的实测口径（本机回环抓包，与官方逐行相同）：

| 传输 | variant | Host 兜底 | 备注 |
|---|---|---|---|
| ws | `ws` | `wsSettings.host` → `serverName` → 目标地址（不带端口） | gorilla 写法：`Sec-WebSocket-Key` |
| httpupgrade | `ws` | 同上 | net/http 写法：`Sec-Websocket-Key`（textproto 规范化） |
| xhttp | `fetch` | `xhttpSettings.host` → 目标地址 | 带 `Priority: u=1, i` + `x-padding` Referer |

写头顺序是 Go `Request.Write` 的固定顺序：请求行、`Host`、`User-Agent`、其余字典序，
`Accept-Encoding`/`Connection` 收尾——UA 插在字典序里就会与服务端抓包错位。

顺带修掉一个真 bug：`firefox_version` 漏了官方的 `/30 + 128`，运行时算出 `rv:842.0`。
这个错误只有 `cargo test` 能发现（本地 OOM 跑不了，CI 上才炸出来），所以 UA 相关的
单测都改成「固定种子 + 固定日期」再断言，KAT 字节用例优先现场调官方二进制取真值。

## JSON 数字字面量的边界（`0` 后紧跟数字的收尾差异）

变异对拍（`config_fuzz.py`，三轮共 470 例：单处 120、两处 200、三处 150）全部一致，
但**手写的非法数字字面量**仍能分出差异：这是 `encoding/json` scanner 与 `serde_json`
在「数字什么时候结束」上的分歧，`config_fuzz.py` 只做保持 JSON 合法的变异，覆盖不到。

官方 scanner 读到 `0` 就认为数字结束（JSON 不允许前导零），随后按「值已结束」的状态
报错，措辞随容器变；`serde_json` 会把整段当数字继续扫，统一报 `invalid number`。
本仓原映射把 `invalid number` 一律落成 `in numeric literal`，于是这几条口径错：

| 输入 | 官方 | 本仓（修前） |
|---|---|---|
| `{"a":01}` | char 7 `invalid character '1' after object key:value pair` | `'1' in numeric literal` |
| `{"a":-01}` | char 8 `'1' after object key:value pair` | 同上 |
| `{"a":00}` | char 7 `'0' after object key:value pair` | 同上 |
| `{"a":[1,01]}` | char 10 `'1' after array element` | 同上 |

修法是 `config.rs::leading_zero_state_kind`：只在「错字是数字、且前一个字节是 `0`、
这个 `0` 又不是更长数字或小数的一部分」时命中，再按 `innermost_container` 选措辞；
`{"a":0.01}` 合法（`.` 能继续这个数字），不会被误伤。

同一轮还确认了这些输入两边本来就一致（不需要改）：`1.`、`1.2.3`、`1e`、`1e+`、
`1e1e1`、`.5`、`0e`、`1..2`、`0x1`、`1.0`、`1e3`、`1E3`、`-0`、`0.0`、`1e400`、
`9007199254740993`、`80.000`、`1_0`、`4294967296`（超范围）、`1.5`。

观测噪声两则：`port` 写 `4294967295`（uint32 上限）时官方 `-test` 会卡住不返回
（本仓立即 `Configuration OK`），属官方行为，不做复刻；`port` 写 `" 80"` 这类带前导
空格的串也会让官方长时间不返回，同样不追。

### 2026-12-25 复测：当前 master 的 release 二进制（`be73326`）

用当前 master 重新编译 release（`CARGO_PROFILE_RELEASE_LTO=false
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=256`，8m59s）后重跑，避免拿旧二进制下结论。

| 场景 | rxray | 官方 26.11.9 | 比值 |
| --- | --- | --- | --- |
| 64MB 吞吐（交替 6 轮 ×6 样本） | 1435.6 MB/s | 1503.2 MB/s | 0.96x |
| 32MB 吞吐（交替 4 轮 ×4 样本） | 1185.5 MB/s | 1167.3 MB/s | 1.02x |
| 64MB 延迟中位 | 1.72 ms | 1.71 ms | 持平 |
| `--chain` vmess 加密链（rxray 单测） | 1923.5 MB/s | — | — |
| 内存 16 并发 ×16MB：空闲 / 峰值 VmHWM | 9.2 / 9.2 MB | 28.6 / 28.6 MB | 0.32x |
| 启动耗时 | 57.4 ms | 107.3 ms | 0.53x |

**这轮机器的噪声明显变大**：同一版 6 个吞吐样本从 790 MB/s 到 2230 MB/s（2.8 倍），
比 12-16 那次（1697~3757）还散。原因是这轮前面刚跑过 release 编译与多轮基准，机器还没
冷下来。这种状态下 0.96x / 1.02x 的差别都没有意义——**结论只取「同一量级」**：
吞吐 0.96~1.02x、延迟持平、内存 0.32x、启动 0.53x，和 12-16 的结论一致，没有回退。
要比细微差别就先 `sleep 60` 让机器静下来，再 `--interleave` 起跑。

## 出站 TLS ClientHello：官方全是 uTLS `HelloChrome_Auto`（2026-12-26）

`-test`/`-dump` 这套静态维度穷尽后（1496 条只剩 11 条已知不可移植），换到**运行时
线形**上看握手：用裸 TCP 对端录下真实发出的 `ClientHello`，逐字段比对。这样抓出来的
事实是静态对拍永远看不到的——配置全对，线上发出去的字节也可能不一样。

抓包结论（官方 26.11.9，`vless`/`trojan` 的 tcp+tls 出站）：

1. **所有出站都是 `HelloChrome_Auto`**。不配 `fingerprint`、不配 `curvePreferences`、
   带不带 `pinnedPeerCertSha256`，发出来的 hello 一模一样：
   `supported_groups = GREASE + 0x11ec + 0x001d + 0x0017 + 0x0018`，
   `key_share = GREASE(1B) + 0x11ec(1216B) + 0x001d(32B)`，19 个扩展，套件表 15 项
   外加一个 GREASE，`session_id` 32 字节，ALPN 固定 `h2`/`http/1.1`。
2. **客户端完全忽略 `tlsSettings.curvePreferences`**：配 `["curvep521"]`、`["x25519"]`
   之后组表一个字都没变。这个字段在官方只对**服务端**生效（服务端确实强制：P-384-only
   服务端会拒掉 X25519-only 客户端，alert 40）。
3. **每条 hello 的 GREASE 每个位置独立随机**：实测同一包里套件 GREASE 是 `0x3a3a`、
   头尾两个扩展 GREASE 是 `0x7a7a` 和 `0xdada`、曲线 GREASE 是 `0x8a8a`、版本
   `0xeaea`、签名算法 `0x4a4a`，互不相同。

rxray 修了两处：

- `src/transport/tls13.rs`：默认主路径（`connect_policy`）改为发 Chrome 形态 hello，
  新增 `connect_policy_plain` 保留标准 hello，给「显式 `curvePreferences` 严格收窄」
  这条有意保留的路径用。修前默认发的是标准 hello（组表只有 `0x11ec + 0x001d`、
  `key_share` 两段、无 GREASE），链路上是可识别的指纹差异。
- `build_chrome_client_hello`：七个 GREASE 位置原来复用同一个值（源头是注释里
  「uTLS 同一条 hello 复用同一 GREASE」的错误推断，实测不成立），改成每处独立
  `next_grease`；只有 `grease_ks = grease_curve` 例外——RFC 8701 要求 `key_share`
  里的 GREASE 组必须出现在 `supported_groups` 里。

改后归一化 GREASE（判据 `(v & 0x0f0f) == 0x0a0a`，比较时全替换成 `G`）逐字段对比：
`sid / comp / cs / exts / groups / shares / sig / vers / alpn / ech` 全部一致。偶尔还
会少一个扩展，那是两个位置的 GREASE 撞出同一个值导致类型重复被折叠，重抓即一致——
所以 `outbound_tls_default_hello_e2e.py` 里专门断言「两个 GREASE 扩展是**两个不同**的
值」。

但每个位置独立随机意味着 1/16 概率正好撞成同一个值，撞上时断言会假红（官方 uTLS 同样
会撞）。所以构造器改成**去重取随机**：`next_grease_unique` 取到本条 hello 已用过的值就
重抽，保证同一包里套件 / 两个扩展 / 曲线 / 版本 / 签名六处互不相同。实测连抓 12 次，
头尾两个 GREASE 扩展恒为不同值，扩展类型集合与官方样本一致。

### 有意保留的差异

- **显式 `curvePreferences` 时 rxray 严格收窄组表**，官方忽略。保留是因为这是和
  P-521-only、`secp384r1mlkem1024`-only 服务端握手的唯一手段，纯增强能力、不影响
  与官方互通。对应断言在 `outbound_tls_curve_preferences_e2e.py`（该文件 docstring
  已同步改写，不再声称 P-384/P-521 未实现）。
- **除 `chrome`/`firefox`/`safari`/`edge`/`qq`/`ios`/`hellogolang` 以外的指纹仍未实现**
  （`android`/`360`/`random`/`randomized`/`unsafe` 等）：官方各自有独立 spec，目前一律
  按 chrome 形态发；配置期只校验名字合法性（这一点与官方一致）。`android` 与 `360` 已
  抓包确认属于 TLS 1.2 时代的 hello（`android` 186B、12 套件、7 扩展
  `0x0,0x17,0xff01,0xa,0xb,0x5,0xd`，无 `key_share`/`supported_versions`/ALPN；`360` 246B、
  20 套件、10 扩展、ALPN 为 `spdy/2,spdy/3,spdy/3.1,http/1.1`、组表 `0017 0018 0019`），
  本仓只有 TLS 1.3 握手路径，要复刻得先补一条 TLS 1.2 hello 构造通路，成本远高于其余
  指纹，暂不做。
- **配置了 `alpn` 时 rxray 照配置发**，官方指纹形态会覆盖成 `h2`+`http/1.1`
  （见「指纹形态的 ALPN 只在能自适应协议时才能覆盖」一节）。
- 已补齐的例外：**masque h2 出站也走 Chrome 形态**（见下节），原先它发的是 6 个扩展的
  标准 hello、ALPN 只有 `h2`。

新增 `testenv/e2e/outbound_tls_default_hello_e2e.py`（`E2E_PORTS: 12850-12854`，33 条
断言）锁住上面前两条默认形态：组表、`key_share` 三段、套件表、扩展集合齐全、两个
GREASE 扩展互不相同、`0xca34` 固定 186 字节、假 ECH 长度在官方的
`{186,218,250,282}` 里、ALPS `0x44cd` 5 字节；覆盖默认 / 带 pin / `fingerprint: chrome`
三种配置，断言完全相同。另外还锁 `fingerprint: firefox` 的 Firefox 形态（见下节）。
不需要官方二进制，可并行。

### masque h2 出站：同一个 Chrome hello，且 ALPN 被指纹覆盖

紧接上节用同一套抓包手法看 masque 的 HTTP/2 出站（`outbound.protocol = masque` +
`alpn = ["h2"]`）。官方源码里这段有两条分支（`transport/internet/masque/dialer.go`
的 `dialHTTP2`）：配了 `fingerprint` 走 `utls.UClient`，否则走 `tls.Client`。看代码
像是「默认标准 hello」，**实测仍然是 Chrome 形态**：

| | 官方 26.11.9 | rxray（修前） |
|---|---|---|
| 字节数 | 1949 | 1410 |
| `supported_groups` | GREASE + 0x11ec + 0x1d + 0x17 + 0x18 | 0x11ec + 0x1d |
| `key_share` | GREASE(1B) + 0x11ec(1216B) + 0x1d(32B) | 0x11ec + 0x1d |
| 扩展数 | 19（含 GREASE 头尾、ALPS、假 ECH、0xca34） | 6 |
| ALPN 扩展内容 | `h2` + `http/1.1`（14 字节） | 只有 `h2`（5 字节） |

最后一行是这节最值得记的事：**配置里写 `alpn = ["h2"]`，官方发出去的 ALPN 仍然是
`h2` + `http/1.1`**。原因是 uTLS 应用指纹时按 spec 重建扩展，`ALPNExtension` 被指纹
自带的协议表覆盖（官方只在 websocket 握手那条路上显式把 ALPN 改回去，见
`transport/internet/tls/tls.go` 的 `WebsocketHandshakeContext`；masque h2 没改）。
所以「严格按照配置下发 ALPN」反而与官方不一致。

改法是给 ALPN 那三个握手入口各加一个 Chrome 版（`connect_with_alpn_chrome`、
`connect_with_alpn_policy_chrome`、`connect_with_alpn_policy_auth_chrome`），
`masque_h2.rs` 的三条拨号分支（WARP 认证 / pin+自签 / pcs·vcn policy）全部切过去，
并显式传 `["h2", "http/1.1"]`，与官方实测的 ALPN 表逐字节一致。

**但「指纹覆盖 ALPN」这条规则不能推广到所有传输**，见下一节：它依赖官方客户端会按协商
结果切换上层协议，而 rxray 没有那套自适应，照抄会把连接说坏。

改后重抓：字节数 1917（差额来自 GREASE 值与假 ECH 长度随机），组表、`key_share`、
19 个扩展、ALPN `h2`+`http/1.1` 与官方逐项一致。回归：`masque_path` 11、`masque_config`
22、`masque_tcp_target_close` 2、`masque_udp_v6_h2` 4、`masque_official_interop` 7
（官方服务端 + rxray 客户端、反方向都通），全绿。

### 指纹形态的 ALPN 只在「能自适应协议」时才能覆盖（2026-12-26）

把默认出站改成 Chrome 形态后，全量 CI 里 `xhttp_packet_up_tls.py` 的
`official-server-rxray-client` 象限开始抖动：payload 12039B、客户端
`scMaxEachPostBytes=1024` 强制切 12 片，但服务端只回 4~5 片（got=4096/5120/9216），
连跑三次一中两挂，串行重跑也不稳。

定位过程（关键是做对照，不要盲改）：

1. 把该用例复制一份，只给**客户端**加 `curvePreferences: ["x25519"]`（让 hello 退回
   标准形态），连跑三次 **3/3 通过**；原用例同环境 1 过 2 挂 → 差异锁定在 hello 形态。
2. 该用例的客户端配置写 `alpn = ["http/1.1"]`，而 Chrome 形态的 hello 按指纹发
   `h2` + `http/1.1`（这正是上一节 masque 的结论）。官方服务端默认 `NextProtos` 是
   `h2` 在前，于是**协商出 h2**。
3. 官方客户端能这么做，是因为它按协商结果换实现（xhttp 的 h2 与 http/1.1 两套都在，
   `dialer` 里看 `NegotiatedProtocol`）；rxray 只有 http/1.1 那套写死实现，于是在一条
   已声明 h2 的连接上按 http/1.1 说话——不是握手失败，而是分片写到一半卡死，所以表现
   成「随机截断」。

改法：`build_chrome_client_hello` / `build_firefox_client_hello` 的 `alpn` 参数从
「不用」改为「配置为空才发官方的 `h2`+`http/1.1`，配置了协议就照配置发」。masque 两个
入口继续显式传 `["h2", "http/1.1"]`，保持与官方逐字节一致；其余传输按配置走，避免
声明了自己不会说的协议。

这是**有意差异**：官方把 ALPN 覆盖成 `h2`+`http/1.1`，rxray 在配置了 `alpn` 时照配置
发。等哪天补上 h2 版 xhttp/ws 客户端自适应，再考虑完全对齐。

回归：`xhttp_packet_up_tls` 连续三次 15/15 全过（修前 1 过 2 挂）；
`outbound_tls_default_hello` 33 条、`outbound_tls_curve_preferences` 6 条、
`masque_path` 11 / `masque_config` 22 / `masque_tcp_target_close` 2 /
`masque_udp_v6_h2` 4 / `masque_official_interop` 7 全绿。

### `fingerprint: safari` 的 Safari 形态（2026-12-26）

同一套抓包手法测 `fingerprint: safari`（uTLS `HelloSafari_Auto`）。连抓多次长度恒为
**1534**，与 Firefox 一样是「除 random / session_id / GREASE / 密钥份额外逐字节确定」：

| 项 | Safari | Chrome（对照） |
|---|---|---|
| 套件 | **21**：GREASE + `1302 1303 1301 c02c c02b cca9 c030 c02f cca8 c00a c009 c014 c013 009d 009c 0035 002f c008 c012 000a` | 16：GREASE + `1301 1302 1303 …`（1.3 三件顺序不同） |
| 组表 | GREASE + `11ec 001d 0017 0018 0019`（多了 P-521） | GREASE + `11ec 001d 0017 0018` |
| `key_share` | 1263B：GREASE 1B + 混合 1216B + x25519 32B，**没有 P-256 份额** | 同左但组表无 0x19 |
| 扩展 | 15 项、**中间 13 项顺序固定不打乱** | 19 项、每次乱序 |
| 假 ECH / ALPS / `0xca34` | **都没有** | 都有 |
| 签名算法 | 10 项、`0805` 连续出现两次（uTLS spec 原样） | 12 项含 3 个 ML-DSA |
| `supported_versions` | GREASE + `0304 0303` | 同 |

有个反直觉点：组表里有 `0x0017`（P-256）但 `key_share` 不提供它的份额——客户端可以只
为部分组预先发份额，服务端若不选它就不用回。所以 Safari 形态不需要像 Firefox 那样额外
生成 P-256 临时密钥。

实现在 `src/transport/tls13.rs` 的 `build_safari_client_hello`，扩展按固定顺序拼、不做
乱序。归一化比对：官方 1534 = rxray 1534，15 个扩展的类型与长度逐项一致，差异只在
random / session_id / GREASE 值 / 密钥份额。回归：`outbound_tls_default_hello_e2e.py`
扩到 **41 条断言全过**（新增 8 条 safari 断言）；官方服务端 + rxray safari 客户端数据面
取回 `CURVE-OK`。

### `fingerprint: edge` 的 Edge 形态（2026-12-26）

长度恒为 **517**，是到现在为止最短的形态（组表里没有 X25519MLKEM768，`key_share`
只有 43 字节）：

- 16 个套件：GREASE + `1301 1302 1303 c02b … 0035`，与 Chrome 同序；
- 组表 4 项：GREASE + `001d 0017 0018`，**没有 11ec**；
- 17 个扩展、顺序固定：`GREASE, SNI, 0x17, 0xff01, 0x0a, 0x0b, 0x23, 0x10, 0x05,
  0x0d, 0x12, 0x33, 0x2d, 0x2b, 0x1b, GREASE, 0x15`；
- 签名算法 8 项（无 ML-DSA）；`supported_versions` 11 字节，带 `0302 0301` 两个老版本；
- `cert_compression` 是 `020002`（zlib+brotli，Safari 是 `020001`）；
- 尾部 **固定 209 字节全零 padding**（`0x15`，RFC 7685 里扩展体本身就是 padding）。

实现在 `build_edge_client_hello`。归一化比对 517 = 517，17 个扩展的类型与长度逐项一致，
差异只在 GREASE 值 / 随机数 / X25519 份额；官方服务端 + rxray edge 客户端取回
`CURVE-OK`。回归：`outbound_tls_default_hello_e2e.py` 扩到 **49 条断言全过**。

### `fingerprint: qq` 的 QQ 形态（2026-12-26）

和 Edge **共用同一副骨架**（长度同样恰好 517、16 个套件、组表 `1d 17 18`、`key_share`
43 字节、签名算法 8 项、`supported_versions` 带 `0302 0301`），只有两处不同：

| 项 | QQ | Edge |
|---|---|---|
| ALPS 扩展 | 有，id `0x4469`、内容 `0003026832`（`h2`） | 没有 |
| 尾部 padding `0x15` | 200 字节 | 209 字节 |

所以没有复制一份实现，而是把 `build_edge_client_hello` 参数化成「可选 ALPS + padding
长度」，edge 传 `(None, 209)`、qq 传 `(Some((0x4469, ..h2..)), 200)`。归一化比对
517 = 517，18 个扩展逐项一致（差异只在 GREASE 值 / 随机数 / X25519 份额）；官方服务端
+ rxray qq 客户端取回 `CURVE-OK`。回归：`outbound_tls_default_hello_e2e.py` 扩到
**55 条断言全过**，edge 那 8 条也仍然全绿（参数化没有破坏原形态）。

### `fingerprint: ios` 的 iOS 形态（2026-12-26）

长度也是 **517**（与 Edge/QQ 撞长度纯属巧合，组成完全不同）：

- 27 个套件：GREASE + `1301 1302 1303 c02c c02b cca9 c030 c02f cca8 c024 c023 c00a c009
  c028 c027 c014 c013 009d 009c 003d 003c 0035 002f c008 c012 000a`——比 Safari 多一整套
  `c024/c023/c028/c027`（ECDHE-ECDSA/RSA + SHA384）；
- 组表 5 项：GREASE + `001d 0017 0018 0019`，**没有 11ec**；
- `key_share` 43 字节（GREASE + X25519），与组表里列出的 P-256/P-521 都不发份额；
- 15 个扩展、顺序固定：`GREASE, SNI, 0x17, 0xff01, 0x0a, 0x0b, 0x10, 0x05, 0x0d, 0x12,
  0x33, 0x2d, 0x2b, GREASE, 0x15`——**没有** `0x23`、`0x1b`、ALPS、假 ECH；
- 签名算法 11 项（同样带连续两个 `0805`）；
- 尾部 **190 字节**全零 padding。

三种「短形态」的 padding 长度各不相同，可以当指纹用：Edge 209 / QQ 200 / iOS 190。
实现在 `build_ios_client_hello`。归一化比对 517 = 517、15 个扩展逐项一致；官方服务端 +
rxray ios 客户端取回 `CURVE-OK`。回归：`outbound_tls_default_hello_e2e.py` 扩到
**62 条断言全过**。

### `fingerprint: hellogolang`：Go `crypto/tls` 原生 hello（2026-12-26）

长度恒为 **1533**，和前面几种完全不同的一点：**一个 GREASE 都没有**，也没有 padding，
扩展顺序就是 Go 源码 `makeClientHello` 的书写顺序：

`SNI, 0x0b, 0xff01, 0x17, 0x12, 0x05, 0x0a, 0x0d, 0x32, 0x10, 0x2b, 0x33`（12 项）。

- 13 个套件：`c02b c02f c02c c030 cca9 cca8 c009 c013 c00a c014 1301 1302 1303`
  ——Go 的 `cipherSuites()` 顺序，TLS 1.3 三件排在**最后**（与所有浏览器指纹相反）；
- 组表 7 项：`11ec 11eb 11ed 001d 0017 0018 0019`，三个混合组齐全；
- `key_share` 1258 字节，只为前两组预发份额（Go 的 `defaultCurvePreferences` 行为）；
- 有 `signature_algorithms_cert(0x32)` 15 项，这是 Go 客户端独有、浏览器指纹都没有的扩展；
- `supported_versions` 只有 `0304 0303`。

实现在 `build_golang_client_hello`。归一化比对 1533 = 1533，12 个扩展的类型与长度逐项
一致，**唯一不同的就是 `key_share` 里的随机份额**（连签名算法表都逐字节相同）；官方服务端
+ rxray hellogolang 客户端取回 `CURVE-OK`。回归：`outbound_tls_default_hello_e2e.py`
扩到 **69 条断言全过**。

### `fingerprint: firefox` 的 Firefox 形态（2026-12-26）

同一个抓包手法测 `fingerprint: firefox`。官方这个指纹是 uTLS `HelloFirefox_Auto`，
形状与 Chrome 完全不同，而且**除 random / session_id / 密钥份额 / 假 ECH 的随机负载外
逐字节确定**（连续抓 4 次，长度都是 1886，扩展顺序与各扩展长度完全一致）：

| 项 | Firefox | Chrome（对照） |
|---|---|---|
| 套件 | 17 项，无 GREASE | 15 项 + GREASE |
| 组表 | `11ec 001d 0017 0018 0019 0100 0101`（7 项） | GREASE + `11ec 001d 0017 0018`（5 项） |
| `key_share` | `11ec` 1216B + `1d` 32B + **`17` 65B**（总 1327B） | GREASE 1B + `11ec` 1216B + `1d` 32B |
| 扩展数 | 15，顺序固定不洗牌 | 19，首尾 GREASE + 中间乱序 |
| 特有扩展 | `0x0022` delegated_credentials、`0x001c` record_size_limit=16385、`0x001b` compress_certificate | `0xca34`(186B)、`0x002d` psk_key_exchange_modes、`0x44cd` ALPS |
| `supported_versions` | `0304 0303`（无 GREASE） | GREASE + 1.3 + 1.2 |
| 假 ECH | 固定 281 字节 | 186/218/250/282 随机四选一 |

实现要点：

- `TlsClientPolicy` 新增 `fingerprint: Option<String>`（`from_settings` 里小写化、空串
  归一成 `None`），握手层据它选形态；`firefox` 且没有显式 `curvePreferences` 时走
  `build_firefox_client_hello`。
- Firefox 的 `key_share` 里那段 P-256（65B 未压缩点）需要真私钥：握手前额外生成一把
  `ring` 的 P-256 临时密钥塞进 `nist_privs`，ServerHello 选中 `0x0017` 时按现有分支做
  ECDH。组表里多出的 `0x0018/0x0019/0x0100/0x0101` 只通告不发份额，走 HelloRetryRequest
  的组本仓同样不支持（和以前一致）。
- 假 ECH 的 `aead` 字段 Firefox 也是 `0001`：第一次实现时错写成 `0003`，归一化对比
  只剩这两个字节不同（`aead` + 紧随的随机 `config_id`），改成 `0001` 后差异归零。

验证：把官方与 rxray 的 firefox hello 都抓下来，归一化「random / session_id / 各份额
密钥 / ECH enc+payload+config_id」后**逐字节完全相同（1886 = 1886，差异 0 处）**；
数据面用官方 26.11.9 服务端 + rxray `fingerprint: firefox` 客户端跑通取回
`CURVE-OK`。`outbound_tls_default_hello_e2e.py` 增加 firefox 断言（套件表 17 项无
GREASE、组表 7 项、`key_share` 三段含 65B、扩展顺序固定 15 项、ECH 281B），共 33 条。

## wireguard 出站的 IPv6 内层（2026-12-26）

入站那套 v6 用例覆盖的是 `src/proto/l3stack.rs`（`wginbound` / `tun` 共用），而
**出站是另一份接线**（`src/proto/wireguard_out.rs` 自己带一套 smoltcp 客户端），
它的 v6 分支此前没有任何用例——`address: ["10.0.0.2/32"]` 写死在用例里，`::/0`
的 `allowedIPs` 也没被走过。

`testenv/e2e/wireguard_outbound_v6_e2e.py` 补上这一维：`address: fd00::2/128`、
`allowedIPs: ["::/0"]`，内层目标 `[fd00::1]:80`（TCP）与 `[fd00::1]:9999`（UDP），
先确认 rxray 通，再拿官方 xray 跑同一份配置做 parity（参照物本身通才算数，
不能只比「两边一致」——两边同时失败也会一致）。

探针（`testenv/wg_interop`）为此补了服务端 v6：`-v6` 把内层地址切成
`fd00::1`/`fd00::2`，`tcp.go` 用 `splitIP` 统一剥 v4/v6 头，回包走 `buildTcp6`
按伪首部算 TCP 校验和，UDP 回显直接复用 `buildUdp`（v6 强制校验和）。

顺带修掉探针里的一个隐患：`sameIP` 原先只比前 4 个字节，`fd00::1` 与 `fd00::2`
前缀完全相同，判不出两个地址的差别；改成整条地址逐字节比较。

## `-format` 是「覆盖每个文件的扩展名」，取值先过别名表（2026-12-26）

查 CLI 维度时顺手比了 `-format`，发现本仓把它当成了「只影响 `-confdir` 收哪些后缀」，
读文件时仍按扩展名挑解码器。官方 `core.LoadConfig` 不是这样：

- `formatName != "auto"` 时，**所有文件**都按它解码，扩展名完全不看（`-c x.json -format pb`
  就是把 json 字节当 protobuf 解，报 `proto: cannot parse invalid wire-format data`；
  `-c x.pb -format json` 则报 `invalid character '\x12' looking for beginning of value`）。
- 取值先过 `core.GetFormatByExtension`：`pb` 与 `protobuf` 等价、`yml`→`yaml`、
  `jsonc`→`json`；**认不出的取值（含 `auto`）归一成 `auto`**，也就是退回扩展名，
  而不是报错。大小写不敏感（`-format PB` 同样走 protobuf）。
- `-format pb` 且给了多个文件时，`LoadConfig` 在 `hasProtobuf` 分支直接报
  `core: Only one protobuf config file is allowed`，不会去合并。
- `-dump` 是例外：它走 `core.GetMergedConfig`，只按扩展名挑解码器，`-format` 完全不参与。

修法：新增 `loader::format_flag_name()` 做别名归一（`""` 即 auto），`effective_config_format`
先用它、再退回扩展名；`pb_requested` 因此能认出 `-format pb`。`confdir_exts` 本来就按
官方正则的 default 分支处理未知取值，不用动。

`testenv/e2e/cli_parity_e2e.py` 加了 15 条 `-format` 用例（含 `-dump` 忽略 `-format`、
`-format pb` 读 stdin），并特意给两侧各喂一份独立的 stdin 字节与文件路径——`diff` 里两个
子进程继承同一个文件描述符会共享偏移，先读的那个把字节吃光，后一个读到 EOF，会把
「pb 解 json 必失败」比成「官方 OK」的假绿。

## wireguard 入站的数据面 e2e（2026-12-26）

`wireguard` 入站（`src/app/wginbound.rs` + `src/proto/l3stack.rs`）一直在，但 testenv 里
只有出站用例，入站数据面**零覆盖**——于是补了一套：`testenv/e2e/wireguard_inbound_e2e.py`。

探针侧复用 `testenv/wg_interop`（wireguard-go + 内存假 TUN），这次给它加了客户端模式：

- `-mode=client`：主动发 SYN、等 SYN-ACK、发 payload、处理后继数据与 FIN，逐状态打
  `TCP ESTABLISHED / TCP DATA <hex> / TCP ECHO <hex> / TCP CLOSED / TCP RST / TCP TIMEOUT`；
  `-tcpd` 把每个进出包的 flags/seq/ack 打出来（排查半关闭就靠它）。
- client 模式的 `allowed_ip` 是 `0.0.0.0/0`，启动后打 `PUB` / `READY` / `CLIENT-IDLE`，
  等 stdin 一行 `GO` 才发包（服务端配置这时已经起来了）。
- 重建：`cd testenv/wg_interop && GOFLAGS=-mod=mod GOPROXY=off go build -o ../../testenv/bin/wg_go_peer .`
  （`testenv/bin/` 在 `.gitignore` 里，探针二进制不入库。）

用例本体的结构：本机起一个 socks5（不解析目的，一律连回显）当出站，回显服务只回一次
就 `shutdown(SHUT_WR)`；rxray 侧与官方侧各跑一遍同一份配置（`noKernelTun: true`、`mtu:
1420`、`peers[0].allowedIPs: ["10.0.0.2/32"]`，内层目的固定 `1.2.3.4`），断言七件事：
配置被接受、NoiseIK 应答侧握手完成、内层负载原样回显、会话正常收尾（客户端看到
`TCP CLOSED`）、回显目标确实被连上、socks 出站这一段被走到、官方与 rxray 结论一致。

UDP 数据面同一套探针也能测：`-mode=udp` 直接发一个内层 UDP 报文，Python 侧给 socks
出站补了 UDP ASSOCIATE（回一个本机随机 UDP 端口当 relay，剥掉 SOCKS5 UDP 头后转发给
本机 UDP 回显），断言「报文原样回显 + 回显服务收到 + relay 被走到 + 官方结论一致」。
探针的 `-udpcount=3` 会拿**同一个源端口**连发三包，顺带验证服务端按五元组复用
`l3stack` 里那条 UDP 会话（而不是每包新建一条）。

内层 IPv6 也覆盖了（探针 `parseIP` 同时支持 v4/v6，`buildUdp6` 组 IPv6 报文）：peer 的
`allowedIPs` 换成 `fd00::2/128`、内层目的 `2001:db8::1`。这里踩到一个只有 IPv6 才有的
坑——**IPv6 的 UDP 校验和是强制的**，探针一开始按 IPv4 习惯把校验和留 0，gVisor 直接
丢包（官方侧无回包，本仓因为不校验反而「通过」）。给探针补上伪首部校验和后官方也通。

顺带把这条差异补进数据面：`l3stack::udp_parts` 现在会校验 UDP 校验和——IPv4 沿用
RFC 768 的「0 表示不校验」，非 0 必须算对；IPv6 一律强制，0 视为非法。与官方
（gVisor netstack）口径一致，伪造/损坏的报文不再被当正常数据转发出去。

多 peer 隔离也在同一套里跑：同时起两条探针（内层 `10.0.0.2` / `10.0.0.3`，各自负载
`peer-a` / `peer-b`），入站 `peers` 里每个 peer 的 `allowedIPs` 只放自己的内层地址，
断言两条都握手成功且**各自收到自己的回显**。这条针对的是「回包按目的地址匹配 peer」
（`wginbound::send_reply` 里按 `match_len` 选最长前缀），也是最容易退化成「按最后握手
的那条会话发」的地方；官方同配置结论一致。

这一步查出一个真实缺口：三层栈的 UDP 旁路（`l3stack::run_udp_flow`）在 `resolve` 拿到
`Target::Misc(MiscOutbound::Socks)` 时落进了「直连」兜底分支，于是内层报文被**直接**
UDP 发往目标地址，等于绕过出站——表现为 wireguard 入站打公网目标时无回包、无任何日志
（官方同一份配置走 socks 出站正常）。修法：把 socks 出站的 UDP 数据面从
`open_udp_outbound` 里抽成 `udp::open_socks_udp_stream`，两处（代理出站、三层栈旁路）
共用；同时把兜底分支收紧成只对 `Direct`/`DirectTag` 直连，`http` 出站与其它 misc 一律
按「不支持 UDP」丢包（官方 `proxy/http` 同样没有 UDP 数据面）。

两个踩过的坑：

- **不能用 `freedom` 出站**。官方 `proxy/freedom/freedom.go` 的 `getDefaultFinalRule`
  对 `inbound.Name` 属于 `vless/vmess/trojan/hysteria/wireguard/masque`（以及
  `shadowsocks*`）的一律返回 `defaultBlockPrivateRule`，内层打私有/环回目标会被
  blackhole，两侧日志都出现「target blocked by a finalrule」。改走 socks 出站绕开。
- **SOCKS5 UDP 回包的头必须原样回填请求里的目的地址**。客户端（官方与 rxray 的 socks
  出站都一样）把回包头里的地址当「报文从哪来」，直接写进送回内层客户端的 IP 包头。
  写成 relay 自己的地址，探针看到的源地址就不是内层目的地址，断言必然失败。
- **回显必须「回完就关」**，否则测的不是同一件事。官方 WG 入站走 gVisor forwarder，
  收到客户端 FIN 会**整条连接关掉**并回 FIN；本仓 `l3stack` 走的是半关闭语义
  （先 `shutdown()` 写侧，等目标也 EOF 才 `close_socket()` 回 FIN）。目标端不关时，
  官方立刻回 FIN、本仓一直等——这是**有意保留的差异**：半关闭不会丢掉「客户端关写侧
  之后才回来的响应」。让回显回完即关，两边都收敛到「服务端发 FIN」，官方就能当参照物。

## wireguard 出站的 `allowedIPs` 是路由表，不是装饰（2026-12-26）

官方 `proxy/wireguard/client.go` 把每个 peer 的 `allowed_ip` 原样写进 wireguard-go 的
UAPI（`route_allowed_ips=true`），也就是交给 netstack 当**路由表**用。于是内层目的地必须
命中某个 peer 的 `allowedIPs` 才有路由；越界时 `DialContext` 一直挂着：SOCKS 侧**已经
回过 `REP=0`**（连接算建立成功），但一个字节都不会进隧道，不报错、也不关连接。

rxray 早期完全无视这个字段，任何内层目标都照发（数据漏进隧道），属于真实差异。改法：

- `WgSettings::allows(ip)` 取**所有 peer** `allowedIPs` 的并集做前缀匹配（`prefix_contains`，
  逐条 `parse_cidr`），一个 `allowedIPs` 都不给就什么都不放行；
- `WireguardOutbound.allowed` 在构造期预解析，`allowed_target(ip)` 判定；
- 越界时 `connect_tcp` 返回 `WgTcp::Dead(DeadConn)`（读永远 `Pending`、写直接吞掉）、
  `connect_udp` 返回 `WgUdp::Dead`（`send` 成功、`recv` 永远 `pending`），复刻官方
  「连上但没数据」；`WgTcp`/`WgUdp` 因此从结构体改成两态枚举，读写方法逐条转发。

`testenv/e2e/wireguard_allowedips_e2e.py` 覆盖三条：`allowedIPs: ["fd00::/8"]` 覆盖目标
（正向对照，防「一律拒绝」式假通过）、`["10.0.0.0/8"]` 与 `[fd00::1]:80` 不匹配
（`REP=0` + 2.5s 无数据 + 连接不被关）、完全不给 `allowedIPs`；三条都比 rxray 与官方结论。

## 日志里 IPv6 目标必须带方括号（2026-12-26）

`socks + freedom` 连 `[::1]:26621` 时，官方日志是 `tcp:[::1]:26621`，本仓写成
`tcp:::1:26621`——少一对**方括号**，而且出现在整条链路上：`proxy/socks: TCP Connect
request to`、`app/dispatcher: default route for`、`transport/internet/tcp: dialing TCP
to`、accepted 行的 `to`、`proxy/freedom: connection opened to`。

官方口径在 `common/net/address.go:165`：`ipv6Address.String()` 返回 `"[" + ip + "]"`，
`Destination.NetAddr()/String()` 只是 `Address.String() + ":" + Port.String()`，所以
v6 目标天然带方括号，域名与 IPv4 原样。本仓各处自己拼 `format!("tcp:{}:{}", host, port)`，
只在少数地方（`serve.rs` 的 mux 行、vless/vmess/trojan 服务端）手工判过 `contains(':')`。

修法：`obs::logsink::fmt_host(host, port)` 收口——能 `parse::<IpAddr>()` 就走已有的
`fmt_addr`（v4 原样、v6 加方括号），否则当域名拼 `host:port`；已带方括号的输入不会重复加。
所有 `tcp:`/`udp:` 目标串（dispatch / router / run / serve / outbound / udp / udpdirect /
socksout / mux / trojan_server / `socks_connect_line`）统一改走它，源地址侧继续用
`fmt_addr`。另外两处是协议文本而非日志，同样要带方括号：

- access 行的 `to`（`AccessMessage.To` 是 `destination.String()`），含 `orig_to`；
- 链式 http 出站的 `CONNECT <target> HTTP/1.1` 与 `Host:` 头：官方
  `proxy/http/client.go:79` 用 `target.NetAddr()`。

单测 `fmt_host_brackets_ipv6` 钉住 v4/域名/v6/映射地址/已带括号五种输入。

## 构建期阶段顺序（protocol / 证书 / 告警侧）

`InboundDetourConfig.Build` 的既有顺序是 **streamSettings（transport → TLS）→ handler**，
出站段一律排在所有入站之后。由此推出三条已验证的语义：

- `protocol` 查表走 `strings.ToLower`（`SOCKS` / `Socks` / `Mixed` 都合法），但报错回显
  用输入原文，只有 `unknown config id:` 后面是小写。dump 保留原文（`protocol_lower()` 只用于比较）。
- 证书/密钥的相对路径按 `platform.GetCertLocation`（`xray.location.cert` /
  `XRAY_LOCATION_CERT`，缺省可执行文件目录）解析，绝对路径原样。所以两个二进制分别放在
  `testenv/bin` 和 `target/debug` 时，`open <path>` 的绝对前缀天然不同，fuzz 侧按各自
  exe 目录规整成 `<EXEDIR>/` 占位符再比。
- 告警落盘时点：入站 handler 失败（如 vless 空 uuid）时 transport 与 REALITY 的 Warning
  已经在输出里；出站失败时全部入站的 transport / REALITY / 协议告警都已在输出里。
  jsonspan 的失败快速路径因此要按入站顺序补打，而不是等到实体校验末尾统一入队。

## 账号 id 的 UUID 规范化（2026-12-28）

`convert pb` 抓到的两条 fuzz 差异都出在 id 校验上，实测官方 `common/uuid.ParseString` 后
按三条分支重写了 `confpb::normalize_uuid`：

- **1..=30 字节 → UUIDv5 派生**。官方把短名（含 `"1-2"`、`"中文"`、emoji、甚至 `"a-b"`）
  用 SHA-1、**零命名空间**派生：`SHA1(16 字节零 || name)` 取前 16 字节，再置 version 5 与
  variant 位。实测 `"1-2"` → `7ad4ba3d-6ff4-542c-b4cf-75c5e3579908`、`"中文"` →
  `12241e55-a0ad-5e44-9702-3740569b15ca`，与 Python `uuid.uuid5(uuid.UUID(int=0), s)` 完全一致；
  长度按**字节数**算。31 字节与 0 字节直接 `invalid UUID`。
- **32..=36 字节 → 逐字节 hex 解码**。`-` 只允许出现在第 4/6/8/10 个字节之后；读完 16 字节
  就返回，**多余的字符官方忽略**（所以 33/34/35 字节的纯 hex 也能成功）。内容位置出现 `-`
  或非十六进制字节时报 `encoding/hex: invalid byte: U+00XX 'c'`（`%#U` 形式）。
- **其余长度 → `common/uuid: invalid UUID: <原文>`**。`urn:uuid:` 前缀、`{}`/`[]` 包裹、
  首尾空白这些写法官方**都不接受**（长度对不上，直接报错），早先按宽松 `uuid.Parse` 语义
  接受它们是错的。

错误文案的包名也补齐了：`common/uuid:` 与 `encoding/hex:` 自带包名，外层不再叠
`infra/conf:`；入站错误链是两层 `infra/conf: failed to build inbound config with tag <tag> >
infra/conf: failed to build inbound handler for protocol <p> > <inner>`（出站同形），
finalmask 的是 `infra/conf: failed to build mask with type <t> > <inner>`（内层 `json:`
不叠前缀）。缺 id / 空 id 不再有单独的 `missing id` 文案，官方一律走 uuid 报
`common/uuid: invalid UUID: `（注意末尾空格）。

`-test` / `-dump` 这两条入口原先只有出站会校验 id（`check_uuid_official` 还是旧的宽松
语义：接受 `urn:` 前缀、dash 位置任意、1..=30 一律放行），入站侧 vless 只判空串、vmess
完全不判。现在 `check_uuid_official` 直接复用 `confpb::normalize_uuid`，vless/vmess 入站
在 Build 期逐用户过一遍（错误链 `… with tag <tag> > … inbound handler for protocol <p> >`），
`-dump` 不做 Build，因此两条入口下 21 种 id 形态全部与官方一致。

工具 `testenv/tools/uuid_normalize_diff.py` 把 21 种 id 形态 × 4 个位置（vless/vmess 的
入站与出站）× 3 个入口（convert / `-test` / `-dump`）共 252 项逐字对拍，当前 252/252
一致；`convert_fuzz_diff.py --seed 20261228 --rounds 60` 也回到 0 差异。

### `xray uuid` 子命令也是同一套语义（2026-12-28）

`uuid -i <示例>` 走的就是上文的派生逻辑，赋值口径另有两条：**超过 30 字节**（含 32 字节
纯 hex、34 字节的 `[]` 包裹）直接回 `Input must be within 30 bytes.`，退出码仍是 0，
根本到不了 hex 解码分支；**无 `-i` 或 `-i ""`** 才生成 UUIDv4（第 13 位 `4`、第 17 位属
`89ab`）。参数层跟 Go `flag` 一致：`uuid -i` 缺值报 `flag needs an argument: -i` 加 usage、
退出码 2；缺 `-i x` 位置参数被忽略；`-i` 重复时取最后一次；未知 flag（`-c`）打 usage 但
退出码 0。

顺带清掉了 `cmd_uuid` 里一段不可达的分支：早期写的是「>30 报错」之后又去判
`32..=36` 走文本解析，而该区间早已被上一条 return 拦掉，连带的 `parse_uuid_text`
与其单测一起删掉。`testenv/tools/uuid_cli_diff.py` 覆盖 27 个取值/参数用例加 4 个随机
v4（只比 version·variant 位），当前 31/31 一致。

## 出站拨号重试的打点位置（2026-12-28）

官方把 5 次指数退避包在出站 handler 里（`proxy/vless|vmess/outbound` 5×200ms、
`proxy/trojan/client.go` 5×100ms、`proxy/shadowsocks/client.go` 5 次），而
`transport/internet/tcp/dialer.go:21` 的 `dialing TCP to` 与
`transport/internet: dialing to`（Debug）都在 `Dial` 内部 —— 所以**每一次尝试都会再打一遍
这两行**。rxray 早期把这两行放在退避循环外面，次数对不上（官方 5 次、本仓 1 次），
错误链却已经一致，容易漏看。

现在四个出站（vless / vmess / ss / trojan）都把 `log_outbound_tcp_dial` 挪进重试闭包。
`testenv/tools/dial_retry_diff.py` 覆盖四个协议各打一次死端口，断言 `dialing TCP to`
恰好 5 次、末行错误链 `failed to find an available destination > common/retry: [..] >
all retry attempts failed` 逐字一致，并把客户端整篇日志归一化后逐行比对（4/4 一致）。

归一化上要注意两处噪声：`from … accepted …` 由入站的 accept 循环在另一 goroutine 打，
官方稳定落在第 2 次 dialing 之前、本仓稳定落在第 1 次之前，按「位置无关」单独成序列比；
`[Debug] app/log: Logger closing` 是退出时异步 logger 的竞态丢行（同一配置时有时无）。

## 用户元素不是对象时的报错（2026-12-28）

`users` / `clients` 的成员在官方是 `json.RawMessage`，先
`json.Unmarshal(rawUser, &protocol.User)`：元素是 string / number / bool / array 时报
`json: cannot unmarshal <kind> into Go value of type protocol.User`，外层分别加
`invalid VMess user > ` 或 `VLESS users: invalid user > `；元素是 `null` 时 unmarshal 合法
（零值用户），继续走 id 校验报 `common/uuid: invalid UUID: `。

rxray 的严格 span 解析路径（`jsonspan`）早就有这段文案，但宽松的 `confpb` 路径
（`build_vmess_outbound` / `build_vmess_inbound` / `build_vless_inbound`）对非对象成员
直接 `as_object().unwrap_or_default()` 或只报裸前缀，于是单测走宽松路径时报错文案与官方
不一致（`common/uuid: invalid UUID: ` 而不是 unmarshal 那把）。三处都改成
「null 当空对象、其余按 `go_json_kind` 报 unmarshal 文案」，14 种形态（vless/vmess ×
入站/出站 × string/number/bool/array/null/{}/合法用户）与官方逐字一致。

## balancer 的 roundRobin 数据面（2026-12-28）

`routing.balancers` 的 `roundRobin` 在命中规则时按成员轮转选一个出站，日志上体现为
`app/dispatcher: taking detour [mX]` 严格交替（m1、m2、m1、m2）。成员里有一个死端口时，
失败那次请求会走完 5 次退避、打 `common/retry: [..] > all retry attempts failed`，
而 socks 连接本身已经回了 success（所以客户端拿到空响应）。

`testenv/tools/balancer_strategy_diff.py` 用「m1 真服务端 + m2 死端口、4 次请求」对齐这几点：
选路序列、成败模式、失败错误链、以及整轮 12 次 `dialing TCP to`，官方与本仓逐项一致。

## mux / xudp 侧的已知差异（2026-12-28）

这一轮把 mux 的收尾路径、大流量、非裸传输、入站方向都补成了对拍工具，逐条实测下来还剩
四处「官方行为已确认、本仓暂未实现或实现路径不同」的差异，都写在对应工具的说明里，
脚本会把它们单列、不判失败。汇总在这里，方便后续决定要不要动：

- ~~载波写失败的那一行~~（12-28 当天补上，见下面「已经等价」）。
- **xudp 的子流归属**：官方服务端按 `GlobalID` 建**一个**会话，首个目标 dispatch 后，后续
  目标的数据报自带头、目标在包里，info 级别不再出行（`received request` 1 条、
  `XUDP new` 1 条、`hit` 0 条）；`XUDP hit` 的真实语义是「同 global_id 的第二条子流迁移会话」，
  不是「第二个目标」。本仓按 `(host, port)` 拆子流，于是 received=N、hit=N-1。端到端行为
  等价（N 个目标全通）。要改成官方那样得重做 xudp 的帧头与分发。
  见 `testenv/tools/xudp_multi_target_diff.py`。
- **vmess / trojan 载波断开时缺一行收尾日志**：官方在四个协议上都会打
  `common/mux: failed to handler mux client connection > <pkg>: connection ends > [...] write tcp
  <local>-><peer>: write: broken pipe`（vless、trojan 带 `failed to transfer request payload`
  段，vmess / ss / ss2022 不带；ss2022 的包名是 `proxy/shadowsocks_2022`；trojan 打的是 TLS
  **底层** socket 的地址）。本仓 vless / 经典 ss / ss2022 已逐字对齐；vmess 与 trojan 的载波各自带一层内部写任务（VMess body 分块、TLS 记录），帧写进队列
  就返回，载波断开那一刻没有「一次失败的写」可以上报，于是没有这一行。已给两条流的写任务加
  失败标志（失败后 `poll_write` 报 `BrokenPipe`，不再静默丢数据），但只在「断开后还有写」时
  才会打到。见 `testenv/tools/mux_carrier_drop_diff.py`。

- **xhttp 上的 mux 载波**：官方与本仓都不通（三条请求都没回显），但官方客户端会多打三条
  `common/mux: failed to read metadata > io: read/write on closed pipe`，本仓没有。本仓协议层
  没有「子流建立时读回程 metadata」这一步，凭空补这行不严谨，先记着。
  见 `testenv/tools/mux_ws_transport_diff.py` 的说明。
- **`udp443: skip` 且首包就是 443**：官方把整条关联绑到该目标、后续非 443 的包被丢弃
  （载波 0、回显 False），本仓后续包仍照常走载波。这条只在「skip + 首包 443」这种组合下
  可观测，改动点在 socks UDP 关联的首包判定。

反过来说，这一轮确认**已经等价**的：载波写失败那一行（`Worker::new_with_carrier` 把裸 TCP
载波的 local/peer 传进写任务，失败时按官方文案打；文案分两型——vless 带
`proxy/vless/outbound: failed to transfer request payload` 段、shadowsocks 不带，由
`CarrierFail.nested` 区分；另官方同一行里 syscall 名可能是 `write` 也可能是合并写导致的
`writev`，属同一条日志的两种内核报错写法。TLS / ws 这类封装传输取不到本端地址，官方那边
这行同样依赖底层 socket，先只在裸 TCP 载波上对齐）、子流半关时发 END 帧与 `session N ends.` 行（五种出站）、
载波建立的两行客户端日志（vless/vmess/ss/ss2022/trojan，含 ss 的 `TCP:` 前缀与 ss2022 的
顺序相反）、载波被掐断后残留子流的收尾行、1MB 与 8192 字节的帧切分、ws/httpupgrade/grpc
上的 TCP 子流与 xudp、以及官方当客户端打本仓四种入站（含 xudp）。

## `adi`/`adu` 不重复包装 `Build()` 错误（2026-12-28）

官方 `InboundDetourConfig.Build()` 只在两处包前缀：loader 阶段
（`failed to load inbound detour config for protocol X > ...`，协议 id 不在注册表或 settings
反序列化失败）与 handler 阶段（`failed to build inbound handler for protocol X > ...`）。
`api adi` 与 `api adu` 拿到的就是这个错误本身，外面只再叠一层 `failed to build conf: `
（adi）或 `failed to build config: `（adu），不会把同一层前缀包第二遍。

本仓的问题：`confpb::build_inbound` 已经用 `inbound_build_error` 包过一次，`api_cli` 的两处
调用又各包了一次，于是 `xray api adi` 报出的链多出一层
`infra/conf: failed to build inbound handler for protocol socks > `（socks `accounts` 写成对象）
或把 vless 的 `failed to build inbound handler for protocol vless` 打两遍（缺 `decryption`）。
修法是让 `inbound_build_error` 对已带 `infra/conf: failed to ` 的文案直接透传，并让 `adu`
只在文案不带 `infra/conf:` 时补前缀。

CI 上是 `api_dynamic_inbound_e2e`（未知协议、vless 缺 decryption 两条）与
`api_socks_settings_e2e`（`accounts`/`users` 写成对象两条）四舍五入到 4 条断言先红。

## 基线升级到 v26.12.22：出站 settings 扁平化（2026-12-28）

上游 v26.12.22 把六种出站协议的嵌套 settings 全部删掉：`vless`/`vmess` 的
`settings.vnext`、`shadowsocks`/`trojan`/`socks`/`http` 的 `settings.servers`。
官方 struct 里留着 `LegacyVnext` / `LegacyServers json.RawMessage`，只在 `Build()` 第一行
做存在性判断，命中就 `PrintRemovedFeatureError`：

    The feature <feature> outbound "settings.<key>" has been removed and migrated to flat
    "settings" ("address", "port", ... directly in "settings"). Please update your config(s)
    according to release note and documentation.

由此带来三条必须按顺序复刻的语义：

1. **解码期先于迁移检查**。`json.RawMessage` 不解析旧键内容，但扁平字段照常按 JSON 键序
   解码，因此 `{"vnext": [...], "testpre": 1.5}` 报的是 `VLessOutboundConfig.testpre`
   的类型错，而不是迁移错误；`reverse` / `sniffing` / `testseed` / `multiplex` 的字段
   路径文案也都在这一层（`testseed` 元素错没有 `Go struct field` 前缀）。
2. **迁移检查先于一切 Build 期校验**。命中旧键时 `encryption` / `uuid` / 端口 / 密码
   一条都不会露出来，连协议的弃用告警也来不及打。
3. **新扁平写法自己的 Build 顺序**：vless 是 uuid → flow → reverse → encryption；
   vmess 是告警 → uuid；ss 是告警 → port → password → cipher；trojan 是告警 →
   port → password。缺 address 不再报错（交给 `validateOutboundTransportSecurity`
   报「without TLS or other encryption is prohibited」）。

顺带对齐的几处新版行为：

- 出站顶层 `mux` 整体失效，只剩一条提示 `The legacy "mux" setting is ignored. ...`，
  不再校验 `xudpProxyUDP443`。
- `finalRules` 变成 `firewall` 的迁移别名（`[]*FreedomFirewallConfig`），只要写了就整体
  提示迁移；`blockDelay` 另外提示迁移到 `firewall.delay`；错误文案改为
  `delay, logLevel and reply are only supported for firewall action block` 与
  `unknown firewall.logLevel: X`。
- `blackhole` 出站整体弃用（迁移到 freedom + firewall block 规则），并且任何 blackhole
  出站都会先打这条提示。
- vless 入站缺 `decryption` 的文案去掉了尾巴 ` to every settings`。

这三条提示（finalRules / firewall.blockDelay / blackhole）在官方都是异步 logger，本仓按
「该出站自身报错就丢弃、成功路径才输出」处理；官方在 geodata 解析这种毫秒级错误前仍可能
把告警刷出来，`finalRules ip geoip 无 code` 与 `finalRules ip 文件缺失` 两条因此登记为已知差异。

对拍结果：`config_diff` 从 1638 一致 / 93 不一致降到 **1724 一致 / 17 不一致 / 20 已知**。
