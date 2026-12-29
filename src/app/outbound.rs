//! 出站代理抽象：ProxyOut、直连处理与 UDP 分派。

#![allow(unused_imports)]

use crate::*;

pub(crate) struct VnextClient {
    pub(crate) server: String,
    pub(crate) uuid: [u8; 16],
    pub(crate) flow: String,
    /// vless 出站 user 的 `mlkem768x25519plus` 参数（None = 不加密）。
    pub(crate) enc: Option<VlessEncSpec>,
}

/// VLESS Encryption 出站参数（官方 `encryption.ClientInstance.Init` 的输入）。
#[derive(Clone)]
pub(crate) struct VlessEncSpec {
    pub(crate) keys: Vec<Vec<u8>>,
    pub(crate) xor_mode: u32,
    pub(crate) seconds: u32,
    pub(crate) padding: String,
}

/// 把 `mlkem768x25519plus` 尾串（base64url 段用 `.` 连接）解成原始密钥字节。
pub(crate) fn parse_vless_enc_keys(tail: &str, allowed: &[usize]) -> Option<Vec<Vec<u8>>> {
    use base64::Engine as _;
    let mut keys = Vec::new();
    for seg in tail.split('.') {
        if seg.len() < 20 {
            continue;
        }
        let b = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(seg)
            .ok()?;
        if !allowed.contains(&b.len()) {
            return None;
        }
        keys.push(b);
    }
    if keys.is_empty() {
        return None;
    }
    Some(keys)
}

/// VLESS Encryption 出站实例：按参数串共享，以便同一条出站复用 0-RTT 票据。
pub(crate) static VLESS_ENC_CLIENTS: std::sync::OnceLock<
    std::sync::Mutex<
        std::collections::HashMap<
            String,
            std::sync::Arc<tokio::sync::Mutex<vless_enc::ClientInstance>>,
        >,
    >,
> = std::sync::OnceLock::new();

pub(crate) fn enc_client_for(
    spec: &VlessEncSpec,
) -> io::Result<std::sync::Arc<tokio::sync::Mutex<vless_enc::ClientInstance>>> {
    let key = format!(
        "{:?}|{}|{}|{}",
        spec.keys, spec.xor_mode, spec.seconds, spec.padding
    );
    let m =
        VLESS_ENC_CLIENTS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut g = m
        .lock()
        .map_err(|_| io::Error::other("vless enc: client cache poisoned"))?;
    if let Some(v) = g.get(&key) {
        return Ok(v.clone());
    }
    let inst = vless_enc::ClientInstance::init(
        spec.keys.clone(),
        spec.xor_mode,
        spec.seconds,
        &spec.padding,
    )
    .map_err(|e| io::Error::new(e.kind(), format!("vless enc: {e}")))?;
    let arc = std::sync::Arc::new(tokio::sync::Mutex::new(inst));
    g.insert(key, arc.clone());
    Ok(arc)
}

/// 从 vless user 的 `encryption` 串（可带 `mlkem768x25519plus.<mode>.<seconds>.` 前缀）
/// 与显式 `xorMode`/`seconds`/`padding` 字段里取出客户端参数。
pub(crate) fn parse_vless_enc(
    encryption: &str,
    xor_mode: Option<u32>,
    seconds: Option<u32>,
    padding: Option<&str>,
) -> Option<VlessEncSpec> {
    use base64::Engine as _;
    let parts = crate::confpb::parse_mlkem(encryption, false);
    let (tail, xor, secs, pad) = match parts {
        Some(p) => (p.tail.clone(), p.xor_mode, p.seconds, p.padding.clone()),
        None => (encryption.to_string(), 0, 0, String::new()),
    };
    let keys = parse_vless_enc_keys(&tail, &[32, 1184])?;
    Some(VlessEncSpec {
        keys,
        xor_mode: xor_mode.unwrap_or(xor),
        seconds: seconds.unwrap_or(secs),
        padding: padding.map(|s| s.to_string()).unwrap_or(pad),
    })
}

/// 一条 vless 出站：一个 tag、它的（可能多个）vnext 条目，以及
/// 所有条目共用的 stream/mux 设置。
pub(crate) struct ProxyOut {
    pub(crate) tag: String,
    pub(crate) vnexts: Vec<VnextClient>,
    pub(crate) ss: Option<StreamSettings>,
    pub(crate) mux_enabled: bool,
    pub(crate) mux_concurrency: usize,
    /// mux 的 `xudpProxyUDP443`（官方字段 `udp443`）：`reject`（默认）/`allow`/`skip`。
    /// 只影响 mux 打开时 UDP/443 目标的去向。
    pub(crate) udp443: String,
    /// mux 的 `xudpConcurrency`（官方字段 `xudpConcurrency`）：>0 时 UDP 走
    /// **独立的** xudp 管理器（自己的载波池，上限就是这个值），与 mux 的载波池
    /// 互不相干；0 表示没开（UDP 跟 TCP 一样落在 mux 池）。
    pub(crate) xudp_concurrency: usize,
    /// mux 的 `maxReuseTimes`（官方 `ClientStrategy.MaxReuseTimes`）：一条 TCP 载波累计承载
    /// 这么多会话后不再复用，0 表示不限。xdrive 载波固定 65535。
    pub(crate) max_reuse_times: u32,
    /// `xudpMaxReuseTimes`：xudp 池的同名参数。
    pub(crate) xudp_max_reuse_times: u32,
    pub(crate) next: std::sync::atomic::AtomicUsize,
    /// 在途隧道数，供 `balancerTag` 的 `leastLoad` 使用。
    pub(crate) inflight: std::sync::atomic::AtomicUsize,
    /// trojan 出站使用：服务端口令（逐连接分帧）。
    pub(crate) trojan_password: Option<String>,
    /// shadowsocks 出站使用：`(server, cipher, password)`。
    pub(crate) ss_server: Option<(String, SsMethod, String)>,
    /// socks 出站使用：`(server, user, pass)`。服务端路径 UDP 走 UDP ASSOCIATE，
    /// 官方 `proxy/socks/client.go` 对 UDP 目标自动切 `cmd=3`。
    pub(crate) socks_server: Option<(String, Option<String>, Option<String>)>,
    /// vmess 出站使用：body 的 security 字节（0 none / 1 aes-128-gcm / 3 chacha20-poly1305）。
    pub(crate) vmess_security: Option<u8>,
    /// vmess 的 `experiments`（官方 `TestsEnabled`），例如 `AuthenticatedLength`。
    pub(crate) vmess_experiments: Option<String>,
    /// 隧道型出站（wireguard/masque/hysteria）的 UDP 隧道句柄。服务端路径 UDP
    /// 路由（`UdpRouter`）把这类出站合成成 `Forward(ProxyOut)`，`open_udp_outbound`
    /// 优先走这里的 `connect_udp` 数据面，而不是落到末尾的 vless 兜底。
    /// 普通五类代理出站恒为 `None`。
    pub(crate) udp_via: Option<crate::UdpVia>,
    /// 最近一次观测时延（毫秒；`u32::MAX` = 从未探测）。`observatory` 用
    /// TCP connect 近似官方 ping，`leastPing` 据它择小（批次 296）。
    pub(crate) rtt_ms: std::sync::atomic::AtomicU32,
}

/// 隧道的整个生命周期内保持 balancer 的 `leastLoad` 记账准确。
pub(crate) struct InflightGuard(pub(crate) std::sync::Arc<ProxyOut>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0
            .inflight
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

impl ProxyOut {
    /// 隧道型出站（wireguard/masque/hysteria）在服务端 UDP 路由里的合成条目：
    /// 没有 vnext/口令，只携带 UDP 隧道句柄，供 `open_udp_outbound` 走 `connect_udp`。
    /// 合成的 `Arc` 在 `UdpRouter` 里长期持有，`inflight` 记账与 balancer leastLoad 复用。
    pub(crate) fn tunnel(tag: String, via: crate::UdpVia) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            tag,
            vnexts: Vec::new(),
            ss: None,
            mux_enabled: false,
            mux_concurrency: 128,
            udp443: "reject".to_string(),
            xudp_concurrency: 0,
            max_reuse_times: 0,
            xudp_max_reuse_times: 0,
            next: std::sync::atomic::AtomicUsize::new(0),
            inflight: std::sync::atomic::AtomicUsize::new(0),
            rtt_ms: std::sync::atomic::AtomicU32::new(u32::MAX),
            trojan_password: None,
            ss_server: None,
            socks_server: None,
            vmess_security: None,
            vmess_experiments: None,
            udp_via: Some(via),
        })
    }

    /// 当前在途会话数（`balancerTag` + `leastLoad` 用；UDP 服务端路径也会挂 guard）。
    pub(crate) fn inflight_count(&self) -> usize {
        self.inflight.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// 把一次会话记成 in-flight，`Drop` 时自动减回去。
    pub(crate) fn inflight_guard(self: &std::sync::Arc<Self>) -> InflightGuard {
        self.inflight
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        InflightGuard(self.clone())
    }

    /// 在 vnext 条目之间轮询（xray 的 balancer 默认也是这么做）。
    pub(crate) fn pick(&self) -> VnextClient {
        if self.vnexts.is_empty() {
            // shadowsocks/trojan 出站没有 vnext 条目。
            return VnextClient {
                server: String::new(),
                uuid: [0u8; 16],
                flow: String::new(),
                enc: None,
            };
        }
        let idx = self.next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let v = &self.vnexts[idx % self.vnexts.len()];
        VnextClient {
            server: v.server.clone(),
            uuid: v.uuid,
            flow: v.flow.clone(),
            enc: v.enc.clone(),
        }
    }
}

/// 一次拨号的结果（含 10s 超时）折成官方错误文本：
/// `transport/internet/raw: failed to dial to dest > dial tcp <dest>: connect: ...`。
pub(crate) fn dial_retry_once(
    r: Result<io::Result<TcpStream>, tokio::time::error::Elapsed>,
    dest: &str,
) -> io::Result<TcpStream> {
    match r {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(io::Error::new(
            e.kind(),
            send_through::go_dial_err_wrapped(dest, &e),
        )),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "transport/internet/raw: failed to dial to dest > dial tcp {dest}: i/o timeout"
            ),
        )),
    }
}

/// `direct` / freedom 动作：把 socks 流直接中继到目标。
pub(crate) async fn handle_direct<C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    client: &mut C,
    req: &socks::Request,
    inbound_tag: &str,
    outbound_tag: &str,
    reply: Reply,
    prelude: &[u8],
    frag: Option<freedom_fragment::FragmentCfg>,
    via: Option<std::net::IpAddr>,
    opts: Option<&config::Sockopt>,
    hop: Option<&crate::sockopt::DialerHop>,
    dialer_tag: Option<&str>,
    obfs: Option<&Option<serde_json::Value>>,
    // freedom 出站 `streamSettings.finalmask.tcp` 的 `proxy-protocol` 版本（None = 无该 mask）。
    proxy_proto: Option<u8>,
    // HTTP 入站 forward 模式：官方 `proxy/http` 会把响应头改写成 keep-alive 三件套。
    rewrite_http_resp: bool,
    // 本连接的 ctx id（与入站其余日志行共用；None 时现取）。
    sid: Option<u32>,
    // D8：freedom 直连域名拨号前先查静态 dns.hosts（None 时跳过 hosts 改写）。
    resolver: Option<&std::sync::Arc<crate::dns::Resolver>>,
) -> io::Result<()> {
    let addr = format!("{}:{}", req.host, req.port);
    // 同一连接的 ctx id：`connection opened`、`failed to read response from` 等行共用。
    let sid = sid.unwrap_or_else(crate::session::new_id);
    // 官方在握手阶段就写成功响应（`protocol.go` 的 `handshake5`：先 `writeSocks5Response`
    // 再由 dispatcher 拨号），所以直连失败时客户端同样先拿到 0x00 / HTTP 200。
    match reply {
        Reply::Socks { .. } => socks::reply_ok(client).await?,
        Reply::Http200 => {
            use tokio::io::AsyncWriteExt as _;
            client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await?
        }
        Reply::Silent => {}
    }
    // D8：freedom 直连域名先查静态 dns.hosts（对齐官方 freedom `domainStrategy=UseIP`
    // 的 hosts 优先解析）。命中时：先打**无 sid 括号**的 `app/dns: returning N IP(s)`，
    // 再打带 sid 的 `transport/internet: replace destination with tcp:<IP>:<port>`，
    // 实际拨号目标改写为 IP；`addr`（原域名）保留给 freedom opened / 错误文案，access 行
    // 也仍展示原域名。未命中则保留原域名，交给 send_through/sockopt 走系统解析（resolv）。
    let mut dial_host = req.host.clone();
    let mut dial_addr = addr.clone();
    if req.host.parse::<std::net::IpAddr>().is_err() {
        if let Some(resolver) = resolver {
            if let Some(ips) = resolver.lookup_hosts(&req.host) {
                if let Some(ip) = ips.first().copied() {
                    let list = ips
                        .iter()
                        .map(|i| i.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    crate::log_line(
                        crate::LogLevel::Info,
                        &format!(
                            "app/dns: returning {} IP(s) for domain {} -> [{}]",
                            ips.len(),
                            req.host,
                            list
                        ),
                    );
                    crate::session::log_info(
                        sid,
                        &format!(
                            "transport/internet: replace destination with tcp:{}",
                            crate::logsink::fmt_host(&ip.to_string(), req.port)
                        ),
                    );
                    dial_host = ip.to_string();
                    dial_addr = format!("{}:{}", ip, req.port);
                }
            }
        }
    }
    // 域名目标的 `transport/internet: dialing to`（Debug）由 direct_dial_lines 延后到
    // DNS hosts 改写之后在此输出，保证官方顺序：dialing TCP(域名) → app/dns returning
    // → replace destination → dialing to(IP)；IP 字面量目标无 DNS 改写，仍由 direct_dial_lines 输出。
    if req.host.parse::<std::net::IpAddr>().is_err() {
        crate::log_line(
            crate::LogLevel::Debug,
            &format!("[{sid}] transport/internet: dialing to tcp:{dial_addr}"),
        );
    }
    // 出站 `sendThrough`：拨号前把源地址绑到 `Via`（官方 `SenderConfig.Via`）。
    // freedom 出站带 `streamSettings.sockopt` 时，官方是在 `DialSystem` 里应用这些
    // 选项（mark/interface/tcp*/domainStrategy/happyEyeballs/customSockopt），所以这条
    // 直连必须走 `sockopt::dial_tcp_opts`，不能再绕开它自己拨。
    // 官方 freedom 的拨号是 `retry.ExponentialBackoff(5, 100)`（批次 389），三条路径都套上。
    // 每次尝试都要打 `dialing TCP to <原目标>` + `dialing to <实际拨号地址>` 两行。
    let dest_disp = format!("tcp:{}", crate::logsink::fmt_host(&req.host, req.port));
    let mut up = if let Some(tag) = dialer_tag {
        // 官方 `dialer.go`：`redirect()` 会把 `redirecting request <dest> to <tag>` 打出来。
        match hop {
            Some(h) => {
                eprintln!("rxray: redirecting request {addr} to {tag}");
                let dest = dial_addr.clone();
                let mut attempt = 0u32;
                send_through::retry(|| {
                    log_retry_dial_attempt(sid, &dest_disp, &dial_addr, attempt);
                    attempt += 1;
                    let dest = dest.clone();
                    let dial_host = dial_host.clone();
                    async move {
                        dial_retry_once(
                            tokio::time::timeout(
                                std::time::Duration::from_secs(10),
                                dial_via_dialer_hop(h, &dial_host, req.port),
                            )
                            .await,
                            &dest,
                        )
                    }
                })
                .await
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "failed to open connection to tcp:{} > {e}",
                            crate::logsink::fmt_hp(&addr)
                        ),
                    )
                })?
            }
            None => {
                return Err(io::Error::other(
                    "there is no outbound handler for dialerProxy",
                ))
            }
        }
    } else {
        match opts {
            Some(o) => {
                let dest = dial_addr.clone();
                let mut attempt = 0u32;
                send_through::retry(|| {
                    log_retry_dial_attempt(sid, &dest_disp, &dial_addr, attempt);
                    attempt += 1;
                    let dest = dest.clone();
                    let dial_host = dial_host.clone();
                    async move {
                        dial_retry_once(
                            tokio::time::timeout(
                                std::time::Duration::from_secs(10),
                                sockopt::dial_tcp_opts(&dial_host, req.port, o, via),
                            )
                            .await,
                            &dest,
                        )
                    }
                })
                .await
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "failed to open connection to tcp:{} > {e}",
                            crate::logsink::fmt_hp(&addr)
                        ),
                    )
                })?
            }
            None => {
                let dest = dial_addr.clone();
                let mut attempt = 0u32;
                send_through::retry(|| {
                    log_retry_dial_attempt(sid, &dest_disp, &dial_addr, attempt);
                    attempt += 1;
                    let dest = dest.clone();
                    async move {
                        dial_retry_once(
                            tokio::time::timeout(
                                std::time::Duration::from_secs(10),
                                send_through::tcp_connect(&dest, via),
                            )
                            .await,
                            &dest,
                        )
                    }
                })
                .await
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "failed to open connection to tcp:{} > {e}",
                            crate::logsink::fmt_hp(&addr)
                        ),
                    )
                })?
            }
        }
    };

    // 官方 `proxy/freedom/freedom.go:400`：每次成功拨号都打一行 Info
    // `connection opened to <dest>, local endpoint <l>, remote endpoint <r>`。
    {
        let (local, remote) = (up.local_addr(), up.peer_addr());
        if let (Ok(local), Ok(remote)) = (local, remote) {
            crate::log_line(
                crate::LogLevel::Info,
                &format!(
                    "[{}] proxy/freedom: connection opened to tcp:{}, local endpoint {local}, remote endpoint {remote}",
                    sid,
                    crate::logsink::fmt_hp(&addr)
                ),
            );
        }
    }
    // 官方 `proxy/copy.go`：freedom 拿到裸 TCP 后走 `CopyRawConn`，拨号成功即打一行 Debug。
    // HTTP forward（rewrite_http_resp）走响应头重写拷贝，官方该路径不打 CopyRawConn splice
    // （b469c B6 官方日志止于 freedom opened；B3/B5 裸隧道才有 splice）。
    if !rewrite_http_resp {
        crate::log_line(
            crate::LogLevel::Debug,
            &format!("[{sid}] proxy: CopyRawConn splice"),
        );
    }
    // 官方 `proxyprotocol.WrapConnClient`：拨号成功后立刻把 PROXY 头写进 socket，
    // 源地址取本地端点（`dialer.Source` 优先），目标取对端。
    if let Some(ver) = proxy_proto {
        if let (Ok(local), Ok(peer)) = (up.local_addr(), up.peer_addr()) {
            use tokio::io::AsyncWriteExt as _;
            let hdr = crate::app::proxyprotocol::header(ver, local, peer);
            up.write_all(&hdr).await?;
        }
    }
    let mut up: Transport = Transport::Tcp(up);
    if let Some(req) = obfs {
        // 官方顺序：obfs 在最内（先写伪装头），finalmask/fragment 在它外层。
        up = Transport::Obfs(Box::new(raw_http_obfs::HttpObfsStream::with_request(
            up,
            true,
            req.as_ref(),
        )));
    }
    // freedom `fragment`：只作用于上行写；下行读直通。
    if let Some(cfg) = frag {
        let mut frag_up = freedom_fragment::FragmentWriter::new(up, cfg);
        if !prelude.is_empty() {
            use tokio::io::AsyncWriteExt as _;
            frag_up.write_all(prelude).await?;
        }
        let (up_bytes, down_bytes) = crate::app::stream::copy_both(client, &mut frag_up).await?;
        stats::add_inbound(inbound_tag, up_bytes, down_bytes);
        stats::add_outbound(outbound_tag, up_bytes, down_bytes);
        return Ok(());
    }
    if !prelude.is_empty() {
        use tokio::io::AsyncWriteExt as _;
        up.write_all(prelude).await?;
    }
    if rewrite_http_resp {
        let mut down = http_resp_rewrite::RespRewriter::new_with_sid(
            up,
            if req.host.contains(':') {
                format!("[{}]:{}", req.host, req.port)
            } else {
                format!("{}:{}", req.host, req.port)
            },
            sid,
        );
        let (up_bytes, down_bytes) = crate::app::stream::copy_both(client, &mut down).await?;
        stats::add_inbound(inbound_tag, up_bytes, down_bytes);
        stats::add_outbound(outbound_tag, up_bytes, down_bytes);
        return Ok(());
    }
    let (up_bytes, down_bytes) = crate::app::stream::copy_both(client, &mut up).await?;
    stats::add_inbound(inbound_tag, up_bytes, down_bytes);
    stats::add_outbound(outbound_tag, up_bytes, down_bytes);
    Ok(())
}

/// 直连模式的 UDP：每个目标一个真实 UDP 套接字，不经过代理。
/// SOCKS5 UDP ASSOCIATE 的出站通道：隧道型出站把每个目标包塞进自己的传输里。
#[derive(Clone)]
pub(crate) enum UdpVia {
    Wireguard(std::sync::Arc<wireguard_out::WireguardOutbound>),
    Hysteria(std::sync::Arc<hysteria::HysteriaOutbound>),
    Masque(std::sync::Arc<masque_out::MasqueOutbound>),
}

/// 从 `Ctx.misc` 里已构建的隧道型出站（wireguard/hysteria/masque）合成
/// `ProxyOut::tunnel` 条目，供服务端 UDP 路由（`trojan_server::UdpRouter`）
/// 把这类出站判成 `UdpVerdict::Forward(ProxyOut)`，再由 `open_udp_outbound`
/// 走 `udp_via.connect_udp` 数据面。普通五类代理出站已由 `build_proxies` 注册，
/// 这里只挑隧道型，避免重复。
pub(crate) fn tunnel_proxies_from_misc(
    misc: &[(String, crate::MiscOutbound)],
) -> Vec<std::sync::Arc<ProxyOut>> {
    misc.iter()
        .filter_map(|(tag, m)| {
            let via = match m {
                crate::MiscOutbound::Wireguard(ob) => UdpVia::Wireguard(ob.clone()),
                crate::MiscOutbound::Hysteria(ob) => UdpVia::Hysteria(ob.clone()),
                crate::MiscOutbound::Masque(ob) => UdpVia::Masque(ob.clone()),
                // socks/http/dns/blackhole/loopback 不走隧道合成。
                _ => return None,
            };
            Some(ProxyOut::tunnel(tag.clone(), via))
        })
        .collect()
}

/// 官方 dispatcher 对直连 TCP 目标打的三行（`app/dispatcher: default route` /
/// `transport/internet/raw: dialing TCP to` / `transport/internet: dialing to`），
/// 命中路由规则时没有第一行。
pub(crate) fn direct_dial_lines(sid: u32, dest: &str, hit: bool) -> Vec<(LogLevel, String)> {
    let mut out = Vec::new();
    if !hit {
        out.push((
            LogLevel::Info,
            format!("[{sid}] app/dispatcher: default route for {dest}"),
        ));
    }
    out.push((
        LogLevel::Info,
        format!("[{sid}] transport/internet/raw: dialing TCP to {dest}"),
    ));
    // D8：域名目标的 Debug `dialing to` 延后到 handle_direct 完成 dns.hosts 改写后输出，
    // 以对齐官方顺序：dialing TCP(域名) → app/dns returning → replace destination
    // → dialing to(IP)。IP 字面量目标没有 DNS 改写，仍在此处直接输出。
    let target = dest.strip_prefix("tcp:").unwrap_or(dest);
    let host_part = target
        .rsplit_once(':')
        .map(|(h, _)| h.trim_start_matches('[').trim_end_matches(']'))
        .unwrap_or(target);
    if host_part.parse::<std::net::IpAddr>().is_ok() {
        out.push((
            LogLevel::Debug,
            format!("[{sid}] transport/internet: dialing to {dest}"),
        ));
    }
    out
}

/// 官方每次拨号尝试都打两行：`transport/internet/raw/dialer.go` 的
/// `dialing TCP to <dest>`（Info）与 `transport/internet/system_dialer.go` 的
/// `dialing to <dest>`（Debug）。官方 freedom 的拨号包在
/// `retry.ExponentialBackoff(5, 100)` 里，所以重试的每一次都会重复这两行。
/// `attempt` 从 0 计；第 0 次的两行已由 dispatcher / DNS 改写段打出，这里只补后续尝试。
fn log_retry_dial_attempt(sid: u32, dest: &str, dial_addr: &str, attempt: u32) {
    if attempt == 0 {
        return;
    }
    crate::session::log_info(
        sid,
        &format!("transport/internet/raw: dialing TCP to {dest}"),
    );
    crate::log_line(
        crate::LogLevel::Debug,
        &format!("[{sid}] transport/internet: dialing to tcp:{dial_addr}"),
    );
}

/// access 的 detour 文案：官方 `isPickRoute` 命中规则写 `->`，默认出站写 `>>`。
pub(crate) fn udp_access_detour(in_tag: &str, out_tag: &str, hit: bool) -> String {
    format!("{in_tag} {} {out_tag}", if hit { "->" } else { ">>" })
}

/// balancer 选成员的下标（官方 `leastLoad` 取在途最少、`leastPing` 取时延最小、
/// `roundRobin` 按调用顺序轮转、其余按随机）。`inflight` / `rtt_ms` 是每个候选的瞬时值；
/// 抽取成纯函数方便单测，并保证 dispatcher 文案与实际选路用同一套规则（批次 442）。
#[cfg(test)]
pub(crate) fn balancer_pick_index(
    strategy: &str,
    cands: &[(u64, u32)],
    seq: usize,
) -> Option<usize> {
    balancer_pick_index_with(strategy, cands, seq, &Default::default())
}

/// 官方在选中集合里 `dice.Roll` 随机；单个候选时直接返回它。
fn pick_random(picked: &[usize]) -> usize {
    if picked.len() == 1 {
        picked[0]
    } else {
        picked[rand::random::<usize>() % picked.len()]
    }
}

/// 与 [`balancer_pick_index`] 相同，但带上 `strategy.settings`（`leastLoad` 用）。
pub(crate) fn balancer_pick_index_with(
    strategy: &str,
    cands: &[(u64, u32)],
    seq: usize,
    settings: &crate::route::LeastLoadSettings,
) -> Option<usize> {
    // 官方各策略对空候选都返回空串（`// goes to fallbackTag`），`Balancer.PickOutbound`
    // 再落到 fallbackTag 或 `balancing strategy returns empty tag`。
    if cands.is_empty() {
        return None;
    }
    if strategy.eq_ignore_ascii_case("roundRobin") {
        return Some(seq % cands.len());
    }
    if strategy == "leastLoad" {
        // 官方 `strategy_leastload.go`：先按 `shouldSelectNode` 只留存活成员
        // （`rtt == u32::MAX` 表示未观测/已死），再按 `RTTDeviationCost` 排序取前
        // `expected` 个（默认 1）。没有 HealthPing 时官方把 `Delay` 同时当
        // 平均与偏差，cost 权重默认 1，于是排序键退化成时延 → 时延 → tag。
        // 这里候选只有 `(inflight, rtt)`，tag 并列时保持 selector 顺序。
        // 一个存活成员都没有时退回旧口径（按 inflight 取最小）：本仓用同一个
        // `u32::MAX` 表示「已死」与「从未观测」，而 freedom/dokodemo 这类非代理
        // 出站永远不会被观测，直接判空会让纯 freedom 的 balancer 全组失效。
        // 官方 `shouldSelectNode`：`maxRTT > 0` 且时延超限的成员直接排除。
        let mut alive: Vec<(usize, u32)> = cands
            .iter()
            .enumerate()
            .filter(|(_, (_, r))| *r != u32::MAX)
            .filter(|(_, (_, r))| settings.max_rtt == 0 || *r <= settings.max_rtt)
            .map(|(i, (_, r))| (i, *r))
            .collect();
        if alive.is_empty() {
            // 有成员被观测过、但全被 `maxRTT` 淘汰：官方返回空集合交给 fallbackTag，
            // 不能退回 inflight 口径硬挑一个。
            if cands.iter().any(|(_, r)| *r != u32::MAX) {
                return None;
            }
            return Some(
                cands
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, (l, _))| *l)
                    .map(|(i, _)| i)
                    .unwrap_or(0),
            );
        }
        // `RTTDeviationCost` = `costs[0] * delay^0.5`（无 HealthPing 时官方用同一个
        // `Delay` 兜底平均与偏差），并列再按 tag 字典序，本仓只有下标可比 → 稳定排序。
        // 官方 `RTTDeviationCost` 在纳秒量级上开方（`baselines` 也是纳秒），保持同口径。
        let cost = |r: u32| settings.cost(0) * (r as f64 * 1_000_000.0).sqrt();
        alive.sort_by(|a, b| {
            cost(a.1)
                .partial_cmp(&cost(b.1))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then(a.0.cmp(&b.0))
        });
        // 官方 `selectLeastLoad`（`strategy_leastload.go`）：`baselines` 是**绝对代价阈值**
        // （`time.Duration`），从已累加的 `count` 往后扫，只要 `RTTDeviationCost < baseline`
        // 就把 `count` 推进一步；推到 `expected` 就停。全部档位扫完仍不够、且
        // `expected > 0` 时强制补足到 `expected`；`expected <= 0`（速度优先）时一个都没
        // 够格就返回空集合，交给 `fallbackTag`。
        let expected = if settings.expected <= 0 {
            1
        } else {
            settings.expected as usize
        };
        if expected >= alive.len() {
            return Some(pick_random(
                &alive.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
            ));
        }
        let mut count = 0usize;
        if settings.baselines.is_empty() {
            count = expected;
        } else {
            for b in &settings.baselines {
                while count < alive.len() {
                    if cost(alive[count].1) >= *b {
                        break;
                    }
                    count += 1;
                }
                if count >= expected {
                    break;
                }
            }
            if settings.expected > 0 && count < expected {
                count = expected;
            }
        }
        if count == 0 {
            return None;
        }
        let picked: Vec<usize> = alive.iter().take(count).map(|(i, _)| *i).collect();
        return Some(pick_random(&picked));
    }
    if strategy == "leastPing" {
        // 官方 `leastPing`：只从 `Alive && Delay < 99999999` 的成员里挑最小，
        // 一个都没有就返回空串（`rxray` 用 `rtt == u32::MAX` 表示「未观测/已死」）。
        return cands
            .iter()
            .enumerate()
            .filter(|(_, (_, r))| *r != u32::MAX)
            .min_by_key(|(_, (_, r))| *r)
            .map(|(i, _)| i);
    }
    Some(rand::random::<usize>() % cands.len())
}

/// 官方 UDP 派发的三态文案（`app/dispatcher/default.go:455-475`）：
/// 未命中规则 `default route`；命中无 `ruleTag` `taking detour`；命中有 `ruleTag`
/// `Hit route rule: [<tag>] so taking detour`（批次 441，目标统一为 `udp:<host>:<port>`）。
pub(crate) fn udp_dispatcher_line(dest: &str, out_tag: &str, rule_tag: Option<&str>) -> String {
    match rule_tag {
        None => format!("app/dispatcher: default route for {dest}"),
        Some("") => format!("app/dispatcher: taking detour [{out_tag}] for [{dest}]"),
        Some(tag) => format!(
            "app/dispatcher: Hit route rule: [{tag}] so taking detour [{out_tag}] for [{dest}]"
        ),
    }
}

#[test]
fn leastload_settings_filter_expected_and_baselines() {
    use crate::route::LeastLoadSettings;
    let cands = [(9u64, 100u32), (1, 400), (4, 250)];
    // maxRTT 只留 ≤300ms 的成员 → index 0 与 2 里取代价最小的 0。
    let s = LeastLoadSettings {
        max_rtt: 300,
        ..Default::default()
    };
    assert_eq!(
        balancer_pick_index_with("leastLoad", &cands, 0, &s),
        Some(0)
    );

    // expected = 2 且无 baselines：取代价最小的两个（0 与 2），随机落在其一。
    let s = LeastLoadSettings {
        expected: 2,
        ..Default::default()
    };
    for _ in 0..50 {
        let got = balancer_pick_index_with("leastLoad", &cands, 0, &s).unwrap();
        assert!(got == 0 || got == 2, "got {got}");
    }

    // expected > 候选数：官方直接返回全部候选。
    let s = LeastLoadSettings {
        expected: 9,
        ..Default::default()
    };
    for _ in 0..50 {
        let got = balancer_pick_index_with("leastLoad", &cands, 0, &s).unwrap();
        assert!(got <= 2, "got {got}");
    }

    // 速度优先（expected ≤ 0）+ baselines 一个都不够格：返回空集合交给 fallbackTag。
    let s = LeastLoadSettings {
        expected: 0,
        baselines: vec![1.0],
        ..Default::default()
    };
    assert_eq!(balancer_pick_index_with("leastLoad", &cands, 0, &s), None);
    // 同条件但 expected > 0：强制补足到 1。
    let s = LeastLoadSettings {
        expected: 1,
        baselines: vec![1.0],
        ..Default::default()
    };
    assert_eq!(
        balancer_pick_index_with("leastLoad", &cands, 0, &s),
        Some(0)
    );
}
#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    fn b64url(bytes: &[u8]) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
    }

    #[test]
    fn parse_vless_enc_keys_single_and_multi() {
        let k32 = [7u8; 32];
        let keys = parse_vless_enc_keys(&b64url(&k32), &[32]).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0], k32);

        let k1 = [1u8; 32];
        let k2 = [2u8; 32];
        let tail = format!("{}.{}", b64url(&k1), b64url(&k2));
        let keys = parse_vless_enc_keys(&tail, &[32]).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0], k1);
        assert_eq!(keys[1], k2);
    }

    #[test]
    fn parse_vless_enc_keys_short_segments_skipped() {
        let k32 = [9u8; 32];
        let tail = format!("short.{}", b64url(&k32)); // "short" 长度 <20 被跳过
        let keys = parse_vless_enc_keys(&tail, &[32]).unwrap();
        assert_eq!(keys.len(), 1);

        // 全是短段或空串 → 没有有效 key。
        assert!(parse_vless_enc_keys("short.also-short", &[32]).is_none());
        assert!(parse_vless_enc_keys("", &[32]).is_none());
    }

    #[test]
    fn parse_vless_enc_keys_bad_base64_and_length() {
        // 长度足够但 base64 非法 → None。
        let bad = "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!";
        assert!(parse_vless_enc_keys(bad, &[32]).is_none());

        // 解码长度不在 allowed → None；allowed 包含该长度则成功。
        let k16 = [0u8; 16];
        let s16 = b64url(&k16);
        assert!(parse_vless_enc_keys(&s16, &[32]).is_none());
        assert!(parse_vless_enc_keys(&s16, &[16]).is_some());
    }

    #[test]
    fn direct_dial_lines_hit_false_ipv4() {
        let lines = direct_dial_lines(7, "tcp:1.2.3.4:80", false);
        assert_eq!(lines.len(), 3);
        assert_eq!(
            lines[0].1,
            "[7] app/dispatcher: default route for tcp:1.2.3.4:80"
        );
        assert_eq!(
            lines[1].1,
            "[7] transport/internet/raw: dialing TCP to tcp:1.2.3.4:80"
        );
        assert_eq!(lines[2].0, LogLevel::Debug);
        assert!(lines[2].1.contains("dialing to tcp:1.2.3.4:80"));
    }

    #[test]
    fn direct_dial_lines_hit_true_skips_default() {
        let lines = direct_dial_lines(1, "tcp:1.2.3.4:80", true);
        assert_eq!(lines.len(), 2);
        assert!(lines[0].1.contains("dialing TCP"));
        assert_eq!(lines[1].0, LogLevel::Debug);
    }

    #[test]
    fn direct_dial_lines_domain_has_no_debug() {
        // 命中规则时域名目标只有 dialing TCP 一行（无 default route、无 IP Debug）。
        let lines = direct_dial_lines(2, "tcp:example.com:80", true);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].1.contains("dialing TCP"));

        // 未命中时域名目标多一条 default route，但仍无 Debug。
        let lines = direct_dial_lines(2, "tcp:example.com:80", false);
        assert_eq!(lines.len(), 2);
        assert!(lines.iter().all(|(lvl, _)| *lvl != LogLevel::Debug));
    }

    #[test]
    fn direct_dial_lines_ipv6_and_no_prefix() {
        let lines = direct_dial_lines(3, "tcp:[::1]:443", true);
        assert_eq!(lines.len(), 2); // IPv6 字面量 → Debug
        assert_eq!(lines[1].0, LogLevel::Debug);

        let lines2 = direct_dial_lines(4, "1.2.3.4:80", true); // 无 tcp: 前缀
        assert_eq!(lines2.len(), 2);
        assert_eq!(lines2[1].0, LogLevel::Debug);
    }

    #[test]
    fn udp_access_detour_arrow() {
        assert_eq!(udp_access_detour("in", "out", true), "in -> out");
        assert_eq!(udp_access_detour("in", "out", false), "in >> out");
    }

    #[test]
    fn balancer_empty_returns_none() {
        // 官方各策略对空候选都返回空串（`// goes to fallbackTag`）。
        assert_eq!(balancer_pick_index("roundRobin", &[], 0), None);
        assert_eq!(balancer_pick_index("leastLoad", &[], 5), None);
        assert_eq!(balancer_pick_index("leastPing", &[], 5), None);
        assert_eq!(balancer_pick_index("random", &[], 5), None);
    }

    #[test]
    fn balancer_round_robin() {
        let c = [(0u64, 0u32), (0, 0), (0, 0)];
        assert_eq!(balancer_pick_index("roundRobin", &c, 0), Some(0));
        assert_eq!(balancer_pick_index("roundRobin", &c, 1), Some(1));
        assert_eq!(balancer_pick_index("roundRobin", &c, 2), Some(2));
        assert_eq!(balancer_pick_index("roundRobin", &c, 3), Some(0));
        assert_eq!(balancer_pick_index("ROUNDROBIN", &c, 5), Some(2)); // 大小写不敏感
    }

    #[test]
    fn balancer_least_load() {
        // 官方按 `RTTDeviationCost`（无 HealthPing 时就是 Delay）排序取最小，
        // 与 inflight 无关：这里 inflight 最大的 index2 时延最小，必须选它。
        let c = [(5u64, 100u32), (1, 200), (9, 50)];
        assert_eq!(balancer_pick_index("leastLoad", &c, 0), Some(2));
        // 并列时保持 selector 顺序（官方最后以 tag 字典序决胜）。
        let tie2 = [(2u64, 0u32), (7, 0)];
        assert_eq!(balancer_pick_index("leastLoad", &tie2, 0), Some(0));
        // 死成员（rtt = MAX）不参与：只有 index1 存活就选它。
        let dead = [(0u64, u32::MAX), (3, 60), (0, u32::MAX)];
        assert_eq!(balancer_pick_index("leastLoad", &dead, 0), Some(1));
        // 全部未观测（freedom 这类永远观测不到）时退回 inflight 口径，不判空。
        let all_unknown = [(4u64, u32::MAX), (1, u32::MAX)];
        assert_eq!(balancer_pick_index("leastLoad", &all_unknown, 0), Some(1));
    }

    #[test]
    fn balancer_least_ping() {
        let c = [(0u64, 100u32), (0, 50), (0, 200)];
        assert_eq!(balancer_pick_index("leastPing", &c, 0), Some(1));
        // 全部 rtt=MAX（未观测 / 已死）：官方 `leastPing` 返回空串，落到 fallbackTag。
        let max = [(0u64, u32::MAX), (0, u32::MAX), (0, u32::MAX)];
        assert_eq!(balancer_pick_index("leastPing", &max, 0), None);
        // 只要有一个可观测就选它。
        let half = [(0u64, u32::MAX), (0, 800), (0, u32::MAX)];
        assert_eq!(balancer_pick_index("leastPing", &half, 0), Some(1));
    }

    #[test]
    fn balancer_unknown_strategy_random_in_range() {
        let c = [(0u64, 1u32), (0, 2), (0, 3)];
        for _ in 0..20 {
            assert!(balancer_pick_index("random", &c, 0).unwrap_or(usize::MAX) < 3);
        }
    }

    #[test]
    fn udp_dispatcher_three_states() {
        assert_eq!(
            udp_dispatcher_line("udp:1.2.3.4:53", "out", None),
            "app/dispatcher: default route for udp:1.2.3.4:53"
        );
        assert_eq!(
            udp_dispatcher_line("udp:1.2.3.4:53", "out", Some("")),
            "app/dispatcher: taking detour [out] for [udp:1.2.3.4:53]"
        );
        assert_eq!(
            udp_dispatcher_line("udp:1.2.3.4:53", "out", Some("rule1")),
            "app/dispatcher: Hit route rule: [rule1] so taking detour [out] for [udp:1.2.3.4:53]"
        );
    }
}
