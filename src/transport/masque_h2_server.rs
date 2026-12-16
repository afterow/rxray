//! masque 入站：TLS(ALPN h2) + HTTP/2 扩展 CONNECT(`:protocol: connect-ip`)。
//!
//! 对照官方 `transport/internet/masque/{hub.go,http2_server.go}` +
//! `proxy/masque/{server.go,pool.go}` + `connectip/capsule.go`：
//! 认证走 `users` 里的 `email`/`pass`（Basic），地址从 `settings.address`
//! 前缀池里按序分配，随后下发 `ADDRESS_ASSIGN` 与 `ROUTE_ADVERTISEMENT`。
//!
//! 本模块只覆盖 h2 路径；h3（QUIC DATAGRAM）留待后续小步。

/// 官方 `http2IdleTimeout`：收到最后一帧后 30s 无新帧就断开。
const HTTP2_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);
const HTTP2_KEEPALIVE_PERIOD: std::time::Duration = std::time::Duration::from_secs(10);

/// 记录「最后一次收到客户端字节（≈ 最后一帧）」的时间，用来近似官方 `lastFrame`。
#[derive(Debug)]
pub struct Activity {
    last: Mutex<std::time::Instant>,
}

impl Activity {
    pub fn new() -> Self {
        Self {
            last: Mutex::new(std::time::Instant::now()),
        }
    }

    fn touch(&self) {
        if let Ok(mut l) = self.last.lock() {
            *l = std::time::Instant::now();
        }
    }

    pub fn idle(&self) -> std::time::Duration {
        match self.last.lock() {
            Ok(l) => l.elapsed(),
            Err(p) => p.into_inner().elapsed(),
        }
    }
}

impl Default for Activity {
    fn default() -> Self {
        Self::new()
    }
}

/// 把底层 socket 包一层，读到数据就刷新 `Activity`。
pub struct ActivityStream<S> {
    inner: S,
    activity: Arc<Activity>,
}

impl<S> ActivityStream<S> {
    pub fn new(inner: S, activity: Arc<Activity>) -> Self {
        Self { inner, activity }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let me = self.as_mut().get_mut();
        let filled = buf.filled().len();
        let r = std::pin::Pin::new(&mut me.inner).poll_read(cx, buf);
        if matches!(r, std::task::Poll::Ready(Ok(()))) && buf.filled().len() > filled {
            me.activity.touch();
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.as_mut().get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.as_mut().get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.as_mut().get_mut().inner).poll_shutdown(cx)
    }
}

/// 官方 `transport/internet/masque/http2.go` 的常量（服务端 SETTINGS / header 上限）。
const HTTP2_STREAM_WINDOW: u32 = 6 << 20;
const HTTP2_CONNECTION_WINDOW: u32 = 15 << 20;
const HTTP2_MAX_HEADER_LIST: u32 = 256 << 10;
const HTTP2_MAX_CONCURRENT_STREAMS: u32 = 100;

use crate::util::lockok::LockOk;
use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::masque::{
    self, build_ipv4_udp, build_ipv6_udp, fmt_ip6, ipv4_hdr_checksum, parse_ipv4_udp,
    parse_ipv6_udp, AssignedAddress, IpPrefix, IpRoute, MasqueServerAddress, MasqueServerSettings,
    MasqueServerUser,
};

/// 地址池：每个配置前缀一个游标，顺序分配主机地址。
pub struct MasquePool {
    addrs: Vec<MasqueServerAddress>,
    cursors: Mutex<Vec<Vec<u8>>>,
    /// 已分配出去的地址（官方 `addressPool.used`）：游标会回绕，必须靠它判占用；
    /// 隧道结束时 `release` 从这里删除，地址即可再次分配。
    used: Mutex<Vec<Vec<u8>>>,
}

impl MasquePool {
    pub fn new(addrs: &[MasqueServerAddress]) -> Self {
        let cursors = addrs.iter().map(|a| a.prefix.ip.clone()).collect();
        Self {
            addrs: addrs.to_vec(),
            cursors: Mutex::new(cursors),
            used: Mutex::new(Vec::new()),
        }
    }

    /// 隧道内的服务端 IPv6 地址（smoltcp 栈的本地地址）。
    pub fn server_ipv6(&self) -> Option<[u8; 16]> {
        self.addrs
            .iter()
            .find(|a| !a.prefix.is_v4() && a.server.len() == 16)
            .map(|a| {
                let mut v = [0u8; 16];
                v.copy_from_slice(&a.server);
                v
            })
    }

    /// 隧道内的服务端 IPv4 地址（smoltcp 栈的本地地址）。
    pub fn server_ipv4(&self) -> Option<[u8; 4]> {
        self.addrs
            .iter()
            .find(|a| a.prefix.is_v4() && a.server.len() == 4)
            .map(|a| [a.server[0], a.server[1], a.server[2], a.server[3]])
    }

    /// 这条隧道自己的地址集合：每个配置前缀各分配一个（与官方 `t.addrs` 对齐）。
    pub fn tunnel_addrs(&self) -> Vec<Vec<u8>> {
        let has_v4 = self.addrs.iter().any(|a| a.prefix.is_v4());
        let has_v6 = self.addrs.iter().any(|a| !a.prefix.is_v4());
        let mut out = Vec::new();
        if has_v4 {
            if let Some(ip) = self.alloc(true) {
                out.push(ip);
            }
        }
        if has_v6 {
            if let Some(ip) = self.alloc(false) {
                out.push(ip);
            }
        }
        out
    }

    /// 归还一个隧道地址（对应官方 `Server.release` 里的 `pool.release(addr)`）。
    pub fn release(&self, ip: &[u8]) {
        let mut used = match self.used.lock() {
            Ok(u) => u,
            Err(p) => p.into_inner(),
        };
        used.retain(|u| u.as_slice() != ip);
    }

    /// 分配一个与 `want_v4` 同族的可用主机地址。
    ///
    /// 对齐官方 `proxy/masque/pool.go` 的 `addressPool.allocate`：候选范围是
    /// `prefix.Addr().Next()`（v4 再排除广播地址）到该前缀末尾，跳过 server 与已分配地址，
    /// 走到末尾后回绕到第一个主机地址；整圈都被占则返回 `None`。
    pub fn alloc(&self, want_v4: bool) -> Option<Vec<u8>> {
        let mut cursors = match self.cursors.lock() {
            Ok(c) => c,
            Err(p) => p.into_inner(),
        };
        let mut used = match self.used.lock() {
            Ok(u) => u,
            Err(p) => p.into_inner(),
        };
        for (i, a) in self.addrs.iter().enumerate() {
            if a.prefix.is_v4() != want_v4 {
                continue;
            }
            let total_bits = (a.prefix.ip.len() * 8) as u8;
            if a.prefix.bits >= total_bits {
                continue;
            }
            let host_bits = (total_bits - a.prefix.bits) as u32;
            let cap: u64 = 1u64 << host_bits.min(32);
            let broadcast = if a.prefix.is_v4() {
                Some(masque::last_addr(&a.prefix.ip, a.prefix.bits))
            } else {
                None
            };
            let first = masque::next_addr(&a.prefix.ip);
            let mut cand = cursors[i].clone();
            for _ in 0..cap {
                cand = masque::next_addr(&cand);
                if !prefix_contains(&a.prefix, &cand) {
                    cand = first.clone();
                }
                if cand == a.server || Some(&cand) == broadcast.as_ref() {
                    continue;
                }
                if used.iter().any(|u| u.as_slice() == cand.as_slice()) {
                    continue;
                }
                used.push(cand.clone());
                cursors[i] = cand.clone();
                return Some(cand);
            }
            cursors[i] = first;
        }
        None
    }
}

/// 一条隧道持有的地址集合（官方 `serverTunnel.addrs`）：`Drop` 时归还地址池，
/// 保证流结束/连接断开后地址能被下一条隧道复用。
pub struct TunnelAddrs {
    pub pool: Arc<MasquePool>,
    pub addrs: Vec<Vec<u8>>,
}

impl TunnelAddrs {
    pub fn as_slice(&self) -> &[Vec<u8>] {
        &self.addrs
    }

    pub fn is_empty(&self) -> bool {
        self.addrs.is_empty()
    }
}

impl Drop for TunnelAddrs {
    fn drop(&mut self) {
        if std::env::var("RXRAY_MASQUE_DEBUG").is_ok() {
            eprintln!("rxray: masque tunnel close, release {:?}", self.addrs);
        }
        for ip in &self.addrs {
            self.pool.release(ip);
        }
    }
}

/// 入站路径：接受 h2 连接上的每个 CONNECT-IP 流。
/// `peer` 是 TCP 对端地址，用于认证失败时写 access rejected 行（官方 `conn.RemoteAddr()`）。
pub async fn serve(
    stream: crate::tls13::Tls13Stream,
    settings: Arc<MasqueServerSettings>,
    pool: Arc<MasquePool>,
    peer: std::net::SocketAddr,
) -> io::Result<()> {
    // RFC 8441：协商扩展 CONNECT 必须在 SETTINGS 里声明 ENABLE_CONNECT_PROTOCOL，
    // 否则客户端带 `:protocol` 的 HEADERS 会被 h2 层直接判为协议错误。
    // 官方自研 h2 栈的参数：SETTINGS 里 initial window 6 MiB、连接窗口 15 MiB、
    // header list 上限 256 KiB；h2 crate 用同名 setter 直接对齐。
    let mut builder = h2::server::Builder::new();
    builder
        .enable_connect_protocol()
        .initial_window_size(HTTP2_STREAM_WINDOW)
        .initial_connection_window_size(HTTP2_CONNECTION_WINDOW)
        .max_header_list_size(HTTP2_MAX_HEADER_LIST)
        .max_concurrent_streams(HTTP2_MAX_CONCURRENT_STREAMS);
    let activity = Arc::new(Activity::new());
    let closer = stream.closer();
    let stream = ActivityStream::new(stream, activity.clone());
    let mut conn = builder
        .handshake(stream)
        .await
        .map_err(|e| io::Error::other(format!("masque/h2: handshake: {e}")))?;
    // 官方 `keepAlive`：每 10s 检查一次 `lastFrame`——空闲超过 30s 直接断开，空闲超过 10s 发 PING。
    // 这里用 `ActivityStream` 记录「最后一次读到客户端数据」近似 `lastFrame`（h2 crate 不暴露帧级活跃度）。
    let (idle_tx, mut idle_rx) = tokio::sync::oneshot::channel::<()>();
    let ponger = conn.ping_pong();
    let activity = activity.clone();
    tokio::spawn(async move {
        let mut ponger = ponger;
        let mut tick = tokio::time::interval(HTTP2_KEEPALIVE_PERIOD);
        tick.tick().await;
        loop {
            tick.tick().await;
            let idle = activity.idle();
            if std::env::var_os("RXRAY_DBG_MASQUE").is_some() {
                eprintln!("MDBG tick idle={idle:?}");
            }
            if idle >= HTTP2_IDLE_TIMEOUT {
                let _ = idle_tx.send(());
                return;
            }
            // 空闲 ≥10s 才发 PING；官方同样只在「久无帧」时试探，正常有数据流时不打扰。
            if idle >= HTTP2_KEEPALIVE_PERIOD {
                if let Some(p) = ponger.as_mut() {
                    let sent = tokio::time::timeout(
                        std::time::Duration::from_secs(20),
                        p.ping(h2::Ping::opaque()),
                    )
                    .await;
                    let dead = match sent {
                        Ok(Ok(_)) => false,
                        Ok(Err(_)) => true,
                        Err(_) => true,
                    };
                    if std::env::var_os("RXRAY_DBG_MASQUE").is_some() {
                        eprintln!("MDBG ping done dead={dead}");
                    }
                    if dead {
                        let _ = idle_tx.send(());
                        return;
                    }
                }
            }
        }
    });

    loop {
        let accepted = tokio::select! {
            a = conn.accept() => a,
            _ = &mut idle_rx => break,
        };
        let Some(accepted) = accepted else {
            if std::env::var_os("RXRAY_DBG_MASQUE").is_some() {
                eprintln!("MDBG accept returned None");
            }
            break;
        };
        let (req, respond) = match accepted {
            Ok(v) => v,
            Err(e) => {
                eprintln!("rxray: masque/h2 accept error: {e}");
                break;
            }
        };
        let settings = settings.clone();
        let pool = pool.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_stream(req, respond, settings, pool, peer).await {
                eprintln!("rxray: masque/h2 stream: {e}");
            }
        });
    }
    // 空闲关闭（或 h2 连接已断）时主动让 TLS 读侧任务退出，否则读半端会把 TCP 一直留在
    // ESTABLISHED（Tls13Stream 的读/写半端跑在独立任务里，drop 流本身并不关 socket）。
    closer.notify_waiters();
    if std::env::var_os("RXRAY_DBG_MASQUE").is_some() {
        eprintln!("MDBG serve end (closer notified)");
    }
    Ok(())
}

/// 官方 `connectip.ParseProxyRequest` 的状态码映射（`None` 表示通过）。
fn request_reject_status(req: &http::Request<h2::RecvStream>) -> Option<u16> {
    if req.method() != http::Method::CONNECT {
        return Some(405);
    }
    let protocol = req
        .extensions()
        .get::<h2::ext::Protocol>()
        .map(|p| p.as_str())
        .unwrap_or_default();
    if protocol != "connect-ip" {
        return Some(501);
    }
    let capsule = req
        .headers()
        .get("capsule-protocol")
        .and_then(|v| v.to_str().ok());
    match capsule {
        // 官方 `isCapsuleProtocolEnabled`：`strings.Trim(join(values, ","), " ")`
        // 等于 `?1` 或以 `?1;` 开头。
        Some(v) => {
            let v = v.trim_matches(' ');
            if v == "?1" || v.starts_with("?1;") {
                None
            } else {
                Some(400)
            }
        }
        None => Some(400),
    }
}

async fn handle_stream(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    settings: Arc<MasqueServerSettings>,
    pool: Arc<MasquePool>,
    peer: std::net::SocketAddr,
) -> io::Result<()> {
    // 批次 472：每条 CONNECT-IP 流对应官方一次 `proxy/masque.Server.Process`，
    // 分配一个连接 sid 供 inbound `connection ends` 行使用（access rejected 行不带 sid）。
    let sid = crate::session::new_id();
    // 官方 `Listener.ServeHTTP` 第一步就比 `pathMatcher`，不匹配直接 404（空 body），
    // 早于 `connectip.ParseProxyRequest` 的 400。
    if !settings.path_matches(req.uri().path(), req.uri().query()) {
        let _ = respond.send_response(
            http::Response::builder()
                .status(404)
                .body(())
                .unwrap_or_else(|_| http::Response::new(())),
            true,
        );
        return Ok(());
    }

    // 官方 `connectip.ParseProxyRequest` 的顺序与状态码：
    //   方法不是 CONNECT → 405；`:protocol` 不是 connect-ip → 501；
    //   缺 `Capsule-Protocol` → 400；值不合法 → 400。
    if let Some(status) = request_reject_status(&req) {
        let _ = respond.send_response(
            http::Response::builder()
                .status(status)
                .body(())
                .unwrap_or_else(|_| http::Response::new(())),
            true,
        );
        return Ok(());
    }
    // 官方 `validateBasicAuth`：Authorization: Basic base64(user:pass)。
    if !check_basic_auth(req.headers(), &settings.users) {
        // 批次 472 取证（官方 proxy/masque/server.go:273-282，26.11.9 实测）：认证失败先回
        // 401（带 WWW-Authenticate），随后写一条 access rejected——
        // `from <peer> rejected  proxy/masque: invalid credentials`（To 为空 → 两空格、不带 sid），
        // 再由 inbound 收尾打 `[<sid>] app/proxyman/inbound: connection ends > proxy/masque:
        // MASQUE: authentication failed for <name>`（name 为 Basic 里的用户名，缺失为空串）。
        let provided_user = parse_basic_auth_user(req.headers()).unwrap_or_default();
        let _ = respond.send_response(
            http::Response::builder()
                .status(401)
                .header(
                    "www-authenticate",
                    "Basic realm=\"masque\", charset=\"UTF-8\"",
                )
                .body(())
                .unwrap_or_else(|_| http::Response::new(())),
            true,
        );
        crate::logsink::write_access_status(
            &crate::log_timestamp(),
            &peer.to_string(),
            "rejected",
            "",
            None,
            Some("proxy/masque: invalid credentials"),
            None,
        );
        crate::log_inbound_connection_end_with_id(
            sid,
            Some("proxy/masque"),
            &format!("MASQUE: authentication failed for {provided_user}"),
        );
        return Ok(());
    }

    // 官方 `server.go:297-302`：地址池分配不出任何地址时回 **503 ServiceUnavailable**
    // （"MASQUE: no address left to assign"），这种情况在认证之后、200 之前判断。
    let tunnel_addrs = TunnelAddrs {
        pool: pool.clone(),
        addrs: pool.tunnel_addrs(),
    };
    if std::env::var("RXRAY_MASQUE_DEBUG").is_ok() {
        eprintln!("rxray: masque tunnel addrs {:?}", tunnel_addrs.as_slice());
    }
    if tunnel_addrs.is_empty() {
        // 批次 472 取证（官方 proxy/masque/server.go:285-290 + 26.11.9 双客户端实测）：
        // 地址池耗尽回 503，**不写 access rejected**（源码无 `log.Record`），仅由 inbound
        // 收尾打 `[<sid>] app/proxyman/inbound: connection ends > proxy/masque: MASQUE: no address left to assign`。
        let _ = respond.send_response(
            http::Response::builder()
                .status(503)
                .body(())
                .unwrap_or_else(|_| http::Response::new(())),
            true,
        );
        crate::log_inbound_connection_end_with_id(
            sid,
            Some("proxy/masque"),
            "MASQUE: no address left to assign",
        );
        return Ok(());
    }

    let send = match respond.send_response(
        http::Response::builder()
            .status(200)
            .body(())
            .unwrap_or_else(|_| http::Response::new(())),
        false,
    ) {
        Ok(s) => s,
        Err(_) => return Ok(()),
    };

    // 下行统一走 channel：多个转发的回包共用一个 SendStream。
    let (down_tx, mut down_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    {
        let mut send = send;
        tokio::spawn(async move {
            while let Some(cap) = down_rx.recv().await {
                if send.send_data(Bytes::from(cap), false).is_err() {
                    return;
                }
            }
            let _ = send.send_data(Bytes::new(), true);
        });
    }

    // 隧道核心与 h2 之间的桥：胶囊直接写 SendStream；原始 IP 包在这里套 DATAGRAM capsule。
    let (caps_out_tx, mut caps_out_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (caps_in_tx, caps_in_rx) = tokio::sync::mpsc::unbounded_channel::<(u64, Vec<u8>)>();
    let (ips_out_tx, mut ips_out_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (ips_in_tx, ips_in_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    {
        let down = down_tx.clone();
        tokio::spawn(async move {
            while let Some(cap) = caps_out_rx.recv().await {
                if down.send(cap).is_err() {
                    return;
                }
            }
        });
        let down = down_tx.clone();
        tokio::spawn(async move {
            while let Some(p) = ips_out_rx.recv().await {
                match masque::compose_datagram(&p) {
                    Ok(cap) => {
                        if down.send(cap).is_err() {
                            return;
                        }
                    }
                    Err(e) => eprintln!("rxray: masque reply datagram: {e}"),
                }
            }
        });
    }
    // body → capsule / IP 包：一次 DATA 里可能有多条 capsule，半条留到下一个 DATA。
    tokio::spawn(async move {
        let mut body = req.into_body();
        let mut buf: Vec<u8> = Vec::new();
        while let Some(chunk) = body.data().await {
            let data = match chunk {
                Ok(d) => d,
                Err(_) => break,
            };
            let _ = body.flow_control().release_capacity(data.len());
            buf.extend_from_slice(&data);
            while let Some((type_id, payload, used)) = crate::masque_h2::take_capsule(&buf) {
                buf.drain(..used);
                if type_id == masque::CAPSULE_DATAGRAM {
                    // DATAGRAM 载荷 = contextID(varint，通常 1 字节 0x00) + IP 包。
                    let pkt = if payload.len() > 1 && (payload[1] >> 4 == 4 || payload[1] >> 4 == 6)
                    {
                        payload[1..].to_vec()
                    } else {
                        payload
                    };
                    if ips_in_tx.send(pkt).is_err() {
                        return;
                    }
                } else if caps_in_tx.send((type_id, payload)).is_err() {
                    return;
                }
            }
        }
        // 对端结束请求流 → 关掉两条输入通道，核心循环自然退出。
    });

    run_tunnel(
        Arc::clone(&settings),
        Arc::clone(&pool),
        tunnel_addrs,
        TunnelChannels {
            caps_out: caps_out_tx,
            caps_in: caps_in_rx,
            ips_out: ips_out_tx,
            ips_in: ips_in_rx,
        },
    )
    .await;
    Ok(())
}

/// 传输无关的隧道通道：胶囊字节流 + 原始 IP 包流（h2 把 IP 包包成 DATAGRAM capsule，
/// h3 走 QUIC DATAGRAM，两者在 core 里完全同口径）。
pub struct TunnelChannels {
    /// 发给对端的完整 capsule 字节（`type + len + payload`）。
    pub caps_out: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    /// 从对端收到的 capsule（已拆成 type/payload）。
    pub caps_in: tokio::sync::mpsc::UnboundedReceiver<(u64, Vec<u8>)>,
    /// 发给对端的原始 IP 包（已做过 MTU/PTB）。
    pub ips_out: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    /// 从对端收到的原始 IP 包（传输层已去掉 capsule / contextID）。
    pub ips_in: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
}

/// 一条 CONNECT-IP 隧道的核心：地址下发、ADDRESS_REQUEST、分片重组、TTL 守卫、
/// TCP→smoltcp、其余→UDP/ICMP 直转。h2/h3 只负责把字节搬进搬出。
pub async fn run_tunnel(
    settings: Arc<MasqueServerSettings>,
    pool: Arc<MasquePool>,
    tunnel_addrs: TunnelAddrs,
    mut ch: TunnelChannels,
) {
    let mtu = settings.mtu;
    // 官方 `Process`：Accept 之后先 `AssignAddresses(t.addrs)`，再 `AdvertiseRoute(fullRoutes(t.addrs))`。
    {
        let addrs = tunnel_addrs.as_slice();
        let assigned: Vec<AssignedAddress> = addrs
            .iter()
            .filter_map(|ip| {
                let bits = if ip.len() == 4 { 32 } else { 128 };
                IpPrefix::new(ip.clone(), bits)
                    .ok()
                    .map(|prefix| AssignedAddress {
                        request_id: 0,
                        prefix,
                    })
            })
            .collect();
        if ch
            .caps_out
            .send(masque::encode_address_assign(&assigned))
            .is_err()
        {
            return;
        }
        if ch
            .caps_out
            .send(masque::encode_route_advertisement(&full_routes(addrs)))
            .is_err()
        {
            return;
        }
    }

    // TCP 走 smoltcp 用户态栈（AnyIP 透明代理）；回包同样作为原始 IP 包交给传输层。
    let (net_tx, mut net_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    // 双栈：v4 / v6 任一侧有地址就能起栈（官方 gVisor 也允许只配 `fd00::1/64` 这种 v6-only 池）。
    let stack = {
        let v4 = pool.server_ipv4();
        let ip6 = pool
            .server_ipv6()
            .map(|v| smoltcp::wire::Ipv6Address::from(std::net::Ipv6Addr::from(v)));
        if v4.is_none() && ip6.is_none() {
            None
        } else {
            Some(crate::masque_netstack::start(
                v4.map(|ip| smoltcp::wire::Ipv4Address::from(std::net::Ipv4Addr::from(ip))),
                ip6,
                net_tx,
            ))
        }
    };
    {
        let ips = ch.ips_out.clone();
        let spoof_stack = stack.clone();
        tokio::spawn(async move {
            while let Some(mut pkt) = net_rx.recv().await {
                if let Some(st) = spoof_stack.as_ref() {
                    st.rewrite_source(&mut pkt);
                }
                match mtu_adjust(&pkt, mtu) {
                    Ok(p) => {
                        if ips.send(p).is_err() {
                            return;
                        }
                    }
                    Err(e) => eprintln!("rxray: masque tcp reply: {e}"),
                }
            }
        });
    }

    let udp_sessions: UdpSessions = Arc::new(Mutex::new(HashMap::new()));
    let mut fragments = crate::masque_fragment::FragmentReassembler::new();

    loop {
        tokio::select! {
            cap = ch.caps_in.recv() => {
                let Some((type_id, payload)) = cap else { break };
                if type_id == masque::CAPSULE_ADDRESS_REQUEST {
                    let assigned = assign_addresses(&payload, tunnel_addrs.as_slice());
                    if ch.caps_out.send(masque::encode_address_assign(&assigned)).is_err() {
                        break;
                    }
                }
            }
            pkt = ch.ips_in.recv() => {
                let Some(pkt) = pkt else { break };
                let Some(pkt) = fragments.push(&pkt) else { continue };
                if crate::masque_fragment::ttl_expired(&pkt) { continue }
                let v6_proto = crate::masque_fragment::ipv6_upper_protocol(&pkt).unwrap_or(0);
                let tcp = (pkt[0] >> 4 == 4 && pkt.len() >= 20 && pkt[9] == 6)
                    || (pkt[0] >> 4 == 6 && v6_proto == 6);
                if tcp {
                    match stack.as_ref() {
                        Some(s) => s.push(pkt),
                        None => eprintln!("rxray: masque tcp: 入站未配置可用地址池，丢弃"),
                    }
                } else {
                    let ips = ch.ips_out.clone();
                    let sess = Arc::clone(&udp_sessions);
                    tokio::spawn(async move {
                        forward_ip_packet(&pkt, ips, mtu, sess).await;
                    });
                }
            }
            else => break,
        }
    }
}

/// 下行包先过隧道 MTU；过大时按官方 connect-ip 的格式回 PTB（返回的仍是 IP 包）。
/// 与传输无关：h2 再包一层 DATAGRAM capsule，h3 直接用 QUIC DATAGRAM。
pub fn mtu_adjust(packet: &[u8], configured_mtu: u32) -> Result<Vec<u8>, String> {
    let mtu = if configured_mtu == 0 {
        1280
    } else {
        configured_mtu as usize
    };
    if packet.len() > mtu {
        if let Some(ptb) = crate::masque_fragment::packet_too_big(packet, mtu) {
            return Ok(ptb);
        }
    }
    Ok(packet.to_vec())
}

/// h2 的下行封装：MTU 处理后再套 DATAGRAM capsule。
pub fn compose_downlink(packet: &[u8], configured_mtu: u32) -> Result<Vec<u8>, String> {
    masque::compose_datagram(&mtu_adjust(packet, configured_mtu)?)
}

/// 一帧 DATAGRAM 里的 IP 包：UDP 走本机 socket 转发，回包封装成 DATAGRAM 写回。
async fn forward_ip_packet(
    packet: &[u8],
    ips: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    mtu: u32,
    sessions: UdpSessions,
) {
    if packet.len() >= 40 && packet[0] >> 4 == 6 {
        let proto = crate::masque_fragment::ipv6_upper_protocol(packet).unwrap_or(0);
        if proto == 17 {
            return forward_ipv6_udp(packet, ips, mtu, sessions).await;
        }
        // ICMPv6 echo request 真实透传（9-6c-6）；失败/无回显才落回不可达。
        if proto == 58 && forward_icmp_echo_v6(packet, &ips, mtu).await {
            return;
        }
        // 非 UDP：回 ICMPv6 目的不可达（code 4 端口不可达），避免客户端超时黑洞。
        if let Some(reply) = build_icmpv6_unreachable(packet) {
            if let Ok(p) = mtu_adjust(&reply, mtu) {
                let _ = ips.send(p);
            }
        }
        return;
    }
    // ICMP echo request 真实透传（9-6c-6）；失败/无回显才落回不可达。
    if packet.len() >= 20 && packet[9] == 1 && forward_icmp_echo_v4(packet, &ips, mtu).await {
        return;
    }
    let Some(pkt) = parse_ipv4_udp(packet) else {
        if packet.len() >= 20 && packet[9] != 17 {
            if let Some(reply) = build_icmp_unreachable_v4(packet) {
                if let Ok(p) = mtu_adjust(&reply, mtu) {
                    let _ = ips.send(p);
                }
            }
            return;
        }
        let head = &packet[..packet.len().min(12)];
        eprintln!(
            "rxray: masque datagram: 暂只支持 IPv4/IPv6 UDP/TCP（{}B, head={:02x?}）",
            packet.len(),
            head
        );
        return;
    };
    let key: UdpKey = (4, pkt.src.clone(), pkt.dst.clone(), pkt.sport, pkt.dport);
    udp_session_send(key, pkt.payload.clone(), ips, mtu, sessions, UdpFamily::V4).await;
}

/// 一个 UDP 五元组会话（官方 netstack 的 UDP conn 等价物）。
/// 每条会话独占一个本机 socket，回包直接封装成 DATAGRAM 写回隧道；空闲 `UDP_SESSION_IDLE` 退出。
type UdpKey = (u8, Vec<u8>, Vec<u8>, u16, u16);
type UdpSessions = Arc<Mutex<HashMap<UdpKey, tokio::sync::mpsc::UnboundedSender<Vec<u8>>>>>;

/// 官方 gVisor netstack 的 UDP 连接超时在分钟级；这里取 60s 作为会话空闲上限。
const UDP_SESSION_IDLE: std::time::Duration = std::time::Duration::from_secs(60);
/// 一条隧道里同时存活的 UDP 会话上限。每条会话独占一个本机 socket，不封顶的话
/// 一个客户端狂造四元组就能把服务端 fd/内存吃干净（官方 gVisor 侧也是按需建 endpoint，
/// 但不会无限留）；到上限后新会话直接丢包，老会话照常收尾。
const UDP_SESSION_MAX: usize = 256;

#[derive(Clone, Copy)]
enum UdpFamily {
    V4,
    V6,
}

/// UDP 会话按五元组复用：表里有活会话就直接投递，没有就新建（内含读回包任务）。
async fn udp_session_send(
    key: UdpKey,
    payload: Vec<u8>,
    ips: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    mtu: u32,
    sessions: UdpSessions,
    family: UdpFamily,
) {
    let existing = {
        let map = sessions.lock_ok();
        map.get(&key).cloned()
    };
    if let Some(tx) = existing {
        if tx.send(payload.clone()).is_ok() {
            return;
        }
    }
    let sock = match family {
        UdpFamily::V4 => tokio::net::UdpSocket::bind("0.0.0.0:0").await,
        UdpFamily::V6 => tokio::net::UdpSocket::bind("[::]:0").await,
    };
    let sock = match sock {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("rxray: masque udp bind: {e}");
            return;
        }
    };
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    {
        let mut map = sessions.lock_ok();
        if map.len() >= UDP_SESSION_MAX {
            eprintln!("rxray: masque udp 会话数已达上限（{UDP_SESSION_MAX}），丢弃新会话");
            return;
        }
        map.insert(key.clone(), tx.clone());
    }
    if tx.send(payload).is_err() {
        return;
    }
    let sessions_t = Arc::clone(&sessions);
    tokio::spawn(async move {
        let mut rbuf = vec![0u8; 65535];
        loop {
            tokio::select! {
                msg = rx.recv() => {
                    let Some(p) = msg else { break };
                    let send_res = match family {
                        UdpFamily::V4 => {
                            let dst = format!("{}:{}", fmt_ip(&key.2), key.4);
                            sock.send_to(&p, &dst).await
                        }
                        UdpFamily::V6 => {
                            match format!("[{}]:{}", fmt_ip6(&key.2), key.4).parse::<std::net::SocketAddr>() {
                                Ok(dst) => sock.send_to(&p, dst).await,
                                Err(_) => {
                                    eprintln!("rxray: masque v6 dst 解析失败: {:?}", key.2);
                                    continue;
                                }
                            }
                        }
                    };
                    if let Err(e) = send_res {
                        eprintln!("rxray: masque udp send: {e}");
                    }
                }
                r = sock.recv_from(&mut rbuf) => {
                    match r {
                        Ok((n, _)) => {
                            let reply = match family {
                                UdpFamily::V4 => build_ipv4_udp(&key.2, &key.1, key.4, key.3, &rbuf[..n]),
                                UdpFamily::V6 => build_ipv6_udp(&key.2, &key.1, key.4, key.3, &rbuf[..n]),
                            };
                            match mtu_adjust(&reply, mtu) {
                                Ok(p) => { let _ = ips.send(p); }
                                Err(e) => eprintln!("rxray: masque reply datagram: {e}"),
                            }
                        }
                        Err(_) => break,
                    }
                }
                _ = tokio::time::sleep(UDP_SESSION_IDLE) => {
                    // 只摘除「自己这把发送端」，避免误删后来居上的会话。
                    let mut map = sessions_t.lock_ok();
                    if let Some(cur) = map.get(&key) {
                        if cur.same_channel(&tx) {
                            map.remove(&key);
                        }
                    }
                    break;
                }
            }
        }
    });
}

fn fmt_ip(ip: &[u8]) -> String {
    ip.iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

async fn forward_ipv6_udp(
    packet: &[u8],
    ips: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    mtu: u32,
    sessions: UdpSessions,
) {
    let Some(pkt) = parse_ipv6_udp(packet) else {
        eprintln!(
            "rxray: masque datagram: 暂只支持 IPv4/IPv6 UDP（v6 {}B）",
            packet.len()
        );
        return;
    };
    let key: UdpKey = (6, pkt.src.clone(), pkt.dst.clone(), pkt.sport, pkt.dport);
    udp_session_send(key, pkt.payload.clone(), ips, mtu, sessions, UdpFamily::V6).await;
}

fn assign_addresses(payload: &[u8], tunnel_addrs: &[Vec<u8>]) -> Vec<AssignedAddress> {
    let reqs = match masque::parse_address_request(payload) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("rxray: masque ADDRESS_REQUEST parse: {e}");
            return Vec::new();
        }
    };
    let mut used = vec![false; tunnel_addrs.len()];
    let mut out = Vec::new();
    for (request_id, wanted) in reqs {
        let want_v4 = wanted.is_v4();
        let mut chosen = None;
        for (i, ip) in tunnel_addrs.iter().enumerate() {
            if used[i] || ip.len() != wanted.ip.len() {
                continue;
            }
            used[i] = true;
            chosen = Some(ip.clone());
            break;
        }
        let prefix = match chosen {
            Some(ip) => {
                let bits = if want_v4 { 32 } else { 128 };
                IpPrefix::new(ip, bits).unwrap_or_else(|_| masque::rejected_prefix(want_v4))
            }
            None => masque::rejected_prefix(want_v4),
        };
        out.push(AssignedAddress { request_id, prefix });
    }
    for (i, ip) in tunnel_addrs.iter().enumerate() {
        if used[i] {
            continue;
        }
        let bits = if ip.len() == 4 { 32 } else { 128 };
        if let Ok(prefix) = IpPrefix::new(ip.clone(), bits) {
            out.push(AssignedAddress {
                request_id: 0,
                prefix,
            });
        }
    }
    out
}

/// 官方 `fullRoutes`：有 v4 地址就通告 0.0.0.0/0（起止写成全 0 与全 1），v6 同理。
fn full_routes(addrs: &[Vec<u8>]) -> Vec<IpRoute> {
    let mut routes = Vec::new();
    if addrs.iter().any(|a| a.len() == 4) {
        routes.push(IpRoute {
            start: vec![0, 0, 0, 0],
            end: vec![255, 255, 255, 255],
            ip_protocol: 0,
        });
    }
    if addrs.iter().any(|a| a.len() == 16) {
        routes.push(IpRoute {
            start: vec![0; 16],
            end: vec![255; 16],
            ip_protocol: 0,
        });
    }
    routes
}

/// 下发的路由通告：每个池前缀一条，`ipProtocol` 0 表示全部协议。
/// 运行期已改用官方的 `full_routes`（全地址空间），此函数仅供单测对照旧行为。
#[allow(dead_code)]
fn pool_routes(pool: &MasquePool) -> Vec<IpRoute> {
    pool.addrs
        .iter()
        .map(|a| IpRoute {
            start: a.prefix.ip.clone(),
            end: prefix_last(&a.prefix),
            ip_protocol: 0,
        })
        .collect()
}

fn prefix_contains(prefix: &IpPrefix, ip: &[u8]) -> bool {
    if ip.len() != prefix.ip.len() {
        return false;
    }
    let masked = mask_prefix(&prefix.ip, prefix.bits);
    mask_prefix(ip, prefix.bits) == masked
}

fn prefix_last(prefix: &IpPrefix) -> Vec<u8> {
    let mut v = mask_prefix(&prefix.ip, prefix.bits);
    for (i, byte) in v.iter_mut().enumerate() {
        let bit_start = i * 8;
        for bit in 0..8usize {
            if bit_start + bit >= prefix.bits as usize {
                *byte |= 1 << (7 - bit);
            }
        }
    }
    v
}

fn mask_prefix(ip: &[u8], bits: u8) -> Vec<u8> {
    let mut out = vec![0u8; ip.len()];
    for (i, b) in ip.iter().enumerate() {
        let bit_start = i * 8;
        if (bit_start + 8) <= bits as usize {
            out[i] = *b;
        } else if bit_start >= bits as usize {
            out[i] = 0;
        } else {
            let keep = bits as usize - bit_start;
            let mask = 0xffu8 << (8 - keep);
            out[i] = b & mask;
        }
    }
    out
}

/// 批次 472：解析 Basic 认证头里的用户名（不校验口令）。
/// 官方认证失败时 `connection ends` 文案要回显 `authentication failed for <name>`，
/// 即使口令错误也要拿到 Basic 里携带的用户名；头缺失/格式非法时返回 `None`（调用方按空串处理）。
pub(crate) fn parse_basic_auth_user(headers: &http::HeaderMap) -> Option<String> {
    use base64::Engine;
    let value = headers.get("authorization").and_then(|v| v.to_str().ok())?;
    let bytes = value.as_bytes();
    if bytes.len() < 6 || !value[..6].eq_ignore_ascii_case("Basic ") {
        return None;
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(&value[6..])
        .ok()?;
    let text = String::from_utf8(raw).ok()?;
    let (user, _pass) = text.split_once(':')?;
    Some(user.to_string())
}

pub(crate) fn check_basic_auth(headers: &http::HeaderMap, users: &[MasqueServerUser]) -> bool {
    use base64::Engine;
    let Some(value) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return false;
    };
    // 官方 `net/http` 的 `parseBasicAuth`：前缀按 `ascii.EqualFold("Basic ")` 比（大小写不敏感、
    // 长度必须 ≥ 6），剩余部分**原样**做 `base64.StdEncoding`（不 trim，带空格就解码失败）。
    let bytes = value.as_bytes();
    if bytes.len() < 6 || !value[..6].eq_ignore_ascii_case("Basic ") {
        return false;
    }
    let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(&value[6..]) else {
        return false;
    };
    let Ok(text) = String::from_utf8(raw) else {
        return false;
    };
    let Some((user, pass)) = text.split_once(':') else {
        return false;
    };
    users.iter().any(|u| u.email == user && u.pass == pass)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// h3 入站复用这条共享 `run_tunnel`，所以 ADDRESS_REQUEST 的两条语义要单独钉住：
    /// 已经给过同类地址就返回已分配的，多余的地址作为 additional 一并下发。
    #[test]
    fn address_request_assigns_tunnel_addrs_and_returns_leftovers() {
        let addrs = vec![vec![10, 0, 0, 2], {
            let mut v = vec![0u8; 16];
            v[0] = 0xfd;
            v[15] = 2;
            v
        }];
        let cap =
            masque::encode_address_request(&[(7, IpPrefix::new(vec![0, 0, 0, 0], 0).unwrap())]);
        // run_tunnel 拿到的是已剥掉 capsule 头部的 payload，这里同样先剥离。
        let parsed = masque::parse_capsules(&cap).unwrap();
        let out = assign_addresses(&parsed[0].payload, &addrs);
        let asked = out
            .iter()
            .find(|a| a.request_id == 7)
            .expect("应当回 request_id=7 的地址");
        assert_eq!(
            asked.prefix.ip,
            vec![10, 0, 0, 2],
            "v4 请求应拿到隧道的 v4 地址"
        );
        assert_eq!(asked.prefix.bits, 32);
        assert!(
            out.iter()
                .any(|a| a.request_id == 0 && a.prefix.ip.len() == 16),
            "剩余的 v6 应作为 additional 下发"
        );
    }

    #[test]
    fn address_request_beyond_supply_is_rejected() {
        let addrs = vec![vec![10, 0, 0, 2]];
        let cap = masque::encode_address_request(&[
            (7, IpPrefix::new(vec![0, 0, 0, 0], 0).unwrap()),
            (8, IpPrefix::new(vec![0, 0, 0, 0], 0).unwrap()),
        ]);
        let parsed = masque::parse_capsules(&cap).unwrap();
        let out = assign_addresses(&parsed[0].payload, &addrs);
        let a7 = out.iter().find(|a| a.request_id == 7).unwrap();
        let a8 = out.iter().find(|a| a.request_id == 8).unwrap();
        assert_eq!(a7.prefix.ip, vec![10, 0, 0, 2]);
        assert!(
            masque::is_rejected(&a8.prefix),
            "地址池不够时第二条必须按 rejected 返回"
        );
        assert_eq!(out.len(), 2, "都被请求占满后不应再有 additional");
    }

    #[test]
    fn address_request_empty_payload_is_ignored() {
        assert!(assign_addresses(&[], &[vec![10, 0, 0, 2]]).is_empty());
    }

    #[test]
    fn basic_auth_matches_go_semantics() {
        use base64::Engine;
        let users = vec![crate::masque::MasqueServerUser {
            email: "u1".into(),
            pass: "p1".into(),
            level: 0,
        }];
        let hdr = |v: &str| {
            let mut m = http::HeaderMap::new();
            m.insert("authorization", v.parse().unwrap());
            m
        };
        let good = base64::engine::general_purpose::STANDARD.encode("u1:p1");
        assert!(check_basic_auth(&hdr(&format!("Basic {good}")), &users));
        // scheme 大小写不敏感（ascii.EqualFold）
        assert!(check_basic_auth(&hdr(&format!("BASIC {good}")), &users));
        assert!(check_basic_auth(&hdr(&format!("bAsIc {good}")), &users));
        // 官方不 trim：前缀后多一个空格就解码失败
        assert!(!check_basic_auth(&hdr(&format!("Basic  {good}")), &users));
        // 末尾空格同理
        assert!(!check_basic_auth(&hdr(&format!("Basic {good} ")), &users));
        // 长度不足 / 无冒号 / 密码错
        assert!(!check_basic_auth(&hdr("Basic"), &users));
        let nocolon = base64::engine::general_purpose::STANDARD.encode("u1p1");
        assert!(!check_basic_auth(&hdr(&format!("Basic {nocolon}")), &users));
        let bad = base64::engine::general_purpose::STANDARD.encode("u1:p2");
        assert!(!check_basic_auth(&hdr(&format!("Basic {bad}")), &users));
        // 无 Authorization 头
        assert!(!check_basic_auth(&http::HeaderMap::new(), &users));
    }

    fn pool_v4() -> MasquePool {
        MasquePool::new(&[MasqueServerAddress {
            prefix: IpPrefix::new(vec![10, 0, 0, 0], 24).unwrap(),
            server: vec![10, 0, 0, 1],
            raw: String::new(),
        }])
    }

    #[test]
    fn pool_skips_server_address_and_advances() {
        let p = pool_v4();
        let first = p.alloc(true).unwrap();
        assert_eq!(
            first,
            vec![10, 0, 0, 2],
            "首个可分配地址应跳过 .1（服务端自身）"
        );
        let second = p.alloc(true).unwrap();
        assert_eq!(second, vec![10, 0, 0, 3]);
    }

    #[test]
    fn pool_stops_at_prefix_end() {
        let p = MasquePool::new(&[MasqueServerAddress {
            prefix: IpPrefix::new(vec![10, 0, 0, 0], 30).unwrap(),
            server: vec![10, 0, 0, 1],
            raw: String::new(),
        }]);
        assert_eq!(p.alloc(true).unwrap(), vec![10, 0, 0, 2]);
        assert!(
            p.alloc(true).is_none(),
            "/30 只剩 .2 一个主机地址（.3 是广播）"
        );
    }

    fn request_payload(reqs: &[(u64, Vec<u8>, u8)]) -> Vec<u8> {
        let list: Vec<(u64, IpPrefix)> = reqs
            .iter()
            .map(|(id, ip, bits)| (*id, IpPrefix::new(ip.clone(), *bits).unwrap()))
            .collect();
        let cap = masque::encode_address_request(&list);
        masque::parse_capsules(&cap).unwrap()[0].payload.clone()
    }

    #[test]
    fn address_request_answers_with_tunnel_addrs() {
        let tunnel = vec![vec![10, 0, 0, 2], {
            let mut v6 = vec![0u8; 16];
            v6[0] = 0x20;
            v6[1] = 0x01;
            v6[3] = 0xb8;
            v6[15] = 2;
            v6
        }];
        let payload = request_payload(&[(1, vec![0, 0, 0, 0], 32), (2, vec![0; 16], 128)]);
        let out = assign_addresses(&payload, &tunnel);
        assert_eq!(out.len(), 2, "add: {out:?}");
        assert_eq!(out[0].request_id, 1);
        assert_eq!(out[0].prefix.ip, vec![10, 0, 0, 2]);
        assert_eq!(out[0].prefix.bits, 32);
        assert_eq!(out[1].request_id, 2);
        assert_eq!(out[1].prefix.bits, 128);
        // 两个地址都被请求走了，不应再有 additional。
        assert!(out.iter().all(|a| a.request_id != 0));
    }

    #[test]
    fn address_request_rejects_unavailable_family() {
        let tunnel = vec![vec![10, 0, 0, 2]];
        // 只请求 IPv6，但这条隧道没有 v6 地址：官方回「拒绝前缀」::/128，
        // 并把没被请求走的 v4 地址作为 additional（requestID=0）下发。
        let payload = request_payload(&[(7, vec![0; 16], 128)]);
        let out = assign_addresses(&payload, &tunnel);
        assert_eq!(out.len(), 2, "add: {out:?}");
        assert_eq!(out[0].request_id, 7);
        assert_eq!(out[0].prefix.bits, 128);
        assert!(out[0].prefix.ip.iter().all(|b| *b == 0));
        assert_eq!(out[1].request_id, 0);
        assert_eq!(out[1].prefix.ip, vec![10, 0, 0, 2]);
    }

    #[test]
    fn full_routes_cover_whole_family() {
        let v4 = full_routes(&[vec![10, 0, 0, 2]]);
        assert_eq!(v4.len(), 1);
        assert_eq!(v4[0].start, vec![0, 0, 0, 0]);
        assert_eq!(v4[0].end, vec![255, 255, 255, 255]);
        assert_eq!(v4[0].ip_protocol, 0);
        let both = full_routes(&[vec![10, 0, 0, 2], vec![0; 16][..].to_vec()]);
        assert_eq!(both.len(), 2);
        assert_eq!(both[1].start, vec![0; 16]);
        assert_eq!(both[1].end, vec![255; 16]);
        assert!(full_routes(&[]).is_empty());
    }
    #[test]
    fn released_address_is_reusable() {
        // 官方 `/30`：first=.1，last=broadcast(.3).Prev()=.2；server=.1 →
        // 整池只剩 10.0.0.2 一个可分配地址。
        let pool = MasquePool::new(&[MasqueServerAddress {
            prefix: IpPrefix::new(vec![10, 0, 0, 0], 30).unwrap(),
            server: vec![10, 0, 0, 1],
            raw: String::new(),
        }]);
        let a = pool.alloc(true).expect("first");
        assert_eq!(a, vec![10, 0, 0, 2]);
        assert!(pool.alloc(true).is_none(), "/30 只有一个主机地址");
        pool.release(&a);
        assert_eq!(
            pool.alloc(true).expect("reuse"),
            a,
            "释放回来的地址应能复用"
        );
    }

    #[test]
    fn alloc_wraps_and_skips_broadcast() {
        // `/29`：可用 .2 ~ .6（.1 是 server、.7 是广播、.0 是网络）。
        let pool = MasquePool::new(&[MasqueServerAddress {
            prefix: IpPrefix::new(vec![10, 0, 0, 0], 29).unwrap(),
            server: vec![10, 0, 0, 1],
            raw: String::new(),
        }]);
        let mut got = Vec::new();
        while let Some(ip) = pool.alloc(true) {
            got.push(ip);
            assert!(got.len() <= 8);
        }
        assert_eq!(got.len(), 5, "got {got:?}");
        assert!(!got.contains(&vec![10, 0, 0, 1]), "server 自身不能分配");
        assert!(!got.contains(&vec![10, 0, 0, 7]), "广播地址不能分配");
        // 释放第一个后游标已回绕，仍应能在整圈里找到它
        pool.release(&got[0]);
        assert_eq!(pool.alloc(true).expect("after release"), got[0]);
    }

    #[test]
    fn alloc_scans_beyond_256_hosts() {
        // `/16`（65534 个主机地址）：早期实现只扫 256 个候选，第 257 次就会假性耗尽。
        let pool = MasquePool::new(&[MasqueServerAddress {
            prefix: IpPrefix::new(vec![10, 0, 0, 0], 16).unwrap(),
            server: vec![10, 0, 0, 1],
            raw: String::new(),
        }]);
        let mut seen = std::collections::HashSet::new();
        for _ in 0..300 {
            let ip = pool.alloc(true).expect("still has addresses");
            assert!(seen.insert(ip), "地址不能重复");
        }
    }

    #[test]
    fn route_covers_whole_prefix() {
        let p = pool_v4();
        let routes = pool_routes(&p);
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].start, vec![10, 0, 0, 0]);
        assert_eq!(routes[0].end, vec![10, 0, 0, 255]);
        assert_eq!(routes[0].ip_protocol, 0);
    }

    #[test]
    fn address_request_assigns_v4_and_v6() {
        let pool = MasquePool::new(&[
            MasqueServerAddress {
                prefix: IpPrefix::new(vec![10, 0, 0, 0], 24).unwrap(),
                server: vec![10, 0, 0, 1],
                raw: String::new(),
            },
            MasqueServerAddress {
                prefix: IpPrefix::new(vec![0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 64)
                    .unwrap(),
                server: vec![0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                raw: String::new(),
            },
        ]);
        let tunnel = pool.tunnel_addrs();
        assert_eq!(tunnel.len(), 2, "每个配置前缀都要分到一个隧道地址");
        let payload = request_payload(&[(1, vec![0, 0, 0, 0], 32), (2, vec![0; 16], 128)]);
        let assigned = assign_addresses(&payload, &tunnel);
        assert_eq!(assigned.len(), 2);
        assert!(assigned[0].prefix.is_v4());
        assert!(!assigned[1].prefix.is_v4());
    }

    #[test]
    fn basic_auth_matches_user_and_pass() {
        let users = vec![MasqueServerUser {
            email: "u1".into(),
            pass: "p1".into(),
            level: 0,
        }];
        let mut headers = http::HeaderMap::new();
        headers.insert("authorization", "Basic dTE6cDE=".parse().unwrap());
        assert!(check_basic_auth(&headers, &users));
        headers.insert("authorization", "Basic dTE6cDI=".parse().unwrap());
        assert!(!check_basic_auth(&headers, &users));
        headers.remove("authorization");
        assert!(!check_basic_auth(&headers, &users));
    }
}

#[cfg(test)]
mod v6_tests {
    use super::*;

    #[test]
    fn build_and_parse_ipv6_udp_roundtrip() {
        let src = [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let dst = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let body = b"rxray-v6";
        let pkt = build_ipv6_udp(&src, &dst, 5000, 4000, body);
        let back = parse_ipv6_udp(&pkt).expect("parse");
        assert_eq!(back.src, src);
        assert_eq!(back.dst, dst);
        assert_eq!((back.sport, back.dport), (5000, 4000));
        assert_eq!(back.payload, body);
    }
}

/// 非特权 ICMP 数据报套接字（Linux `ping_group_range` 允许时无需 `CAP_NET_RAW`）。
fn icmp_dgram_socket_v4() -> io::Result<tokio::net::UdpSocket> {
    let s = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::ICMPV4),
    )?;
    s.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(s.into())
}

fn icmp_dgram_socket_v6() -> io::Result<tokio::net::UdpSocket> {
    let s = socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::ICMPV6),
    )?;
    s.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(s.into())
}

fn ipv4_header_len(packet: &[u8]) -> Option<usize> {
    if packet.len() < 20 || packet[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((packet[0] & 0x0f) as usize) * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    Some(ihl)
}

/// 由 echo request 直接构造 echo reply：id/seq/载荷原样返回，地址互换、校验和重算。
/// 内核数据报套接字会把 id 改写成本机端口，所以回包不采信内核给的 id。
fn build_icmp_echo_reply_v4(orig: &[u8]) -> Option<Vec<u8>> {
    let ihl = ipv4_header_len(orig)?;
    let req = &orig[ihl..];
    if req.len() < 8 || req[0] != 8 || req[1] != 0 {
        return None;
    }
    let mut icmp = vec![0u8, 0, 0, 0];
    icmp.extend_from_slice(&req[4..]);
    let ck = ipv4_hdr_checksum(&icmp);
    icmp[2..4].copy_from_slice(&(if ck == 0 { 0xffff } else { ck }).to_be_bytes());
    let mut pkt = vec![0u8; 20];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 1;
    pkt[12..16].copy_from_slice(&orig[16..20]);
    pkt[16..20].copy_from_slice(&orig[12..16]);
    let hck = ipv4_hdr_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&hck.to_be_bytes());
    pkt.extend_from_slice(&icmp);
    Some(pkt)
}

fn build_icmp_echo_reply_v6(orig: &[u8]) -> Option<Vec<u8>> {
    if orig.len() < 48 || orig[0] >> 4 != 6 || orig[6] != 58 {
        return None;
    }
    let req = &orig[40..];
    if req.len() < 8 || req[0] != 128 || req[1] != 0 {
        return None;
    }
    let mut icmp = vec![129u8, 0, 0, 0];
    icmp.extend_from_slice(&req[4..]);
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(icmp.len() as u16).to_be_bytes());
    pkt[6] = 58;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&orig[24..40]); // src = 原 dst
    pkt[24..40].copy_from_slice(&orig[8..24]); // dst = 原 src
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&pkt[8..24]);
    pseudo.extend_from_slice(&pkt[24..40]);
    pseudo.extend_from_slice(&(icmp.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 58, 0, 0]);
    pseudo.extend_from_slice(&icmp);
    let ck = ipv4_hdr_checksum(&pseudo);
    icmp[2..4].copy_from_slice(&(if ck == 0 { 0xffff } else { ck }).to_be_bytes());
    pkt.extend_from_slice(&icmp);
    Some(pkt)
}

/// echo request 送到目标；成功拿到回显才写回隧道，失败返回 false 由调用方回不可达。
async fn forward_icmp_echo_v4(
    packet: &[u8],
    ips: &tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    mtu: u32,
) -> bool {
    let Some(ihl) = ipv4_header_len(packet) else {
        return false;
    };
    let req = &packet[ihl..];
    if req.len() < 8 || req[0] != 8 || req[1] != 0 {
        return false;
    }
    let dst = std::net::SocketAddr::from(([packet[16], packet[17], packet[18], packet[19]], 0));
    let Ok(sock) = icmp_dgram_socket_v4() else {
        eprintln!("rxray: masque icmp4 socket 不可用");
        return false;
    };
    if let Err(e) = sock.send_to(req, dst).await {
        eprintln!("rxray: masque icmp4 send {dst}: {e}");
        return false;
    }
    let mut rbuf = vec![0u8; 65535];
    if tokio::time::timeout(std::time::Duration::from_secs(2), sock.recv(&mut rbuf))
        .await
        .is_err()
    {
        eprintln!("rxray: masque icmp4 {dst} 无回显");
        return false;
    }
    let Some(reply) = build_icmp_echo_reply_v4(packet) else {
        return false;
    };
    if let Ok(p) = mtu_adjust(&reply, mtu) {
        let _ = ips.send(p);
        return true;
    }
    false
}

async fn forward_icmp_echo_v6(
    packet: &[u8],
    ips: &tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    mtu: u32,
) -> bool {
    if packet.len() < 48 || packet[0] >> 4 != 6 || packet[6] != 58 {
        return false;
    }
    let req = &packet[40..];
    if req.len() < 8 || req[0] != 128 || req[1] != 0 {
        return false;
    }
    let dst = match format!("[{}]:0", fmt_ip6(&packet[24..40])).parse::<std::net::SocketAddr>() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let Ok(sock) = icmp_dgram_socket_v6() else {
        eprintln!("rxray: masque icmp6 socket 不可用");
        return false;
    };
    if let Err(e) = sock.send_to(req, dst).await {
        eprintln!("rxray: masque icmp6 send {dst}: {e}");
        return false;
    }
    let mut rbuf = vec![0u8; 65535];
    if tokio::time::timeout(std::time::Duration::from_secs(2), sock.recv(&mut rbuf))
        .await
        .is_err()
    {
        eprintln!("rxray: masque icmp6 {dst} 无回显");
        return false;
    }
    let Some(reply) = build_icmp_echo_reply_v6(packet) else {
        return false;
    };
    if let Ok(p) = mtu_adjust(&reply, mtu) {
        let _ = ips.send(p);
        return true;
    }
    false
}

fn build_icmp_unreachable_v4(orig: &[u8]) -> Option<Vec<u8>> {
    if orig.len() < 20 || orig[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((orig[0] & 0x0f) as usize) * 4;
    if ihl < 20 || orig.len() < ihl {
        return None;
    }
    let quoted = &orig[..orig.len().min(ihl + 8)];
    let mut icmp = vec![3u8, 3, 0, 0, 0, 0, 0, 0];
    icmp.extend_from_slice(quoted);
    let ck = ipv4_hdr_checksum(&icmp);
    icmp[2..4].copy_from_slice(&ck.to_be_bytes());
    let mut pkt = vec![0u8; 20];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
    pkt[6] = 0x40;
    pkt[8] = 64;
    pkt[9] = 1;
    pkt[12..16].copy_from_slice(&orig[16..20]); // src = 原 dst
    pkt[16..20].copy_from_slice(&orig[12..16]); // dst = 原 src
    let hck = ipv4_hdr_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&hck.to_be_bytes());
    pkt.extend_from_slice(&icmp);
    Some(pkt)
}

fn build_icmpv6_unreachable(orig: &[u8]) -> Option<Vec<u8>> {
    if orig.len() < 40 || orig[0] >> 4 != 6 {
        return None;
    }
    let quoted = &orig[..orig.len().min(48)];
    let mut icmp = vec![1u8, 4, 0, 0, 0, 0, 0, 0];
    icmp.extend_from_slice(quoted);
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(icmp.len() as u16).to_be_bytes());
    pkt[6] = 58; // ICMPv6
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&orig[24..40]);
    pkt[24..40].copy_from_slice(&orig[8..24]);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&pkt[8..24]);
    pseudo.extend_from_slice(&pkt[24..40]);
    pseudo.extend_from_slice(&(icmp.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 58, 0, 0]);
    pseudo.extend_from_slice(&icmp);
    let ck = ipv4_hdr_checksum(&pseudo);
    icmp[2..4].copy_from_slice(&(if ck == 0 { 0xffff } else { ck }).to_be_bytes());
    pkt.extend_from_slice(&icmp);
    Some(pkt)
}

#[cfg(test)]
mod icmp_tests {
    use super::*;

    #[test]
    fn v4_unreachable_mirrors_addresses() {
        let mut orig = vec![0u8; 20];
        orig[0] = 0x45;
        orig[9] = 1;
        orig[12..16].copy_from_slice(&[10, 0, 0, 2]);
        orig[16..20].copy_from_slice(&[10, 0, 0, 99]);
        orig.extend_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
        let pkt = build_icmp_unreachable_v4(&orig).expect("build");
        assert_eq!(
            (pkt[12..16].to_vec(), pkt[16..20].to_vec()),
            (vec![10, 0, 0, 99], vec![10, 0, 0, 2])
        );
        assert_eq!((pkt[20], pkt[21]), (3, 3));
    }

    #[test]
    fn v6_unreachable_mirrors_addresses() {
        let mut orig = vec![0u8; 40];
        orig[0] = 0x60;
        orig[6] = 1;
        orig[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        orig[24..40].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9]);
        let pkt = build_icmpv6_unreachable(&orig).expect("build");
        assert_eq!(pkt[8..24], orig[24..40]);
        assert_eq!((pkt[40], pkt[41]), (1, 4));
    }

    fn v4_echo_request() -> Vec<u8> {
        let mut orig = vec![0u8; 20];
        orig[0] = 0x45;
        orig[8] = 64;
        orig[9] = 1;
        orig[12..16].copy_from_slice(&[10, 0, 0, 2]);
        orig[16..20].copy_from_slice(&[10, 0, 0, 1]);
        orig.extend_from_slice(&[8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01]);
        orig.extend_from_slice(b"abcdefgh");
        orig
    }

    fn v6_echo_request() -> Vec<u8> {
        let mut orig = vec![0u8; 40];
        orig[0] = 0x60;
        orig[6] = 58;
        orig[7] = 64;
        orig[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        orig[24..40].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        orig.extend_from_slice(&[128u8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01]);
        orig.extend_from_slice(b"abcdefgh");
        orig
    }

    #[test]
    fn v4_echo_reply_keeps_id_seq_payload() {
        let pkt = build_icmp_echo_reply_v4(&v4_echo_request()).expect("build");
        assert_eq!(
            (pkt[12..16].to_vec(), pkt[16..20].to_vec()),
            (vec![10, 0, 0, 1], vec![10, 0, 0, 2])
        );
        assert_eq!(pkt[9], 1);
        let icmp = &pkt[20..];
        assert_eq!((icmp[0], icmp[1]), (0, 0));
        assert_eq!(
            (icmp[4], icmp[5], icmp[6], icmp[7]),
            (0x12, 0x34, 0x00, 0x01)
        );
        assert_eq!(&icmp[8..], b"abcdefgh");
        assert_eq!(ipv4_hdr_checksum(icmp), 0, "icmp checksum 应自校验通过");
        assert_eq!(ipv4_hdr_checksum(&pkt[..20]), 0, "ip 头校验和应自校验通过");
    }

    #[test]
    fn v6_echo_reply_keeps_id_seq_payload() {
        let pkt = build_icmp_echo_reply_v6(&v6_echo_request()).expect("build");
        assert_eq!(
            pkt[8..24],
            [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(
            pkt[24..40],
            [0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        );
        assert_eq!(pkt[6], 58);
        let icmp = &pkt[40..];
        assert_eq!((icmp[0], icmp[1]), (129, 0));
        assert_eq!(
            (icmp[4], icmp[5], icmp[6], icmp[7]),
            (0x12, 0x34, 0x00, 0x01)
        );
        assert_eq!(&icmp[8..], b"abcdefgh");
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&pkt[8..24]);
        pseudo.extend_from_slice(&pkt[24..40]);
        pseudo.extend_from_slice(&(icmp.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 58, 0, 0]);
        pseudo.extend_from_slice(icmp);
        assert_eq!(ipv4_hdr_checksum(&pseudo), 0, "icmpv6 校验和应自校验通过");
    }

    #[test]
    fn non_echo_is_not_treated_as_echo() {
        let mut orig = v4_echo_request();
        orig[20] = 3; // 目的不可达
        assert!(build_icmp_echo_reply_v4(&orig).is_none());
        let mut o6 = v6_echo_request();
        o6[40] = 1;
        assert!(build_icmp_echo_reply_v6(&o6).is_none());
    }

    #[test]
    fn mask_prefix_masks_v4_v6_and_non_byte_aligned() {
        // v4 /24：末字节清零。
        assert_eq!(mask_prefix(&[192, 168, 1, 99], 24), vec![192, 168, 1, 0]);
        // v4 /25：第 4 字节只保留最高 1 位。
        assert_eq!(mask_prefix(&[192, 168, 1, 99], 25), vec![192, 168, 1, 0]);
        // v4 /0 全零、/32 原样。
        assert_eq!(mask_prefix(&[192, 168, 1, 99], 0), vec![0, 0, 0, 0]);
        assert_eq!(mask_prefix(&[192, 168, 1, 99], 32), vec![192, 168, 1, 99]);
        // v6 /64：前 8 字节保留、后 8 字节清零；/128 原样。
        let v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let masked64 = mask_prefix(&v6, 64);
        assert_eq!(&masked64[..8], &v6[..8]);
        assert!(masked64[8..].iter().all(|&b| b == 0));
        assert_eq!(mask_prefix(&v6, 128), v6.to_vec());
    }

    #[test]
    fn prefix_contains_matches_network_and_rejects_family_mismatch() {
        let p24 = IpPrefix::new(vec![192, 168, 1, 0], 24).unwrap();
        assert!(prefix_contains(&p24, &[192, 168, 1, 5]));
        assert!(!prefix_contains(&p24, &[192, 168, 2, 5]));
        // 长度不一致（v4 前缀 vs v6 地址）直接 false。
        assert!(!prefix_contains(&p24, &[0u8; 16]));
        // /0 匹配同族任意地址。
        let p0 = IpPrefix::new(vec![0, 0, 0, 0], 0).unwrap();
        assert!(prefix_contains(&p0, &[8, 8, 8, 8]));
        // v6 /64 内外。
        let p64 = IpPrefix::new(
            vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            64,
        )
        .unwrap();
        assert!(prefix_contains(
            &p64,
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        ));
        assert!(!prefix_contains(
            &p64,
            &[0x20, 0x01, 0x0d, 0xb9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        ));
    }

    #[test]
    fn prefix_last_sets_host_bits_to_all_ones() {
        // /24 广播地址。
        let p24 = IpPrefix::new(vec![192, 168, 1, 0], 24).unwrap();
        assert_eq!(prefix_last(&p24), vec![192, 168, 1, 255]);
        // /25：主机位 7 bit 全 1，网络位保留。
        let p25 = IpPrefix::new(vec![192, 168, 1, 0], 25).unwrap();
        assert_eq!(prefix_last(&p25), vec![192, 168, 1, 127]);
        // /32 无主机位，原样。
        let p32 = IpPrefix::new(vec![10, 0, 0, 1], 32).unwrap();
        assert_eq!(prefix_last(&p32), vec![10, 0, 0, 1]);
        // /0 全 255。
        let p0 = IpPrefix::new(vec![0, 0, 0, 0], 0).unwrap();
        assert_eq!(prefix_last(&p0), vec![255, 255, 255, 255]);
        // v6 /64 后 8 字节全 ff。
        let p64 = IpPrefix::new(
            vec![0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            64,
        )
        .unwrap();
        let last = prefix_last(&p64);
        assert_eq!(&last[..8], &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0]);
        assert!(last[8..].iter().all(|&b| b == 0xff));
    }

    #[test]
    fn fmt_ip_renders_dotted_decimal() {
        assert_eq!(fmt_ip(&[192, 168, 1, 1]), "192.168.1.1");
        assert_eq!(fmt_ip(&[0, 0, 0, 0]), "0.0.0.0");
        assert_eq!(fmt_ip(&[255, 255, 255, 255]), "255.255.255.255");
    }

    #[test]
    fn parse_basic_auth_user_extracts_username_and_rejects_bad_header() {
        use base64::Engine;
        let cred = base64::engine::general_purpose::STANDARD.encode(b"alice:secret");
        let mut h = http::HeaderMap::new();
        h.insert("authorization", format!("Basic {cred}").parse().unwrap());
        assert_eq!(parse_basic_auth_user(&h), Some("alice".to_string()));
        // 前缀大小写不敏感。
        let mut h2 = http::HeaderMap::new();
        h2.insert("authorization", format!("basic {cred}").parse().unwrap());
        assert_eq!(parse_basic_auth_user(&h2), Some("alice".to_string()));
        // 缺头、错误方案、前缀过短、非法 base64、无冒号均返回 None。
        assert_eq!(parse_basic_auth_user(&http::HeaderMap::new()), None);
        let mut bearer = http::HeaderMap::new();
        bearer.insert("authorization", "Bearer abc".parse().unwrap());
        assert_eq!(parse_basic_auth_user(&bearer), None);
        let mut short = http::HeaderMap::new();
        short.insert("authorization", "Basi x".parse().unwrap());
        assert_eq!(parse_basic_auth_user(&short), None);
        let mut badb64 = http::HeaderMap::new();
        badb64.insert("authorization", "Basic !!!!".parse().unwrap());
        assert_eq!(parse_basic_auth_user(&badb64), None);
        let nocolon = base64::engine::general_purpose::STANDARD.encode(b"nocolon");
        let mut nc = http::HeaderMap::new();
        nc.insert("authorization", format!("Basic {nocolon}").parse().unwrap());
        assert_eq!(parse_basic_auth_user(&nc), None);
    }
}
