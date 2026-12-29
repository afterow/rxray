//! 出站传输拨号：xmux、mux 池、http2/http3/grpc/ws。

#![allow(unused_imports)]

use crate::*;

/// 官方 `TLSConfig.Build` 在出站侧的两条检查（实测顺序：证书先于 fingerprint）：
/// - 每个 `certificates` 条目必须给 `certificateFile` 或非空 `certificate`，否则
///   `failed to parse certificate > infra/conf: both file and bytes are empty.`；给了文件但读不到则带 OS 错误；
/// - `fingerprint` 必须属于已知集合（`unsafe`/`hellogolang` 也放行），否则 `unknown "fingerprint": <小写值>`。
pub(crate) fn check_out_tls_build(ts: &config::TlsSettings) -> Result<(), String> {
    for c in &ts.certificates {
        let has_bytes = c
            .certificate
            .as_ref()
            .map(|b| !b.is_empty())
            .unwrap_or(false);
        if !has_bytes {
            let file = c.certificate_file.clone().unwrap_or_default();
            if file.is_empty() {
                return Err(
                    "infra/conf: failed to parse certificate > infra/conf: both file and bytes are empty."
                        .to_string(),
                );
            }
            // 官方走 `filesystem.ReadCert`：相对路径按证书目录（缺省可执行文件目录）解析。
            if let Err(e) = crate::app::cli::read_cert_file(&file) {
                return Err(format!("infra/conf: failed to parse certificate > {e}"));
            }
        }
        // 官方 `TLSCertConfig.Build` 先 `ReadCert` 再读 key（`failed to parse key`），
        // 两者都按证书目录解析相对路径（批次 463）。
        // 官方只在 `keyFile` 非空时读 key（内联证书没有 keyFile 也能通过）；
        // 读失败报 `failed to parse key > open <path>: ...`。
        let kfile = c.key_file.clone().unwrap_or_default();
        if !kfile.is_empty() {
            if let Err(e) = crate::app::cli::read_cert_file(&kfile) {
                return Err(format!("infra/conf: failed to parse key > {e}"));
            }
        }
    }
    if let Some(fp) = ts.fingerprint.as_deref() {
        let fp = fp.to_lowercase();
        if !fp.is_empty()
            && fp != "unsafe"
            && fp != "hellogolang"
            && !crate::confpb::known_fingerprint(&fp)
        {
            return Err(format!("infra/conf: unknown \"fingerprint\": {fp}"));
        }
    }
    Ok(())
}
pub(crate) fn kcp_cfg_from(s: Option<&config::KcpSettings>) -> kcp::KcpConfig {
    let mut cfg = kcp::KcpConfig::default();
    if let Some(s) = s {
        if let Some(v) = s.mtu {
            cfg.mtu = v;
        }
        if let Some(v) = s.tti {
            cfg.tti = v;
        }
        if let Some(v) = s.uplink_capacity {
            cfg.uplink = v;
        }
        if let Some(v) = s.downlink_capacity {
            cfg.downlink = v;
        }
        if let Some(v) = s.write_buffer.as_ref().map(|b| b.size).filter(|v| *v > 0) {
            cfg.write_buffer = v;
        }
        if let Some(v) = s.cwnd_multiplier.filter(|v| *v > 0) {
            cfg.cwnd_multiplier = v;
        }
        if let Some(v) = s.congestion {
            cfg.congestion = v;
        }
    }
    cfg
}

pub(crate) fn ws_cfg_from(w: Option<&config::WsSettings>) -> ws::WsConfig {
    let mut cfg = ws::WsConfig::default();
    if let Some(w) = w {
        if let Some(p) = &w.path {
            // 官方 `WebSocketConfig.Build`：`?ed=N` 从 path 里剥到 `Ed` 字段，
            // 握手用的 path 不带 query。
            match crate::conf::confpb::extract_ed_from_path(p) {
                Some((ed, rebuilt)) => {
                    cfg.path = rebuilt;
                    cfg.ed = ed;
                }
                None => cfg.path = p.clone(),
            }
        }
        cfg.host = w.host.clone();
        for (k, v) in &w.headers {
            cfg.headers.push((k.clone(), v.clone()));
        }
    }
    cfg
}

/// 官方 `httpupgrade.Config.GetNormalizedPath`：空串当 `"/"`、不以 `"/"` 开头补 `"/"`；
/// 配置里的 `?ed=N` 与 ws 一样先剥到 `Ed`（这里只关心握手用的 path）。
pub(crate) fn httpupgrade_path(w: Option<&config::WsSettings>) -> String {
    let mut path = w.and_then(|w| w.path.clone()).unwrap_or_default();
    if let Some((_ed, rebuilt)) = crate::conf::confpb::extract_ed_from_path(&path) {
        path = rebuilt;
    }
    if path.is_empty() {
        return "/".to_string();
    }
    if !path.starts_with('/') {
        return format!("/{path}");
    }
    path
}

// ---------------------------------------------------------------------------
// XHTTP `xmux`：多条隧道共享一条 HTTP/2 会话（maxConcurrency、
// maxConnections、hMaxRequestTimes、hMaxReusableSecs）。
// ---------------------------------------------------------------------------

pub(crate) enum XmuxConn {
    H2(std::sync::Arc<http2::H2Conn>),
    H3(std::sync::Arc<http3::H3Conn>),
}

impl XmuxConn {
    pub(crate) fn alive(&self) -> bool {
        match self {
            XmuxConn::H2(c) => c.alive(),
            XmuxConn::H3(c) => c.alive(),
        }
    }

    pub(crate) async fn open(
        &self,
        xcfg: &xhttp::XhttpConfig,
        mode: &str,
        session: &str,
    ) -> io::Result<xhttp::XhttpStream> {
        match (self, mode) {
            (XmuxConn::H2(c), "packet-up") => c.open_packet_up(xcfg, session),
            (XmuxConn::H2(c), _) => c.open_stream_one(xcfg),
            (XmuxConn::H3(c), "packet-up") => c.open_packet_up(xcfg, session).await,
            (XmuxConn::H3(c), _) => c.open_stream_one(xcfg).await,
        }
    }
}

pub(crate) struct XmuxEntry {
    pub(crate) conn: XmuxConn,
    pub(crate) active: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) requests: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) created: std::time::Instant,
}

pub(crate) static XMUX_POOL: std::sync::OnceLock<
    tokio::sync::Mutex<std::collections::HashMap<String, Vec<std::sync::Arc<XmuxEntry>>>>,
> = std::sync::OnceLock::new();

pub(crate) fn xmux_pool(
) -> &'static tokio::sync::Mutex<std::collections::HashMap<String, Vec<std::sync::Arc<XmuxEntry>>>>
{
    XMUX_POOL.get_or_init(|| tokio::sync::Mutex::new(std::collections::HashMap::new()))
}

/// 按连接池键串行化建连，让并行隧道复用第一条
/// 连接，而不是各自拨号。
pub(crate) static XMUX_CREATE: std::sync::OnceLock<
    tokio::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>>>,
> = std::sync::OnceLock::new();

pub(crate) async fn xmux_create_lock(key: &str) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    let mut map = XMUX_CREATE
        .get_or_init(|| tokio::sync::Mutex::new(std::collections::HashMap::new()))
        .lock()
        .await;
    std::sync::Arc::clone(
        map.entry(key.to_string())
            .or_insert_with(|| std::sync::Arc::new(tokio::sync::Mutex::new(()))),
    )
}

/// 池中新连接的建立方式。
pub(crate) fn tls_server_name(server: &str, ss: &StreamSettings) -> String {
    ss.reality_settings
        .as_ref()
        .and_then(|r| r.server_name.clone())
        .or_else(|| ss.tls_settings.as_ref().and_then(|t| t.server_name.clone()))
        .unwrap_or_else(|| server.split(':').next().unwrap_or("localhost").to_string())
}

/// 把 `host:port`（也支持 `[v6]:port`）拆成两部分。
pub(crate) fn split_host_port(addr: &str) -> io::Result<(&str, u16)> {
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((host, port)) = rest.split_once("]:") {
            return Ok((
                host,
                port.parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("bad port in {addr}"))
                })?,
            ));
        }
    }
    addr.rsplit_once(':')
        .map(|(h, p)| {
            Ok((
                h,
                p.parse().map_err(|_| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("bad port in {addr}"))
                })?,
            ))
        })
        .unwrap_or_else(|| {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("bad addr {addr}"),
            ))
        })
}

/// 拨 TCP + TLS/REALITY，然后完成 h2 握手。
pub(crate) async fn dial_h2_conn(
    server: &str,
    ss: &StreamSettings,
    via: Option<std::net::IpAddr>,
) -> io::Result<std::sync::Arc<http2::H2Conn>> {
    let (host, port) = split_host_port(server)?;
    let tcp = sockopt::dial_tcp(host, port, ss, via).await?;
    tcp.set_nodelay(true).ok();
    let security = ss.security.clone().unwrap_or_default();
    let server_name = tls_server_name(server, ss);
    // h2 载体必须协商 ALPN `h2`：官方客户端在 REALITY/TLS 的 ClientHello 里都带
    // `alpn=["h2"]`，不带上时官方服务端会回退 HTTP/1.1 并拒绝 h2 preface。
    let alpn: Vec<String> = ss
        .tls_settings
        .as_ref()
        .map(|t| t.alpn.clone())
        .unwrap_or_default();
    let stream: Transport = match security.as_str() {
        "reality" => {
            let rs = ss.reality_settings.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "missing realitySettings")
            })?;
            let pubkey = parse_reality_pubkey(rs.public_key.as_deref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "missing reality publicKey")
            })?)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let short_id = hex::decode(rs.short_id.clone().unwrap_or_default()).unwrap_or_default();
            Transport::Tls(
                tls13::connect_with_alpn(
                    tcp,
                    &server_name,
                    Some(tls13::RealityClient {
                        server_pub: pubkey,
                        short_id,
                    }),
                    None,
                    false,
                    alpn,
                )
                .await?,
            )
        }
        "tls" => {
            let policy = match ss.tls_settings.as_ref() {
                Some(t) => {
                    crate::peer_verify::TlsClientPolicy::from_settings(t, Some(&server_name))
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
                }
                None => Default::default(),
            };
            // 官方 TLS 载波写失败时打的是底层 socket 的地址，先把拨号后的地址存进流里。
            let addrs = (tcp.local_addr().ok(), tcp.peer_addr().ok());
            let mut tls = tls13::connect_policy(tcp, &server_name, None, &policy, alpn).await?;
            if let (Some(l), Some(p)) = addrs {
                tls.set_carrier_addrs(l.to_string(), p.to_string());
            }
            Transport::Tls(tls)
        }
        "" => Transport::Tcp(tcp),
        other => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("xmux: security {other} not supported"),
            ))
        }
    };
    http2::H2Conn::handshake(stream)
        .await
        .map(std::sync::Arc::new)
}

pub(crate) enum DialSpec<'a> {
    H2 {
        server: &'a str,
        ss: &'a StreamSettings,
        via: Option<std::net::IpAddr>,
    },
    H3 {
        addr: std::net::SocketAddr,
        server_name: &'a str,
        pin: Option<&'a str>,
        via: Option<std::net::IpAddr>,
        quic: Option<&'a crate::config::QuicParams>,
    },
}

impl<'a> DialSpec<'a> {
    pub(crate) async fn dial(&self) -> io::Result<XmuxConn> {
        match self {
            DialSpec::H2 { server, ss, via } => {
                Ok(XmuxConn::H2(dial_h2_conn(server, ss, *via).await?))
            }
            DialSpec::H3 {
                addr,
                server_name,
                pin,
                via,
                quic,
            } => Ok(XmuxConn::H3(
                http3::H3Conn::handshake(*addr, server_name, *pin, *via, *quic).await?,
            )),
        }
    }
}

pub(crate) async fn open_xmux(
    key: String,
    spec: DialSpec<'_>,
    xm: &crate::config::XmuxSettings,
    xcfg: &xhttp::XhttpConfig,
    mode: &str,
    session: &str,
) -> io::Result<Transport> {
    use std::sync::atomic::Ordering;
    let max_concurrency = xm.max_concurrency.map(|r| r.from as usize).unwrap_or(16);
    let max_connections = xm.max_connections.map(|r| r.from as usize).unwrap_or(0);
    let max_requests = xm
        .h_max_request_times
        .map(|r| r.from as usize)
        .unwrap_or(600);
    let max_age = std::time::Duration::from_secs(
        xm.h_max_reusable_secs
            .map(|r| r.from as u64)
            .unwrap_or(1800),
    );

    let usable = |e: &std::sync::Arc<XmuxEntry>| {
        e.conn.alive()
            && e.active.load(Ordering::SeqCst) < max_concurrency
            && (max_requests == 0 || e.requests.load(Ordering::SeqCst) < max_requests)
            && e.created.elapsed() < max_age
    };

    let mut attempt = 0;
    loop {
        attempt += 1;
        let picked = picked_from(&key, &usable).await;
        let entry = match picked {
            Some(e) => e,
            None => {
                let create_guard = xmux_create_lock(&key).await;
                let _held = create_guard.lock().await;
                if let Some(e) = picked_from(&key, &usable).await {
                    match finish_xmux_tunnel(&e, xcfg, mode, session).await {
                        Ok(t) => return Ok(t),
                        Err(_err) if attempt < 2 => {
                            evict(&key, &e).await;
                            continue;
                        }
                        Err(err) => return Err(err),
                    }
                }
                let pool = xmux_pool().lock().await;
                let full = pool
                    .get(&key)
                    .map(|list| max_connections > 0 && list.len() >= max_connections)
                    .unwrap_or(false);
                if full {
                    let e = pool
                        .get(&key)
                        .and_then(|list| {
                            list.iter()
                                .min_by_key(|e| e.active.load(Ordering::SeqCst))
                                .cloned()
                        })
                        .ok_or_else(|| io::Error::other("xmux: empty pool"))?;
                    drop(pool);
                    match finish_xmux_tunnel(&e, xcfg, mode, session).await {
                        Ok(t) => return Ok(t),
                        Err(_err) if attempt < 2 => {
                            evict(&key, &e).await;
                            continue;
                        }
                        Err(err) => return Err(err),
                    }
                }
                drop(pool);
                let conn = spec.dial().await?;
                let entry = std::sync::Arc::new(XmuxEntry {
                    conn,
                    active: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                    requests: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                    created: std::time::Instant::now(),
                });
                let mut pool = xmux_pool().lock().await;
                let list = pool.entry(key.clone()).or_default();
                list.retain(|e| e.conn.alive());
                list.push(std::sync::Arc::clone(&entry));
                entry
            }
        };
        match finish_xmux_tunnel(&entry, xcfg, mode, session).await {
            Ok(t) => return Ok(t),
            Err(_err) if attempt < 2 => {
                evict(&key, &entry).await;
                continue;
            }
            Err(err) => return Err(err),
        }
    }
}

pub(crate) async fn picked_from(
    key: &str,
    usable: &(impl Fn(&std::sync::Arc<XmuxEntry>) -> bool + Sync),
) -> Option<std::sync::Arc<XmuxEntry>> {
    let pool = xmux_pool().lock().await;
    pool.get(key)
        .and_then(|list| list.iter().find(|e| usable(e)).cloned())
}

pub(crate) async fn evict(key: &str, entry: &std::sync::Arc<XmuxEntry>) {
    let mut pool = xmux_pool().lock().await;
    if let Some(list) = pool.get_mut(key) {
        list.retain(|e| !std::sync::Arc::ptr_eq(e, entry));
    }
}

pub(crate) async fn finish_xmux_tunnel(
    entry: &std::sync::Arc<XmuxEntry>,
    xcfg: &xhttp::XhttpConfig,
    mode: &str,
    session: &str,
) -> io::Result<Transport> {
    use std::sync::atomic::Ordering;
    let stream = entry.conn.open(xcfg, mode, session).await?;
    entry.active.fetch_add(1, Ordering::SeqCst);
    entry.requests.fetch_add(1, Ordering::SeqCst);
    // 该隧道的流被丢弃时释放槽位。
    let slot = std::sync::Arc::clone(&entry.active);
    Ok(Transport::H2(Box::new(stream.with_pool_slot(slot))))
}

/// 官方 `transport/internet/splithttp/dialer.go` 的 `decideHTTPVersion`（26.11.9）：
/// REALITY 恒 `2`；没有 TLS 层走 `1.1`；有 TLS 时只有 alpn **恰好一个元素**才可能是 `http/1.1`/`h3`，
/// 其余（含 alpn 为空、多元素、`h2`）都是 `2`。`xhttpSettings.httpVersion` 官方已删除并当未知键忽略。
pub(crate) fn decide_xhttp_version(ss: &config::StreamSettings) -> &'static str {
    match ss.security.as_deref() {
        Some("reality") => "2",
        Some("tls") => {
            let alpn: Vec<&str> = ss
                .tls_settings
                .as_ref()
                .map(|t| t.alpn.iter().map(|a| a.as_str()).collect())
                .unwrap_or_default();
            match alpn.as_slice() {
                ["http/1.1"] => "1.1",
                ["h3"] => "3",
                _ => "2",
            }
        }
        _ => "1.1",
    }
}

/// `decide_xhttp_version` 给出的是**配置意图**，真正用不用 h2 还得看握手结果：
/// 配置没写 `alpn` 时本端不发 ALPN 扩展，Go 服务端按 HTTP/1.1 处理，
/// 此时必须降级到 HTTP/1.1，否则 h2 preface 无人应答、连接挂到超时。
pub(crate) fn native_tls_h2(security: &str, negotiated: Option<&str>) -> bool {
    match security {
        // 普通 TLS：本端不发 ALPN 扩展时 Go 服务端按 HTTP/1.1 处理，必须看协商结果。
        "tls" => negotiated == Some("h2"),
        // REALITY 的握手走 `tls13::connect`，本端从来不发 ALPN 扩展（REALITY 也不协商 ALPN，
        // 与官方一致），所以这里没有协商值可看，沿用配置意图。
        "reality" => true,
        // 没有 TLS 层（或 h3 由 QUIC 负责）时不存在 ALPN 协商，沿用配置意图。
        _ => true,
    }
}

/// 服务端 xhttp 分帧判定：与出站侧同一口径。
///
/// 只看配置意图会漏掉「`security: "tls"` + 未配置 `tlsSettings.alpn`」这一组：
/// 客户端此时不发 ALPN 扩展，实际按 HTTP/1.1 发请求；服务端若仍按 h2 等
/// preface，双方会互等到超时（rxray 服务端 + rxray 客户端自环必现）。
pub(crate) fn server_xhttp_h2(config_h2: bool, security: &str, negotiated: Option<&str>) -> bool {
    config_h2 && native_tls_h2(security, negotiated)
}

pub(crate) async fn open_xhttp_h2_xmux(
    server: &str,
    ss: &StreamSettings,
    xcfg: &xhttp::XhttpConfig,
    mode: &str,
    session: &str,
    via: Option<std::net::IpAddr>,
) -> io::Result<Transport> {
    let xm = ss
        .xhttp_settings
        .as_ref()
        .and_then(|x| x.xmux.clone())
        .unwrap_or_default();
    // 连接池按 `server + 传输配置 + 源地址` 分桶，避免不同 `sendThrough` 复用同一条连接。
    let key = format!("h2|{server}|{mode}|{:?}|via={via:?}", ss);
    open_xmux(
        key,
        DialSpec::H2 { server, ss, via },
        &xm,
        xcfg,
        mode,
        session,
    )
    .await
}

pub(crate) async fn open_xhttp_h3_xmux(
    addr: std::net::SocketAddr,
    server_name: &str,
    pin: Option<&str>,
    ss: &StreamSettings,
    xcfg: &xhttp::XhttpConfig,
    mode: &str,
    session: &str,
    via: Option<std::net::IpAddr>,
) -> io::Result<Transport> {
    let xm = ss
        .xhttp_settings
        .as_ref()
        .and_then(|x| x.xmux.clone())
        .unwrap_or_default();
    // 池 key 带上 `via`，不同 `sendThrough` 不共用 QUIC 连接。
    let key = format!("h3|{addr}|{server_name}|{mode}|{:?}|via={via:?}", ss);
    open_xmux(
        key,
        DialSpec::H3 {
            addr,
            server_name,
            pin,
            via,
            quic: ss.quic_params.as_ref(),
        },
        &xm,
        xcfg,
        mode,
        session,
    )
    .await
}

/// `via` 是出站 `sendThrough`：TCP 系传输与 kcp / hysteria / h3 的 socket 建连时
/// 都把源地址绑到它（`origin`/`srcip` 已由调用方按连接解析好）。
/// xhttp `stream-up` 下行连接的「同配置再拨一条」：只做到安全层（TCP + finalmask +
/// TLS/REALITY）为止，交给 `xhttp::connect_stream_up` 去发 GET。明文场景不需要它。
/// 逻辑与 `open_transport` 里 `network` 分派之前的 tcp/security 段保持一致。
pub(crate) async fn open_xhttp_conn(
    server: &str,
    ss: &StreamSettings,
    via: Option<std::net::IpAddr>,
) -> io::Result<Transport> {
    let security = ss.security.clone().unwrap_or_default();
    let server_name = ss
        .reality_settings
        .as_ref()
        .and_then(|r| r.server_name.clone())
        .or_else(|| ss.tls_settings.as_ref().and_then(|t| t.server_name.clone()))
        .unwrap_or_else(|| server.split(':').next().unwrap_or("localhost").to_string());
    let (host, port) = split_host_port(server)?;
    let tcp = sockopt::dial_tcp(host, port, ss, via).await?;
    tcp.set_nodelay(true).ok();
    let addrs = (tcp.local_addr().ok(), tcp.peer_addr().ok());
    let base: Transport = if http_obfs_enabled(ss) {
        let req = ss
            .tcp_settings
            .as_ref()
            .and_then(|t| t.header.as_ref())
            .and_then(|h| h.request.as_ref());
        Transport::Obfs(Box::new(raw_http_obfs::HttpObfsStream::with_request(
            Transport::Tcp(tcp),
            true,
            req,
        )))
    } else {
        Transport::Tcp(tcp)
    };
    let base = wrap_tcp_mask_chain(
        base,
        ss.finalmask
            .as_ref()
            .map(|f| f.tcp.as_slice())
            .unwrap_or(&[]),
        host,
        port,
        addrs,
    )
    .await
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    match security.as_str() {
        "reality" => {
            let rs = ss.reality_settings.as_ref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "missing realitySettings")
            })?;
            let pubkey = parse_reality_pubkey(rs.public_key.as_deref().ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "missing reality publicKey")
            })?)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let short_id = hex::decode(rs.short_id.clone().unwrap_or_default()).unwrap_or_default();
            let tls = tls13::connect(
                base,
                &server_name,
                Some(tls13::RealityClient {
                    server_pub: pubkey,
                    short_id,
                }),
            )
            .await?;
            Ok(Transport::Tls(tls))
        }
        "tls" => {
            let policy = match ss.tls_settings.as_ref() {
                Some(t) => {
                    crate::peer_verify::TlsClientPolicy::from_settings(t, Some(&server_name))
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
                }
                None => Default::default(),
            };
            let tls = tls13::connect_policy(base, &server_name, None, &policy, Vec::new()).await?;
            Ok(Transport::Tls(tls))
        }
        _ => Ok(base),
    }
}

/// gRPC 出站失败的官方文案（gRPC-go 的完整错误链）：`transport/internet/grpc: failed to dial gRPC >
/// transport/internet/grpc: Cannot dial gRPC > rpc error: code = Unavailable desc = connection error: desc = "<inner>"`。
pub(crate) fn grpc_dial_text(e: &std::io::Error, server: &str) -> String {
    let msg = e.to_string();
    let inner = if let Some(i) = msg.find("dial tcp ") {
        // 例如 `… failed to dial to dest > dial tcp 127.0.0.1:19993: connect: connection refused`。
        let rest = &msg[i..];
        let rest = rest.split(" > ").next().unwrap_or(rest).trim();
        format!("transport: Error while dialing: {rest}")
    } else if msg.contains("grpc: handshake: ") || msg.contains("grpc: ready: ") {
        let h = msg.split("grpc: ").nth(1).unwrap_or(&msg);
        if h.contains("frame") || h.contains("protocol") || h.contains("PROTOCOL") {
            // 对端回 HTTP/1.1 时 h2 读到的是「像 HTTP/1.1 头的大帧」，官方文案固定成这句。
            "error reading server preface: http2: failed reading the frame payload: http2: frame too large, note that the frame header looked like an HTTP/1.1 header".to_string()
        } else {
            "error reading server preface: EOF".to_string()
        }
    } else if e.raw_os_error().is_some() {
        // 裸 OS 错误（拨号阶段）：官方内层是 gRPC 自己的 dial 文案。
        format!(
            "transport: Error while dialing: {}",
            crate::send_through::go_dial_err(server, e)
        )
    } else {
        format!("error reading server preface: {msg}")
    };
    format!(
        "transport/internet/grpc: failed to dial gRPC > transport/internet/grpc: Cannot dial gRPC > rpc error: code = Unavailable desc = connection error: desc = \"{inner}\""
    )
}

pub(crate) async fn open_transport(
    server: &str,
    ss: &StreamSettings,
    via: Option<std::net::IpAddr>,
) -> io::Result<Transport> {
    let is_grpc = matches!(ss.network.as_deref(), Some("grpc") | Some("gun"));
    let is_xhttp = matches!(ss.network.as_deref(), Some("xhttp") | Some("splithttp"));
    let r = open_transport_inner(server, ss, via).await;
    if is_grpc {
        return r.map_err(|e| {
            if std::env::var_os("RXRAY_DBG_ERR").is_some() {
                eprintln!("rxray: grpc raw error: {e}");
            }
            io::Error::other(grpc_dial_text(&e, server))
        });
    }
    if is_xhttp {
        // 官方 splithttp 出站拨号/握手失败一律静默（实测 404/半关/拒绝三例均无
        // `failed to process outbound traffic` 行）；这里用专用前缀让日志层跳过。
        // 浏览器拨号器自己的错误不走这套：官方 BrowserDialerClient 的
        // `OpenStream` 失败是普通出站错误，必须能被看见。
        return r.map_err(|e| {
            if e.to_string().contains("browser dialer") {
                io::Error::other(e.to_string())
            } else {
                io::Error::other(format!("xhttp: silent dial failure: {e}"))
            }
        });
    }
    r
}

pub(crate) async fn open_transport_inner(
    server: &str,
    ss: &StreamSettings,
    via: Option<std::net::IpAddr>,
) -> io::Result<Transport> {
    let network = ss.network.clone().unwrap_or_else(|| "tcp".into());
    // 官方把 `splithttp` 当 `xhttp` 的别名（批次 268 实测），归一再往下分派。
    let network = if network == "splithttp" {
        "xhttp".to_string()
    } else {
        network
    };
    // `network: "xdrive"`：连接不在 TCP 上，而是走对象存储的目录树；加密由 VLESS
    // Encryption 负责，外层不再套 TLS。
    if network == "xdrive" {
        let conn = crate::xdrive::dial(ss.xdrive_settings.as_ref())
            .await
            .map_err(|e| io::Error::other(format!("transport/internet/xdrive: {e}")))?;
        return Ok(Transport::Xdrive(Box::new(conn)));
    }
    if network == "xhttp" {
        check_xhttp_download_settings(ss)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    }
    // hysteria2 传输：QUIC 自带 TLS，外层不再套 TCP/TLS；拿到的是官方 `interConn` 语义的裸流
    // （首块写入前由 `HystStream` 拼 `0x401`）。
    if network == "hysteria" {
        let (host, port) = split_host_port(server)?;
        let hy = ss.hysteria_settings.as_ref();
        let tls = ss.tls_settings.as_ref();
        let server_name = tls
            .and_then(|t| t.server_name.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| host.to_string());
        let policy = match tls {
            Some(t) => crate::peer_verify::TlsClientPolicy::from_settings(t, Some(&server_name))
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
            None => Default::default(),
        };
        let cfg = hysteria::HysteriaSettings {
            address: host.to_string(),
            port,
            auth: hy.and_then(|h| h.auth.clone()).unwrap_or_default(),
            server_name,
            alpn: tls.map(|t| t.alpn.clone()).unwrap_or_default(),
            policy,
            cc: crate::quic_cc::plan(ss.finalmask.as_ref().and_then(|f| f.quic_params.as_ref()))
                .map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("finalmask.quicParams: {e}"),
                    )
                })?,
            quic: ss.finalmask.as_ref().and_then(|f| f.quic_params.clone()),
            udp_hop: ss
                .finalmask
                .as_ref()
                .and_then(|fm| quinn_migrate::from_mask_chain(&fm.udp).ok().flatten()),
            udp_layers: ss
                .finalmask
                .as_ref()
                .and_then(|fm| finalmask_udp::layers_from_chain(&fm.udp).ok())
                .unwrap_or_default(),
            via,
            filter: maskfilter::from_stream_settings(Some(ss), false)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
                .map(std::sync::Arc::new),
        };
        let ob = hysteria::HysteriaOutbound::new(cfg).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("hysteria outbound: {e}"),
            )
        })?;
        let stream = ob
            .connect_plain()
            .await
            .map_err(|e| io::Error::other(format!("hysteria dial {server}: {e}")))?;
        return Ok(Transport::Hyst(Box::new(stream)));
    }
    if !matches!(
        network.as_str(),
        "tcp" | "raw" | "ws" | "httpupgrade" | "xhttp" | "grpc" | "gun" | "kcp"
    ) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("transport {network} not implemented"),
        ));
    }

    let security = ss.security.clone().unwrap_or_default();
    let server_name = ss
        .reality_settings
        .as_ref()
        .and_then(|r| r.server_name.clone())
        .or_else(|| ss.tls_settings.as_ref().and_then(|t| t.server_name.clone()))
        .unwrap_or_else(|| server.split(':').next().unwrap_or("localhost").to_string());

    let mut xcfg = xhttp_cfg_from(ss.xhttp_settings.as_ref());
    // 官方 `host` 缺省时请求头的 `Host` 用拨号目标地址（批次 268 实测：外层 host 缺省
    // 时官方发 `Host: 127.0.0.1`，而不是字面 `localhost`）。
    if xcfg.host.as_deref().map(|h| h.is_empty()).unwrap_or(true) {
        xcfg.host = Some(
            split_host_port(server)
                .map(|(h, _)| h.to_string())
                .unwrap_or_else(|_| server.to_string()),
        );
    }
    // xray's `auto` mode: REALITY keeps `stream-one`（配了 `downloadSettings` 则改
    // `stream-up`，因为下载要单独一条 GET 流），其余默认 `packet-up`。
    let mode = if xcfg.mode.is_empty() || xcfg.mode == "auto" {
        if security == "reality" {
            if xcfg.download.is_some() {
                "stream-up".to_string()
            } else {
                "stream-one".to_string()
            }
        } else {
            "packet-up".to_string()
        }
    } else {
        xcfg.mode.clone()
    };
    // `XRAY_BROWSER_DIALER` 下 ws 的出站拨号由页面里的浏览器代做：官方
    // `transport/internet/websocket/dialer.go:106` 在真正的 TCP/TLS 拨号之前就
    // 短路返回，所以这里同样不建连、不套 TLS，直接把 task 交给浏览器。
    if network == "ws" && browser_dialer::active() {
        let protocol = if matches!(security.as_str(), "tls" | "reality") {
            "wss"
        } else {
            "ws"
        };
        let wcfg = ws_cfg_from(ss.ws_settings.as_ref());
        let ws_host = wcfg.host.as_deref().filter(|h| !h.is_empty());
        let uri = browser_dialer::ws_uri(
            protocol,
            ws_host,
            &server_name,
            server,
            &wcfg.path_or_default(),
        );
        // rxray 的 ws 出站目前不发早期数据（官方 `ed` 来自 dialer 上下文），传空。
        let conn = browser_dialer::dial_ws(&uri, &[])
            .await
            .map_err(|e| io::Error::other(format!("browser dialer: {e}")))?;
        return Ok(Transport::Browser(conn));
    }
    // `XRAY_BROWSER_DIALER` 下的 xhttp：官方 `getHTTPClient` 在 REALITY 之外
    // 一律用 `BrowserDialerClient`，连 TCP/TLS 都不建。该 client 的 `OpenStream`
    // 对带 body 的请求直接报「bidirectional streaming…」，所以只有 packet-up 可用。
    if network == "xhttp" && browser_dialer::active() && security != "reality" {
        if mode == "packet-up" {
            let session = xhttp::random_session();
            let secure = matches!(security.as_str(), "tls");
            let conn = xhttp::connect_browser_packet_up(&xcfg, &session, server, secure).await?;
            return Ok(Transport::H2(Box::new(conn)));
        }
        return Err(io::Error::other(
            "bidirectional streaming for browser dialer not implemented yet",
        ));
    }
    // HTTP/3 上的 XHTTP：TLS 由 QUIC 负责，因此不使用外层 TCP/TLS。
    let use_h3 = network == "xhttp" && decide_xhttp_version(ss) == "3";
    let tcp = if use_h3 || network == "kcp" {
        None
    } else {
        let (host, port) = split_host_port(server)?;
        let t = sockopt::dial_tcp(host, port, ss, via).await?;
        t.set_nodelay(true).ok();
        Some(t)
    };
    let stream: Transport = if network == "kcp" {
        let addr: std::net::SocketAddr = server.parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("bad server addr {server}: {e}"),
            )
        })?;
        Transport::Kcp(Box::new(
            kcp::connect(
                addr,
                kcp_cfg_from(ss.kcp_settings.as_ref()),
                via,
                &finalmask_udp::layers_from_chain(
                    &ss.finalmask
                        .as_ref()
                        .map(|f| f.udp.clone())
                        .unwrap_or_default(),
                )
                .map_err(|e| {
                    io::Error::new(io::ErrorKind::InvalidInput, format!("finalmask.udp: {e}"))
                })?,
            )
            .await?,
        ))
    } else if use_h3 {
        let addr: std::net::SocketAddr = server.parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("bad server addr {server}: {e}"),
            )
        })?;
        let pin = ss
            .tls_settings
            .as_ref()
            .and_then(|t| t.pinned_peer_cert_sha256.clone());
        let session = xhttp::random_session();
        let h3_xmux = ss
            .xhttp_settings
            .as_ref()
            .and_then(|x| x.xmux.as_ref())
            .is_some()
            && matches!(mode.as_str(), "stream-one" | "packet-up");
        if h3_xmux {
            return open_xhttp_h3_xmux(
                addr,
                &server_name,
                pin.as_deref(),
                ss,
                &xcfg,
                &mode,
                &session,
                via,
            )
            .await;
        }
        let s3 = match mode.as_str() {
            "packet-up" => {
                http3::connect_packet_up(
                    addr,
                    &server_name,
                    &xcfg,
                    &session,
                    pin.as_deref(),
                    via,
                    ss.quic_params.as_ref(),
                )
                .await?
            }
            "stream-up" => {
                http3::connect_stream_up(
                    addr,
                    &server_name,
                    &xcfg,
                    &session,
                    pin.as_deref(),
                    via,
                    ss.quic_params.as_ref(),
                )
                .await?
            }
            _ => {
                http3::connect(
                    addr,
                    &server_name,
                    &xcfg,
                    pin.as_deref(),
                    via,
                    ss.quic_params.as_ref(),
                )
                .await?
            }
        };
        Transport::H2(Box::new(s3))
    } else {
        let tcp = tcp.expect("tcp socket for non-h3 transports");
        // `finalmask.tcp.fragment` 作用在 TCP 连接本身（TLS/ws 都在它上层），
        // 与官方 `transport/internet/finalmask` 的 wrap 位置一致。
        let addrs = (tcp.local_addr().ok(), tcp.peer_addr().ok());
        // `tcpSettings.header.type=http`：官方由 `transport/internet/raw` 的 Dialer 在
        // 建连后、finalmask 之下包一层（首个 payload 时写出伪装请求头）。
        let base: Transport = if http_obfs_enabled(ss) {
            let req = ss
                .tcp_settings
                .as_ref()
                .and_then(|t| t.header.as_ref())
                .and_then(|h| h.request.as_ref());
            Transport::Obfs(Box::new(raw_http_obfs::HttpObfsStream::with_request(
                Transport::Tcp(tcp),
                true,
                req,
            )))
        } else {
            Transport::Tcp(tcp)
        };
        // `finalmask.tcp` 的整条链在这里一次性包好：官方 `NewFinalMask` 把配置里的
        // 第一项当最外层（`slices.Reverse` 后从内到外 wrap），所以从链尾往前包。
        let (host_part, port_part) = split_host_port(server)?;
        let base = wrap_tcp_mask_chain(
            base,
            ss.finalmask
                .as_ref()
                .map(|f| f.tcp.as_slice())
                .unwrap_or(&[]),
            host_part,
            port_part,
            addrs,
        )
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let stream: Transport = match security.as_str() {
            "reality" => {
                let rs = ss.reality_settings.as_ref().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "missing realitySettings")
                })?;
                let pubkey = parse_reality_pubkey(rs.public_key.as_deref().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "missing reality publicKey")
                })?)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
                let short_id =
                    hex::decode(rs.short_id.clone().unwrap_or_default()).unwrap_or_default();
                let tls = tls13::connect(
                    base,
                    &server_name,
                    Some(tls13::RealityClient {
                        server_pub: pubkey,
                        short_id,
                    }),
                )
                .await?;
                Transport::Tls(tls)
            }
            "tls" => {
                // 普通 TLS 1.3（无 REALITY），与官方 `security: "tls"` 一致。
                // 证书校验统一走 pcs/vcn（官方 26.11.9 已删除 allowInsecure）。
                let policy = match ss.tls_settings.as_ref() {
                    Some(t) => {
                        crate::peer_verify::TlsClientPolicy::from_settings(t, Some(&server_name))
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?
                    }
                    None => Default::default(),
                };
                // 透传 `tlsSettings.alpn`：xhttp over h2 必须在 ClientHello 里通告 `h2`，
                // 否则官方 Go 服务端（alpn=["h2"]）会回退 HTTP/1.1，h2 preface 被拒
                // （commit③ 四象限 D 实测）。空列表时与旧行为一致（不下发 ALPN 扩展）。
                let alpn = ss
                    .tls_settings
                    .as_ref()
                    .map(|t| t.alpn.clone())
                    .unwrap_or_default();
                let tls = tls13::connect_policy(base, &server_name, None, &policy, alpn).await?;
                Transport::Tls(tls)
            }
            // 官方把 `""` 与 `"none"` 都当明文：只有私网/回环/私有域名才允许，
            // 配置期已由 `validate_out_protocol` 挡住公网地址。
            "" | "none" => base,
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("security {other} not implemented"),
                ))
            }
        };

        let mut stream: Transport = stream;
        if network == "ws" {
            let mut wcfg = ws_cfg_from(ss.ws_settings.as_ref());
            // 官方 `dialer.go`：握手 Host 取 `wsSettings.Host` → `tlsSettings.serverName`
            // → 目标地址（不带端口）。原来兜底写死 `localhost`，与官方抓包不一致。
            if wcfg.host.is_none() {
                wcfg.host = Some(if server_name.is_empty() {
                    host_part.to_string()
                } else {
                    server_name.clone()
                });
            }
            if wcfg.ed > 0 {
                // 官方 `dialer.go` 的 `delayDialConn`：`ed > 0` 时**先不建 ws**，
                // 等上层第一次 Write，把那一段（≤ `ed` 字节）塞进
                // `Sec-WebSocket-Protocol` 当作 0-RTT 早期数据，握手才真正发出。
                // 这里用 duplex 桥接：后台任务等首段字节 → 带早期数据握手 → 双向搬运。
                // 首段取一次 `read` 的结果（官方也只取首个 Write 的缓冲），不攒满 `ed`。
                let ed = wcfg.ed as usize;
                let (client_side, mut bridge) = tokio::io::duplex(64 * 1024);
                tokio::spawn(async move {
                    use tokio::io::AsyncReadExt;
                    let mut first = vec![0u8; ed];
                    let n = match bridge.read(&mut first).await {
                        Ok(n) => n,
                        Err(_) => return,
                    };
                    let early = first.get(..n).filter(|s| !s.is_empty());
                    let mut inner = match ws::connect_with_early(stream, &wcfg, early).await {
                        Ok(s) => s,
                        // 握手失败：直接收掉 duplex，上层读写看到 EOF（官方由 Write 上报错）。
                        Err(_) => return,
                    };
                    let _ = tokio::io::copy_bidirectional(&mut bridge, &mut inner).await;
                });
                stream = Transport::WsEd(Box::new(client_side));
            } else {
                stream = Transport::Ws(Box::new(ws::connect(stream, &wcfg).await?));
            }
        } else if network == "httpupgrade" {
            let mut wcfg = ws_cfg_from(ss.httpupgrade_settings.as_ref());
            wcfg.path = httpupgrade_path(ss.httpupgrade_settings.as_ref());
            if wcfg.host.is_none() {
                wcfg.host = Some(if server_name.is_empty() {
                    host_part.to_string()
                } else {
                    server_name.clone()
                });
            }
            // 官方 #7511：握手时多读进来的字节要留在读侧，包一层 `Prefixed`。
            stream = Transport::Hung(Box::new(
                ws::connect_httpupgrade(stream, &wcfg, None).await?,
            ));
        } else if matches!(network.as_str(), "grpc" | "gun") {
            let service = ss
                .grpc_settings
                .as_ref()
                .and_then(|g| g.service_name.clone())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| "GunService".to_string());
            let g = ss.grpc_settings.as_ref();
            let authority = g
                .and_then(|x| x.authority.clone())
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| server.to_string());
            let user_agent = g
                .and_then(|x| x.user_agent.clone())
                .filter(|v| !v.is_empty());
            stream = Transport::H2(Box::new(
                grpc::connect(stream, &authority, &service, user_agent.as_deref()).await?,
            ));
        } else if network == "xhttp" {
            let session = xhttp::random_session();
            // 传输跑在 TLS/REALITY 上时就切到 HTTP/2——但要不要用 h2 取决于**握手实际协商出的
            // ALPN**。配置里不写 `tlsSettings.alpn` 时本端不发 ALPN 扩展，Go 服务端按 HTTP/1.1
            // 处理；此时若仍按 h2 发 preface，服务端不会回帧，连接一路挂到超时（实测同一份
            // 配置官方 204 / rxray 超时）。官方 `splithttp` 的判定同样是「谈成 h2 才用 h2」。
            let negotiated_alpn = match &stream {
                Transport::Tls(t) => t.alpn().map(|a| a.to_string()),
                _ => None,
            };
            let use_h2 = decide_xhttp_version(ss) == "2"
                && native_tls_h2(security.as_str(), negotiated_alpn.as_deref());
            let use_xmux = use_h2
                && ss
                    .xhttp_settings
                    .as_ref()
                    .and_then(|x| x.xmux.as_ref())
                    .is_some()
                && matches!(mode.as_str(), "stream-one" | "packet-up");
            if use_xmux {
                stream = open_xhttp_h2_xmux(server, ss, &xcfg, &mode, &session, via).await?;
            }
            let h2stream = if use_xmux {
                // 上面已经构造好了
                return Ok(stream);
            } else {
                match (mode.as_str(), use_h2) {
                    ("packet-up", true) => {
                        http2::connect_packet_up(stream, &xcfg, &session).await?
                    }
                    ("stream-up", true) => {
                        http2::connect_stream_up(stream, &xcfg, &session).await?
                    }
                    ("packet-up", false) => {
                        // 上行每片是独立 POST：TLS/REALITY 下必须重新握手同一份安全层，
                        // 否则明文 POST 打在 TLS 端口上直接失败（官方 `httpClient` 同理）。
                        if matches!(security.as_str(), "tls" | "reality") {
                            let dial = {
                                let ss = ss.clone();
                                let server = server.to_string();
                                move || -> std::pin::Pin<
                                Box<dyn std::future::Future<Output = io::Result<Transport>> + Send>,
                            > {
                                let ss = ss.clone();
                                let server = server.clone();
                                Box::pin(async move { open_xhttp_conn(&server, &ss, via).await })
                            }
                            };
                            xhttp::connect_packet_up_with(stream, &xcfg, &session, dial).await?
                        } else {
                            xhttp::connect_packet_up(stream, &xcfg, &session, server).await?
                        }
                    }
                    ("stream-up", false) => {
                        // TLS/REALITY 下 stream-up 的下行是一条独立连接，必须重新握手
                        // 同一份安全层（官方的 `httpClient2` 也是新建传输）。
                        let down: Option<Transport> =
                            if matches!(security.as_str(), "tls" | "reality") {
                                Some(open_xhttp_conn(server, ss, via).await?)
                            } else {
                                None
                            };
                        xhttp::connect_stream_up(stream, &xcfg, &session, server, down).await?
                    }
                    _ if use_h2 => http2::connect(stream, &xcfg).await?,
                    _ => xhttp::connect(stream, &xcfg, &session).await?,
                }
            };
            stream = Transport::H2(Box::new(h2stream));
        }
        stream
    };
    Ok(stream)
}

pub(crate) struct MuxPoolEntry {
    pub(crate) worker: std::sync::Arc<mux::Worker>,
}

pub(crate) type MuxPool = std::sync::OnceLock<
    tokio::sync::Mutex<std::collections::HashMap<String, Vec<std::sync::Arc<MuxPoolEntry>>>>,
>;

pub(crate) static MUX_POOL: MuxPool = std::sync::OnceLock::new();

pub(crate) fn mux_pool(
) -> &'static tokio::sync::Mutex<std::collections::HashMap<String, Vec<std::sync::Arc<MuxPoolEntry>>>>
{
    MUX_POOL.get_or_init(|| tokio::sync::Mutex::new(std::collections::HashMap::new()))
}

pub(crate) fn mux_pool_key(
    server: &str,
    uuid: &[u8; 16],
    flow: Option<&str>,
    ss: &StreamSettings,
    via: Option<std::net::IpAddr>,
) -> String {
    let id: String = uuid.iter().map(|b| format!("{b:02x}")).collect();
    format!("{server}|{id}|{}|{:?}|via={via:?}", flow.unwrap_or(""), ss)
}

/// 复用已有的多路复用 worker，或新拨一条并放进池里。
/// mux 池的按 key 串行锁：官方 `IncrementalWorkerPicker.pickInternal` 在持锁期间完成
/// 「找空闲 worker / 建新 worker」，新建的 worker 先入池再拨号，因此并发请求不会各自
/// 拨一条载波。本仓拨号发生在 acquire 内部，用同粒度的 key 锁把这一段串起来，
/// 保证并发会话共用同一条载波、载波数与官方一致。
fn mux_key_lock(key: &str) -> std::sync::Arc<tokio::sync::Mutex<()>> {
    static LOCKS: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<String, std::sync::Arc<tokio::sync::Mutex<()>>>>,
    > = std::sync::OnceLock::new();
    let map = LOCKS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
    std::sync::Arc::clone(g.entry(key.to_string()).or_default())
}

/// 载波能否再承载一个新会话（官方 `ClientWorker.TryAdmit` 的拒绝条件取反）：
/// 存活、`active < MaxInnerConns`、`count < MaxReuseTimes`（0 表示不限）。
/// 官方不再有「载波寿命」这种上限，所以这里不按创建时间淘汰。
pub(crate) fn mux_can_reuse(
    alive: bool,
    active: usize,
    count: u32,
    inner_conns: usize,
    reuse_times: u32,
) -> bool {
    alive && (inner_conns == 0 || active < inner_conns) && (reuse_times == 0 || count < reuse_times)
}

/// mux 载波拨号时官方打的两行客户端日志。官方 mux 工厂用新建的 ctx（没有 conn id），
/// 所以这两行**不带** `[id]` 前缀；协议之间的先后顺序与文案按实测：
/// vless/vmess/ss/trojan 先 `dialing TCP to tcp:<server>` 再 `tunneling request`，
/// ss2022 反过来；ss 的 via 文本是 `TCP:<server>`，其余是 `<server>`。
/// `dialing` 只对 tcp/raw 传输出现（官方只有 tcp dialer 打这行）。
fn log_mux_carrier_dial(server: &str, ss: &StreamSettings) {
    if !crate::app::serve::net_is_plain_tcp(ss.network.as_deref().unwrap_or(""), ss) {
        return;
    }
    crate::log_line(
        crate::LogLevel::Info,
        &format!("transport/internet/raw: dialing TCP to tcp:{server}"),
    );
    // 官方 `transport/internet/system_dialer.go` 的 `dialing to`（Debug，同样不带 id）。
    crate::log_line(
        crate::LogLevel::Debug,
        &format!("transport/internet: dialing to tcp:{server}"),
    );
}

/// mux 载波的拨号失败行为：官方载波建立走的是出站自己的 `process`（`proxy/vless/outbound`），
/// 里面套着 `retry.ExponentialBackoff(5, 200)`，所以载波连不上同样重试 5 次，
/// 每次尝试重打两行 dial 日志，5 次都失败后错误链是
/// `failed to find an available destination > common/retry: [...] > common/retry: all retry attempts failed`
/// （再由出站层包 `failed to process outbound traffic`）。
///
/// 26.12.22 实测：这条路径上**没有**任何 `proxy/vless/multiplex:` 行——`dispatching request to`
/// 只在子流 admission 成功后由 `fetchInput` 打，载波都没建起来时不会出现。
async fn mux_carrier_retry<T, F, Fut>(attempt: F) -> io::Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = io::Result<T>>,
{
    crate::proto::send_through::retry_with(5, 200, attempt)
        .await
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("failed to find an available destination > {e}"),
            )
        })
}

/// 载波建立时的 `tunneling request` 行。26.12.22 实测：官方打的是**出站 server**
/// （`tunneling request to tcp:127.0.0.1:19994 via 127.0.0.1:19994`），不是请求头里
/// 真正的目标 `v1.mux.cool:9527`——`v1.mux.cool` 只出现在服务端入站的 `received request for`。
fn log_mux_carrier_tunnel(pkg: &str, dest: &str, via_text: &str) {
    crate::log_line(
        crate::LogLevel::Info,
        &format!("{pkg}: tunneling request to tcp:{dest} via {via_text}"),
    );
}

/// mux 载波按「官方出站 process」的方式拨号：重试 + 每次尝试打两行 dial 日志 + 官方错误链。
async fn retry_mux_carrier(
    server: &str,
    ss: &StreamSettings,
    via: Option<std::net::IpAddr>,
) -> io::Result<Transport> {
    let dest = server.to_string();
    let ss2 = ss.clone();
    mux_carrier_retry(|| {
        let dest = dest.clone();
        let ss2 = ss2.clone();
        log_mux_carrier_dial(&dest, &ss2);
        async move {
            match open_transport(&dest, &ss2, via).await {
                Ok(t) => Ok(t),
                // 官方 `transport/internet/raw` 的 Dial 对系统拨号错误再包一层
                // `transport/internet/raw: failed to dial to dest > dial tcp ...`。
                Err(e) if e.raw_os_error().is_some() => Err(io::Error::new(
                    e.kind(),
                    crate::proto::send_through::go_dial_err_wrapped(&dest, &e),
                )),
                Err(e) => Err(e),
            }
        }
    })
    .await
}

pub(crate) async fn mux_acquire(
    server: &str,
    uuid: &[u8; 16],
    flow: Option<&str>,
    ss: &StreamSettings,
    concurrency: usize,
    // `settings.multiplex.maxReuseTimes`（0 = 不限）：池选择时按 count 判上限。
    max_reuse_times: u32,
    via: Option<std::net::IpAddr>,
    // vless 出站开了 VLESS Encryption 时，mux 的载波也要先过 enc 层
    // （官方 `proxy/vless/outbound` 先 `ClientInstance.Handshake`，再写 mux 请求）。
    enc: Option<&VlessEncSpec>,
    // 池的名字空间：TCP 走 `"mux"`，`xudpConcurrency > 0` 的 UDP 走 `"xudp"`。
    // 官方 `h.mux` / `h.xudp` 是**两个独立的管理器**（各自的载波池与并发上限），
    // 混用一个池会让 UDP 会话占掉 TCP 的载波余量，载波条数与归属都和官方不同。
    scope: &str,
) -> io::Result<std::sync::Arc<mux::Worker>> {
    let key = format!("{scope}|{}", mux_pool_key(server, uuid, flow, ss, via));
    let key_lock = mux_key_lock(&key);
    let _key_guard = key_lock.lock().await;
    {
        let pool = mux_pool().lock().await;
        if let Some(list) = pool.get(&key) {
            for entry in list {
                if mux_can_reuse(
                    entry.worker.is_alive(),
                    entry.worker.active(),
                    entry.worker.count(),
                    concurrency,
                    max_reuse_times,
                ) {
                    return Ok(std::sync::Arc::clone(&entry.worker));
                }
            }
        }
    }

    let mut stream = retry_mux_carrier(server, ss, via).await?;
    if let Some(spec) = enc {
        let inst = enc_client_for(spec)?;
        let conn = {
            let mut g = inst.lock().await;
            g.handshake(stream, true)
                .await
                .map_err(|e| io::Error::new(e.kind(), format!("vless enc: {e}")))?
        };
        let (plain, enc_side) = tokio::io::duplex(crate::app::policy::pipe_capacity(0));
        tokio::spawn(async move {
            let _ = vless_enc::pump(conn, enc_side).await;
        });
        stream = Transport::Enc(plain);
    }
    // 载波本端/对端地址：裸 TCP 与 TLS 底层拿得到，ws 等再封装一层后取不到（传 None 不打）。
    let carrier = carrier_fail(&stream, "proxy/vless/outbound", true);
    vless::write_mux_request(&mut stream, uuid, flow).await?;
    log_mux_carrier_tunnel("proxy/vless/outbound", server, server);
    let skip = if flow == Some("xtls-rprx-vision") {
        0
    } else {
        2
    };
    let stream = wrap_vision_mux_carrier(stream, uuid, flow);
    let worker = mux::Worker::new_with_carrier(stream, skip, carrier).await?;
    let mut pool = mux_pool().lock().await;
    let list = pool.entry(key).or_default();
    list.retain(|e| e.worker.is_alive());
    list.push(std::sync::Arc::new(MuxPoolEntry {
        worker: std::sync::Arc::clone(&worker),
    }));
    Ok(worker)
}

/// 从传输层取裸 TCP 载波的本端 / 对端地址：`Transport::Tcp` 直接问 socket，
/// `Transport::Tls` 用它握手前记下的底层地址（官方在 TLS 载波上打的也是底层 socket 地址）。
/// ws / httpupgrade / grpc 这类再往上封装的传输取不到，返回 `None`，也就不打那一行。
fn carrier_addrs(stream: &Transport) -> Option<(String, String)> {
    match stream {
        Transport::Tcp(t) => match (t.local_addr(), t.peer_addr()) {
            (Ok(l), Ok(p)) => Some((l.to_string(), p.to_string())),
            _ => None,
        },
        Transport::Tls(t) => t.carrier_addrs(),
        _ => None,
    }
}

/// 与该载波配套的 `CarrierFail`：`pkg` 是官方日志里那一段包名，`nested` 决定是否带
/// `failed to transfer request payload`（vless、trojan 带，vmess、shadowsocks 不带）。
fn carrier_fail(stream: &Transport, pkg: &str, nested: bool) -> Option<mux::CarrierFail> {
    carrier_addrs(stream).map(|(local, peer)| mux::CarrierFail {
        pkg: pkg.to_string(),
        local,
        peer,
        nested,
    })
}

/// 与 `mux_acquire` 相同，但 worker 连接是 VMess 的：mux
/// 请求跑在 `command = 0x03`、host 为 `v1.mux.cool` 上，带帧的
/// body 由 `vmess_stream` 适配成字节流。
pub(crate) async fn mux_acquire_vmess(
    server: &str,
    uuid: &[u8; 16],
    ss: &StreamSettings,
    security: u8,
    experiments: Option<String>,
    concurrency: usize,
    max_reuse_times: u32,
    via: Option<std::net::IpAddr>,
    scope: &str,
) -> io::Result<std::sync::Arc<mux::Worker>> {
    let key = format!(
        "{scope}|vmess|{}|{}",
        mux_pool_key(server, uuid, None, ss, via),
        security
    );
    let key_lock = mux_key_lock(&key);
    let _key_guard = key_lock.lock().await;
    {
        let pool = mux_pool().lock().await;
        if let Some(list) = pool.get(&key) {
            for entry in list {
                if mux_can_reuse(
                    entry.worker.is_alive(),
                    entry.worker.active(),
                    entry.worker.count(),
                    concurrency,
                    max_reuse_times,
                ) {
                    return Ok(std::sync::Arc::clone(&entry.worker));
                }
            }
        }
    }

    let mut stream = retry_mux_carrier(server, ss, via).await?;
    let cmd_key = crate::vmess::cmd_key(uuid);
    let option = crate::vmess::body_option(security, experiments.as_deref());
    let keys = crate::vmess::client_handshake(
        &mut stream,
        &cmd_key,
        mux::MUX_COOL_HOST,
        mux::MUX_COOL_PORT,
        security,
        option,
        crate::vmess::CMD_MUX,
    )
    .await?;
    // vmess 载波的收尾文案没有 `failed to transfer request payload` 这一段（实测）。
    let carrier = carrier_fail(&stream, "proxy/vmess/outbound", false);
    log_mux_carrier_tunnel("proxy/vmess/outbound", server, server);
    let framed = vmess_stream::VmessStream::spawn(stream, &keys, security, option)?;
    let worker =
        mux::Worker::new_with_carrier(Transport::Vmess(Box::new(framed)), 0, carrier).await?;
    let mut pool = mux_pool().lock().await;
    let list = pool.entry(key).or_default();
    list.retain(|e| e.worker.is_alive());
    list.push(std::sync::Arc::new(MuxPoolEntry {
        worker: std::sync::Arc::clone(&worker),
    }));
    Ok(worker)
}

/// Vision（`xtls-rprx-vision`）载波的读侧包装：官方两端各自在**首次写出**时把
/// 用户 uuid 写在块头前面（`proxy/proxy.go` 的 `XtlsPadding(..., &writeOnceUserUUID, ...)`），
/// 之后是 `cmd|contentLen|paddingLen|content|padding` 的块流，直到 `CommandPaddingDirect`
/// 或 `CommandPaddingEnd` 转裸流。mux 载波（cone 专用连接 / `settings.multiplex`）与 TCP
/// 出站共用同一套剥填充逻辑，这里照搬 `serve.rs` 的处理。
pub(crate) fn wrap_vision_mux_carrier(
    stream: Transport,
    uuid: &[u8; 16],
    flow: Option<&str>,
) -> Transport {
    if flow != Some("xtls-rprx-vision") {
        return stream;
    }
    let flag = match &stream {
        Transport::Tls(t) => {
            t.set_vision_uuid(*uuid);
            Some(t.raw_downlink_flag())
        }
        _ => None,
    };
    // 官方下行顺序：先是 VLESS 响应头那 2 字节，再是带 uuid 的填充块；所以 ack 的 2
    // 字节必须由本层先剥，`mux::Worker` 的 skip 对 Vision 载波要置 0。
    let mut reader = crate::vision::UnpadReader::new(stream, *uuid);
    if let Some(flag) = flag {
        reader = reader.with_raw_downlink(flag);
    }
    Transport::Vision(Box::new(reader))
}

/// 官方 `proxy/vless/outbound` 的默认 cone 行为（`XRAY_CONE != "true"` 时开启）：
/// UDP 请求（53/443 端口除外）会被改写成到 `v1.mux.cool:666` 的 mux 请求，
/// 连接**不复用**——每个 UDP 目标一条专用连接，承载一帧一个数据报的 xudp 会话。
/// VLESS 的 mux 请求头与端口无关，所以线上与普通 mux 请求同形。
pub(crate) async fn mux_dedicated_vless(
    server: &str,
    uuid: &[u8; 16],
    flow: Option<&str>,
    ss: &StreamSettings,
    via: Option<std::net::IpAddr>,
    enc: Option<&VlessEncSpec>,
) -> io::Result<std::sync::Arc<mux::Worker>> {
    let mut stream = open_transport(server, ss, via).await?;
    if let Some(spec) = enc {
        let inst = enc_client_for(spec)?;
        let conn = {
            let mut g = inst.lock().await;
            g.handshake(stream, true)
                .await
                .map_err(|e| io::Error::new(e.kind(), format!("vless enc: {e}")))?
        };
        let (plain, enc_side) = tokio::io::duplex(crate::app::policy::pipe_capacity(0));
        tokio::spawn(async move {
            let _ = vless_enc::pump(conn, enc_side).await;
        });
        stream = Transport::Enc(plain);
    }
    vless::write_mux_request(&mut stream, uuid, flow).await?;
    let skip = if flow == Some("xtls-rprx-vision") {
        0
    } else {
        2
    };
    let stream = wrap_vision_mux_carrier(stream, uuid, flow);
    mux::Worker::new(stream, skip).await
}

/// 同 [`mux_dedicated_vless`]，但载波是 VMess 的（`CMD_MUX` + `v1.mux.cool`），
/// 每个 UDP 目标一条专用连接。
pub(crate) async fn mux_dedicated_vmess(
    server: &str,
    uuid: &[u8; 16],
    ss: &StreamSettings,
    security: u8,
    experiments: Option<String>,
    via: Option<std::net::IpAddr>,
) -> io::Result<std::sync::Arc<mux::Worker>> {
    let mut stream = open_transport(server, ss, via).await?;
    let cmd_key = crate::vmess::cmd_key(uuid);
    let option = crate::vmess::body_option(security, experiments.as_deref());
    let keys = crate::vmess::client_handshake(
        &mut stream,
        &cmd_key,
        mux::MUX_COOL_HOST,
        mux::MUX_COOL_PORT,
        security,
        option,
        crate::vmess::CMD_MUX,
    )
    .await?;
    let framed = vmess_stream::VmessStream::spawn(stream, &keys, security, option)?;
    mux::Worker::new(Transport::Vmess(Box::new(framed)), 0).await
}

/// 与 `mux_acquire` 相同，但 worker 连接是 trojan 的：官方 mux 客户端一律把
/// 首个请求写成「到 `v1.mux.cool:9527` 的普通 CONNECT」，之后才是 smux 帧，
/// 所以载波连接要先写一份 trojan 请求头（目标即 mux 分发器）。
pub(crate) async fn mux_acquire_trojan(
    server: &str,
    password: &str,
    ss: &StreamSettings,
    concurrency: usize,
    max_reuse_times: u32,
    via: Option<std::net::IpAddr>,
    scope: &str,
) -> io::Result<std::sync::Arc<mux::Worker>> {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    std::hash::Hash::hash(password, &mut hasher);
    let key = format!(
        "{scope}|trojan|{}|{}",
        mux_pool_key(server, &[0u8; 16], None, ss, via),
        std::hash::Hasher::finish(&hasher)
    );
    let key_lock = mux_key_lock(&key);
    let _key_guard = key_lock.lock().await;
    {
        let pool = mux_pool().lock().await;
        if let Some(list) = pool.get(&key) {
            for entry in list {
                if mux_can_reuse(
                    entry.worker.is_alive(),
                    entry.worker.active(),
                    entry.worker.count(),
                    concurrency,
                    max_reuse_times,
                ) {
                    return Ok(std::sync::Arc::clone(&entry.worker));
                }
            }
        }
    }

    let mut stream = retry_mux_carrier(server, ss, via).await?;
    crate::trojan::write_request(
        &mut stream,
        password,
        mux::MUX_COOL_HOST,
        mux::MUX_COOL_PORT,
    )
    .await?;
    // trojan 载波是 TLS 封装，官方那一行打的是底层 socket 地址；文案带 nested 段（实测）。
    let carrier = carrier_fail(&stream, "proxy/trojan", true);
    log_mux_carrier_tunnel("proxy/trojan", server, server);
    // trojan 载波没有 vless 那种 2 字节响应头，skip = 0。
    let worker = mux::Worker::new_with_carrier(stream, 0, carrier).await?;
    let mut pool = mux_pool().lock().await;
    let list = pool.entry(key).or_default();
    list.retain(|e| e.worker.is_alive());
    list.push(std::sync::Arc::new(MuxPoolEntry {
        worker: std::sync::Arc::clone(&worker),
    }));
    Ok(worker)
}

/// socks/http 出站开启 `mux` 时的载波：拨到服务端、按该出站自己的握手方式建一条到
/// `v1.mux.cool:9527` 的隧道（两者都没有响应头，skip = 0），再在其上建 worker。
/// 官方把这件事放在 `mux.DialingWorkerFactory` 里，对任何 `MuxEnabled` 出站一视同仁。
pub(crate) async fn mux_acquire_hop(
    hop: &crate::sockopt::DialerHop,
    concurrency: usize,
    max_reuse_times: u32,
    scope: &str,
) -> io::Result<std::sync::Arc<mux::Worker>> {
    let key = format!(
        "{scope}|hop|{:?}|{}|{}|{}",
        hop.kind,
        hop.addr,
        hop.user.as_deref().unwrap_or(""),
        hop.pass.as_deref().unwrap_or("")
    );
    let key_lock = mux_key_lock(&key);
    let _key_guard = key_lock.lock().await;
    {
        let pool = mux_pool().lock().await;
        if let Some(list) = pool.get(&key) {
            for entry in list {
                if mux_can_reuse(
                    entry.worker.is_alive(),
                    entry.worker.active(),
                    entry.worker.count(),
                    concurrency,
                    max_reuse_times,
                ) {
                    return Ok(std::sync::Arc::clone(&entry.worker));
                }
            }
        }
    }
    // 官方这条路径同样过 `transport/internet/raw` 的 Dialer：真正拨号那一行在 info 打，
    // 且不带 session id（dialer 的 ctx 没有会话）。池命中复用时不重复打。
    crate::log_line(
        crate::LogLevel::Info,
        &format!(
            "transport/internet/raw: dialing TCP to tcp:{}",
            crate::logsink::fmt_hp(&hop.addr)
        ),
    );
    let stream =
        crate::app::socksout::dial_via_dialer_hop(hop, mux::MUX_COOL_HOST, mux::MUX_COOL_PORT)
            .await?;
    // 载波是到上游 socks/http 服务器的裸 TCP，官方写失败时打 `proxy/socks` / `proxy/http`
    // 的收尾行（都不带 `failed to transfer request payload` 段，实测 socks）。
    let pkg = match hop.kind {
        crate::sockopt::DialerHopKind::Socks => "proxy/socks",
        _ => "proxy/http",
    };
    let carrier = match (stream.local_addr(), stream.peer_addr()) {
        (Ok(l), Ok(p)) => Some(mux::CarrierFail {
            pkg: pkg.to_string(),
            local: l.to_string(),
            peer: p.to_string(),
            nested: false,
        }),
        _ => None,
    };
    let worker = mux::Worker::new_with_carrier(stream, 0, carrier).await?;
    let mut pool = mux_pool().lock().await;
    let list = pool.entry(key).or_default();
    list.retain(|e| e.worker.is_alive());
    list.push(std::sync::Arc::new(MuxPoolEntry {
        worker: std::sync::Arc::clone(&worker),
    }));
    Ok(worker)
}

/// 与 `mux_acquire` 相同，但 worker 连接是 shadowsocks 的（经典 AEAD 与 2022 都支持）。
/// 官方 mux 客户端对 shadowsocks 出站同样生效：首个请求就是一条到
/// `v1.mux.cool:9527` 的普通隧道（ss 没有响应头），之后才是 smux 帧。
pub(crate) async fn mux_acquire_ss(
    server: &str,
    method: &SsMethod,
    password: &str,
    concurrency: usize,
    max_reuse_times: u32,
    via: Option<std::net::IpAddr>,
    scope: &str,
) -> io::Result<std::sync::Arc<mux::Worker>> {
    let ss = StreamSettings::default();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    std::hash::Hash::hash(password, &mut hasher);
    let key = format!(
        "{scope}|ss|{}|{}|{:?}",
        mux_pool_key(server, &[0u8; 16], None, &ss, via),
        std::hash::Hasher::finish(&hasher),
        method
    );
    let key_lock = mux_key_lock(&key);
    let _key_guard = key_lock.lock().await;
    {
        let pool = mux_pool().lock().await;
        if let Some(list) = pool.get(&key) {
            for entry in list {
                if mux_can_reuse(
                    entry.worker.is_alive(),
                    entry.worker.active(),
                    entry.worker.count(),
                    concurrency,
                    max_reuse_times,
                ) {
                    return Ok(std::sync::Arc::clone(&entry.worker));
                }
            }
        }
    }

    let v2022 = matches!(method, SsMethod::V2022(_));
    // 载波上的 `tunneling request` 行与普通 ss 出站同一套文案（2022 裸地址、经典带 `TCP:`）。
    let (ss_carrier_pkg, ss_carrier_via) =
        crate::app::serve::ss_tunneling_via(v2022, "TCP", server);
    if v2022 {
        log_mux_carrier_tunnel(ss_carrier_pkg, server, &ss_carrier_via);
    }
    log_mux_carrier_dial(server, &ss);
    let (host, port) = split_host_port(server)?;
    let tcp = crate::sockopt::dial_tcp(host, port, &ss, via).await?;
    tcp.set_nodelay(true).ok();
    // ss 的载波是裸 TCP：这里取本端/对端地址供写失败时补官方那行。两种实现文案不同：
    // 经典是 `proxy/shadowsocks: connection ends > write tcp ...`（不带 payload 段），
    // 2022 是 `proxy/shadowsocks_2022: connection ends > write tcp ...`（同样不带，实测）。
    let carrier_ss = match (tcp.local_addr(), tcp.peer_addr()) {
        (Ok(l), Ok(p)) => Some(mux::CarrierFail {
            pkg: if v2022 {
                "proxy/shadowsocks_2022"
            } else {
                "proxy/shadowsocks"
            }
            .to_string(),
            local: l.to_string(),
            peer: p.to_string(),
            nested: false,
        }),
        _ => None,
    };
    // ss 的 salt / AEAD tag 只有 socket 层看得到，和前台的 ss 出站一致地套计数。
    let tcp =
        crate::stats::outbound_meter(tcp, &crate::logsink::default_out_tag().unwrap_or_default());
    let mut stream: crate::app::stream::SsStream<_> = match method {
        SsMethod::Legacy(m) => crate::app::stream::SsStream::Legacy(
            crate::shadowsocks::client(tcp, *m, password).await?,
        ),
        SsMethod::V2022(m) => {
            crate::app::stream::SsStream::V2022(crate::ss2022::client_chain(tcp, *m, password)?)
        }
    };
    stream
        .write_request_header(mux::MUX_COOL_HOST, mux::MUX_COOL_PORT, &[])
        .await?;
    if !v2022 {
        log_mux_carrier_tunnel(ss_carrier_pkg, server, &ss_carrier_via);
    }
    let worker = mux::Worker::new_with_carrier(stream, 0, carrier_ss).await?;
    let mut pool = mux_pool().lock().await;
    let list = pool.entry(key).or_default();
    list.retain(|e| e.worker.is_alive());
    list.push(std::sync::Arc::new(MuxPoolEntry {
        worker: std::sync::Arc::clone(&worker),
    }));
    Ok(worker)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::config::{
        KcpBufferSize, KcpSettings, StreamSettings, TlsSettings, WsSettings,
    };
    use serde_json::json;

    fn tls(v: serde_json::Value) -> TlsSettings {
        serde_json::from_value(v).expect("TlsSettings 反序列化")
    }

    fn stream(v: serde_json::Value) -> StreamSettings {
        serde_json::from_value(v).expect("StreamSettings 反序列化")
    }

    #[test]
    fn out_tls_build_accepts_plain_and_known_fingerprints() {
        assert!(check_out_tls_build(&tls(json!({}))).is_ok(), "无证书无指纹");
        assert!(check_out_tls_build(&tls(json!({"fingerprint": "chrome"}))).is_ok());
        assert!(
            check_out_tls_build(&tls(json!({"fingerprint": "CHROME"}))).is_ok(),
            "指纹大小写不敏感"
        );
        assert!(check_out_tls_build(&tls(json!({"fingerprint": "unsafe"}))).is_ok());
        assert!(check_out_tls_build(&tls(json!({"fingerprint": "hellogolang"}))).is_ok());
        assert!(
            check_out_tls_build(&tls(json!({"fingerprint": ""}))).is_ok(),
            "空串跳过校验"
        );
        assert!(check_out_tls_build(&tls(json!({
            "certificates": [{"certificate": ["TUlJQ0VUQ0NBcmVnQXdJQkFnSUJBVEFOQmdrcWhraUc5dzBC"]}]
        })))
        .is_ok());
    }

    #[test]
    fn out_tls_build_rejects_empty_cert_and_unknown_fingerprint() {
        let err = check_out_tls_build(&tls(json!({"certificates": [{}]}))).unwrap_err();
        assert_eq!(
            err,
            "infra/conf: failed to parse certificate > infra/conf: both file and bytes are empty."
        );

        // 给了空字节数组等价于没给。
        let err =
            check_out_tls_build(&tls(json!({"certificates": [{"certificate": []}]}))).unwrap_err();
        assert!(err.contains("both file and bytes are empty"), "{err}");

        let err = check_out_tls_build(&tls(json!({
            "certificates": [{"certificateFile": "/nonexistent/rxray-cert.pem"}]
        })))
        .unwrap_err();
        assert_eq!(
            err,
            "infra/conf: failed to parse certificate > open /nonexistent/rxray-cert.pem: no such file or directory"
        );

        let err = check_out_tls_build(&tls(json!({"fingerprint": "Netscape"}))).unwrap_err();
        assert_eq!(err, "infra/conf: unknown \"fingerprint\": netscape");

        // 证书问题先于指纹报出（官方检查顺序）。
        let err = check_out_tls_build(&tls(json!({
            "certificates": [{}],
            "fingerprint": "bogus"
        })))
        .unwrap_err();
        assert!(
            err.starts_with("infra/conf: failed to parse certificate"),
            "{err}"
        );
    }

    #[test]
    fn kcp_cfg_mapping_keeps_defaults_for_zero_and_none() {
        let d = kcp_cfg_from(None);
        assert_eq!((d.mtu, d.tti, d.uplink, d.downlink), (1350, 50, 5, 20));
        assert_eq!(d.write_buffer, 2 * 1024 * 1024);
        assert_eq!(d.cwnd_multiplier, 1);
        assert!(!d.congestion);

        let s: KcpSettings = serde_json::from_value(json!({
            "mtu": 1200,
            "tti": 20,
            "uplinkCapacity": 9,
            "downlinkCapacity": 30,
            "writeBuffer": {"size": 4096},
            "cwndMultiplier": 3,
            "congestion": true,
        }))
        .unwrap();
        let c = kcp_cfg_from(Some(&s));
        assert_eq!((c.mtu, c.tti, c.uplink, c.downlink), (1200, 20, 9, 30));
        assert_eq!(c.write_buffer, 4096);
        assert_eq!(c.cwnd_multiplier, 3);
        assert!(c.congestion);

        // 0 视为未设置：writeBuffer.size=0 与 cwndMultiplier=0 都保留默认。
        let zero = KcpSettings {
            write_buffer: Some(KcpBufferSize { size: 0 }),
            cwnd_multiplier: Some(0),
            ..Default::default()
        };
        let c = kcp_cfg_from(Some(&zero));
        assert_eq!(c.write_buffer, 2 * 1024 * 1024);
        assert_eq!(c.cwnd_multiplier, 1);
    }

    #[test]
    fn ws_cfg_mapping() {
        let d = ws_cfg_from(None);
        assert_eq!(d.path, "");
        assert_eq!(d.host, None);
        assert!(d.headers.is_empty());

        let w: WsSettings = serde_json::from_value(json!({
            "path": "/ray",
            "host": "cdn.example.com",
            "headers": {"X-Test": "1"}
        }))
        .unwrap();
        let c = ws_cfg_from(Some(&w));
        assert_eq!(c.path, "/ray");
        assert_eq!(c.host.as_deref(), Some("cdn.example.com"));
        assert_eq!(c.headers, vec![("X-Test".to_string(), "1".to_string())]);
    }

    #[test]
    fn server_name_precedence() {
        let plain = StreamSettings::default();
        assert_eq!(tls_server_name("example.com:443", &plain), "example.com");
        assert_eq!(tls_server_name("example.com", &plain), "example.com");
        assert_eq!(tls_server_name("", &plain), "");

        let with_tls = stream(json!({"tlsSettings": {"serverName": "tls.example"}}));
        assert_eq!(tls_server_name("example.com:443", &with_tls), "tls.example");

        // REALITY 的 serverName 优先于 tlsSettings。
        let both = stream(json!({
            "tlsSettings": {"serverName": "tls.example"},
            "realitySettings": {"serverName": "reality.example"}
        }));
        assert_eq!(tls_server_name("example.com:443", &both), "reality.example");
    }

    #[test]
    fn split_host_port_variants() {
        assert_eq!(split_host_port("1.2.3.4:80").unwrap(), ("1.2.3.4", 80));
        assert_eq!(split_host_port("[::1]:443").unwrap(), ("::1", 443));
        assert_eq!(
            split_host_port("example.com:8443").unwrap(),
            ("example.com", 8443)
        );

        assert_eq!(
            split_host_port("example.com:notaport")
                .unwrap_err()
                .to_string(),
            "bad port in example.com:notaport"
        );
        assert_eq!(
            split_host_port("example.com:70000")
                .unwrap_err()
                .to_string(),
            "bad port in example.com:70000"
        );
        assert_eq!(
            split_host_port("noport").unwrap_err().to_string(),
            "bad addr noport"
        );
    }

    #[test]
    fn xhttp_version_decision() {
        assert_eq!(
            decide_xhttp_version(&stream(json!({}))),
            "1.1",
            "无 TLS 层走 h1"
        );
        assert_eq!(
            decide_xhttp_version(&stream(json!({"security": "none"}))),
            "1.1"
        );
        assert_eq!(
            decide_xhttp_version(&stream(json!({"security": "reality"}))),
            "2"
        );

        assert_eq!(
            decide_xhttp_version(&stream(
                json!({"security": "tls", "tlsSettings": {"alpn": ["http/1.1"]}})
            )),
            "1.1"
        );
        assert_eq!(
            decide_xhttp_version(&stream(
                json!({"security": "tls", "tlsSettings": {"alpn": ["h3"]}})
            )),
            "3"
        );
        assert_eq!(
            decide_xhttp_version(&stream(
                json!({"security": "tls", "tlsSettings": {"alpn": ["h2"]}})
            )),
            "2"
        );
        assert_eq!(
            decide_xhttp_version(&stream(json!({"security": "tls"}))),
            "2",
            "缺 alpn 仍是配置意图 h2"
        );
        assert_eq!(
            decide_xhttp_version(&stream(
                json!({"security": "tls", "tlsSettings": {"alpn": ["h3", "h2"]}})
            )),
            "2",
            "alpn 多元素时不算 h3/1.1"
        );
    }

    #[test]
    fn negotiated_alpn_gate() {
        assert!(
            native_tls_h2("reality", None),
            "REALITY 不发 ALPN，沿用配置意图"
        );
        assert!(native_tls_h2("", None));
        assert!(native_tls_h2("tls", Some("h2")));
        assert!(!native_tls_h2("tls", Some("http/1.1")));
        assert!(!native_tls_h2("tls", None), "未协商出 h2 必须降级");

        assert!(!server_xhttp_h2(false, "reality", None));
        assert!(server_xhttp_h2(true, "reality", None));
        assert!(server_xhttp_h2(true, "tls", Some("h2")));
        assert!(!server_xhttp_h2(true, "tls", None));
    }

    #[test]
    fn grpc_dial_error_text() {
        let head = "transport/internet/grpc: failed to dial gRPC > transport/internet/grpc: \
Cannot dial gRPC > rpc error: code = Unavailable desc = connection error: desc = \"";

        let e = std::io::Error::other(
            "failed to dial to dest > dial tcp 127.0.0.1:19993: connect: connection refused",
        );
        let t = grpc_dial_text(&e, "127.0.0.1:19993");
        assert_eq!(
            t,
            format!(
                "{head}transport: Error while dialing: dial tcp 127.0.0.1:19993: connect: connection refused\""
            )
        );

        let e = std::io::Error::other("grpc: handshake: frame too large");
        let t = grpc_dial_text(&e, "s:1");
        assert!(
            t.contains("the frame header looked like an HTTP/1.1 header"),
            "{t}"
        );

        let e = std::io::Error::other("grpc: ready: protocol error");
        assert!(grpc_dial_text(&e, "s:1").contains("looked like an HTTP/1.1 header"));

        let e = std::io::Error::other("grpc: handshake: EOF");
        assert!(grpc_dial_text(&e, "s:1").contains("\"error reading server preface: EOF\""));

        let e = std::io::Error::other("boom");
        assert!(grpc_dial_text(&e, "s:1").contains("\"error reading server preface: boom\""));
    }

    #[test]
    fn mux_pool_key_shape() {
        let ss = StreamSettings::default();
        let uuid: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x0a, 0x0b, 0x0c, 0x0d, 0xff, 0x10, 0x11, 0x12, 0x13, 0x14,
            0x15, 0x16,
        ];
        let k = mux_pool_key("example.com:443", &uuid, None, &ss, None);
        assert!(
            k.starts_with("example.com:443|000102030a0b0c0dff10111213141516|"),
            "{k}"
        );
        assert!(k.contains("|via=None"), "{k}");

        let with_flow = mux_pool_key(
            "example.com:443",
            &uuid,
            Some("xtls-rprx-vision"),
            &ss,
            Some("10.0.0.2".parse().unwrap()),
        );
        assert!(with_flow.contains("|xtls-rprx-vision|"), "{with_flow}");
        assert!(with_flow.contains("via=Some(10.0.0.2)"), "{with_flow}");
        // 同参数必须得到同一个键，否则连接池永不命中。
        assert_eq!(k, mux_pool_key("example.com:443", &uuid, None, &ss, None));
        // 源地址不同要分桶。
        assert_ne!(
            k,
            mux_pool_key(
                "example.com:443",
                &uuid,
                None,
                &ss,
                Some("10.0.0.2".parse().unwrap())
            )
        );
    }
}

#[cfg(test)]
mod pool_scope_tests {
    use super::*;

    /// `xudpConcurrency > 0` 的 UDP 与 TCP 用的是**两个**载波池：同名空间会让
    /// 一方占掉另一方的并发名额，载波条数与官方不同。这里把「同一出站的 mux 池键
    /// 与 xudp 池键必须不同」钉住。
    #[test]
    fn xudp_scope_key_differs_from_mux_scope() {
        let ss = StreamSettings::default();
        let inner = mux_pool_key("127.0.0.1:443", &[7u8; 16], None, &ss, None);
        let mux_key = format!("mux|{inner}");
        let xudp_key = format!("xudp|{inner}");
        assert_ne!(mux_key, xudp_key);
        assert!(mux_key.starts_with("mux|"));
        assert!(xudp_key.starts_with("xudp|"));
    }

    /// 官方 `ClientWorker.TryAdmit`：`m.Closed()` / `count == 65535` /
    /// `MaxInnerConns > 0 && active >= MaxInnerConns` /
    /// `MaxReuseTimes > 0 && count >= MaxReuseTimes` 任一条成立就不复用这条载波。
    #[test]
    fn mux_can_reuse_matches_try_admit() {
        // 0 表示不限：并发与复用次数都不设上限，只看载波是否还活着。
        assert!(mux_can_reuse(true, 0, 0, 0, 0));
        assert!(mux_can_reuse(true, 100, 65534, 0, 0));
        assert!(!mux_can_reuse(false, 0, 0, 0, 0), "死掉的载波不复用");
        // 并发上限：`active` 达到上限就换新载波（官方 `>=`，不是 `>`）。
        assert!(mux_can_reuse(true, 7, 7, 8, 0));
        assert!(!mux_can_reuse(true, 8, 8, 8, 0));
        // 复用次数上限：`count` 达到上限就换新载波。
        assert!(mux_can_reuse(true, 0, 4, 0, 5));
        assert!(!mux_can_reuse(true, 0, 5, 0, 5));
        // 两个上限同时设：任一触发即拒绝。
        assert!(!mux_can_reuse(true, 8, 1, 8, 5));
        assert!(!mux_can_reuse(true, 1, 5, 8, 5));
        assert!(mux_can_reuse(true, 7, 4, 8, 5));
    }
}
