//! 入站分派：传输握手、协议代理与错误日志。

#![allow(unused_imports)]

use crate::*;

pub(crate) enum SocketOrTls {
    Raw(TcpStream),
    Tls(Box<tls13::Tls13Stream>),
}

/// 入站自己产生的 access 消息（官方 `log.ContextWithAccessMessage`）。
/// `from`/`to` 已经是 `AccessMessage.String()` 里的形态（`from` 裸 `ip:port` 或 `tcp:ip:port`）。
pub(crate) struct AccessCtx {
    pub from: String,
    pub to: String,
    /// 是否写 `[in >> out]`（hysteria 这类入站官方没有 Detour）。
    pub detour: bool,
    pub email: Option<String>,
    /// 入站连接的 session id：出站失败行与 `connection ends` 都要复用它（官方同 ctx 同 id）。
    pub sid: u32,
}

/// D7：mixed 嗅探分发分支构造 access 日志上下文，from/to/detour 口径与 spawn_dispatch
/// 非嗅探内联块保持一致：socks 分支 from 带 `tcp:` 前缀、http 分支用裸 peer；
/// http 分支 to 用原始 URL（保留域名），socks 分支按 access_to_url 决定 `//` 或 `tcp:` 形态。
pub(crate) fn mixed_sniff_access(
    source_addr: Option<std::net::SocketAddr>,
    access_from_tcp: bool,
    access_http: &Option<String>,
    access_to_url: bool,
    access_dokodemo: bool,
    req: &socks::Request,
    sid: u32,
) -> Option<AccessCtx> {
    if !(access_dokodemo || access_http.is_some()) {
        return None;
    }
    let src = source_addr?;
    let from = if access_from_tcp {
        format!("tcp:{}", crate::logsink::fmt_addr(src.ip(), src.port()))
    } else {
        crate::logsink::fmt_addr(src.ip(), src.port())
    };
    let to = match access_http.as_deref() {
        Some(url) => url.to_string(),
        None => {
            if access_to_url {
                format!("//{}:{}", req.host, req.port)
            } else {
                format!("tcp:{}", crate::logsink::fmt_host(&req.host, req.port))
            }
        }
    };
    Some(AccessCtx {
        from,
        to,
        detour: true,
        // 官方 `proxy/socks` / `proxy/http` 的 AccessMessage 在 26.12.22 起带 email：
        // socks 是账密认证的用户名，http 是 Basic 认证的用户名（noauth 为空）。
        email: req.user.clone(),
        sid,
    })
}

/// 客户端流的路由与分发（该流不是裸 `TcpStream`
/// —— shadowsocks 先解密再路由；UDP associate 只走 socks）。
pub(crate) async fn dispatch_stream<C>(
    ctx: std::sync::Arc<Ctx>,
    mut client: C,
    mut req: socks::Request,
    inbound_tag: String,
    conn_ips: (Option<std::net::IpAddr>, Option<std::net::IpAddr>),
    // 入站连接本地侧的端口；拿不到时为 0（QUIC 等无 TCP 语义的入站）。
    local_port: u16,
    user: Option<String>,
    // 入站自定义的 access 消息（hysteria/mux 等）；socks/vless 等传 None（官方不记录）。
    access: Option<AccessCtx>,
    // 批次 473：入站客户端 socket 两端地址，透传给 dispatch_stream_resolved→handle 的 mux fetch 行。
    client_addrs: Option<(std::net::SocketAddr, std::net::SocketAddr)>,
) where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // `source`（客户端地址）在官方 `routing.Context` 里始终存在；`protocol` 只有嗅探
    // 命中后才有值（官方 sniffer 在 `DispatchLink` 前写 context）。
    // `client_addrs` 是入站客户端 socket 的 (local, peer) 两端地址（带端口）；
    // 从 peer 侧取真实源端口，否则路由脚本的 sport / FindProcess 恒拿到 0。
    let mut meta = crate::route::RouteMeta {
        source: conn_ips.1,
        source_port: client_addrs
            .as_ref()
            .map(|(_, peer)| peer.port())
            .unwrap_or(0),
        local_ip: conn_ips.0,
        local_port,
        user,
        ..Default::default()
    };
    // 官方 `app/dispatcher` 的 sniffer：TCP 连接在分发前先 Peek 首包嗅探目标域名，
    // 再按 `destOverride` 决定是否覆盖路由用的目标。这里把已经读掉的字节用
    // `sniff::Prefixed` 补回去，后续读写与原连接等价。
    if req.cmd == 1 {
        if let Some(sn) = ctx.sniffing_for(&inbound_tag).cloned() {
            let peeked =
                sniff::peek(&mut client, 4096, std::time::Duration::from_millis(300)).await;
            if meta.attrs.is_none() && sn.sniffs_http() {
                if let Some(a) = sniff::http_attrs(&peeked) {
                    if !a.is_empty() {
                        meta.attrs = Some(a);
                    }
                }
            }
            let fake_pools = ctx.resolver.fake_pools();
            let hit = sniff::detect_target(&peeked, &sn, &req.host, fake_pools.as_deref())
                .filter(|d| !sniff::excluded(d, &req.host, &sn));
            meta.protocol = hit.as_ref().map(|d| d.protocol.as_str().to_string());
            let original = req.host.clone();
            match hit {
                Some(d) if sn.route_only => {
                    // 只改路由：拨号目标仍是客户端原始请求的那个。
                    let mut route_req = req.clone();
                    // BitTorrent 这类只有协议没有域名，不能把 host 清空。
                    if !d.domain.is_empty() {
                        route_req.host = d.domain.clone();
                    }
                    let (target, summary) = ctx
                        .resolve_meta_summary(&mut route_req, &inbound_tag, "tcp", &meta)
                        .await;
                    let client = sniff::Prefixed::new(client, peeked);
                    return dispatch_stream_resolved(
                        ctx,
                        client,
                        req,
                        target,
                        summary,
                        inbound_tag,
                        conn_ips,
                        access,
                        &[],
                        false,
                        client_addrs,
                    )
                    .await;
                }
                Some(d) => {
                    if !d.domain.is_empty() {
                        req.host = d.domain;
                    }
                }
                None => {
                    let _ = original;
                }
            }
            let (target, summary) = ctx
                .resolve_meta_summary(&mut req, &inbound_tag, "tcp", &meta)
                .await;
            let client = sniff::Prefixed::new(client, peeked);
            return dispatch_stream_resolved(
                ctx,
                client,
                req,
                target,
                summary,
                inbound_tag,
                conn_ips,
                access,
                &[],
                false,
                client_addrs,
            )
            .await;
        }
    }
    let (target, summary) = ctx
        .resolve_meta_summary(&mut req, &inbound_tag, "tcp", &meta)
        .await;
    dispatch_stream_resolved(
        ctx,
        client,
        req,
        target,
        summary,
        inbound_tag,
        conn_ips,
        access,
        &[],
        false,
        client_addrs,
    )
    .await
}

/// 路由结果对应的出站 tag（官方 `dispatcher` 里 `handler.Tag()`；被拦截时没有 handler）。
pub(crate) fn access_out_tag(target: &Target) -> Option<String> {
    match target {
        Target::Direct => Some("direct".to_string()),
        Target::DirectTag(t) => Some(t.clone()),
        Target::Proxy(p) => Some(p.tag.clone()),
        Target::Misc(_, t) => Some(t.clone()),
        _ => None,
    }
}

/// 官方出站包名，用于 `failed to process outbound traffic > proxy/<pkg>` 这行日志
/// （`proxy/vless/outbound`、`proxy/shadowsocks_2022` 这些是 Go 的包路径，不是协议名）。
pub(crate) fn outbound_pkg(target: &Target) -> Option<&'static str> {
    match target {
        Target::Direct | Target::DirectTag(_) => Some("proxy/freedom"),
        Target::Proxy(p) => Some(if p.trojan_password.is_some() {
            "proxy/trojan"
        } else if let Some((_, m, _)) = p.ss_server.as_ref() {
            if matches!(m, SsMethod::V2022(_)) {
                "proxy/shadowsocks_2022"
            } else {
                "proxy/shadowsocks"
            }
        } else if p.vmess_security.is_some() {
            "proxy/vmess/outbound"
        } else {
            "proxy/vless/outbound"
        }),
        Target::Misc(MiscOutbound::Socks { .. }, _) => Some("proxy/socks"),
        Target::Misc(MiscOutbound::Http { .. }, _) => Some("proxy/http"),
        // 官方 masque 出站（`transport/internet/masque` 里注册的 handler 仍挂在 `proxy/masque`）。
        Target::Misc(MiscOutbound::Masque(_), _) => Some("proxy/masque"),
        // `proxy/wireguard.(*Handler).Process` / `proxy/hysteria.(*Client).Process` 里的
        // `errors.New` 决定 caller，所以包名就是这两个目录名；hysteria 已用官方 26.11.9 实测逐字确认
        // （`failed to process outbound traffic > proxy/hysteria: failed to find an available destination
        //  > transport/internet/hysteria: failed to dial to dest > lookup ... no such host`）。
        Target::Misc(MiscOutbound::Wireguard(_), _) => Some("proxy/wireguard"),
        Target::Misc(MiscOutbound::Hysteria(_), _) => Some("proxy/hysteria"),
        _ => None,
    }
}

/// 出站失败的 Info 行。官方 `app/proxyman/outbound` 里是
/// `errors.New("failed to process outbound traffic").Base(err)` + `errors.LogInfo`，
/// 而 `errors` 包会自动补调用者路径，所以前缀重复两次（26.11.9 实测逐字如此）。
/// 官方对 `io.EOF` / `io.ErrClosedPipe` / `context.Canceled` 静默，不写日志。
pub(crate) fn outbound_failure_line(pkg: &str, e: &std::io::Error) -> String {
    format!(
        "app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > {pkg}: {e}"
    )
}

/// 出站失败计数：shadowsocks 收尾要按「本连接有没有出站失败」选官方两套文本
/// （失败 → `connection ends > io: read/write on closed pipe`，正常 → `> context canceled`）。
pub(crate) static OUTBOUND_FAILURES: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

pub(crate) fn outbound_failure_count() -> u64 {
    OUTBOUND_FAILURES.load(std::sync::atomic::Ordering::Relaxed)
}

// 无 sid 版本，现有调用点都带 sid。
#[allow(dead_code)]
pub(crate) fn log_outbound_failure(pkg: Option<&'static str>, e: &std::io::Error) {
    log_outbound_failure_with_sid(None, pkg, e);
}

/// 与同连接入站行共用 id（官方一个 ctx 一个 id：`tunnelling request` / 出站失败 / `connection ends` 全相同）。
pub(crate) fn log_outbound_failure_with_sid(
    sid: Option<u32>,
    pkg: Option<&'static str>,
    e: &std::io::Error,
) {
    use std::io::ErrorKind as K;
    OUTBOUND_FAILURES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // splithttp/xhttp 出站失败官方不落任何行（批次 401 实测 404/半关/拒绝三例均静默）。
    if e.to_string().contains("xhttp: silent dial failure: ") {
        return;
    }
    // mux 出站失败在 `common/mux` 里已经落过两行（批次 402），出站层不再重复。
    if e.to_string().contains("mux: silent dial failure") {
        return;
    }
    if matches!(
        e.kind(),
        K::UnexpectedEof | K::BrokenPipe | K::ConnectionReset | K::ConnectionAborted
    ) {
        return;
    }
    if let Some(pkg) = pkg {
        crate::session::log_info(
            sid.unwrap_or_else(crate::session::new_id),
            &outbound_failure_line(pkg, e),
        );
    }
}

/// 入站连接结束的 Info 行。官方 `app/proxyman/inbound/worker.go` 是
/// `errors.LogInfoInner(ctx, err, "connection ends")`，`errors` 包把 caller 补成
/// `app/proxyman/inbound`，内层 err 自带 `proxy/<proto>/inbound` 的 caller，于是得到
/// `app/proxyman/inbound: connection ends > proxy/vless/inbound: <err>`（只有一层前缀，和出站那种两层不同）。
pub(crate) fn inbound_connection_end_line(pkg: Option<&str>, msg: &str) -> String {
    match pkg {
        Some(p) => format!("app/proxyman/inbound: connection ends > {p}: {msg}"),
        None => format!("app/proxyman/inbound: connection ends > {msg}"),
    }
}

pub fn log_inbound_connection_end(pkg: Option<&str>, msg: &str) {
    log_inbound_connection_end_with_id(crate::session::new_id(), pkg, msg);
}

/// 与同一连接前面的行（如 shadowsocks 的 `tunnelling request`）共用一个 id。
pub fn log_inbound_connection_end_with_id(id: u32, pkg: Option<&str>, msg: &str) {
    crate::session::log_info(id, &inbound_connection_end_line(pkg, msg));
}

/// ws 握手失败的日志。官方 `transport/internet/websocket`：
/// path 不匹配是 `failed to validate path, request:<path>, config:<cfg>`，
/// 其它握手错误是 `failed to convert to WebSocket connection > websocket: <gorilla 文本>`，
/// 而「连头都没发完就断」官方不打印（26.11.9 实测）。
pub(crate) fn ws_handshake_error_line(msg: &str) -> Option<String> {
    if msg == "ws: eof in handshake" {
        return None;
    }
    if let Some(rest) = msg.strip_prefix("ws: path mismatch, ") {
        return Some(format!(
            "transport/internet/websocket: failed to validate path, {rest}"
        ));
    }
    let inner = if msg == "ws: not an upgrade request" {
        "websocket: the client is not using the websocket protocol: 'upgrade' token not found in 'Connection' header".to_string()
    } else if msg == "ws: request without key" {
        "websocket: not a websocket handshake: 'Sec-WebSocket-Key' header must be Base64 encoded value of 16-byte in length".to_string()
    } else {
        format!("websocket: {msg}")
    };
    Some(format!(
        "transport/internet/websocket: failed to convert to WebSocket connection > {inner}"
    ))
}

/// grpc 入站握手失败：官方**全程静默**（26.11.9 实测：半开、HTTP/1.1 请求、只发 h2 preface
/// 三种都在输运层被 gRPC 库吞掉，debug 级别也只有启动那行 `gRPC listen for service name …`）。
/// rxray 原来往 stderr 打 `rxray: grpc error from <peer>: …`，这里保持静默，只在显式
/// `RXRAY_DBG_ERR` 打开时才输出，便于排查。
pub(crate) fn log_grpc_error(peer: std::net::SocketAddr, e: &std::io::Error) {
    if std::env::var_os("RXRAY_DBG_ERR").is_some() {
        eprintln!("rxray: grpc error from {peer}: {e}");
    }
}

/// xhttp 入站握手失败的日志。官方 `transport/internet/splithttp` 的 path 失败是
/// `failed to validate path, request:<path>, config:<cfg>`；连请求都没读到（半开）官方静默。
/// 其余错误（例如 rxray 尚未实现的 GET 下载方向）官方在这条路径上没有对应文本，
/// 默认静默（与 grpc 的 `log_grpc_error` 同口径），只在 `RXRAY_DBG_ERR` 打开时输出到 stderr。
pub(crate) fn xhttp_error_line(msg: &str) -> Option<String> {
    if msg.starts_with("failed to validate path") || msg.starts_with("invalid padding (") {
        return Some(format!("transport/internet/splithttp: {msg}"));
    }
    None
}

pub(crate) fn log_xhttp_error(peer: std::net::SocketAddr, e: &std::io::Error) {
    let msg = e.to_string();
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        // 半开连接：官方不打（实测 empty 例无输出）。
        return;
    }
    match xhttp_error_line(&msg) {
        Some(line) => log_line(LogLevel::Info, &line),
        None => {
            if std::env::var_os("RXRAY_DBG_ERR").is_some() {
                eprintln!("rxray: xhttp error from {peer}: {msg}");
            }
        }
    }
}

/// httpupgrade 握手失败的日志。官方 `transport/internet/httpupgrade` 统一是
/// `failed to handle request > transport/internet/httpupgrade: <原因>`，
/// 其中「连头都没发完」那条是 `failed to handle request > EOF`（26.11.9 实测）。
pub(crate) fn httpupgrade_error_line(msg: &str) -> String {
    if msg == "EOF" {
        return "transport/internet/httpupgrade: failed to handle request > EOF".to_string();
    }
    format!(
        "transport/internet/httpupgrade: failed to handle request > transport/internet/httpupgrade: {msg}"
    )
}

pub(crate) fn log_httpupgrade_error(e: &std::io::Error) {
    // 官方这条是 transport 层打的，没有 `[<id>]` 前缀（26.11.9 实测）。
    log_line(LogLevel::Info, &httpupgrade_error_line(&e.to_string()));
}

pub(crate) fn log_ws_handshake_error(e: &std::io::Error) {
    if let Some(line) = ws_handshake_error_line(&e.to_string()) {
        // 官方 ws 握手失败同样是 transport 层日志，没有 `[<id>]` 前缀。
        log_line(LogLevel::Info, &line);
    }
}

pub(crate) fn proxy_serve_error_line(
    kind: ProxyKind,
    peer: Option<std::net::SocketAddr>,
    msg: &str,
) -> Option<(Option<&'static str>, String)> {
    match kind {
        // vless 的读请求失败已在 `vless_server::serve` 里按官方文案打过（带 peer 的
        // `invalid request from <peer>`），这里不再重复。
        ProxyKind::Vless => None,
        ProxyKind::Vmess => {
            let pkg = "proxy/vmess/inbound";
            if msg == "proxy/vmess/encoding: failed to read request header > EOF" {
                // 官方 vmess 对「连 auth 都没读到」只包 encoding 段，没有 inbound 段（26.11.9 实测）。
                Some((None, msg.to_string()))
            } else if msg.starts_with("proxy/vmess/encoding: ") || msg.starts_with("common/drain: ")
            {
                match peer {
                    Some(p) => Some((Some(pkg), format!("invalid request from {p} > {msg}"))),
                    None => Some((None, msg.to_string())),
                }
            } else {
                Some((Some(pkg), msg.to_string()))
            }
        }
    }
}

pub(crate) fn log_proxy_serve_error(
    kind: ProxyKind,
    peer: Option<std::net::SocketAddr>,
    e: &std::io::Error,
) {
    if let Some((pkg, line)) = proxy_serve_error_line(kind, peer, &e.to_string()) {
        log_inbound_connection_end(pkg, &line);
    }
}

/// `dispatch_stream` 的后半段：路由结果已定，只负责把流交给对应出站。
pub(crate) async fn dispatch_stream_resolved<C>(
    ctx: std::sync::Arc<Ctx>,
    mut client: C,
    mut req: socks::Request,
    target: Target,
    // 批次 465：与 `target` 同一次路由判定产出的日志摘要 `(命中?, ruleTag, outTag, pickErr)`。
    // 绝不能再在这里独立 `PickOutbound`，否则 `random` 策略下日志成员与拨号成员可能不同。
    summary: crate::app::router::RouteSummary,
    inbound_tag: String,
    conn_ips: (Option<std::net::IpAddr>, Option<std::net::IpAddr>),
    access: Option<AccessCtx>,
    // D7/D8：HTTP forward 已被 httpin 消费的请求字节（CONNECT/socks 隧道为空），
    // 透传给 Direct 的 handle_direct 写回上游；wrapper（ss/trojan 等）传空切片。
    prelude: &[u8],
    // D7/D8：HTTP forward 模式是否重写响应头（仅 mixed/http 明文 forward 为真）。
    rewrite_http_resp: bool,
    // 批次 473：入站客户端 socket 两端地址，透传给 handle 的 mux fetch 行。
    client_addrs: Option<(std::net::SocketAddr, std::net::SocketAddr)>,
) where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let access_sid = access.as_ref().map(|a| a.sid);
    // 反向代理判定要在 `summary` 被 `let (_, rule_tag, rule_out) = summary;` 拆走之前做。
    let reverse_out = match (&target, summary.2.clone()) {
        // `reverse.tag` 是运行期注册的，配置里没有对应 outbound，路由只能落成 MissingTag。
        (Target::MissingTag(t), _) => Some(t.clone()),
        (_, Some(t)) => Some(t),
        _ => None,
    };
    // 官方 dispatcher 对直连目标的固定三行（顺序：default route → `dialing TCP to` → `dialing to`）：
    // `app/dispatcher: default route for tcp:<dest>`（命中规则时不打）、
    // `transport/internet/raw: dialing TCP to tcp:<dest>`（Info）、
    // `transport/internet: dialing to tcp:<dest>`（Debug）。都在 access 行之前。
    let mut dispatcher_out: Option<String> = None;
    if let Some(sid) = access_sid {
        let dest = format!("tcp:{}", crate::logsink::fmt_host(&req.host, req.port));
        // 官方 `default route` 与实际出站类型无关：只看 `PickRoute` 有没有命中规则（批次 440）。
        // 官方 `outTag := route.GetOutboundTag()`：命中规则时取规则目标（balancer 取成员、
        // freedom 取自身 tag），handler 不存在时只告警、不打 detour 行（批次 442）。
        // 批次 465：摘要由调用方在同一次路由判定里一并给出，这里不再二次选择 balancer。
        let (_, rule_tag, rule_out, pick_err) = summary;
        // 官方 `default.go`：`PickRoute` 出错时先打
        // `failed to pick route for <dest> > <err>`（Error），再打 `default route for <dest>`，
        // 然后改用默认出站 handler（access 尾巴 `>>`）。
        if let Some(err) = pick_err.as_deref() {
            crate::log_line(
                crate::LogLevel::Error,
                &format!("[{sid}] app/dispatcher: failed to pick route for {dest} > {err}"),
            );
        }
        match (rule_tag.as_deref(), rule_out.as_deref()) {
            (None, _) => {
                crate::session::log_info(sid, &format!("app/dispatcher: default route for {dest}"))
            }
            (Some(""), Some(out_tag)) => {
                dispatcher_out = Some(out_tag.to_string());
                crate::session::log_info(
                    sid,
                    &format!("app/dispatcher: taking detour [{out_tag}] for [{dest}]"),
                );
            }
            (Some(tag), Some(out_tag)) => {
                dispatcher_out = Some(out_tag.to_string());
                crate::session::log_info(
                    sid,
                    &format!(
                        "app/dispatcher: Hit route rule: [{tag}] so taking detour [{out_tag}] for [{dest}]"
                    ),
                );
            }
            // 规则命中但 handler 不存在：官方只报 `non existing outTag`，不打 detour。
            (Some(_), None) => {}
        }
        if matches!(target, Target::Direct | Target::DirectTag(_)) {
            for (level, line) in direct_dial_lines(sid, &dest, true) {
                crate::log_line(level, &line);
            }
        }
    }
    if let Some(a) = access.as_ref() {
        // 官方 `app/dispatcher/default.go` 的 Detour 是三态：平台注入的强制出站
        // `==>`、`router.PickRoute` 命中规则 `->`、落默认出站 `>>`。rxray 没有
        // 平台强制出站这层，只需按「是否命中规则」区分后两者；`dispatcher_out`
        // 只在命中且 handler 存在时才被赋值，正好等价于 isPickRoute == 2。
        let rule_hit = dispatcher_out.is_some();
        let out_tag = dispatcher_out.or_else(|| access_out_tag(&target));
        let detour = if a.detour {
            out_tag
                .as_deref()
                .filter(|t| !t.is_empty())
                .map(|t| format!("{inbound_tag} {} {t}", if rule_hit { "->" } else { ">>" }))
        } else {
            None
        };
        crate::logsink::write_access_detour(
            &log_timestamp(),
            &a.from,
            &a.to,
            detour.as_deref(),
            a.email.as_deref(),
        );
    }
    // 反向代理出站：`reverse.tag` 是运行期注册的通道池，配置里没有对应的 outbound，
    // 因此要在 `Target` 分支之前拦下来（官方把它注册成 handler，走了同一条 dispatch）。
    if let Some(out_tag) = reverse_out {
        if let Some(portal) = crate::app::reverse::portal_for(&out_tag) {
            let _ = reverse_forward(client, req, portal, &out_tag, access_sid, prelude).await;
            return;
        }
    }
    // ss / trojan 入站解出来的流没有 SOCKS 层，不需要成功响应（各分支一律 `Reply::Silent`）。
    let out_pkg = outbound_pkg(&target);
    let res = match target {
        Target::Block => Ok(()),
        // 批次 467：只有 socks UDP 会置位延迟标记；TCP 路径若出现，按「打 Warning 后丢弃」兜底
        // （与 `resolve_inner` 原本的立即打日志语义一致）。
        Target::MissingTag(tag) => {
            match access_sid {
                Some(id) => crate::session::log_warning(
                    id,
                    &format!("app/dispatcher: non existing outTag: {tag}"),
                ),
                None => crate::log_line(
                    crate::LogLevel::Warning,
                    &format!("app/dispatcher: non existing outTag: {tag}"),
                ),
            }
            Ok(())
        }
        // freedom `firewall`/`finalRules` 拒了这个目标：官方 `freedom.blackhole`
        // 会先把 `reply`（HTTP 403 或自定义字节）写给客户端，再让隧道空转
        // `blockDelay` 后关闭；没有 `reply` 时就是纯黑洞。
        Target::BlockDelay(gate) => {
            if !gate.reply.is_empty() {
                use tokio::io::AsyncWriteExt as _;
                let _ = client.write_all(&gate.reply).await;
                let _ = client.flush().await;
            }
            tokio::time::sleep(gate.delay).await;
            crate::finalrule::log_closed(&gate.dest, gate.log);
            Ok(())
        }
        Target::Direct => {
            if let Some((host, port)) = ctx.redirect.clone() {
                req.host = host;
                req.port = port;
            }
            let r = handle_direct(
                &mut client,
                &req,
                &inbound_tag,
                "direct",
                Reply::Silent,
                prelude,
                ctx.fragment_for("direct"),
                ctx.via_for_conn("direct", conn_ips.0, conn_ips.1),
                ctx.freedom_sockopt("direct"),
                ctx.freedom_hop("direct"),
                ctx.freedom_dialer_tag("direct"),
                ctx.freedom_obfs("direct"),
                ctx.freedom_proxyproto("direct"),
                rewrite_http_resp,
                access_sid,
                Some(&ctx.resolver),
            )
            .await;
            if r.is_err() {
                // 官方 `buf.Writer` 在连接关闭时会把尚未冲刷的响应头写出；对 vless 来说
                // 就是那 2 字节头。拨号失败是唯一「此前一个下行字节都没写」却要关连接的情形。
                let _ = tokio::io::AsyncWriteExt::flush(&mut client).await;
            }
            r
        }
        Target::DirectTag(tag) => {
            if let Some((host, port)) = ctx.redirect.clone() {
                req.host = host;
                req.port = port;
            }
            let r = handle_direct(
                &mut client,
                &req,
                &inbound_tag,
                &tag,
                Reply::Silent,
                prelude,
                ctx.fragment_for(&tag),
                ctx.via_for_conn(&tag, conn_ips.0, conn_ips.1),
                ctx.freedom_sockopt(&tag),
                ctx.freedom_hop(&tag),
                ctx.freedom_dialer_tag(&tag),
                ctx.freedom_obfs(&tag),
                ctx.freedom_proxyproto(&tag),
                rewrite_http_resp,
                access_sid,
                Some(&ctx.resolver),
            )
            .await;
            if r.is_err() {
                // 官方 `buf.Writer` 在连接关闭时会把尚未冲刷的响应头写出；对 vless 来说
                // 就是那 2 字节头。拨号失败是唯一「此前一个下行字节都没写」却要关连接的情形。
                let _ = tokio::io::AsyncWriteExt::flush(&mut client).await;
            }
            r
        }
        Target::Misc(m, tag) => {
            let via = ctx.via_for_conn(&tag, conn_ips.0, conn_ips.1);
            handle_misc(
                &mut client,
                m,
                req,
                Reply::Silent,
                &[],
                &ctx.resolver,
                via,
                &inbound_tag,
                access_sid,
                None,
            )
            .await
        }
        Target::Proxy(p) => {
            p.inflight
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let _guard = InflightGuard(p.clone());
            let chosen = p.pick();
            handle(
                &mut client,
                &chosen.server,
                &chosen.uuid,
                &chosen.flow,
                req,
                p.ss.clone(),
                p.mux_enabled,
                p.mux_concurrency,
                p.max_reuse_times,
                &inbound_tag,
                &p.tag,
                Reply::Silent,
                Vec::new(),
                p.trojan_password.clone(),
                p.ss_server.clone(),
                p.vmess_security,
                p.vmess_experiments.clone(),
                ctx.via_for_conn(&p.tag, conn_ips.0, conn_ips.1),
                chosen.enc.clone(),
                access_sid.unwrap_or_else(crate::session::new_id),
                client_addrs,
            )
            .await
        }
    };
    if let Err(e) = res {
        log_outbound_failure_with_sid(access.as_ref().map(|a| a.sid), out_pkg, &e);
    }
}

/// RAW `tcpSettings.header.type=http` 是否开启（大小写不敏感，与官方 Build 期一致）。
///
/// 官方 `TransportProtocol` 的别名归一：`splithttp` 是 `xhttp` 的旧名。批次 268 实测
/// 官方 `network: "splithttp"` 与 `"xhttp"` 完全等价（同一份 `SplitHTTPConfig`）。
pub(crate) fn net_is(ss: &StreamSettings, name: &str) -> bool {
    let n = ss.network.as_deref().unwrap_or("tcp");
    n == name || (name == "xhttp" && n == "splithttp")
}

/// 官方把这一层挂在 `transport/internet/raw` 的 Dialer 上，所以只有 `network` 为
/// `tcp` / `raw`（或未填）时才生效；`ws` / `httpupgrade` / `grpc` / `xhttp` /
/// `splithttp` 等走各自的 HTTP 传输层，**不会**再叠一层伪装头（批次 265 实测）。
pub(crate) fn http_obfs_enabled(ss: &StreamSettings) -> bool {
    let raw = matches!(
        ss.network.as_deref(),
        None | Some("") | Some("tcp") | Some("raw")
    );
    if !raw {
        return false;
    }
    ss.tcp_settings
        .as_ref()
        .and_then(|t| t.header.as_ref())
        .and_then(|h| h.kind.as_deref())
        .map(|k| k.eq_ignore_ascii_case("http"))
        .unwrap_or(false)
}

/// 被接受的传输流之上跑的是哪种内层协议。
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum ProxyKind {
    Vless,
    Vmess,
}

/// VLESS Encryption 服务端实例：按 inbound tag 共享 `sessions`（0-RTT 票据）。
pub(crate) static VLESS_ENC_SERVERS: std::sync::OnceLock<
    std::sync::Mutex<
        std::collections::HashMap<
            String,
            std::sync::Arc<tokio::sync::Mutex<vless_enc::ServerInstance>>,
        >,
    >,
> = std::sync::OnceLock::new();

pub(crate) fn enc_server_for(
    tag: &str,
) -> Option<std::sync::Arc<tokio::sync::Mutex<vless_enc::ServerInstance>>> {
    VLESS_ENC_SERVERS.get()?.lock().ok()?.get(tag).cloned()
}

pub(crate) fn enc_server_install(tag: &str, inst: vless_enc::ServerInstance) {
    let m =
        VLESS_ENC_SERVERS.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    if let Ok(mut g) = m.lock() {
        g.insert(
            tag.to_string(),
            std::sync::Arc::new(tokio::sync::Mutex::new(inst)),
        );
    }
}

pub(crate) trait BoxIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> BoxIo for T {}
pub(crate) type BoxStream = Box<dyn BoxIo>;

/// 若该 inbound 配了 `decryption`，就在协议之前跑一次 VLESS Encryption 握手，
/// 之后把解密/加密的明文 duplex 交给协议层。
pub(crate) async fn wrap_vless_enc<S>(stream: S, tag: &str) -> io::Result<BoxStream>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let Some(inst) = enc_server_for(tag) else {
        return Ok(Box::new(stream));
    };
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
    Ok(Box::new(plain))
}

/// 入站连接的外壳：给这条连接建一个取消占位，`rmu` / `rmi` 时整条 future 被丢掉
/// （官方 #7545 用取消用户 ctx 达到同样效果）。
pub(crate) async fn proxy_serve<S>(
    kind: ProxyKind,
    stream: S,
    users: &vless_server::UserTable,
    peer: Option<std::net::SocketAddr>,
    local: Option<std::net::SocketAddr>,
    udp_ctx: Option<trojan_server::UdpRouteCtx>,
    http_obfs: bool,
    tcp_ctx: Option<(std::sync::Arc<Ctx>, String)>,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let tag = tcp_ctx.as_ref().map(|(_, t)| t.clone()).unwrap_or_default();
    let slot = crate::obs::conn_slot::ConnSlot::new(&tag);
    let cancelled = slot.clone();
    crate::obs::conn_slot::SLOT
        .scope(slot, async move {
            tokio::select! {
                r = proxy_serve_inner(
                    kind, stream, users, peer, local, udp_ctx, http_obfs, tcp_ctx,
                ) => r,
                // 官方取消 ctx 之后连接直接结束，这里给一条能落到日志的原因。
                _ = cancelled.killed() => Err(io::Error::other(
                    "connection ends > context canceled",
                )),
            }
        })
        .await
}

async fn proxy_serve_inner<S>(
    kind: ProxyKind,
    stream: S,
    users: &vless_server::UserTable,
    peer: Option<std::net::SocketAddr>,
    // 入站连接本地侧地址（批次 350）；QUIC/kcp 之类的传输拿不到，传 None。
    local: Option<std::net::SocketAddr>,
    udp_ctx: Option<trojan_server::UdpRouteCtx>,
    http_obfs: bool,
    tcp_ctx: Option<(std::sync::Arc<Ctx>, String)>,
) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    if http_obfs {
        // 官方 `tcpHeaderReader`：协议握手读取前先吞掉一个完整的 HTTP 请求头，
        // 余下字节（`carry`）由包装流原样回放给上层。
        let mut ob = raw_http_obfs::HttpObfsStream::new(stream, false);
        ob.strip_head().await?;
        // 官方 `tcpHeaderReader`：vless 首字节必须是 0x00（version），否则直接回
        // 一个固定的 400 伪装响应再关连接；vmess 实测不触发该分支。
        if matches!(kind, ProxyKind::Vless) {
            match ob.peek_first().await? {
                Some(0) => {}
                Some(b) => {
                    let _ = b;
                    ob.write_bytes(&raw_http_obfs::bad_request_response())
                        .await?;
                    return Ok(());
                }
                None => return Ok(()),
            }
        }
        let tag = tcp_ctx.as_ref().map(|(_, t)| t.as_str()).unwrap_or("");
        return match kind {
            ProxyKind::Vless => {
                let s = wrap_vless_enc(ob, tag).await?;
                vless_server::serve_with_peer(s, users, peer, local, udp_ctx, tcp_ctx.clone()).await
            }
            ProxyKind::Vmess => {
                let table = vless_server::snapshot(users);
                vmess_server::serve(ob, table.as_slice(), peer, local, udp_ctx, tcp_ctx.clone())
                    .await
            }
        };
    }
    let tag = tcp_ctx.as_ref().map(|(_, t)| t.as_str()).unwrap_or("");
    match kind {
        ProxyKind::Vless => {
            let s = wrap_vless_enc(stream, tag).await?;
            vless_server::serve_with_peer(s, users, peer, local, udp_ctx, tcp_ctx.clone()).await
        }
        ProxyKind::Vmess => {
            let table = vless_server::snapshot(users);
            vmess_server::serve(
                stream,
                table.as_slice(),
                peer,
                local,
                udp_ctx,
                tcp_ctx.clone(),
            )
            .await
        }
    }
}

/// DNS 上游经 dispatcher 拨号（官方 `internet.Dial(ctx, dest)`）。
///
/// `tcp://` / `https://` 这类不带 `+local` 的 DNS 服务器，官方不是直连，而是把
/// 「拨到 DNS 服务器」这件事交给 dispatcher：照样走路由规则、照样可能经代理发出。
/// 这里只负责建立一条到 `host:port` 的 TCP 流，查询报文由调用方写。
///
/// 覆盖的出站：freedom 直连、vless/vmess/trojan/ss 代理（duplex + `handle`，
/// 与 observatory 探针同一套做法）、socks/http 中转出站、blackhole（拒绝）。
pub(crate) async fn dial_through_dispatcher(
    ctx: std::sync::Arc<Ctx>,
    host: &str,
    port: u16,
    routed: bool,
) -> io::Result<crate::net::dns::DispatchStream> {
    let mut req = socks::Request {
        host: host.to_string(),
        port,
        cmd: 1,
        socks4: false,
        user: None,
    };
    // 两种官方语义：
    // - `internet.Dial`（DNS over TCP 的 `tcp://`）：直接走 dispatcher 的**默认出站**，
    //   不套路由规则（路由只在 `DispatchLink` 里做）。日志是 `default route for ...`。
    // - `dispatcher.Dispatch`（DoH 的 `https://` / `h2c://`）：走完整路由，可能被规则
    //   指到别的出站或 block。
    let target = if routed {
        ctx.resolve(&mut req, "", "tcp").await
    } else {
        let tag = ctx
            .first_outbound
            .clone()
            .unwrap_or_else(|| ctx.default_tag.clone());
        ctx.target_for_tag(
            tag,
            &mut req,
            "tcp",
            "",
            &crate::route::RouteMeta::default(),
            0,
        )
        .await
    };
    // 官方这条路径也过 dispatcher，日志与入站转发同款（DNS 拨号没有 session id）：
    // `app/dispatcher: default route for tcp:<dest>` 或
    // `app/dispatcher: taking detour [<tag>] for [tcp:<dest>]`，随后是拨号行。
    let dest = format!("tcp:{}", crate::logsink::fmt_host(host, port));
    crate::log_line(
        crate::LogLevel::Info,
        &format!("app/dispatcher: default route for {dest}"),
    );
    match &target {
        Target::Direct | Target::DirectTag(_) => {
            crate::log_line(
                crate::LogLevel::Info,
                &format!("transport/internet/raw: dialing TCP to {dest}"),
            );
        }
        Target::Proxy(p) => {
            if let Some(server) = p.vnexts.first().map(|v| v.server.clone()) {
                crate::log_line(
                    crate::LogLevel::Info,
                    &format!(
                        "transport/internet/raw: dialing TCP to tcp:{}",
                        crate::logsink::fmt_hp(&server)
                    ),
                );
            } else if let Some((addr, _, _)) = p.ss_server.as_ref() {
                crate::log_line(
                    crate::LogLevel::Info,
                    &format!(
                        "transport/internet/raw: dialing TCP to tcp:{}",
                        crate::logsink::fmt_hp(addr)
                    ),
                );
            }
        }
        Target::Misc(crate::app::router::MiscOutbound::Socks { addr, .. }, _)
        | Target::Misc(crate::app::router::MiscOutbound::Http { addr, .. }, _) => {
            crate::log_line(
                crate::LogLevel::Info,
                &format!(
                    "transport/internet/raw: dialing TCP to tcp:{}",
                    crate::logsink::fmt_hp(addr)
                ),
            );
        }
        _ => {}
    }
    match target {
        Target::Direct | Target::DirectTag(_) => {
            let tcp = tokio::net::TcpStream::connect((host, port)).await?;
            tcp.set_nodelay(true).ok();
            Ok(Box::new(tcp))
        }
        Target::Proxy(p) => {
            let host = host.to_string();
            let chosen = p.pick();
            let (near, mut far) = tokio::io::duplex(16 * 1024);
            let server = chosen.server.clone();
            let uuid = chosen.uuid;
            let flow = chosen.flow.clone();
            let enc = chosen.enc.clone();
            let ss = p.ss.clone();
            let trojan = p.trojan_password.clone();
            let ss_server = p.ss_server.clone();
            let vmess_security = p.vmess_security;
            let vmess_experiments = p.vmess_experiments.clone();
            let mux_enabled = p.mux_enabled;
            let mux_concurrency = p.mux_concurrency;
            let mux_reuse_times = p.max_reuse_times;
            let tag = p.tag.clone();
            let via = ctx.via_for_conn(&tag, None, None);
            let sid = crate::session::new_id();
            let _ = p.inflight_guard();
            tokio::spawn(async move {
                let _ = crate::app::serve::handle(
                    &mut far,
                    &server,
                    &uuid,
                    &flow,
                    socks::Request {
                        host,
                        port,
                        cmd: 1,
                        socks4: false,
                        user: None,
                    },
                    ss,
                    mux_enabled,
                    mux_concurrency,
                    mux_reuse_times,
                    "",
                    &tag,
                    Reply::Silent,
                    Vec::new(),
                    trojan,
                    ss_server,
                    vmess_security,
                    vmess_experiments,
                    via,
                    enc,
                    sid,
                    None,
                )
                .await;
            });
            Ok(Box::new(near))
        }
        Target::Misc(
            crate::app::router::MiscOutbound::Socks {
                addr, user, pass, ..
            },
            _,
        ) => {
            let hop = crate::sockopt::DialerHop {
                kind: crate::sockopt::DialerHopKind::Socks,
                addr,
                user,
                pass,
            };
            let s = crate::app::socksout::dial_via_dialer_hop(&hop, host, port).await?;
            Ok(Box::new(s))
        }
        Target::Misc(
            crate::app::router::MiscOutbound::Http {
                addr, user, pass, ..
            },
            _,
        ) => {
            let hop = crate::sockopt::DialerHop {
                kind: crate::sockopt::DialerHopKind::Http,
                addr,
                user,
                pass,
            };
            let s = crate::app::socksout::dial_via_dialer_hop(&hop, host, port).await?;
            Ok(Box::new(s))
        }
        Target::Block | Target::BlockDelay(_) | Target::Misc(_, _) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "app/dispatcher: outbound does not support dialing",
        )),
        Target::MissingTag(tag) => Err(io::Error::other(format!(
            "app/dispatcher: non existing outTag: {tag}"
        ))),
    }
}

/// UDP 上游（`dns.servers` 里不带 scheme 的地址）经 dispatcher 代发一次往返。
///
/// 官方 `app/dns/nameserver_udp.go` 用 `udp.NewDispatcher(dispatcher, s.HandleResponse)`
/// 加 `Dispatch(toDnsContext(...), dest, payload)`：出站由 dispatcher/路由决定，
/// 因此默认出站是代理时，DNS 查询会跟着走代理（含对方 UDP relay），而不是本地直连。
///
/// 返回 `Ok(None)` 表示「这个目标不需要代发」（直连 / 黑洞 / socks 出站暂未接），
/// 调用方仍按原来的本地 socket 直连；返回 `Ok(Some(空))` 表示已代发但没有回包。
pub(crate) async fn udp_roundtrip_through_dispatcher(
    ctx: std::sync::Arc<Ctx>,
    host: &str,
    port: u16,
    payload: Vec<u8>,
    wait: std::time::Duration,
) -> io::Result<Option<Vec<u8>>> {
    let mut req = socks::Request {
        host: host.to_string(),
        port,
        cmd: 1,
        socks4: false,
        user: None,
    };
    let target = ctx.resolve(&mut req, "", "udp").await;
    match target {
        Target::Proxy(p) => {
            let mut out = crate::app::udp::open_udp_outbound(&p, host, port, "", None).await?;
            out.send(payload);
            match tokio::time::timeout(wait, out.recv()).await {
                Ok(Some(reply)) => Ok(Some(reply)),
                // 超时或通道被关：已经代发过，不再回退直连（否则要再等一轮超时）。
                _ => Ok(Some(Vec::new())),
            }
        }
        // socks 出站：官方同样支持 UDP（`proxy/socks/client.go` 目标为 UDP 时自动切
        // `cmd=3`），这里做一次 ASSOCIATE + 单包往返。
        Target::Misc(
            crate::app::router::MiscOutbound::Socks {
                addr, user, pass, ..
            },
            _,
        ) => {
            let (tcp, bnd) = crate::app::socksout::socks_udp_associate_endpoint(
                &addr,
                user.as_deref(),
                pass.as_deref(),
                None,
            )
            .await?;
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            udp.connect(bnd).await?;
            let mut frame = socks::udp_header(host, port);
            frame.extend_from_slice(&payload);
            udp.send(&frame).await?;
            let mut buf = vec![0u8; 65536];
            let got = tokio::time::timeout(wait, udp.recv(&mut buf)).await;
            // 控制连接活到本次往返结束（官方 `ASSOCIATE` 的生命线就是它）。
            drop(tcp);
            match got {
                Ok(Ok(n)) => Ok(Some(
                    socks::parse_udp(&buf[..n])
                        .map(|(_, _, payload)| payload)
                        .unwrap_or_default(),
                )),
                _ => Ok(Some(Vec::new())),
            }
        }
        // 直连、黑洞、以及尚未接 UDP 的非代理出站，都交回本地 socket 处理。
        _ => Ok(None),
    }
}

/// 反向代理出站：把用户连接接到 portal 通道上的一条 mux 子流。
///
/// 官方 `app/reverse/portal.go` 的 `Process`：从池里挑 worker → 开子流 →
/// 双向 `buf.Copy`。这里把上行/下行字节记到该 tag 的 outbound 统计上，
/// 与其它出站一致（`outbound>>>tag>>>traffic>>>uplink/downlink`）。
pub(crate) async fn reverse_forward<C>(
    client: C,
    req: socks::Request,
    portal: std::sync::Arc<crate::app::reverse::Portal>,
    out_tag: &str,
    sid: Option<u32>,
    prelude: &[u8],
) -> io::Result<()>
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use tokio::io::AsyncWriteExt;
    let sess = match portal.open(&req.host, req.port) {
        Ok(s) => s,
        Err(e) => {
            if let Some(id) = sid {
                crate::session::log_info(id, &crate::outbound_failure_line(out_tag, &e));
            }
            return Ok(());
        }
    };
    if let Some(id) = sid {
        crate::session::log_info(
            id,
            &format!(
                "app/reverse: dispatching request to tcp:{} via {out_tag}",
                crate::logsink::fmt_host(&req.host, req.port)
            ),
        );
    }
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut sr, mut sw) = tokio::io::split(sess);
    if !prelude.is_empty() {
        let _ = sw.write_all(prelude).await;
    }
    let up = async {
        let n = tokio::io::copy(&mut cr, &mut sw).await.unwrap_or(0);
        let _ = sw.shutdown().await;
        n
    };
    let down = async {
        let n = tokio::io::copy(&mut sr, &mut cw).await.unwrap_or(0);
        let _ = cw.shutdown().await;
        n
    };
    let (up_n, down_n) = tokio::join!(up, down);
    crate::stats::add_outbound(out_tag, up_n, down_n);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::outbound::ProxyOut;
    use serde_json::json;

    fn stream(v: serde_json::Value) -> StreamSettings {
        serde_json::from_value(v).expect("StreamSettings 反序列化")
    }

    fn proxy(tag: &str) -> ProxyOut {
        ProxyOut {
            tag: tag.to_string(),
            vnexts: Vec::new(),
            ss: None,
            mux_enabled: false,
            mux_concurrency: 1,
            udp443: "reject".to_string(),
            xudp_concurrency: 0,
            max_reuse_times: 0,
            xudp_max_reuse_times: 0,
            next: std::sync::atomic::AtomicUsize::new(0),
            inflight: std::sync::atomic::AtomicUsize::new(0),
            trojan_password: None,
            ss_server: None,
            socks_server: None,
            vmess_security: None,
            vmess_experiments: None,
            udp_via: None,
            rtt_ms: std::sync::atomic::AtomicU32::new(0),
        }
    }

    fn req(host: &str, port: u16) -> socks::Request {
        socks::Request {
            host: host.to_string(),
            port,
            cmd: 1,
            socks4: false,
            user: None,
        }
    }

    #[test]
    fn mixed_sniff_access_gates() {
        let src = Some("1.2.3.4:5000".parse().unwrap());
        let r = req("example.com", 443);
        // 没开 access 开关 → 不产生 ctx。
        assert!(mixed_sniff_access(src, false, &None, false, false, &r, 7).is_none());
        // 开了开关但拿不到源地址 → 也是 None。
        assert!(mixed_sniff_access(None, false, &None, false, true, &r, 7).is_none());

        // socks 分支：from 带 tcp: 前缀，to 按 access_to_url 决定形态。
        let c = mixed_sniff_access(src, true, &None, true, true, &r, 42).unwrap();
        assert_eq!(c.from, "tcp:1.2.3.4:5000");
        assert_eq!(c.to, "//example.com:443");
        assert!(c.detour);
        assert_eq!(c.email, None);
        assert_eq!(c.sid, 42);

        let c = mixed_sniff_access(src, false, &None, false, true, &r, 1).unwrap();
        assert_eq!(c.from, "1.2.3.4:5000");
        assert_eq!(c.to, "tcp:example.com:443");

        // http 分支：from 用裸 peer，to 用原始 URL（保留域名）。
        let url = Some("https://example.com/a".to_string());
        let c = mixed_sniff_access(src, true, &url, true, false, &r, 2).unwrap();
        assert_eq!(c.from, "tcp:1.2.3.4:5000");
        assert_eq!(c.to, "https://example.com/a");
    }

    #[test]
    fn access_out_tag_by_target() {
        assert_eq!(access_out_tag(&Target::Direct).as_deref(), Some("direct"));
        assert_eq!(
            access_out_tag(&Target::DirectTag("freedom-2".into())).as_deref(),
            Some("freedom-2")
        );
        let p = std::sync::Arc::new(proxy("proxy-a"));
        assert_eq!(
            access_out_tag(&Target::Proxy(std::sync::Arc::clone(&p))).as_deref(),
            Some("proxy-a")
        );
        assert_eq!(
            access_out_tag(&Target::Misc(
                MiscOutbound::Blackhole { response: None },
                "blk".into()
            ))
            .as_deref(),
            Some("blk")
        );
        assert_eq!(access_out_tag(&Target::Block), None);
        assert_eq!(access_out_tag(&Target::MissingTag("ghost".into())), None);
    }

    #[test]
    fn outbound_pkg_protocol_priority() {
        assert_eq!(outbound_pkg(&Target::Direct), Some("proxy/freedom"));
        assert_eq!(
            outbound_pkg(&Target::DirectTag("x".into())),
            Some("proxy/freedom")
        );

        // vless 兜底（没有 trojan/ss/vmess 特征）。
        let p = proxy("v");
        assert_eq!(
            outbound_pkg(&Target::Proxy(std::sync::Arc::new(p))),
            Some("proxy/vless/outbound")
        );

        // vmess 由 security 字节判定。
        let mut po = proxy("m");
        po.vmess_security = Some(3);
        assert_eq!(
            outbound_pkg(&Target::Proxy(std::sync::Arc::new(po))),
            Some("proxy/vmess/outbound")
        );

        // ss 的 2022 与经典方法包名不同。
        for (method, want) in [
            ("aes-256-gcm", "proxy/shadowsocks"),
            ("2022-blake3-aes-128-gcm", "proxy/shadowsocks_2022"),
        ] {
            let mut po = proxy("s");
            po.ss_server = Some((
                "127.0.0.1:8388".into(),
                SsMethod::parse(method).expect("方法名"),
                "pw".into(),
            ));
            assert_eq!(
                outbound_pkg(&Target::Proxy(std::sync::Arc::new(po))),
                Some(want)
            );
        }

        // trojan 优先级最高：即使同时带 ss/vmess 特征也报 trojan。
        let mut po = proxy("t");
        po.trojan_password = Some("pw".into());
        po.vmess_security = Some(3);
        po.ss_server = Some((
            "127.0.0.1:1".into(),
            SsMethod::parse("aes-256-gcm").unwrap(),
            "pw".into(),
        ));
        assert_eq!(
            outbound_pkg(&Target::Proxy(std::sync::Arc::new(po))),
            Some("proxy/trojan")
        );

        assert_eq!(
            outbound_pkg(&Target::Misc(
                MiscOutbound::Socks {
                    addr: "127.0.0.1:1080".into(),
                    user: None,
                    pass: None,
                    mux: None,
                },
                "s".into()
            )),
            Some("proxy/socks")
        );
        assert_eq!(
            outbound_pkg(&Target::Misc(
                MiscOutbound::Http {
                    addr: "127.0.0.1:8080".into(),
                    user: None,
                    pass: None,
                    mux: None,
                },
                "h".into()
            )),
            Some("proxy/http")
        );
        assert_eq!(
            outbound_pkg(&Target::Misc(
                MiscOutbound::Blackhole { response: None },
                "b".into()
            )),
            None
        );
    }

    #[test]
    fn failure_and_end_lines() {
        let e = std::io::Error::other("boom");
        assert_eq!(
            outbound_failure_line("proxy/vless/outbound", &e),
            "app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > proxy/vless/outbound: boom"
        );

        assert_eq!(
            inbound_connection_end_line(Some("proxy/vless/inbound"), "read: EOF"),
            "app/proxyman/inbound: connection ends > proxy/vless/inbound: read: EOF"
        );
        assert_eq!(
            inbound_connection_end_line(None, "EOF"),
            "app/proxyman/inbound: connection ends > EOF"
        );
    }

    #[test]
    fn ws_handshake_lines() {
        assert_eq!(
            ws_handshake_error_line("ws: eof in handshake"),
            None,
            "头没发完不打印"
        );

        assert_eq!(
            ws_handshake_error_line("ws: path mismatch, request:/a, config:/b").unwrap(),
            "transport/internet/websocket: failed to validate path, request:/a, config:/b"
        );
        assert_eq!(
            ws_handshake_error_line("ws: not an upgrade request").unwrap(),
            "transport/internet/websocket: failed to convert to WebSocket connection > \
websocket: the client is not using the websocket protocol: 'upgrade' token not found in 'Connection' header"
        );
        assert_eq!(
            ws_handshake_error_line("ws: request without key").unwrap(),
            "transport/internet/websocket: failed to convert to WebSocket connection > \
websocket: not a websocket handshake: 'Sec-WebSocket-Key' header must be Base64 encoded value of 16-byte in length"
        );
        assert_eq!(
            ws_handshake_error_line("ws: bad request").unwrap(),
            "transport/internet/websocket: failed to convert to WebSocket connection > websocket: ws: bad request"
        );
    }

    #[test]
    fn xhttp_and_httpupgrade_lines() {
        assert_eq!(
            xhttp_error_line("failed to validate path, request:/x, config:/y").unwrap(),
            "transport/internet/splithttp: failed to validate path, request:/x, config:/y"
        );
        assert_eq!(
            xhttp_error_line("invalid padding (3)").unwrap(),
            "transport/internet/splithttp: invalid padding (3)"
        );
        assert_eq!(xhttp_error_line("unexpected EOF"), None, "其余错误保持静默");

        assert_eq!(
            httpupgrade_error_line("EOF"),
            "transport/internet/httpupgrade: failed to handle request > EOF"
        );
        assert_eq!(
            httpupgrade_error_line("bad method"),
            "transport/internet/httpupgrade: failed to handle request > transport/internet/httpupgrade: bad method"
        );
    }

    #[test]
    fn proxy_serve_error_texts() {
        let peer: std::net::SocketAddr = "1.2.3.4:5000".parse().unwrap();
        assert_eq!(
            proxy_serve_error_line(ProxyKind::Vless, Some(peer), "whatever"),
            None,
            "vless 在 serve 里已打过，不再重复"
        );

        // auth 都没读到：只有 encoding 段，没有 inbound 段。
        assert_eq!(
            proxy_serve_error_line(
                ProxyKind::Vmess,
                Some(peer),
                "proxy/vmess/encoding: failed to read request header > EOF"
            ),
            Some((
                None,
                "proxy/vmess/encoding: failed to read request header > EOF".to_string()
            ))
        );

        // 有 peer：包 inbound 段并补 invalid request from。
        assert_eq!(
            proxy_serve_error_line(
                ProxyKind::Vmess,
                Some(peer),
                "proxy/vmess/encoding: invalid request"
            ),
            Some((
                Some("proxy/vmess/inbound"),
                "invalid request from 1.2.3.4:5000 > proxy/vmess/encoding: invalid request"
                    .to_string()
            ))
        );
        assert_eq!(
            proxy_serve_error_line(ProxyKind::Vmess, Some(peer), "common/drain: drain failed"),
            Some((
                Some("proxy/vmess/inbound"),
                "invalid request from 1.2.3.4:5000 > common/drain: drain failed".to_string()
            ))
        );

        // 没有 peer：原样返回。
        assert_eq!(
            proxy_serve_error_line(ProxyKind::Vmess, None, "proxy/vmess/encoding: x"),
            Some((None, "proxy/vmess/encoding: x".to_string()))
        );

        // 其它错误：只包 inbound 段。
        assert_eq!(
            proxy_serve_error_line(ProxyKind::Vmess, Some(peer), "early eof"),
            Some((Some("proxy/vmess/inbound"), "early eof".to_string()))
        );
    }

    #[test]
    fn network_name_matching() {
        assert!(net_is(&StreamSettings::default(), "tcp"), "缺省按 tcp");
        assert!(
            net_is(&stream(json!({"network": "splithttp"})), "xhttp"),
            "旧名等价"
        );
        assert!(net_is(&stream(json!({"network": "xhttp"})), "xhttp"));
        assert!(!net_is(&stream(json!({"network": "ws"})), "xhttp"));
        assert!(!net_is(&stream(json!({"network": "splithttp"})), "tcp"));
    }

    #[test]
    fn tcp_http_obfs_gate() {
        let http = json!({"tcpSettings": {"header": {"type": "http"}}});
        assert!(http_obfs_enabled(&stream(http)), "缺省网络即 raw tcp");
        assert!(http_obfs_enabled(&stream(
            json!({"network": "raw", "tcpSettings": {"header": {"type": "HTTP"}}})
        )));
        assert!(http_obfs_enabled(&stream(
            json!({"network": "tcp", "tcpSettings": {"header": {"type": "http"}}})
        )));
        // 非 raw 传输层不叠伪装头。
        assert!(!http_obfs_enabled(&stream(
            json!({"network": "ws", "tcpSettings": {"header": {"type": "http"}}})
        )));
        // header 不是 http / 缺失。
        assert!(!http_obfs_enabled(&stream(
            json!({"tcpSettings": {"header": {"type": "none"}}})
        )));
        assert!(!http_obfs_enabled(&stream(json!({"tcpSettings": {}}))));
        assert!(!http_obfs_enabled(&StreamSettings::default()));
    }
}
