//! socks 出站握手与 UDP 中继。

#![allow(unused_imports)]

use crate::util::lockok::LockOk;
use crate::*;

/// 按 `sockopt.dialerProxy` 的 tag 找中转出站（官方 `obm.GetHandler(tag)`）。
/// 只认能直接承载 TCP 的明文代理；找不到返回 `None`，由调用方按官方文案报错。
pub(crate) fn resolve_dialer_hop(
    cfg: &config::Config,
    tag: &str,
) -> Option<crate::sockopt::DialerHop> {
    let ob = cfg
        .outbounds
        .iter()
        .find(|o| o.tag.as_deref().unwrap_or(o.protocol.as_str()) == tag)?;
    let st = ob.settings.clone().unwrap_or_default();
    let a = st.address.as_ref().and_then(|a| a.text())?;
    let p = st.port?;
    let kind = match ob.protocol.as_str() {
        "socks" => crate::sockopt::DialerHopKind::Socks,
        "http" => crate::sockopt::DialerHopKind::Http,
        _ => return None,
    };
    Some(crate::sockopt::DialerHop {
        kind,
        addr: crate::sockopt::join_host_port(&a, p),
        user: st.user.clone(),
        pass: st.pass.clone(),
    })
}

/// 通过 `dialerProxy` 指定的中转出站拨到 `host:port`（TCP）。对应官方
/// `redirect()`：连接打在 outbound 上，目标串由它代发。
pub(crate) async fn dial_via_dialer_hop(
    hop: &crate::sockopt::DialerHop,
    host: &str,
    port: u16,
) -> io::Result<TcpStream> {
    let mut tcp = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        TcpStream::connect(&hop.addr),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("dialerProxy: {} timed out", hop.addr),
        )
    })??;
    tcp.set_nodelay(true).ok();
    match hop.kind {
        crate::sockopt::DialerHopKind::Socks => {
            let req = socks::Request {
                host: host.to_string(),
                port,
                cmd: 1,
                socks4: false,
                user: None,
            };
            socks_out_handshake(&mut tcp, &req, hop.user.as_deref(), hop.pass.as_deref()).await?;
        }
        crate::sockopt::DialerHopKind::Http => {
            // 官方 `proxy/http/client.go:79` 用 `target.NetAddr()`：v6 目标是 `[<v6>]:<port>`。
            let target_addr = crate::logsink::fmt_host(host, port);
            let mut head = format!("CONNECT {target_addr} HTTP/1.1\r\nHost: {target_addr}\r\n");
            if let Some(u) = hop.user.as_deref() {
                let token = base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    format!("{}:{}", u, hop.pass.as_deref().unwrap_or("")),
                );
                head.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
            }
            head.push_str("\r\n");
            tcp.write_all(head.as_bytes()).await?;
            tcp.flush().await?;
            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") && buf.len() < 8192 {
                if tcp.read(&mut b).await? == 0 {
                    break;
                }
                buf.push(b[0]);
            }
            let status = String::from_utf8_lossy(&buf)
                .lines()
                .next()
                .unwrap_or("")
                .to_string();
            if !status.contains(" 200") {
                return Err(io::Error::other(format!(
                    "dialerProxy: proxy answered {status}"
                )));
            }
        }
    }
    Ok(tcp)
}

/// 极简 SOCKS5 客户端：打招呼（可选账号密码）、CONNECT、应答。
pub(crate) async fn socks_out_handshake(
    tcp: &mut TcpStream,
    req: &socks::Request,
    user: Option<&str>,
    pass: Option<&str>,
) -> io::Result<()> {
    socks_out_negotiate(tcp, user, pass).await?;
    let mut creq = vec![5u8, 1, 0];
    if let Ok(ip) = req.host.parse::<std::net::Ipv4Addr>() {
        creq.push(1);
        creq.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = req.host.parse::<std::net::Ipv6Addr>() {
        creq.push(4);
        creq.extend_from_slice(&ip.octets());
    } else {
        creq.push(3);
        creq.push(req.host.len() as u8);
        creq.extend_from_slice(req.host.as_bytes());
    }
    creq.extend_from_slice(&req.port.to_be_bytes());
    tcp.write_all(&creq).await?;
    tcp.flush().await?;
    socks_out_read_reply_addr(tcp, "connect").await.map(|_| ())
}

/// 方法协商（`proxy/socks/client.go` 的 handshake5 前半段）：可选用户名密码认证。
pub(crate) async fn socks_out_negotiate(
    tcp: &mut TcpStream,
    user: Option<&str>,
    pass: Option<&str>,
) -> io::Result<()> {
    let methods: &[u8] = if user.is_some() {
        &[0x00, 0x02]
    } else {
        &[0x00]
    };
    let mut greet = vec![5u8, methods.len() as u8];
    greet.extend_from_slice(methods);
    tcp.write_all(&greet).await?;
    let mut resp = [0u8; 2];
    tcp.read_exact(&mut resp).await?;
    if resp[0] != 5 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "socks out: bad version",
        ));
    }
    if resp[1] == 0x02 {
        let u = user.unwrap_or("");
        let p = pass.unwrap_or("");
        let mut auth = vec![1u8, u.len() as u8];
        auth.extend_from_slice(u.as_bytes());
        auth.push(p.len() as u8);
        auth.extend_from_slice(p.as_bytes());
        tcp.write_all(&auth).await?;
        tcp.flush().await?;
        let mut ar = [0u8; 2];
        tcp.read_exact(&mut ar).await?;
        if ar[1] != 0 {
            return Err(io::Error::other("socks out: auth rejected"));
        }
    } else if resp[1] != 0x00 {
        return Err(io::Error::other("socks out: no acceptable method"));
    }
    Ok(())
}

/// 读 `VER REP RSV ATYP ADDR PORT`，REP 非 0 报错；返回回复里的 `ADDR:PORT`。
pub(crate) async fn socks_out_read_reply_addr(
    tcp: &mut TcpStream,
    what: &str,
) -> io::Result<std::net::SocketAddr> {
    use std::net::IpAddr;
    let mut hdr = [0u8; 2];
    tcp.read_exact(&mut hdr).await?;
    if hdr[1] != 0 {
        return Err(io::Error::other(format!(
            "socks out: {what} failed ({} )",
            hdr[1]
        )));
    }
    // 应答布局为 VER REP RSV ATYP ADDR PORT：先吃掉 RSV 再读 ATYP。
    let mut rsv_atyp = [0u8; 2];
    tcp.read_exact(&mut rsv_atyp).await?;
    let ip: IpAddr = match rsv_atyp[1] {
        1 => {
            let mut a = [0u8; 4];
            tcp.read_exact(&mut a).await?;
            IpAddr::from(a)
        }
        4 => {
            let mut a = [0u8; 16];
            tcp.read_exact(&mut a).await?;
            IpAddr::from(a)
        }
        3 => {
            let mut l = [0u8; 1];
            tcp.read_exact(&mut l).await?;
            let mut d = vec![0u8; l[0] as usize];
            tcp.read_exact(&mut d).await?;
            let _host = String::from_utf8_lossy(&d).into_owned();
            let mut port = [0u8; 2];
            tcp.read_exact(&mut port).await?;
            // 域名形式的 BND 只有代理自己会填；落到下一个地址解析即可，这里按 0.0.0.0 交给调用方兜底。
            return Ok(std::net::SocketAddr::from((
                std::net::Ipv4Addr::UNSPECIFIED,
                u16::from_be_bytes(port),
            )));
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "socks out: bad atyp",
            ))
        }
    };
    let mut port = [0u8; 2];
    tcp.read_exact(&mut port).await?;
    Ok(std::net::SocketAddr::new(ip, u16::from_be_bytes(port)))
}

/// SOCKS5 出站 UDP ASSOCIATE（b224 freedom `dialerProxy` hop 路径）：
/// 端点入参版本见 [`socks_udp_associate_endpoint`]，这里仅做 `DialerHop` 适配，
/// 保持 `relay_udp_via_socks_hop` 已测路径不变。
pub(crate) async fn socks_udp_associate(
    hop: &crate::sockopt::DialerHop,
) -> io::Result<(TcpStream, std::net::SocketAddr)> {
    socks_udp_associate_endpoint(&hop.addr, hop.user.as_deref(), hop.pass.as_deref(), None).await
}

/// 读 UDP ASSOCIATE 应答：`VER REP RSV ATYP ADDR PORT`，返回 `(REP, BND)`。
/// REP 非 0 时仍把 BND 读出（调用方按 REP 报错）；域名 BND（ATYP=3）退化为
/// `0.0.0.0:port`，由 [`socks_udp_resolve_bnd`] 用控制 TCP peer 兜底。
pub(crate) async fn socks_udp_read_assoc_reply(
    tcp: &mut TcpStream,
) -> io::Result<(u8, std::net::SocketAddr)> {
    use std::net::IpAddr;
    let mut hdr = [0u8; 4]; // VER REP RSV ATYP
    tcp.read_exact(&mut hdr).await?;
    let rep = hdr[1];
    let atyp = hdr[3];
    let ip: IpAddr = match atyp {
        1 => {
            let mut a = [0u8; 4];
            tcp.read_exact(&mut a).await?;
            IpAddr::from(a)
        }
        4 => {
            let mut a = [0u8; 16];
            tcp.read_exact(&mut a).await?;
            IpAddr::from(a)
        }
        3 => {
            let mut l = [0u8; 1];
            tcp.read_exact(&mut l).await?;
            let mut d = vec![0u8; l[0] as usize];
            tcp.read_exact(&mut d).await?;
            let mut port = [0u8; 2];
            tcp.read_exact(&mut port).await?;
            // 域名形式 BND：官方客户端按控制 TCP 服务端地址兜底（client.go:110-114），
            // 这里先返回 unspecified，交给 resolve 兜底。
            return Ok((
                rep,
                std::net::SocketAddr::new(
                    IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                    u16::from_be_bytes(port),
                ),
            ));
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "socks out: udp associate bad atyp",
            ));
        }
    };
    let mut port = [0u8; 2];
    tcp.read_exact(&mut port).await?;
    Ok((rep, std::net::SocketAddr::new(ip, u16::from_be_bytes(port))))
}

/// BND 兜底（官方 `proxy/socks/client.go:110-114`）：BND IP 为 `0.0.0.0`/`::` 时
/// 替换为控制 TCP 对端（socks 服务端）地址；BND.PORT=0 视为 UDP 中继不可用。
pub(crate) fn socks_udp_resolve_bnd(
    mut bnd: std::net::SocketAddr,
    peer: Option<std::net::SocketAddr>,
) -> Result<std::net::SocketAddr, io::Error> {
    if bnd.ip().is_unspecified() {
        if let Some(p) = peer {
            bnd.set_ip(p.ip());
        }
    }
    if bnd.port() == 0 {
        return Err(io::Error::other(
            "failed to create UDP connection: associate gave port 0",
        ));
    }
    Ok(bnd)
}

/// 官方出站错误链渲染（`app/proxyman/outbound/handler.go:249` 最外层 +
/// `proxy/socks/client.go:108` 握手包装 + `protocol.go:514/484` 内层）。
pub(crate) fn socks_udp_outbound_chain(middle: &str, inner: &str) -> String {
    format!(
        "app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > proxy/socks: {middle} > proxy/socks: {inner}"
    )
}

/// SOCKS5 出站 UDP ASSOCIATE 端点握手（b474 原生 socks 出站数据面 + b224 hop 共用）。
///
/// 报文逐字节对齐官方 `proxy/socks/protocol.go`：
/// - 方法提议：无认证 `05 01 00`；账密 `05 01 02`（`client.go:442-445`）；
/// - ASSOCIATE 请求固定 `05 03 00 01 00 00 00 00 00 00`（`protocol.go:494-496`，
///   控制请求地址恒为 `0.0.0.0:0`，与真实 UDP 目标无关）；
/// - REP≠0 → `server rejects request: <code>`（`protocol.go:512-515`）；
/// - 账密子协商失败 → `server rejects account: <code>`（`protocol.go:483-485`）。
pub(crate) async fn socks_udp_associate_endpoint(
    server: &str,
    user: Option<&str>,
    pass: Option<&str>,
    // 关联的 conn id：官方在 socks 出站 UDP ASSOCIATE 前会打一行
    // `transport/internet/raw: dialing TCP to tcp:<server>`，用关联自己的 logger。
    // 内部旁路（DNS 代发、freedom hop）没有会话日志上下文，传 None 不打。
    sid: Option<u32>,
) -> io::Result<(TcpStream, std::net::SocketAddr)> {
    if let Some(sid) = sid {
        crate::session::log_info(
            sid,
            &format!("transport/internet/raw: dialing TCP to tcp:{server}"),
        );
    }
    let mut tcp = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        TcpStream::connect(server),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!("dialerProxy: {server} timed out"),
        )
    })??;
    tcp.set_nodelay(true).ok();
    // 方法提议：账密时只提议 0x02，无认证只提议 0x00（官方 client.go:442-445 单方法）。
    let methods: &[u8] = if user.is_some() { &[0x02] } else { &[0x00] };
    let mut greet = vec![5u8, methods.len() as u8];
    greet.extend_from_slice(methods);
    tcp.write_all(&greet).await?;
    let mut resp = [0u8; 2];
    tcp.read_exact(&mut resp).await?;
    if resp[0] != 5 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "socks out: bad version",
        ));
    }
    if resp[1] == 0x02 {
        let u = user.unwrap_or("");
        let p = pass.unwrap_or("");
        let mut auth = vec![1u8, u.len() as u8];
        auth.extend_from_slice(u.as_bytes());
        auth.push(p.len() as u8);
        auth.extend_from_slice(p.as_bytes());
        tcp.write_all(&auth).await?;
        tcp.flush().await?;
        let mut ar = [0u8; 2];
        tcp.read_exact(&mut ar).await?;
        if ar[1] != 0 {
            // 官方 protocol.go:484：`server rejects account: <code>`。
            return Err(io::Error::other(format!(
                "server rejects account: {}",
                ar[1]
            )));
        }
    } else if resp[1] != 0x00 {
        return Err(io::Error::other("socks out: no acceptable method"));
    }
    // UDP ASSOCIATE：控制请求地址固定 0.0.0.0:0（protocol.go:494-496）。
    tcp.write_all(&[5u8, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    tcp.flush().await?;
    let (rep, bnd) = socks_udp_read_assoc_reply(&mut tcp).await?;
    if rep != 0 {
        // 官方 protocol.go:514：`server rejects request: <resp>`（resp 为原始 REP 数值）。
        return Err(io::Error::other(format!("server rejects request: {rep}")));
    }
    let peer = tcp.peer_addr().ok();
    let bnd = socks_udp_resolve_bnd(bnd, peer)?;
    Ok((tcp, bnd))
}

/// freedom UDP 走 socks hop 的会话：一条 associate 对应一个目标，包按 SOCKS5 UDP 头封。
pub(crate) async fn relay_udp_via_socks_hop(
    hop: crate::sockopt::DialerHop,
    hdr: Vec<u8>,
    out: std::sync::Arc<tokio::net::UdpSocket>,
    peer: std::sync::Arc<std::sync::Mutex<Option<std::net::SocketAddr>>>,
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
) {
    let (mut tcp, bnd) = match socks_udp_associate(&hop).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("rxray: freedom udp: dialerProxy {}: {e}", hop.addr);
            return;
        }
    };
    let Ok(udp) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
        return;
    };
    if udp.connect(bnd).await.is_err() {
        return;
    }
    let mut buf = vec![0u8; 65536];
    loop {
        tokio::select! {
            // 控制连接结束（代理关掉 associate）时整个会话结束。
            _ = async {
                let mut b = [0u8; 1];
                let _ = tcp.read(&mut b).await;
            } => return,
            p = rx.recv() => {
                let Some(p) = p else { return };
                let mut d = hdr.clone();
                d.extend_from_slice(&p);
                if udp.send(&d).await.is_err() {
                    return;
                }
            }
            r = udp.recv(&mut buf) => {
                let Ok(n) = r else { return };
                let Some((_h, _p, payload)) = socks::parse_udp(&buf[..n]) else { continue };
                let peer_addr = *peer.lock_ok();
                if let Some(peer_addr) = peer_addr {
                    let mut framed = hdr.clone();
                    framed.extend_from_slice(&payload);
                    let _ = out.send_to(&framed, peer_addr).await;
                }
            }
        }
    }
}

/// 批次 b474：socks **出站**自身承载 UDP 目标的原生 UDP ASSOCIATE 数据面。
///
/// 拓扑：客户端 → 本进程 socks 入站（`udp:true`）→ 路由 `network=udp` → 本函数
/// （`Target::Misc(MiscOutbound::Socks)`）→ 上游 socks5 服务端 UDP ASSOCIATE → 目标。
/// 官方依据：`proxy/socks/client.go:93-95`（UDP 目标自动切 `cmd=3`）、`:110-114`
/// （BND AnyIP 兜底控制 TCP peer）、`:146-163`（独立 UDP socket 双向泵）、
/// `protocol.go:512-515`（REP≠0 → `server rejects request`）、`:483-485`（账密拒绝）。
/// 一个 `(host,port)` 目标对应一条 ASSOCIATE（官方一个 outbound `Process` 对应一个
/// `ob.Target`，不跨目标复用）。入站控制 TCP 是会话生命线：其关闭即结束整个关联
/// （官方 `proxy/socks/server.go:185-190`），另加空闲回收（官方 level0
/// `ConnectionIdle`，默认 300s，可由 `policy.levels."0".connIdle` 覆盖）。
pub(crate) async fn handle_socks_udp_outbound(
    ctx: &Ctx,
    client: &mut TcpStream,
    inbound_tag: &str,
    sid: u32,
    outbound_tag: &str,
    server: &str,
    user: Option<&str>,
    pass: Option<&str>,
) -> io::Result<()> {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    // 入站 UDP relay：探针把 SOCKS5 UDP 数据报发到这里，本函数回 BND 后开始收包。
    let relay = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
    let local = relay.local_addr()?;
    socks::reply_udp_bind(client, local).await?;
    let client_peer = Arc::new(Mutex::new(None::<std::net::SocketAddr>));
    // 目标 -> 该目标的出站 ASSOCIATE 上行队列（每目标一条关联）。
    let mut sessions: HashMap<(String, u16), tokio::sync::mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut buf = vec![0u8; 65536];
    let mut tcpbuf = [0u8; 256];
    // 官方 level0 ConnectionIdle 默认 300s；每收到一个入站包就把空闲截止时间后移。
    // 用每轮 select 重建的 sleep_until，避免持久 Sleep 的 pin/reset 复杂度。
    let conn_idle = crate::app::policy::timeouts(0).conn_idle;
    let mut idle_deadline = tokio::time::Instant::now() + conn_idle;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(idle_deadline) => {
                crate::session::log_info(sid, "app/proxyman/inbound: connection ends > socks udp associate idle timeout");
                return Ok(());
            }
            // 入站 ASSOCIATE 控制 TCP 关闭：整个关联结束（官方 server.go:188-190）。
            r = client.read(&mut tcpbuf) => {
                let _ = r;
                return Ok(());
            }
            r = relay.recv_from(&mut buf) => {
                let (n, peer) = r?;
                if ctx.udp_filters.get(inbound_tag).is_some_and(|f| f.rejects(peer.ip())) {
                    continue;
                }
                let Some((host, port, payload)) = socks::parse_udp(&buf[..n]) else { continue };
                let key = (host.clone(), port);
                // 入站侧日志，与 handle_udp / handle_udp_direct 同口径，共用 conn_sid。
                if client_peer.lock_ok().is_none() {
                    *client_peer.lock_ok() = Some(peer);
                    crate::session::log_info(
                        sid,
                        &format!("proxy/socks: client UDP connection from udp:{peer}"),
                    );
                }
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!("[{sid}] proxy/socks: send packet to udp:{} with {} bytes", crate::logsink::fmt_host(&host, port), payload.len()),
                );
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!("[{sid}] app/routing: dispatch request to: udp:{}", crate::logsink::fmt_host(&host, port)),
                );
                if !sessions.contains_key(&key) {
                    crate::session::log_info(
                        sid,
                        &format!("app/routing: establishing new connection for udp:{}", crate::logsink::fmt_host(&host, port)),
                    );
                    let rule_tag = ctx.route_hit_rule(
                        &host,
                        port,
                        "udp",
                        inbound_tag,
                        &crate::route::RouteMeta::default(),
                    );
                    let hit = rule_tag.is_some();
                    crate::logsink::write_access_detour(
                        &log_timestamp(),
                        &format!("udp:{peer}"),
                        &format!("udp:{}", crate::logsink::fmt_host(&host, port)),
                        Some(&udp_access_detour(inbound_tag, outbound_tag, hit)),
                        None,
                    );
                    crate::session::log_info(
                        sid,
                        &udp_dispatcher_line(
                            &format!("udp:{}", crate::logsink::fmt_host(&host, port)),
                            outbound_tag,
                            rule_tag.as_deref(),
                        ),
                    );
                    // 首包懒触发出站 socks UDP ASSOCIATE（官方 client.go:93-95）。
                    match socks_udp_associate_endpoint(server, user, pass, Some(sid)).await {
                        Ok((assoc_tcp, bnd)) => {
                            let Ok(up_udp) = tokio::net::UdpSocket::bind("127.0.0.1:0").await else {
                                crate::session::log_info(
                                    sid,
                                    &socks_udp_outbound_chain(
                                        "failed to create UDP connection",
                                        "failed to create UDP connection: bind failed",
                                    ),
                                );
                                return Ok(());
                            };
                            if up_udp.connect(bnd).await.is_err() {
                                crate::session::log_info(
                                    sid,
                                    &socks_udp_outbound_chain(
                                        "failed to create UDP connection",
                                        &format!("failed to create UDP connection: connect {bnd}"),
                                    ),
                                );
                                return Ok(());
                            }
                            let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
                            let relay2 = Arc::clone(&relay);
                            let peer_slot = Arc::clone(&client_peer);
                            let h = host.clone();
                            tokio::spawn(async move {
                                socks_udp_assoc_pump(assoc_tcp, up_udp, rx, relay2, peer_slot, h, port, sid).await;
                            });
                            sessions.insert(key.clone(), tx);
                        }
                        Err(e) => {
                            // 官方错误链：failed to process outbound traffic >
                            // failed to establish connection to server > server rejects ...。
                            let detail = e.to_string();
                            crate::session::log_info(
                                sid,
                                &socks_udp_outbound_chain("failed to establish connection to server", &detail),
                            );
                            // 出站 ASSOCIATE 失败：UDP 数据面中断，关闭本入站会话（失败不挂起）。
                            return Ok(());
                        }
                    }
                }
                if let Some(tx) = sessions.get(&key) {
                    if tx.send(payload.clone()).await.is_err() {
                        sessions.remove(&key);
                    }
                }
                // 收到入站包即刷新空闲截止时间。
                idle_deadline = tokio::time::Instant::now() + conn_idle;
            }
        }
    }
}

/// 单条 socks UDP ASSOCIATE 的双向泵：上行把载荷按 SOCKS5 UDP 头封好发往 BND，
/// 下行剥头后把载荷封回入站 relay 发给探针；控制 TCP 关闭即结束（官方 client.go:146-163）。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn socks_udp_assoc_pump(
    mut assoc_tcp: TcpStream,
    up_udp: tokio::net::UdpSocket,
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    relay: std::sync::Arc<tokio::net::UdpSocket>,
    client_peer: std::sync::Arc<std::sync::Mutex<Option<std::net::SocketAddr>>>,
    host: String,
    port: u16,
    sid: u32,
) {
    let mut buf = vec![0u8; 65536];
    loop {
        tokio::select! {
            // 上游关闭 ASSOCIATE 控制 TCP：会话结束。
            _ = async {
                let mut b = [0u8; 1];
                let _ = assoc_tcp.read(&mut b).await;
            } => return,
            maybe = rx.recv() => {
                let Some(payload) = maybe else { return };
                let mut pkt = socks::udp_header(&host, port);
                pkt.extend_from_slice(&payload);
                if up_udp.send(&pkt).await.is_err() {
                    return;
                }
            }
            r = up_udp.recv(&mut buf) => {
                let Ok(n) = r else { return };
                let Some((rh, rp, payload)) = socks::parse_udp(&buf[..n]) else { continue };
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!("[{sid}] proxy/socks: writing back UDP response with {} bytes", payload.len()),
                );
                let Some(peer) = *client_peer.lock_ok() else { continue };
                let mut out = socks::udp_header(&rh, rp);
                out.extend_from_slice(&payload);
                let _ = relay.send_to(&out, peer).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_from_json(json: &str) -> crate::config::Config {
        serde_json::from_str(json).expect("测试配置应可反序列化")
    }

    fn sa(s: &str) -> std::net::SocketAddr {
        s.parse().expect("合法 SocketAddr")
    }

    #[test]
    fn dialer_hop_socks_with_credentials() {
        let cfg = cfg_from_json(
            r#"{"outbounds":[{"tag":"hop","protocol":"socks","settings":{"address":"1.2.3.4","port":1080,"user":"u","pass":"p"}}]}"#,
        );
        let hop = resolve_dialer_hop(&cfg, "hop").expect("应命中中转出站");
        assert_eq!(
            hop,
            crate::sockopt::DialerHop {
                kind: crate::sockopt::DialerHopKind::Socks,
                addr: "1.2.3.4:1080".to_string(),
                user: Some("u".to_string()),
                pass: Some("p".to_string()),
            }
        );
    }

    #[test]
    fn dialer_hop_http_kind_without_credentials() {
        let cfg = cfg_from_json(
            r#"{"outbounds":[{"tag":"h","protocol":"http","settings":{"address":"proxy.example.com","port":3128}}]}"#,
        );
        let hop = resolve_dialer_hop(&cfg, "h").expect("应命中");
        assert_eq!(hop.kind, crate::sockopt::DialerHopKind::Http);
        assert_eq!(hop.addr, "proxy.example.com:3128");
        assert_eq!(hop.user, None);
        assert_eq!(hop.pass, None);
    }

    #[test]
    fn dialer_hop_tag_falls_back_to_protocol() {
        let cfg = cfg_from_json(
            r#"{"outbounds":[{"protocol":"socks","settings":{"address":"1.2.3.4","port":1080}}]}"#,
        );
        // 无 tag 时用 protocol 作为查找键。
        assert!(resolve_dialer_hop(&cfg, "socks").is_some());
        assert!(resolve_dialer_hop(&cfg, "other").is_none());
    }

    #[test]
    fn dialer_hop_missing_tag_returns_none() {
        let cfg = cfg_from_json(
            r#"{"outbounds":[{"tag":"hop","protocol":"socks","settings":{"address":"1.2.3.4","port":1080}}]}"#,
        );
        assert!(resolve_dialer_hop(&cfg, "nope").is_none());
    }

    #[test]
    fn dialer_hop_unsupported_protocol_returns_none() {
        let cfg = cfg_from_json(
            r#"{"outbounds":[{"tag":"v","protocol":"vmess","settings":{"address":"1.2.3.4","port":1080}}]}"#,
        );
        assert!(resolve_dialer_hop(&cfg, "v").is_none());
    }

    #[test]
    fn dialer_hop_missing_address_port_or_settings_returns_none() {
        let no_addr = cfg_from_json(
            r#"{"outbounds":[{"tag":"a","protocol":"socks","settings":{"port":1080}}]}"#,
        );
        assert!(resolve_dialer_hop(&no_addr, "a").is_none());

        let no_port = cfg_from_json(
            r#"{"outbounds":[{"tag":"b","protocol":"socks","settings":{"address":"1.2.3.4"}}]}"#,
        );
        assert!(resolve_dialer_hop(&no_port, "b").is_none());

        let no_settings = cfg_from_json(r#"{"outbounds":[{"tag":"c","protocol":"socks"}]}"#);
        assert!(resolve_dialer_hop(&no_settings, "c").is_none());
    }

    #[test]
    fn dialer_hop_ipv6_address_is_bracketed() {
        let cfg = cfg_from_json(
            r#"{"outbounds":[{"tag":"h","protocol":"socks","settings":{"address":"2001:db8::1","port":1080}}]}"#,
        );
        let hop = resolve_dialer_hop(&cfg, "h").unwrap();
        assert_eq!(hop.addr, "[2001:db8::1]:1080");
    }

    #[test]
    fn dialer_hop_array_address_takes_first() {
        let cfg = cfg_from_json(
            r#"{"outbounds":[{"tag":"h","protocol":"socks","settings":{"address":["1.2.3.4","5.6.7.8"],"port":1080}}]}"#,
        );
        let hop = resolve_dialer_hop(&cfg, "h").unwrap();
        assert_eq!(hop.addr, "1.2.3.4:1080");
    }

    #[test]
    fn udp_bnd_unspecified_ip_filled_from_peer() {
        let out = socks_udp_resolve_bnd(sa("0.0.0.0:1080"), Some(sa("1.2.3.4:5000"))).unwrap();
        assert_eq!(out.ip(), "1.2.3.4".parse::<std::net::IpAddr>().unwrap());
        assert_eq!(out.port(), 1080);
    }

    #[test]
    fn udp_bnd_ipv6_unspecified_filled_from_peer() {
        let out = socks_udp_resolve_bnd(sa("[::]:1080"), Some(sa("[::1]:5000"))).unwrap();
        assert_eq!(out.ip(), "::1".parse::<std::net::IpAddr>().unwrap());
        assert_eq!(out.port(), 1080);
    }

    #[test]
    fn udp_bnd_specified_ip_is_not_overwritten() {
        let out = socks_udp_resolve_bnd(sa("1.2.3.4:1080"), Some(sa("5.6.7.8:5000"))).unwrap();
        assert_eq!(out.ip(), "1.2.3.4".parse::<std::net::IpAddr>().unwrap());
        assert_eq!(out.port(), 1080);
    }

    #[test]
    fn udp_bnd_port_zero_errors_even_with_peer() {
        let err = socks_udp_resolve_bnd(sa("0.0.0.0:0"), Some(sa("1.2.3.4:5000"))).unwrap_err();
        assert!(err.to_string().contains("port 0"));
    }

    #[test]
    fn udp_bnd_port_zero_without_peer_errors() {
        assert!(socks_udp_resolve_bnd(sa("1.2.3.4:0"), None).is_err());
    }

    #[test]
    fn udp_bnd_unspecified_without_peer_kept() {
        // 无 peer 且端口非 0：IP 保持未指定，不报错。
        let out = socks_udp_resolve_bnd(sa("0.0.0.0:1080"), None).unwrap();
        assert!(out.ip().is_unspecified());
        assert_eq!(out.port(), 1080);
    }

    #[test]
    fn udp_outbound_chain_exact_text() {
        let text = socks_udp_outbound_chain("middle-err", "inner-err");
        assert_eq!(
            text,
            "app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > proxy/socks: middle-err > proxy/socks: inner-err"
        );
    }
}
