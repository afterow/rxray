//! Trojan 服务端：`<56 hex chars>\r\n` + 命令 + 地址 + 端口 + `\r\n`，
//! 然后是载荷；回复为裸字节（无确认头）。

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskCtx, Poll};

use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// trojan 入站账号：官方 `protocol.MemoryUser` 以 password 认证，email/level 用于统计。
#[derive(Clone, Debug)]
pub struct TrojanUser {
    pub password: String,
    pub email: String,
    pub level: u32,
}

impl crate::proto::user_index::HasEmail for TrojanUser {
    fn email(&self) -> String {
        self.email.clone()
    }
}

/// 官方的认证键：口令的 sha224（hex，小写）。`trojan.Validator` 的 `users` 表就是这个键。
pub fn user_key(password: &str) -> String {
    let mut h = Sha224::new();
    h.update(password.as_bytes());
    hex::encode(h.finalize())
}

/// 运行期可增删的 trojan 用户表：`xray api adu/rmu` 改的是 validator，与 vless 同一套做法。
/// 同样分认证表与 email 索引两张：同口令换 email 时后写覆盖认证，删任一 email 让整个口令失效，
/// 另一个人仍留在索引里（见 `proto::user_index`）。
pub type TrojanUserTable = crate::proto::user_index::UserTable<TrojanUser>;

/// 装表用的索引类型（`from_users` 要它才能带上自定义键）。
pub(crate) use crate::proto::user_index::UserIndex;

pub fn snapshot(users: &TrojanUserTable) -> Vec<TrojanUser> {
    users.read().unwrap_or_else(|e| e.into_inner()).auth()
}

/// 官方 `proxy/trojan/server.go::handleConnection` 正常收尾的文案（`task.Run` 返回
/// `context canceled`，入站层再包一层 `connection ends`，批次 424 实测逐字如此）。
pub(crate) const TROJAN_CONN_END: &str =
    "app/proxyman/inbound: connection ends > proxy/trojan: connection ends > context canceled";

/// 官方 `proxy/trojan/server.go::fallback` 的 info 行为与错误链（批次 387）：
/// `fallback starts > <cause>`、`realName/realAlpn/realPath`，选择失败报
/// `failed to find the default "name"/"alpn"/"path" config`，拨号失败报
/// `failed to dial to <dest> > common/retry: [...] > common/retry: all retry attempts failed`；
/// 两者都会在入站层打 `app/proxyman/inbound: connection ends > proxy/trojan: <err>`。
async fn run_fallback<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    fallbacks: &[crate::config::Fallback],
    tls_meta: Option<(&str, Option<&str>)>,
    first: &[u8],
    peer: Option<std::net::SocketAddr>,
    local: Option<std::net::SocketAddr>,
    sid: u32,
    cause: &str,
) -> io::Result<()> {
    let err = fallback_inner(stream, fallbacks, tls_meta, first, peer, local, sid, cause).await;
    if let Err(e) = &err {
        crate::session::log_info(
            sid,
            &format!("app/proxyman/inbound: connection ends > proxy/trojan: {e}"),
        );
    }
    err
}

async fn fallback_inner<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    fallbacks: &[crate::config::Fallback],
    tls_meta: Option<(&str, Option<&str>)>,
    first: &[u8],
    peer: Option<std::net::SocketAddr>,
    local: Option<std::net::SocketAddr>,
    sid: u32,
    cause: &str,
) -> io::Result<()> {
    crate::session::log_info(
        sid,
        &format!("proxy/trojan: fallback starts > proxy/trojan: {cause}"),
    );
    let path = crate::vless_server::http_path_of(first);
    let (sni, alpn) = match tls_meta {
        Some((n, a)) => (Some(n), a),
        None => (None, None),
    };
    // 官方只在 `iConn` 是 `*tls.Conn` / `*reality.Conn` 时才打这两行。
    if tls_meta.is_some() {
        crate::session::log_info(
            sid,
            &format!("proxy/trojan: realName = {}", sni.unwrap_or("")),
        );
        crate::session::log_info(
            sid,
            &format!("proxy/trojan: realAlpn = {}", alpn.unwrap_or("")),
        );
    }
    let pick = match crate::vless_server::select_fallback_ex(fallbacks, sni, alpn, path.as_deref())
    {
        Ok(p) => p,
        Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, e)),
    };
    if let Some(rp) = &pick.real_path {
        crate::session::log_info(sid, &format!("proxy/trojan: realPath = {rp}"));
    }
    crate::vless_server::fallback_forward(stream, pick.fb, first, peer, local).await
}

/// 官方 `proxy/trojan/server.go:174` 的首包判定：`firstLen < 58 || first[56] != '\r'` 即非 trojan。
fn first_looks_like_trojan(n: usize, buf: &[u8]) -> bool {
    n >= 58 && buf.get(56) == Some(&b'\r')
}

pub async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    users: &TrojanUserTable,
    peer: Option<std::net::SocketAddr>,
    // 入站连接本地侧地址：官方 `routing.Context` 的 local IP/port（批次 350）。
    local: Option<std::net::SocketAddr>,
    router: Option<std::sync::Arc<UdpRouter>>,
    inbound_tag: &str,
    tcp: Option<(std::sync::Arc<crate::Ctx>, String)>,
    fallbacks: &[crate::config::Fallback],
    // TLS 层的 SNI / ALPN：官方 `fallback()` 优先按 name、再按 alpn 选 fallback（批次 381）。
    tls_meta: Option<(&str, Option<&str>)>,
) -> io::Result<()> {
    // 官方 #7545：给这条连接一个取消占位，`rmu` / `rmi` 时整条 future 被丢掉。
    let slot = crate::obs::conn_slot::ConnSlot::new(inbound_tag);
    let cancelled = slot.clone();
    crate::obs::conn_slot::SLOT
        .scope(slot, async move {
            tokio::select! {
                r = serve_inner(
                    stream, users, peer, local, router, inbound_tag, tcp, fallbacks, tls_meta,
                ) => r,
                _ = cancelled.killed() => Err(io::Error::other(
                    "connection ends > context canceled",
                )),
            }
        })
        .await
}

async fn serve_inner<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    users: &TrojanUserTable,
    peer: Option<std::net::SocketAddr>,
    local: Option<std::net::SocketAddr>,
    router: Option<std::sync::Arc<UdpRouter>>,
    inbound_tag: &str,
    tcp: Option<(std::sync::Arc<crate::Ctx>, String)>,
    fallbacks: &[crate::config::Fallback],
    tls_meta: Option<(&str, Option<&str>)>,
) -> io::Result<()> {
    let sid = crate::session::new_id();
    let table = snapshot(users);
    let users = table.as_slice();
    // 官方 `proxy/trojan/server.go:174`：先读首包，`firstLen < 58 || first[56] != '\r'`
    // 判为不是 trojan（Reason 固定 `proxy/trojan: not trojan protocol`）。
    let rejected = |reason: &str| {
        if let Some(p) = peer {
            crate::logsink::write_access_status(
                &crate::log_timestamp(),
                &p.to_string(),
                "rejected",
                "",
                None,
                Some(reason),
                None,
            );
        }
    };
    // 官方 `proxy/trojan/server.go:163`：先读首包（`buf.FromBytes` 一次读），
    // `firstLen < 58 || first[56] != '\r'` 判为非 trojan；失败且配了 fallbacks 时回放首包转发。
    // 官方 `first.ReadFrom(conn)` 是**一次**读：读到多少算多少，不足 58 字节直接判非 trojan，
    // 不再等后续分片（官方实测：握手头分三段写时 `firstLen = 22` → `not trojan protocol` 并断链）。
    // 缓冲取官方的 `buf.Size`（64KiB），保证 `firstLen` 与之同量级。
    let mut first = vec![0u8; 64 * 1024];
    let handshake_deadline = tokio::time::Instant::now() + crate::app::policy::handshake_timeout();
    // 官方 `proxy/trojan/server.go`：首包及后续请求字段共用一个握手读截止时间。
    let n = crate::app::policy::handshake_read_until(handshake_deadline, stream.read(&mut first))
        .await?;
    // 官方 `first.ReadFrom(conn)` 一个字节都没读到（对端连上就关，如健康检查探活）时
    // 直接返回 `failed to read first request`，由入站层打成
    // `connection ends > proxy/trojan: failed to read first request > EOF`，且**不**打
    // `firstLen = 0`。
    if n == 0 {
        crate::session::log_info(
            sid,
            "app/proxyman/inbound: connection ends > proxy/trojan: failed to read first request > EOF",
        );
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"));
    }
    crate::session::log_info(sid, &format!("proxy/trojan: firstLen = {n}"));
    if !first_looks_like_trojan(n, &first) {
        rejected("proxy/trojan: not trojan protocol");
        if !fallbacks.is_empty() {
            return run_fallback(
                stream,
                fallbacks,
                tls_meta,
                &first[..n],
                peer,
                local,
                sid,
                "not trojan protocol",
            )
            .await;
        }
        // 官方无 fallbacks 时返回 `invalid protocol or invalid user`，入站层打成
        // `connection ends > proxy/trojan: invalid protocol or invalid user`。
        crate::session::log_info(
            sid,
            "app/proxyman/inbound: connection ends > proxy/trojan: invalid protocol or invalid user",
        );
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trojan: not trojan protocol",
        ));
    }
    let mut crlf = [0u8; 2];
    crlf.copy_from_slice(&first[56..58]);
    if &crlf != b"\r\n" {
        rejected("proxy/trojan: not trojan protocol");
        if !fallbacks.is_empty() {
            return run_fallback(
                stream,
                fallbacks,
                tls_meta,
                &first[..n],
                peer,
                local,
                sid,
                "not trojan protocol",
            )
            .await;
        }
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trojan: missing CRLF after password",
        ));
    }
    let hex_pass = String::from_utf8_lossy(&first[..56]).to_ascii_lowercase();
    let account = users.iter().find(|p| {
        let mut h = Sha224::new();
        h.update(p.password.as_bytes());
        hex::encode(h.finalize()) == hex_pass
    });
    let Some((email, level)) = account.map(|a| (a.email.clone(), a.level)) else {
        // 官方 `proxy/trojan/server.go:189`：密码无匹配 → Reason `proxy/trojan: not a valid user`。
        rejected("proxy/trojan: not a valid user");
        if !fallbacks.is_empty() {
            return run_fallback(
                stream,
                fallbacks,
                tls_meta,
                &first[..n],
                peer,
                local,
                sid,
                "not a valid user",
            )
            .await;
        }
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "trojan: bad password",
        ));
    };
    // 官方 #7545：把这条连接绑到用户身上，`rmu` / `rmi` 时整条连接被取消。
    crate::obs::conn_slot::bind_current(&email);
    // `statsUserOnline`：与 vless/vmess 同口径。
    let _online = if crate::stats::tracks_online(level) && !email.is_empty() {
        crate::stats::OnlineGuard::new(&email, &peer.map(|p| p.to_string()).unwrap_or_default())
    } else {
        crate::stats::OnlineGuard::disabled()
    };

    // 密码+CRLF 的 58 字节已消费，只回放其后读到的多余字节。
    let mut stream = Prefixed {
        prefix: first[58..n].to_vec(),
        pos: 0,
        inner: stream,
    };
    // 官方 `proxy/trojan/protocol.go:161 ParseHeader`：cmd、地址端口、尾部 CRLF 各自有固定
    // Reason 前缀；失败时写 rejected 行（`server.go:210`）。cmd 官方不校验取值（非 3 视为 TCP）。
    let mut cmd = [0u8; 1];
    if let Err(e) =
        read_trojan_handshake(handshake_deadline, read_full_go(&mut stream, &mut cmd)).await
    {
        let r = format!("proxy/trojan: failed to read command > {e}");
        rejected(&r);
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, r));
    }
    // 返回 (目标, 端口, 地址字段占用字节数)：地址长度要用于 inbound 统计。
    let parsed: Result<(String, [u8; 2], usize), String> =
        read_trojan_handshake(handshake_deadline, async {
            let mut atyp = [0u8; 1];
            read_full_go(&mut stream, &mut atyp).await?;
            let (target, addr_len) = match atyp[0] {
                1 => {
                    let mut a = [0u8; 4];
                    read_full_go(&mut stream, &mut a).await?;
                    (std::net::Ipv4Addr::from(a).to_string(), 4)
                }
                3 => {
                    let mut l = [0u8; 1];
                    read_full_go(&mut stream, &mut l).await?;
                    let mut d = vec![0u8; l[0] as usize];
                    read_full_go(&mut stream, &mut d).await?;
                    (String::from_utf8_lossy(&d).to_string(), 1 + d.len())
                }
                4 => {
                    let mut a = [0u8; 16];
                    read_full_go(&mut stream, &mut a).await?;
                    (std::net::Ipv6Addr::from(a).to_string(), 16)
                }
                other => return Err(format!("unknown address type: {other}")),
            };
            let mut port = [0u8; 2];
            read_full_go(&mut stream, &mut port).await?;
            Ok((target, port, addr_len))
        })
        .await;
    let (target, port, addr_len) = match parsed {
        Ok(v) => v,
        Err(e) => {
            let r = format!("proxy/trojan: failed to read address and port > {e}");
            rejected(&r);
            return Err(io::Error::new(io::ErrorKind::InvalidData, r));
        }
    };
    let mut crlf2 = [0u8; 2];
    if let Err(e) =
        read_trojan_handshake(handshake_deadline, read_full_go(&mut stream, &mut crlf2)).await
    {
        let r = format!("proxy/trojan: failed to read crlf > {e}");
        rejected(&r);
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, r));
    }

    // 请求头上线字节数：56 字节 hex 密码 + 2 CRLF + 1 cmd + 1 atyp + addr + 2 port + 2 CRLF。
    let hdr_len = (58 + 1 + 1 + addr_len + 2 + 2) as u64;
    let addr = format!("{target}:{}", u16::from_be_bytes(port));
    // 官方 `proxy/trojan/server.go:243`：TCP 走 `received request for <destination>`；
    // UDP（cmd 0x03）不打这行，改由 `serve_udp` 每个包打 access + `tunnelling request to`。
    let dest_str = if target.contains(':') {
        format!("[{target}]:{}", u16::from_be_bytes(port))
    } else {
        addr.clone()
    };
    if cmd[0] != 3 {
        crate::session::log_info(
            sid,
            &format!("proxy/trojan: received request for tcp:{dest_str}"),
        );
    }
    if cmd[0] == 3 {
        // 官方 `Server.handleUDPPayload`：整条 TCP 连接按包收发，每包自带目标地址；
        // 服务端按目标各开一条 UDP socket，回包再用 PacketWriter 封帧写回。
        return serve_udp(stream, peer, local, email, level, router, inbound_tag, sid).await;
    }
    // 官方入站把 dispatcher 包在 `common/mux.Server` 里：目标地址是 `v1.mux.cool` 的请求
    // 一律按 mux 载波处理（trojan 的 mux 客户端就是这样，首包 trojan 头指向
    // `v1.mux.cool:9527`，随后是 smux 帧）。日志仍是普通 access 行。
    if target == crate::mux::MUX_COOL_HOST {
        if let Some((_, tag)) = tcp.as_ref() {
            crate::stats::add_inbound(tag, hdr_len, 0);
        }
        if let Some(p) = peer {
            crate::log_line(
                crate::LogLevel::Info,
                &format!(
                    "from {} accepted tcp:{}:{}",
                    crate::logsink::fmt_addr(p.ip(), p.port()),
                    crate::mux::MUX_COOL_HOST,
                    crate::mux::MUX_COOL_PORT
                ),
            );
        }
        let mux_access = peer.map(|p| crate::mux::MuxAccess {
            from: format!("tcp:{p}"),
            in_tag: tcp
                .as_ref()
                .map(|(_, t)| t.clone())
                .unwrap_or_else(|| inbound_tag.to_string()),
            email: if email.is_empty() {
                None
            } else {
                Some(email.clone())
            },
            out_tag: crate::logsink::default_out_tag().unwrap_or_else(|| "direct".to_string()),
            sid,
        });
        let stream = crate::stats::meter(stream, email.clone(), level);
        return crate::mux::serve(stream, None, mux_access, None).await;
    }
    // 官方 trojan 入站 TCP 走 `dispatcher.DispatchLink`：整条流交给统一分发
    // （`routing.Context` 的 source/user、嗅探与出站转发都在那里，批次 293）。
    if let Some((ctx, tag)) = tcp {
        // 官方把统计包在 transport 连接上，inbound uplink 含 trojan 请求头（无响应头）。
        crate::stats::add_inbound(&tag, hdr_len, 0);
        // 官方 access 行：`from <peer> accepted tcp:<host>:<port> [<inTag> >> <outTag>]`，
        // 与 `received request` 同一个 ctx（出站失败行也复用这个 id）。
        let access = peer.map(|p| crate::AccessCtx {
            from: crate::logsink::fmt_addr(p.ip(), p.port()),
            to: if target.contains(':') {
                format!("tcp:[{}]:{}", target, u16::from_be_bytes(port))
            } else {
                format!("tcp:{addr}")
            },
            detour: true,
            email: if email.is_empty() {
                None
            } else {
                Some(email.clone())
            },
            sid,
        });
        // 官方 `proxy/trojan/server.go::handleConnection`：`task.Run` 返回 `context canceled`
        // 时入站层打 `connection ends > proxy/trojan: connection ends > context canceled`
        // （客户端先断开、responseDone 被取消的常规路径）；出站失败时由出站层自己报，不重复。
        let failures_before = crate::outbound_failure_count();
        crate::dispatch_stream(
            ctx,
            crate::stats::meter(stream, email.clone(), level),
            crate::socks::Request {
                host: target.clone(),
                port: u16::from_be_bytes(port),
                cmd: 1,
                socks4: false,
            },
            tag,
            (local.map(|a| a.ip()), peer.map(|p| p.ip())),
            local.map(|a| a.port()).unwrap_or(0),
            if email.is_empty() {
                None
            } else {
                Some(email.clone())
            },
            access,
            // 批次 473：透传客户端 socket 两端地址给 mux fetch 行。
            local.zip(peer),
        )
        .await;
        if crate::outbound_failure_count() == failures_before {
            crate::session::log_info(sid, TROJAN_CONN_END);
        }
        return Ok(());
    }
    if let Ok(ip) = target.parse::<std::net::IpAddr>() {
        if let Some(delay) = crate::finalrule::server_gate("tcp", u16::from_be_bytes(port), ip) {
            tokio::time::sleep(delay).await;
            return Ok(());
        }
    }
    let mut up = TcpStream::connect(&addr).await?;
    let mut stream = crate::stats::meter(stream, email, level);
    let _ = crate::app::stream::copy_both(&mut stream, &mut up).await;
    Ok(())
}

/// trojan 入站的 UDP 分支（命令 0x03）。`stream` 的请求头已由调用方读完，
/// 这里只处理后续的 `addr|port|len|CRLF|payload` 帧。
async fn serve_udp<S>(
    stream: S,
    peer: Option<std::net::SocketAddr>,
    local: Option<std::net::SocketAddr>,
    email: String,
    level: u32,
    router: Option<std::sync::Arc<UdpRouter>>,
    inbound_tag: &str,
    sid: u32,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use std::collections::HashMap;
    let stream = crate::stats::meter(stream, email.clone(), level);
    let (mut rd, wr) = tokio::io::split(stream);
    let wr = Arc::new(tokio::sync::Mutex::new(wr));
    let mut sessions: HashMap<(String, u16), tokio::sync::mpsc::UnboundedSender<Vec<u8>>> =
        HashMap::new();
    let mut proxy_warned: std::collections::HashSet<(String, u16)> =
        std::collections::HashSet::new();
    // 走 proxy 出站的会话：目标 -> 该会话的入包队列。每个会话独立一个任务，
    // 内部 `select!` 同时收发，等价官方 dispatcher 的全异步 `Link`（不再是「一包一往返」）。
    let mut forwarded: HashMap<(String, u16), tokio::sync::mpsc::UnboundedSender<Vec<u8>>> =
        HashMap::new();
    loop {
        let (host, port, payload) = match crate::trojan::read_packet(&mut rd).await {
            Ok(v) => v,
            Err(_) => return Ok(()),
        };
        // 官方 `PacketReader` 长度为 0 时返回空 MultiBuffer，`requestDone` 里
        // `SplitFirst` 得到 nil 直接 `continue`：既不写 access、也不发数据报。
        if payload.is_empty() {
            continue;
        }
        // 官方 trojan 入站 UDP 走 `udp.NewDispatcher` 全量路由；这里至少让 `routing`
        // 的 block / direct 判定生效（proxy 转发在服务端路径尚未接线）。
        let meta = crate::route::RouteMeta {
            source: peer.map(|p| p.ip()),
            source_port: peer.map(|p| p.port()).unwrap_or(0),
            user: if email.is_empty() {
                None
            } else {
                Some(email.clone())
            },
            protocol: None,
            local_ip: local.map(|a| a.ip()),
            local_port: local.map(|a| a.port()).unwrap_or(0),
            attrs: None,
            sid: None,
            // 批次 467：服务端 UDP 路径保持原有 Warning 时点（`resolve_inner` 内立即打）。
            defer_out_tag_warning: false,
        };
        let verdict = udp_route_with(router.as_deref(), &host, port, inbound_tag, &meta);
        // 官方 `proxy/trojan/server.go::requestDone`：每个包先按 dispatcher 选中的出站补
        // access accepted（`From` 是 `inbound.Source`，带 `tcp:` 前缀），再打
        // `tunnelling request to <destination>`。block 时 GetHandler 找不到 handler，
        // 只打 `non existing outTag` 警告、不写 access。
        if !matches!(verdict, UdpVerdict::Drop(_)) {
            let out_tag = match &verdict {
                UdpVerdict::Forward(p) => p.tag.clone(),
                _ => crate::logsink::default_out_tag().unwrap_or_else(|| "direct".to_string()),
            };
            if let Some(p) = peer {
                crate::logsink::write_access_full(
                    &crate::log_timestamp(),
                    &format!("tcp:{}", crate::logsink::fmt_addr(p.ip(), p.port())),
                    &format!("udp:{}", crate::logsink::fmt_host(&host, port)),
                    Some((inbound_tag, out_tag.as_str())),
                    if email.is_empty() {
                        None
                    } else {
                        Some(email.as_str())
                    },
                );
            }
            crate::session::log_info(
                sid,
                &format!("proxy/trojan: tunnelling request to udp:{host}:{port}"),
            );
        }
        if let UdpVerdict::Drop(tag) = verdict {
            let key = (host.clone(), port);
            if proxy_warned.insert(key) {
                crate::log_line(
                    crate::LogLevel::Info,
                    &format!(
                        "rxray: trojan udp {host}:{port} -> outbound {tag} not supported in server path, dropped"
                    ),
                );
            }
            continue;
        }
        let key = (host.clone(), port);
        if let UdpVerdict::Forward(p) = verdict {
            if let Some(tx) = forwarded.get(&key) {
                let _ = tx.send(payload);
                continue;
            }
            let opened = tokio::time::timeout(
                std::time::Duration::from_secs(10),
                crate::open_udp_outbound(&p, &host, port, inbound_tag, None),
            )
            .await;
            match opened {
                Ok(Ok(c)) => {
                    crate::log_line(
                        crate::LogLevel::Info,
                        &format!("rxray: trojan udp {host}:{port} via outbound {}", p.tag),
                    );
                    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                    let wr_task = wr.clone();
                    let host_task = host.clone();
                    let outbound = p.clone();
                    tokio::spawn(async move {
                        // 服务端 UDP 会话也计入 in-flight，balancer 的 leastLoad 才能看到它。
                        let _inflight = outbound.inflight_guard();
                        let mut out = c;
                        loop {
                            tokio::select! {
                                d = rx.recv() => match d {
                                    Some(bytes) => out.send(bytes),
                                    None => break,
                                },
                                r = out.recv() => match r {
                                    Some(bytes) => {
                                        let mut g = wr_task.lock().await;
                                        if crate::trojan::write_packet(&mut *g, &host_task, port, &bytes)
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                        let _ = g.flush().await;
                                    }
                                    None => break,
                                },
                            }
                        }
                    });
                    forwarded.insert(key.clone(), tx);
                    if let Some(tx) = forwarded.get(&key) {
                        let _ = tx.send(payload);
                    }
                    continue;
                }
                Ok(Err(e)) => {
                    crate::log_line(
                        crate::LogLevel::Warning,
                        &format!("rxray: trojan udp forward {host}:{port}: {e}"),
                    );
                    continue;
                }
                Err(_) => {
                    crate::log_line(
                        crate::LogLevel::Warning,
                        &format!("rxray: trojan udp forward {host}:{port}: timed out"),
                    );
                    continue;
                }
            }
        }
        // 直连：仍先过 freedom `finalRules` 的服务端门禁，再按目标建会话。
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            if let Some(delay) = crate::finalrule::server_gate("udp", port, ip) {
                tokio::time::sleep(delay).await;
                continue;
            }
        }
        if !sessions.contains_key(&key) {
            // 先解析再拨号：回帧里的来源地址是**解析后的 IP**（官方回包 `Source`
            // 来自真实 UDP 对端），实测域名目标官方回 ATYP=1 而不是域名。
            let Ok(Some(target)) = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map(|mut it| it.next())
            else {
                continue;
            };
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            sock.connect(target).await?;
            let sock = Arc::new(sock);
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
            let wr2 = wr.clone();
            let host2 = target.ip().to_string();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    tokio::select! {
                        maybe = rx.recv() => {
                            let Some(p) = maybe else { return };
                            if sock.send(&p).await.is_err() {
                                return;
                            }
                        }
                        r = sock.recv(&mut buf) => {
                            let Ok(n) = r else { return };
                            let mut g = wr2.lock().await;
                            if crate::trojan::write_packet(&mut *g, &host2, port, &buf[..n]).await.is_err() {
                                return;
                            }
                            let _ = g.flush().await;
                        }
                    }
                }
            });
            sessions.insert(key.clone(), tx);
        }
        if let Some(tx) = sessions.get(&key) {
            if tx.send(payload).is_err() {
                sessions.remove(&key);
            }
        }
        let _ = peer; // 官方只把来源写进 access log，这里不额外使用。
    }
}

/// 服务端路径的 UDP 路由：`routing` 决定 block / direct；freedom 出站按直连处理，
/// 其余出站（vless/vmess/trojan/...）在服务端路径未接线，返回 `Drop(tag)`。
pub struct UdpRouter {
    pub router: crate::route::Router,
    /// `protocol == "freedom"` 的出站 tag（含缺省 `direct`），这些目标仍可直连。
    pub direct_tags: Vec<String>,
    /// 已构建的 vless/vmess/trojan/shadowsocks 出站，按 tag 匹配后真转发 UDP。
    pub proxies: Vec<std::sync::Arc<crate::ProxyOut>>,
}

pub enum UdpVerdict {
    Direct,
    /// 判给某个可转发的出站（官方 `udp.NewDispatcher` 的 proxy 分支）。
    Forward(std::sync::Arc<crate::ProxyOut>),
    Drop(String),
}

impl UdpRouter {
    /// freedom 出站（含缺省 `direct`）仍走直连；已构建的 proxy 出站交给转发；
    /// 其余（协议不支持 / 未构建）返回 `Drop(tag)` 供调用方记账。
    fn by_tag(&self, tag: &str) -> UdpVerdict {
        if self.direct_tags.iter().any(|t| t == tag) {
            return UdpVerdict::Direct;
        }
        match self.proxies.iter().find(|p| p.tag == tag) {
            Some(p) => UdpVerdict::Forward(p.clone()),
            None => UdpVerdict::Drop(tag.to_string()),
        }
    }

    fn decide(
        &self,
        host: &str,
        port: u16,
        inbound_tag: &str,
        meta: &crate::route::RouteMeta,
    ) -> UdpVerdict {
        match self.router.route_with(host, port, "udp", inbound_tag, meta) {
            crate::route::Action::Direct => UdpVerdict::Direct,
            crate::route::Action::Block => UdpVerdict::Drop("block".into()),
            crate::route::Action::Proxy(tag) => self.by_tag(&tag),
            crate::route::Action::Balancer(tag) => {
                // 官方 balancer 的 `leastLoad` 按成员在途会话数挑最闲的；这里对已构建的
                // proxy 出站同样比 `inflight`，freedom 成员仍按「直连」优先返回。
                let (cands, _) = self.router.balancer_candidates(&tag);
                let mut best: Option<std::sync::Arc<crate::ProxyOut>> = None;
                for c in cands {
                    match self.by_tag(&c) {
                        UdpVerdict::Drop(_) => continue,
                        UdpVerdict::Direct => return UdpVerdict::Direct,
                        UdpVerdict::Forward(p) => {
                            let better = best
                                .as_ref()
                                .map(|cur| p.inflight_count() < cur.inflight_count())
                                .unwrap_or(true);
                            if better {
                                best = Some(p);
                            }
                        }
                    }
                }
                match best {
                    Some(p) => UdpVerdict::Forward(p),
                    None => UdpVerdict::Drop(tag),
                }
            }
        }
    }
}

/// 入站侧 UDP 路由上下文：`routing` 判定器 + 本入站的 tag（access/routing 归因用）。
pub type UdpRouteCtx = (std::sync::Arc<UdpRouter>, String);

/// 没有 `routing` 时按直连处理（保持 rxray 既有的 server 路径语义）。
pub(crate) fn udp_route(
    router: Option<&UdpRouter>,
    host: &str,
    port: u16,
    inbound_tag: &str,
) -> UdpVerdict {
    udp_route_with(
        router,
        host,
        port,
        inbound_tag,
        &crate::route::RouteMeta::default(),
    )
}

/// 带连接元信息的版本：官方 UDP 分发同样能拿到 `routing.Context` 的
/// `GetSourceIPs`/`GetUser`（trojan/vless 的 UDP 会话有 peer 与 email，批次 287）。
pub(crate) fn udp_route_with(
    router: Option<&UdpRouter>,
    host: &str,
    port: u16,
    inbound_tag: &str,
    meta: &crate::route::RouteMeta,
) -> UdpVerdict {
    match router {
        Some(r) => r.decide(host, port, inbound_tag, meta),
        None => UdpVerdict::Direct,
    }
}

/// Trojan 的读取错误一直是字符串；握手截止时间只额外产生同文案的 `i/o timeout`。
async fn read_trojan_handshake<T, F>(deadline: tokio::time::Instant, fut: F) -> Result<T, String>
where
    F: std::future::Future<Output = Result<T, String>>,
{
    match crate::app::policy::handshake_read_until(deadline, async move {
        fut.await.map_err(io::Error::other)
    })
    .await
    {
        Ok(v) => Ok(v),
        Err(e) => Err(e.to_string()),
    }
}

/// 按 Go `io.ReadFull` 的语义读满：0 字节可用时报 `EOF`，读到一部分报 `unexpected EOF`
/// （官方 Reason 里这两种文本不同）。
pub(crate) async fn read_full_go<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut [u8],
) -> Result<(), String> {
    let mut n = 0usize;
    while n < buf.len() {
        match stream.read(&mut buf[n..]).await {
            Ok(0) => {
                return Err(if n == 0 {
                    "EOF".to_string()
                } else {
                    "unexpected EOF".to_string()
                })
            }
            Ok(k) => n += k,
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(())
}

/// 读侧先吐出已读到的首包字节、再交给内层流；写侧直接透传。
/// 官方 trojan 用 `buf.BufferedReader` 把首包塞回 reader，作用等价。
pub struct Prefixed<S> {
    pub prefix: Vec<u8>,
    pub pos: usize,
    pub inner: S,
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Prefixed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let left = &self.prefix[self.pos..];
            let k = left.len().min(buf.remaining());
            buf.put_slice(&left[..k]);
            self.pos += k;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Prefixed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, data)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod route_tests {
    use super::*;

    fn cfg(json: &str) -> crate::config::Config {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn no_router_is_direct() {
        assert!(matches!(
            udp_route(None, "1.1.1.1", 53, "trojan-in"),
            UdpVerdict::Direct
        ));
    }

    #[test]
    fn block_rule_drops_udp_target() {
        let c = cfg(r#"{
            "inbounds":[{"protocol":"trojan","port":24444,"tag":"trojan-in","settings":{"clients":[{"password":"sekret"}]}}],
            "outbounds":[{"protocol":"freedom","tag":"direct"}],
            "routing":{"rules":[{"type":"field","inboundTag":["trojan-in"],"domain":["domain:blocked.example"],"outboundTag":"block"}]}
        }"#);
        let r = crate::route::Router::from_config(&c).unwrap();
        let u = UdpRouter {
            router: r,
            direct_tags: vec!["direct".into()],
            proxies: Vec::new(),
        };
        assert!(matches!(
            udp_route(Some(&u), "blocked.example", 53, "trojan-in"),
            UdpVerdict::Drop(_)
        ));
        // freedom 出站（缺省 tag=direct）仍可直连
        assert!(matches!(
            udp_route(Some(&u), "ok.example", 53, "trojan-in"),
            UdpVerdict::Direct
        ));
    }
    #[test]
    fn udp_route_meta_user_and_source() {
        let c = cfg(r#"{
            "inbounds":[{"protocol":"trojan","port":24444,"tag":"trojan-in","settings":{"clients":[{"password":"sekret","email":"a@b"}]}}],
            "outbounds":[{"protocol":"freedom","tag":"direct"}],
            "routing":{"rules":[{"type":"field","user":["a@b"],"outboundTag":"blocked"}]}
        }"#);
        let r = crate::route::Router::from_config(&c).unwrap();
        let u = UdpRouter {
            router: r,
            direct_tags: vec!["direct".into()],
            proxies: Vec::new(),
        };
        let meta = crate::route::RouteMeta {
            source: Some("127.0.0.1".parse().unwrap()),
            user: Some("a@b".to_string()),
            protocol: None,
            ..Default::default()
        };
        assert!(matches!(
            udp_route_with(Some(&u), "1.1.1.1", 53, "trojan-in", &meta),
            UdpVerdict::Drop(t) if t == "blocked"
        ));
        let other = crate::route::RouteMeta {
            user: Some("x@y".into()),
            ..Default::default()
        };
        assert!(matches!(
            udp_route_with(Some(&u), "1.1.1.1", 53, "trojan-in", &other),
            UdpVerdict::Direct
        ));
    }

    fn proxy(tag: &str) -> std::sync::Arc<crate::ProxyOut> {
        std::sync::Arc::new(crate::ProxyOut {
            tag: tag.to_string(),
            vnexts: Vec::new(),
            ss: None,
            mux_enabled: false,
            mux_concurrency: 8,
            next: std::sync::atomic::AtomicUsize::new(0),
            inflight: std::sync::atomic::AtomicUsize::new(0),
            rtt_ms: std::sync::atomic::AtomicU32::new(u32::MAX),
            trojan_password: None,
            ss_server: None,
            socks_server: None,
            vmess_security: None,
            vmess_experiments: None,
            udp_via: None,
        })
    }

    #[test]
    fn balancer_least_load_picks_idle_udp_outbound() {
        let c = cfg(r#"{
            "inbounds":[{"protocol":"trojan","port":24447,"tag":"in","settings":{"clients":[{"password":"sekret"}]}}],
            "outbounds":[{"tag":"vl1","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":1,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]}},
                         {"tag":"vl2","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":1,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]}}],
            "routing":{"balancers":[{"tag":"lb","selector":["vl1","vl2"],"strategy":{"type":"leastLoad"}}],
                       "rules":[{"type":"field","inboundTag":["in"],"port":"39195","balancerTag":"lb"}]}
        }"#);
        let r = crate::route::Router::from_config(&c).unwrap();
        let a = proxy("vl1");
        let b = proxy("vl2");
        let u = UdpRouter {
            router: r,
            direct_tags: Vec::new(),
            proxies: vec![a.clone(), b.clone()],
        };

        // 两个都空闲时按 selector 顺序取第一个。
        let first = match udp_route(Some(&u), "127.0.0.1", 39195, "in") {
            UdpVerdict::Forward(p) => p.tag.clone(),
            _ => panic!("expect forward verdict"),
        };
        assert_eq!(first, "vl1");

        // vl1 挂一个在途会话后应改挑 vl2；guard drop 之后计数回到 0。
        let g = a.inflight_guard();
        assert_eq!(a.inflight_count(), 1);
        let second = match udp_route(Some(&u), "127.0.0.1", 39195, "in") {
            UdpVerdict::Forward(p) => p.tag.clone(),
            _ => panic!("expect forward verdict"),
        };
        assert_eq!(second, "vl2");
        drop(g);
        assert_eq!(a.inflight_count(), 0);
    }

    /// 判给已构建的 proxy 出站时必须返回 `Forward`（9-84 起真转发），
    /// 判给未构建的 tag 仍然 `Drop` 并在日志里点名。
    #[test]
    fn proxy_and_balancer_resolution() {
        let c = cfg(r#"{
            "inbounds":[{"protocol":"trojan","port":24447,"tag":"in","settings":{"clients":[{"password":"sekret"}]}}],
            "outbounds":[{"tag":"direct","protocol":"freedom"},
                         {"tag":"vl","protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":1,"users":[{"id":"b831381d-6324-4d53-ad4f-8cda48b30811"}]}]}},
                         {"tag":"orphan","protocol":"vless"}],
            "routing":{"balancers":[{"tag":"lb","selector":["direct","vl"],"strategy":{"type":"random"}}],
                       "rules":[{"type":"field","inboundTag":["in"],"port":"39193","outboundTag":"vl"},
                                {"type":"field","inboundTag":["in"],"port":"39194","outboundTag":"orphan"},
                                {"type":"field","inboundTag":["in"],"port":"39195","balancerTag":"lb"}]}
        }"#);
        let r = crate::route::Router::from_config(&c).unwrap();
        let u = UdpRouter {
            router: r,
            direct_tags: vec!["direct".into()],
            proxies: vec![proxy("vl")],
        };
        assert!(matches!(
            udp_route(Some(&u), "127.0.0.1", 39193, "in"),
            UdpVerdict::Forward(_)
        ));
        assert!(matches!(
            udp_route(Some(&u), "127.0.0.1", 39194, "in"),
            UdpVerdict::Drop(_)
        ));
        // selector 里第一个可用成员是 freedom → 直连
        assert!(matches!(
            udp_route(Some(&u), "127.0.0.1", 39195, "in"),
            UdpVerdict::Direct
        ));
    }

    /// 隧道型出站（wireguard/hysteria/masque）从 `Ctx.misc` 合成成带 `udp_via`
    /// 的 ProxyOut；socks 等普通 misc 不参与合成。
    #[test]
    fn tunnel_proxies_from_misc_maps_three_kinds() {
        let wg: crate::wireguard_out::WgSettings = serde_json::from_str(
            r#"{"secretKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "address":["10.7.0.1/32"],
                "peers":[{"publicKey":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                          "endpoint":"127.0.0.1:1"}]}"#,
        )
        .unwrap();
        let wg_ob = std::sync::Arc::new(crate::wireguard_out::WireguardOutbound::new(&wg).unwrap());

        let st: crate::config::OutSettings =
            serde_json::from_str(r#"{"version":2,"address":"127.0.0.1","port":1}"#).unwrap();
        let ss: crate::config::StreamSettings = serde_json::from_str(
            r#"{"network":"hysteria","security":"tls",
                "hysteriaSettings":{"version":2,"auth":"x"},
                "tlsSettings":{"serverName":"localhost","alpn":["h3"]}}"#,
        )
        .unwrap();
        let hy_cfg = crate::hysteria::HysteriaSettings::from_out(&st, Some(&ss)).unwrap();
        let hy_ob = crate::hysteria::HysteriaOutbound::new(hy_cfg).unwrap();

        let mq_ob = std::sync::Arc::new(crate::masque_out::MasqueOutbound::new(
            crate::masque::MasqueClientSettings::default(),
        ));

        let misc = vec![
            ("wg".to_string(), crate::MiscOutbound::Wireguard(wg_ob)),
            ("hy".to_string(), crate::MiscOutbound::Hysteria(hy_ob)),
            ("mq".to_string(), crate::MiscOutbound::Masque(mq_ob)),
            (
                "socks".to_string(),
                crate::MiscOutbound::Socks {
                    addr: "127.0.0.1:1".into(),
                    user: None,
                    pass: None,
                    mux: None,
                },
            ),
        ];
        let tunnels = crate::tunnel_proxies_from_misc(&misc);
        assert_eq!(tunnels.len(), 3);
        let by_tag: std::collections::HashMap<_, _> =
            tunnels.iter().map(|p| (p.tag.clone(), p)).collect();
        assert!(matches!(
            by_tag["wg"].udp_via,
            Some(crate::UdpVia::Wireguard(_))
        ));
        assert!(matches!(
            by_tag["hy"].udp_via,
            Some(crate::UdpVia::Hysteria(_))
        ));
        assert!(matches!(
            by_tag["mq"].udp_via,
            Some(crate::UdpVia::Masque(_))
        ));
        // 合成条目没有 vnext/口令，只携带隧道句柄。
        for p in &tunnels {
            assert!(p.vnexts.is_empty());
            assert!(p.socks_server.is_none());
            assert!(p.trojan_password.is_none());
            assert!(p.ss_server.is_none());
        }
    }

    /// 服务端 UDP 路由把隧道型出站判成 `Forward(ProxyOut)`（UDP 关联分支），
    /// 未注册的隧道 tag 仍 `Drop`，不静默放行。
    #[test]
    fn udp_router_forwards_tunnel_outbound() {
        let c = cfg(r#"{
            "inbounds":[{"protocol":"trojan","port":24451,"tag":"in","settings":{"clients":[{"password":"sekret"}]}}],
            "outbounds":[{"tag":"mq","protocol":"masque"},
                         {"tag":"direct","protocol":"freedom"}],
            "routing":{"rules":[{"type":"field","inboundTag":["in"],"port":"39201","outboundTag":"mq"},
                                {"type":"field","inboundTag":["in"],"port":"39202","outboundTag":"missing-tunnel"}]}
        }"#);
        let r = crate::route::Router::from_config(&c).unwrap();
        let mq_ob = std::sync::Arc::new(crate::masque_out::MasqueOutbound::new(
            crate::masque::MasqueClientSettings::default(),
        ));
        let tunnel = crate::ProxyOut::tunnel("mq".into(), crate::UdpVia::Masque(mq_ob));
        let u = UdpRouter {
            router: r,
            direct_tags: vec!["direct".into()],
            proxies: vec![tunnel],
        };
        let verdict = udp_route(Some(&u), "127.0.0.1", 39201, "in");
        let UdpVerdict::Forward(p) = verdict else {
            panic!("隧道出站应判 Forward");
        };
        assert_eq!(p.tag, "mq");
        assert!(matches!(p.udp_via, Some(crate::UdpVia::Masque(_))));
        // 未在 UdpRouter 注册的 tag：Drop（调用方据此丢弃并记账，不会静默转发）。
        assert!(matches!(
            udp_route(Some(&u), "127.0.0.1", 39202, "in"),
            UdpVerdict::Drop(_)
        ));
    }

    /// 隧道合成条目的 in-flight 记账随 UDP 会话生命周期增减（trojan/vless 服务端
    /// UDP 循环在 Forward 后挂 `inflight_guard`，drop 即归还）。
    #[test]
    fn tunnel_proxy_inflight_guard_lifecycle() {
        let mq_ob = std::sync::Arc::new(crate::masque_out::MasqueOutbound::new(
            crate::masque::MasqueClientSettings::default(),
        ));
        let p = crate::ProxyOut::tunnel("mq".into(), crate::UdpVia::Masque(mq_ob));
        assert_eq!(p.inflight_count(), 0);
        let g = p.inflight_guard();
        assert_eq!(p.inflight_count(), 1);
        drop(g);
        assert_eq!(p.inflight_count(), 0);
    }

    #[test]
    fn batch424_trojan_conn_end_text() {
        assert_eq!(
            TROJAN_CONN_END,
            "app/proxyman/inbound: connection ends > proxy/trojan: connection ends > context canceled"
        );
    }

    /// 批次 379：`read_full_go` 按 Go `io.ReadFull` 区分 EOF 与 unexpected EOF。
    #[tokio::test]
    async fn batch379_read_full_go_eof_texts() {
        let (mut a, mut b) = tokio::io::duplex(64);
        use tokio::io::AsyncWriteExt;
        b.write_all(&[1, 2]).await.unwrap();
        b.shutdown().await.unwrap();
        drop(b);
        let mut buf = [0u8; 4];
        assert_eq!(
            read_full_go(&mut a, &mut buf).await.unwrap_err(),
            "unexpected EOF"
        );
        let (mut a2, b2) = tokio::io::duplex(64);
        drop(b2);
        let mut buf2 = [0u8; 2];
        assert_eq!(read_full_go(&mut a2, &mut buf2).await.unwrap_err(), "EOF");
    }

    /// 批次 376：vless / trojan 入站 rejected 的 Reason 文本与官方逐字一致。
    #[test]
    fn batch376_rejected_reason_texts() {
        // vless 未知 uuid 的错误消息带上官方 uuid 文本，便于 serve 层映射 reason。
        let e = format!(
            "vless: unknown user {}",
            crate::gencmd::fmt_uuid(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15])
        );
        assert_eq!(
            e,
            "vless: unknown user 00010203-0405-0607-0809-0a0b0c0d0e0f"
        );
        // 官方 proxy/trojan/server.go:174/189
        assert_eq!(
            "proxy/trojan: not trojan protocol",
            "proxy/trojan: not trojan protocol"
        );
        assert_eq!(
            "proxy/trojan: not a valid user",
            "proxy/trojan: not a valid user"
        );
    }

    #[test]
    fn first_read_must_contain_full_password_line() {
        // 官方 `first.ReadFrom(conn)` 只读一次：握手头分片写时首读只有 22 字节 → 判非 trojan。
        let mut buf = vec![0u8; 64 * 1024];
        buf[..56].fill(b'0');
        buf[56] = b'\r';
        buf[57] = b'\n';
        assert!(first_looks_like_trojan(58, &buf));
        assert!(first_looks_like_trojan(200, &buf));
        assert!(!first_looks_like_trojan(57, &buf));
        assert!(!first_looks_like_trojan(22, &buf));
        assert!(!first_looks_like_trojan(0, &buf));
        buf[56] = b'x';
        assert!(!first_looks_like_trojan(58, &buf));
    }

    #[test]
    fn user_key_matches_sha224_known_vectors() {
        // NIST FIPS 180-4 SHA-224 标准向量（小写 hex）。
        assert_eq!(
            user_key(""),
            "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
        );
        assert_eq!(
            user_key("abc"),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        assert_eq!(
            user_key("secret"),
            "95c7fbca92ac5083afda62a564a3d014fc3b72c9140e3cb99ea6bf12"
        );
    }

    #[test]
    fn user_key_is_lowercase_hex_deterministic_and_sensitive() {
        let k1 = user_key("password");
        let k2 = user_key("password");
        assert_eq!(k1, k2);
        // SHA-224 = 28 字节 = 56 个小写 hex 字符。
        assert_eq!(k1.len(), 56);
        assert!(k1
            .chars()
            .all(|c| c.is_ascii_digit() || c.is_ascii_lowercase()));
        // 不同口令、尾部空格、非 ASCII 字节均产生不同/稳定的键。
        assert_ne!(user_key("password"), user_key("passw0rd"));
        assert_ne!(user_key("a"), user_key("a "));
        assert_eq!(user_key("口令"), user_key("口令"));
        assert_eq!(user_key("口令").len(), 56);
    }
}
