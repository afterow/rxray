//! VLESS 服务端（入站）—— 线上格式与 `src/vless.rs` 一致。

use std::io;
use std::net::{IpAddr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use tokio::io::{AsyncRead, AsyncWrite};

use crate::LazyHeader;

pub struct Request {
    pub uuid: [u8; 16],
    pub target: String,
    pub port: u16,
    pub flow: Option<String>,
    pub udp: bool,
    /// 认证出的账号：user 级统计/在线表要用（官方 `session.Inbound.User`）。
    pub email: String,
    pub level: u32,
    /// 该用户的 `reverse.tag`（官方 `xray.proxy.vless.Reverse.Tag`）：`rvs` 命令的前置条件。
    pub reverse: Option<String>,
    /// 命令是否为 `rvs`（VLESS 反向代理的控制连接）。
    pub rvs: bool,
}

pub use crate::stats::InboundUser as VlessUser;

impl crate::proto::user_index::HasEmail for VlessUser {
    fn email(&self) -> String {
        self.email.clone()
    }
}

/// 官方 `uuid.ProcessUUID`：把 UUID 里的版本/变体位（第 6、7 字节）清零再当认证键。
/// 所以只在这两个字节上不同的两个 UUID，在官方看来是同一个用户 —— 认证表只留一条，
/// 两种写法都能登录（26.11.9 实测）：
/// `11111111-1111-1234-…` 与 `11111111-1111-0000-…` 互相等价。
pub fn process_uuid(mut id: [u8; 16]) -> [u8; 16] {
    id[6] = 0;
    id[7] = 0;
    id
}

/// 官方的认证键：`ProcessUUID` 之后的 UUID。
pub fn user_key(uuid: &[u8; 16]) -> String {
    hex::encode(process_uuid(*uuid))
}

/// 运行期可增删的 VLESS 用户表。官方 `xray api adu/rmu`（`AlterInbound` 的
/// `AddUserOperation`/`RemoveUserOperation`）直接改 validator，所以新加的用户当场能登录、
/// 被删的当场失效；rxray 早先只改 API 快照，监听循环用的还是启动时那份 `Vec`。
///
/// 表本身是官方的两张 `sync.Map`（认证表 + email 索引），语义见 `proto::user_index`：
/// 同 UUID 后写覆盖认证、删任一 email 连带整个 UUID 失效。
pub type UserTable = crate::proto::user_index::UserTable<VlessUser>;

/// 装表用的索引类型（`from_users` 要它才能带上自定义键）。
pub(crate) use crate::proto::user_index::{IndexPolicy, UserIndex};

/// 每接一条连接取一次认证快照：读锁不跨 `await`，改表也不会影响正在跑的连接。
pub fn snapshot(users: &UserTable) -> Vec<VlessUser> {
    users.read().unwrap_or_else(|e| e.into_inner()).auth()
}

fn find_user<'a>(users: &'a [VlessUser], id: &[u8]) -> Option<&'a VlessUser> {
    let want = process_uuid(id.try_into().ok()?);
    users.iter().find(|u| process_uuid(u.uuid) == want)
}

pub async fn read_request<S: AsyncRead + Unpin>(
    stream: &mut S,
    users: &[VlessUser],
) -> io::Result<(Request, u64)> {
    // 官方先只读 1 字节版本号（`proxy/vless/encoding/encoding.go`），版本非 0 立即报错。
    // 内层文本直接用官方 `proxy/vless/encoding` 的措辞，外层 `proxy/vless/inbound`
    // 的 `invalid request from <peer>` 由 `serve` 拼（与 26.11.9 实测逐字一致）。
    let mut ver = [0u8; 1];
    if stream.read_exact(&mut ver).await.is_err() {
        // 官方这一层是裸错误，没有包名前缀（实测 `connection ends > EOF`）。
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF"));
    }
    if ver[0] != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proxy/vless/encoding: invalid request version",
        ));
    }
    let mut head = [0u8; 17];
    if stream.read_exact(&mut head).await.is_err() {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "proxy/vless/encoding: failed to read request user id > unexpected EOF",
        ));
    }
    let head: [u8; 17] = head;
    let Some(account) = find_user(users, &head[..16]) else {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "proxy/vless/encoding: invalid request user id: {}",
                crate::gencmd::fmt_uuid(&head[..16].try_into().unwrap())
            ),
        ));
    };
    let (email, level) = (account.email.clone(), account.level);
    let reverse = account.reverse.clone();
    let addon_len = head[16] as usize;
    // 请求头已读字节数：version(1) + uuid/flags(17)，其余按解析出的字段累加。
    let mut hdr: u64 = 18;
    let mut flow = None;
    if addon_len > 0 {
        let mut addon = vec![0u8; addon_len];
        stream.read_exact(&mut addon).await?;
        hdr += addon_len as u64;
        // addons 是带长度前缀的映射：[len][key][len][value]
        if let Some(flow_bytes) = parse_addon_flow(&addon) {
            flow = Some(flow_bytes);
        }
    }

    let mut cmd = [0u8; 1];
    stream.read_exact(&mut cmd).await?;
    hdr += 1;
    if std::env::var_os("RXRAY_DBG").is_some() {
        eprintln!("SDBG addon_len={addon_len} cmd={cmd:?}");
    }
    if cmd[0] == 3 {
        // 命令 mux 不带端口 / 地址；分发器为 `v1.mux.cool`。
        // 官方解析后 Port 保持 0（wire 上没有 port 字段），日志/access 都是 `v1.mux.cool:0`。
        let mut user = [0u8; 16];
        user.copy_from_slice(&head[..16]);
        return Ok((
            Request {
                uuid: user,
                target: crate::mux::MUX_COOL_HOST.to_string(),
                port: 0,
                flow,
                udp: false,
                email,
                level,
                reverse,
                rvs: false,
            },
            hdr,
        ));
    }
    if cmd[0] == 4 {
        // 命令 rvs（VLESS 反向代理）：与 mux 一样 wire 上没有 port/地址，官方
        // `proxy/vless/encoding` 把地址固定成 `v1.rvs.cool:0`。能不能用取决于该用户
        // 有没有 `reverse.tag`，判定放在 `handle_request`（官方 `GetReverse`）。
        let mut user = [0u8; 16];
        user.copy_from_slice(&head[..16]);
        return Ok((
            Request {
                uuid: user,
                target: "v1.rvs.cool".to_string(),
                port: 0,
                flow,
                udp: false,
                email,
                level,
                reverse,
                rvs: true,
            },
            hdr,
        ));
    }
    if cmd[0] != 1 && cmd[0] != 2 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "vless: bad command",
        ));
    }
    let udp = cmd[0] == 2;
    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    hdr += 2;
    let port = u16::from_be_bytes(port_bytes);

    let mut atyp = [0u8; 1];
    stream.read_exact(&mut atyp).await?;
    hdr += 1;
    let target = match atyp[0] {
        1 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            hdr += 4;
            std::net::Ipv4Addr::from(b).to_string()
        }
        2 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize];
            stream.read_exact(&mut b).await?;
            hdr += 1 + b.len() as u64;
            String::from_utf8_lossy(&b).into_owned()
        }
        3 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            hdr += 16;
            std::net::Ipv6Addr::from(b).to_string()
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("vless: bad address type {other}"),
            ))
        }
    };

    let mut user = [0u8; 16];
    user.copy_from_slice(&head[..16]);
    Ok((
        Request {
            uuid: user,
            target,
            port,
            flow,
            udp,
            email,
            level,
            reverse,
            rvs: false,
        },
        hdr,
    ))
}

fn parse_addon_flow(addon: &[u8]) -> Option<String> {
    // VLESS addons 是 protobuf：`Addons { string flow = 1; }`
    let mut off = 0usize;
    while off < addon.len() {
        let tag = addon[off];
        off += 1;
        match tag {
            0x0a => {
                // 字段 1，wire type 2（string）
                if off >= addon.len() {
                    return None;
                }
                let mut len = addon[off] as usize;
                off += 1;
                if len & 0x80 != 0 {
                    // 多字节 varint 长度（不预期出现很长的 flow 名）
                    let mut shift = 7;
                    let mut val = len & 0x7f;
                    while off < addon.len() && addon[off] & 0x80 != 0 {
                        val |= ((addon[off] & 0x7f) as usize) << shift;
                        shift += 7;
                        off += 1;
                    }
                    if off < addon.len() {
                        val |= (addon[off] as usize) << shift;
                        off += 1;
                    }
                    len = val;
                }
                if off + len > addon.len() {
                    return None;
                }
                return Some(String::from_utf8_lossy(&addon[off..off + len]).into_owned());
            }
            0x08 => {
                // 未知 varint 字段：跳过
                while off < addon.len() && addon[off] & 0x80 != 0 {
                    off += 1;
                }
                off += 1;
            }
            other => {
                // 未知的 wire type 2 字段：跳过长度和载荷
                let wt = other & 0x07;
                if wt == 2 {
                    if off >= addon.len() {
                        return None;
                    }
                    let mut len = addon[off] as usize;
                    off += 1;
                    if len & 0x80 != 0 {
                        let mut shift = 7;
                        let mut val = len & 0x7f;
                        while off < addon.len() && addon[off] & 0x80 != 0 {
                            val |= ((addon[off] & 0x7f) as usize) << shift;
                            shift += 7;
                            off += 1;
                        }
                        if off < addon.len() {
                            val |= (addon[off] as usize) << shift;
                            off += 1;
                        }
                        len = val;
                    }
                    off += len;
                } else {
                    return None;
                }
            }
        }
    }
    None
}

pub async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    users: &UserTable,
) -> io::Result<()> {
    serve_with_peer(stream, users, None, None, None, None).await
}

/// 带对端地址的入口：`statsUserOnline` 打开时用它登记在线 IP。
pub async fn serve_with_peer<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    users: &UserTable,
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
    udp: Option<crate::trojan_server::UdpRouteCtx>,
    tcp: Option<(std::sync::Arc<crate::Ctx>, String)>,
) -> io::Result<()> {
    if std::env::var_os("RXRAY_DBG").is_some() {
        eprintln!("SDBG serve start");
    }
    let table = snapshot(users);
    let users = table.as_slice();
    let mut stream = stream;
    let sid = crate::session::new_id();
    // 官方 `proxy/vless/inbound/inbound.go:286`：先 `first.ReadFrom(connection)` 读一个可读块，
    // 打 `firstLen = <n>`，再把首包塞回 reader 继续解析（`buf.MultiBuffer`）。
    let mut first = vec![0u8; 2048];
    let handshake_deadline = tokio::time::Instant::now() + crate::app::policy::handshake_timeout();
    // 官方 `proxy/vless/inbound`：读首包前设 `Handshake` 读超时（level 0）。
    let n = crate::app::policy::handshake_read_until(handshake_deadline, async {
        loop {
            match stream.read(&mut first).await {
                Ok(k) => break Ok(k),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => break Err(e),
            }
        }
    })
    .await?;
    if n > 0 {
        // 官方这一行出现在 `received request` 之前（同一 ctx id）。
        crate::session::log_info(sid, &format!("proxy/vless/inbound: firstLen = {n}"));
    }
    let mut stream = crate::trojan_server::Prefixed {
        prefix: first[..n].to_vec(),
        pos: 0,
        inner: stream,
    };
    let (req, hdr_len) = match crate::app::policy::handshake_read_until(
        handshake_deadline,
        read_request(&mut stream, users),
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            // 官方 `proxy/vless/inbound/inbound.go:517`：读请求失败写 rejected
            // （From 用 `connection.RemoteAddr()`，无 `tcp:` 前缀；Reason 是带包名的错误文本）。
            let msg = e.to_string();
            // 官方 `proxy/vless/inbound/inbound.go`：`errors.New("invalid request from ", source).Base(err)`。
            // 只有「连 version 都没读到」是裸错误（实测 `connection ends > EOF`），不套这一层。
            let (wrapped, has_pkg) = if msg == "EOF" {
                (msg.clone(), false)
            } else {
                match peer {
                    Some(p) => (format!("invalid request from {p} > {msg}"), true),
                    None => (msg.clone(), false),
                }
            };
            if let Some(p) = peer {
                let reason = if msg.starts_with("proxy/vless/encoding: ") {
                    Some(msg.clone())
                } else {
                    None
                };
                if let Some(reason) = reason {
                    crate::logsink::write_access_status(
                        &crate::log_timestamp(),
                        &p.to_string(),
                        "rejected",
                        "",
                        None,
                        Some(&reason),
                        None,
                    );
                }
            }
            let pkg = if has_pkg {
                Some("proxy/vless/inbound")
            } else {
                None
            };
            crate::log_inbound_connection_end(pkg, &wrapped);
            return Err(io::Error::new(e.kind(), wrapped));
        }
    };
    handle_request(stream, req, peer, local, udp, tcp, sid, hdr_len).await
}

/// 带 `settings.fallbacks` 的 VLESS 入站：说不上 VLESS 的普通 TLS
/// 客户端会被中继到 `name`、`alpn` 与 `path`
/// 都匹配的 fallback，而不是被丢弃。
#[allow(clippy::too_many_arguments)]
pub async fn serve_with_fallback<S>(
    mut stream: S,
    users: &UserTable,
    fallbacks: &[crate::config::Fallback],
    sni: Option<&str>,
    alpn: Option<&str>,
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
    udp: Option<crate::trojan_server::UdpRouteCtx>,
    tcp: Option<(std::sync::Arc<crate::Ctx>, String)>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if fallbacks.is_empty() {
        return serve_with_peer(stream, users, peer, local, udp, tcp).await;
    }
    let mut tee = Tee {
        inner: &mut stream,
        log: Vec::new(),
    };
    let table = snapshot(users);
    match read_request(&mut tee, table.as_slice()).await {
        Ok(req) => {
            let captured = std::mem::take(&mut tee.log);
            drop(tee);
            if std::env::var_os("RXRAY_DBG").is_some() {
                eprintln!(
                    "SDBG vless ok after {} fallback probe bytes",
                    captured.len()
                );
            }
            let (req, hdr_len) = req;
            handle_request(
                stream,
                req,
                peer,
                local,
                udp,
                tcp,
                crate::session::new_id(),
                hdr_len,
            )
            .await
        }
        Err(e) => {
            let captured = tee.log.clone();
            drop(tee);
            let path = http_path_of(&captured);
            let fb = match select_fallback(fallbacks, sni, alpn, path.as_deref()) {
                Some(fb) => fb,
                None => {
                    if std::env::var_os("RXRAY_DBG").is_some() {
                        eprintln!(
                            "SDBG fallback none matched (name={sni:?} alpn={alpn:?} path={path:?})"
                        );
                    }
                    // 官方行为：没有匹配的 fallback 就关闭连接。
                    return Ok(());
                }
            };
            if std::env::var_os("RXRAY_DBG").is_some() {
                eprintln!(
                    "SDBG fallback -> {} ({e}) name={sni:?} alpn={alpn:?} path={path:?}",
                    fb.dest
                );
            }
            fallback_forward(stream, fb, &captured, peer, local).await
        }
    }
}

/// 选出第一个 `name`（SNI）、`alpn` 与 `path` 约束
/// 都满足的 fallback；约束为 `None` 表示「不限」。
/// 选中的 fallback 及官方会在 info 日志里打出的 `realPath`（只有 path 层有多项时才提取）。
#[derive(Debug)]
pub struct FallbackPick<'a> {
    pub fb: &'a crate::config::Fallback,
    pub real_path: Option<String>,
}

pub fn select_fallback<'a>(
    fallbacks: &'a [crate::config::Fallback],
    sni: Option<&str>,
    alpn: Option<&str>,
    path: Option<&str>,
) -> Option<&'a crate::config::Fallback> {
    select_fallback_ex(fallbacks, sni, alpn, path)
        .ok()
        .map(|p| p.fb)
}

pub fn select_fallback_ex<'a>(
    fallbacks: &'a [crate::config::Fallback],
    sni: Option<&str>,
    alpn: Option<&str>,
    path: Option<&str>,
) -> Result<FallbackPick<'a>, &'static str> {
    // 官方 `proxy/trojan/server.go::fallback`：napfb 是 name → alpn → path 三级 map。
    // name 层：先精确找，找不到时在「有多项或没有默认项」的前提下做**子串**匹配并取最长；
    // alpn 层：精确，找不到回退默认 `""`；path 层：只在「有多项或没有默认项」时才用提取的
    // path，且必须是精确 key（不是前缀）。
    let name_of =
        |f: &crate::config::Fallback| f.name.as_deref().unwrap_or("").to_ascii_lowercase();
    let alpn_of =
        |f: &crate::config::Fallback| f.alpn.as_deref().unwrap_or("").to_ascii_lowercase();
    let path_of = |f: &crate::config::Fallback| f.path.clone().unwrap_or_default();

    let names = dedup(fallbacks.iter().map(name_of));
    let mut name = sni.unwrap_or("").to_ascii_lowercase();
    if (names.len() > 1 || !names.iter().any(|n| n.is_empty()))
        && !name.is_empty()
        && !names.contains(&name)
    {
        let mut best = String::new();
        for n in &names {
            if !n.is_empty() && name.contains(n.as_str()) && n.len() > best.len() {
                best = n.clone();
            }
        }
        name = best;
    }
    if !names.contains(&name) {
        name = String::new();
    }
    if !names.contains(&name) {
        return Err("failed to find the default \"name\" config");
    }
    let group1: Vec<&crate::config::Fallback> =
        fallbacks.iter().filter(|f| name_of(f) == name).collect();

    let alpns = dedup(group1.iter().map(|f| alpn_of(f)));
    let mut alpn = alpn.unwrap_or("").to_ascii_lowercase();
    if !alpns.contains(&alpn) {
        alpn = String::new();
    }
    if !alpns.contains(&alpn) {
        return Err("failed to find the default \"alpn\" config");
    }
    let group2: Vec<&crate::config::Fallback> = group1
        .iter()
        .copied()
        .filter(|f| alpn_of(f) == alpn)
        .collect();

    let paths = dedup(group2.iter().map(|f| path_of(f)));
    let multi = paths.len() > 1 || !paths.iter().any(|p| p.is_empty());
    // 官方只在 path 层有多项时提取请求行里的 path，并立刻打 `realPath = <path>`。
    let real_path = if multi {
        path.map(str::to_string)
    } else {
        None
    };
    let mut want_path = real_path.clone().unwrap_or_default();
    if !paths.contains(&want_path) {
        want_path = String::new();
    }
    if !paths.contains(&want_path) {
        return Err("failed to find the default \"path\" config");
    }
    // 官方 map 同一 key 后写覆盖前写，等价于取配置里最后一条。
    group2
        .iter()
        .rev()
        .find(|f| path_of(f) == want_path)
        .map(|fb| FallbackPick { fb, real_path })
        .ok_or("failed to find the default \"path\" config")
}

fn dedup<I: Iterator<Item = String>>(it: I) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for v in it {
        if !out.contains(&v) {
            out.push(v);
        }
    }
    out
}

/// 按官方 VLESS 的方式提取请求路径：在首个载荷块
/// 偏移 4..=8 处找 `" /"`，再在 `?` 或空格处截断。
pub fn http_path_of(first: &[u8]) -> Option<String> {
    if first.len() < 18 || first[4] == b'*' {
        return None;
    }
    for i in 4..=8 {
        if i >= first.len() {
            return None;
        }
        if first[i] == b'/' && first[i - 1] == b' ' {
            let search = first.len().min(64);
            for j in i + 1..search {
                if first[j] == b'\r' || first[j] == b'\n' {
                    break;
                }
                if first[j] == b'?' || first[j] == b' ' {
                    return Some(String::from_utf8_lossy(&first[i..j]).to_string());
                }
            }
            break;
        }
    }
    None
}

fn proxy_v2_header(peer: Option<SocketAddr>, local: Option<SocketAddr>) -> Vec<u8> {
    let mut out = b"\r\n\r\n\x00\r\nQUIT\n".to_vec();
    match (peer, local) {
        (Some(p), Some(l)) => match (p, l) {
            (SocketAddr::V4(p), SocketAddr::V4(l)) => {
                out.extend_from_slice(&[0x21, 0x11, 0x00, 0x0C]);
                out.extend_from_slice(p.ip().octets().as_slice());
                out.extend_from_slice(l.ip().octets().as_slice());
                out.extend_from_slice(&p.port().to_be_bytes());
                out.extend_from_slice(&l.port().to_be_bytes());
            }
            _ => {
                out.extend_from_slice(&[0x21, 0x21, 0x00, 0x24]);
                out.extend_from_slice(ip16(p.ip()).as_slice());
                out.extend_from_slice(ip16(l.ip()).as_slice());
                out.extend_from_slice(&p.port().to_be_bytes());
                out.extend_from_slice(&l.port().to_be_bytes());
            }
        },
        // v2 + LOCAL + AF_UNSPEC + UNSPEC + 0 字节，与官方产出一致。
        _ => out.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]),
    }
    out
}

fn ip16(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn proxy_v1_header(peer: Option<SocketAddr>, local: Option<SocketAddr>) -> Vec<u8> {
    match (peer, local) {
        (Some(p), Some(l)) => {
            let (fam, src, dst) = match (&p, &l) {
                (SocketAddr::V4(_), SocketAddr::V4(_)) => {
                    ("TCP4", p.ip().to_string(), l.ip().to_string())
                }
                _ => ("TCP6", ip6_str(p.ip()), ip6_str(l.ip())),
            };
            format!("PROXY {fam} {src} {dst} {} {}\r\n", p.port(), l.port()).into_bytes()
        }
        _ => b"PROXY UNKNOWN\r\n".to_vec(),
    }
}

fn ip6_str(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().to_string(),
        IpAddr::V6(v6) => v6.to_string(),
    }
}

/// 为 `xver` 构造要前置到 fallback 连接上的 PROXY 头。
pub fn fallback_prologue(
    xver: u64,
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
) -> io::Result<Vec<u8>> {
    match xver {
        0 => Ok(Vec::new()),
        1 => Ok(proxy_v1_header(peer, local)),
        2 => Ok(proxy_v2_header(peer, local)),
        other => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("fallback xver={other} not implemented"),
        )),
    }
}

/// Go `dial <network> <addr>: <op>: <errno text>` 的文本（批次 387，只覆盖常见 errno）。
fn go_dial_err(network: &str, dest: &str, e: &std::io::Error) -> String {
    let op = match e.raw_os_error() {
        Some(111) => "connect: connection refused",
        Some(113) => "connect: no route to host",
        Some(110) => "connect: connection timed out",
        Some(101) => "connect: network is unreachable",
        // unix socket 不存在 / 目录不存在
        Some(2) => "connect: no such file or directory",
        Some(13) => "connect: permission denied",
        _ => return format!("dial {network} {dest}: {e}"),
    };
    format!("dial {network} {dest}: {op}")
}

/// fallback 上游：tcp 与 unix socket 用枚举收拢（tokio 的 AsyncRead/AsyncWrite
/// 不能直接拼成 trait object），读写下推给内部流。
enum FallbackStream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

impl AsyncRead for FallbackStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for FallbackStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Tcp(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            #[cfg(unix)]
            Self::Unix(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => std::pin::Pin::new(s).poll_flush(cx),
            #[cfg(unix)]
            Self::Unix(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Tcp(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            #[cfg(unix)]
            Self::Unix(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// 官方 `syscall.RawSockaddrUnix{}.Path` 的长度：`@@` 形态要补零到这个长度，
/// 以便和 haproxy 的固定长度抽象 socket 名字对上（仅 linux/android）。
const RAW_SOCKADDR_UNIX_PATH: usize = 107;

async fn dial_fallback(fb: &crate::config::Fallback) -> io::Result<FallbackStream> {
    match crate::app::validate::fallback_dest_kind(&fb.dest) {
        Some(crate::app::validate::FallbackDestKind::Unix) => {
            #[cfg(unix)]
            {
                if fb.dest.starts_with("@@") {
                    // 官方：`copy(fullAddr, fb.Dest[1:])` 填到 `RawSockaddrUnix.Path` 的 107 字节，
                    // 再把整串交给 `net.Dial("unix", ...)`；Go 看到首字符 `@` 会当作抽象地址、
                    // **再去掉这一个 `@`**，所以内核侧的名字是 `dest[2..]` 补齐到 106 字节。
                    let mut buf = [0u8; RAW_SOCKADDR_UNIX_PATH - 1];
                    let src = &fb.dest.as_bytes()[2..];
                    let n = src.len().min(buf.len());
                    buf[..n].copy_from_slice(&src[..n]);
                    unix_abstract_connect(&buf).await
                } else if let Some(name) = fb.dest.strip_prefix('@') {
                    unix_abstract_connect(name.as_bytes()).await
                } else {
                    Ok(FallbackStream::Unix(
                        tokio::net::UnixStream::connect(&fb.dest).await?,
                    ))
                }
            }
            #[cfg(not(unix))]
            {
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "unix fallback is not supported on this platform",
                ))
            }
        }
        _ => Ok(FallbackStream::Tcp(
            tokio::net::TcpStream::connect(&fb.dest).await?,
        )),
    }
}

#[cfg(target_os = "linux")]
async fn unix_abstract_connect(name: &[u8]) -> io::Result<FallbackStream> {
    use std::os::linux::net::SocketAddrExt;
    let addr = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
    let s = std::os::unix::net::UnixStream::connect_addr(&addr)?;
    s.set_nonblocking(true)?;
    Ok(FallbackStream::Unix(tokio::net::UnixStream::from_std(s)?))
}

#[cfg(all(unix, not(target_os = "linux")))]
async fn unix_abstract_connect(_name: &[u8]) -> io::Result<FallbackStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "abstract unix socket is only supported on linux",
    ))
}

#[cfg(not(unix))]
async fn unix_abstract_connect(_name: &[u8]) -> io::Result<FallbackStream> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "unix socket is not supported on this platform",
    ))
}

pub async fn fallback_forward<S>(
    stream: S,
    fb: &crate::config::Fallback,
    captured: &[u8],
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // 官方 `retry.ExponentialBackoff(5, 100)`：共 5 次尝试，每次失败后 sleep
    // 0/100/200/300/400ms（最后一次失败后同样 sleep），累计约 1s。
    let network = match crate::app::validate::fallback_dest_kind(&fb.dest) {
        Some(crate::app::validate::FallbackDestKind::Unix) => "unix",
        _ => "tcp",
    };
    let mut upstream = None;
    let mut errs: Vec<String> = Vec::new();
    for attempt in 0..5u64 {
        match dial_fallback(fb).await {
            Ok(s) => {
                upstream = Some(s);
                break;
            }
            Err(e) => {
                // 官方只保留「相邻文本不同」的错误，再按 `[e1, e2]` 聚合。
                let text = go_dial_err(network, fb.dest.as_str(), &e);
                if errs.last() != Some(&text) {
                    errs.push(text);
                }
                tokio::time::sleep(std::time::Duration::from_millis(100 * attempt)).await;
            }
        }
    }
    let Some(mut upstream) = upstream else {
        return Err(io::Error::other(format!(
            "failed to dial to {} > common/retry: [{}] > common/retry: all retry attempts failed",
            fb.dest,
            errs.join(", ")
        )));
    };
    let prologue = fallback_prologue(fb.xver, peer, local)?;
    if !prologue.is_empty() {
        upstream.write_all(&prologue).await?;
    }
    if !captured.is_empty() {
        upstream.write_all(captured).await?;
    }
    // 两向独立复制：任一方向 EOF 不影响另一方向继续（官方 `buf.Copy` 双向同语义）。
    let (mut cr, mut cw) = tokio::io::split(stream);
    let (mut ur, mut uw) = tokio::io::split(upstream);
    let up = async {
        let _ = tokio::io::copy(&mut cr, &mut uw).await;
        let _ = uw.shutdown().await;
    };
    let down = async {
        let _ = tokio::io::copy(&mut ur, &mut cw).await;
        let _ = cw.shutdown().await;
    };
    tokio::pin!(up, down);
    // 任一方向结束即收尾（对方方向随 future drop 关闭），与 `buf.Copy` 双向的退出语义一致。
    tokio::select! {
        _ = &mut up => {}
        _ = &mut down => {}
    }
    Ok(())
}

struct Tee<'a, S> {
    inner: &'a mut S,
    log: Vec<u8>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Tee<'_, S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let before = buf.filled().len();
        match std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf) {
            std::task::Poll::Ready(Ok(())) => {
                let after = buf.filled().len();
                self.log.extend_from_slice(&buf.filled()[before..after]);
                std::task::Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

async fn handle_request<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    req: Request,
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
    udp: Option<crate::trojan_server::UdpRouteCtx>,
    tcp: Option<(std::sync::Arc<crate::Ctx>, String)>,
    sid: u32,
    // 请求头已读字节数：官方 `inbound>>>tag>>>traffic>>>uplink` 含这段（实测 IPv4
    // 目标为 26 字节），由 `read_request` 累加后传进来。
    hdr_len: u64,
) -> io::Result<()> {
    // 官方 #7545：把这条连接绑到用户身上，`rmu` / `rmi` 时整条连接被取消。
    crate::obs::conn_slot::bind_current(&req.email);
    // `statsUserOnline`：连上即登记该 IP，连接结束（任何路径返回）时移除。
    let _online = if crate::stats::tracks_online(req.level) && !req.email.is_empty() {
        crate::stats::OnlineGuard::new(&req.email, &peer.map(|p| p.to_string()).unwrap_or_default())
    } else {
        crate::stats::OnlineGuard::disabled()
    };
    // 官方 `proxy/vless/inbound/inbound.go:528`：读完请求头后立即打
    // `received request for <network>:<host>:<port>`（mux 请求是 `tcp:v1.mux.cool:0`）。
    {
        let net = if req.udp { "udp" } else { "tcp" };
        let dest = if req.target.contains(':') {
            format!("[{0}]:{1}", req.target, req.port)
        } else {
            format!("{}:{}", req.target, req.port)
        };
        crate::session::log_info(
            sid,
            &format!("proxy/vless/inbound: received request for {net}:{dest}"),
        );
    }
    if req.rvs {
        // 官方 `proxy/vless/inbound/inbound.go`：`for safety reasons, user <id> is not allowed
        // to use forward proxy` 只挡普通命令；`rvs` 走 `GetReverse`，用户没配 `reverse.tag`
        // 时报 `reverse: user <id> is not allowed to create reverse proxy`（26.11.9 实测逐字）。
        let Some(tag) = req.reverse.clone() else {
            let id = crate::gencmd::fmt_uuid(&req.uuid);
            let msg = format!("reverse: user {id} is not allowed to create reverse proxy");
            crate::log_inbound_connection_end_with_id(sid, Some("proxy/vless/inbound"), &msg);
            return Ok(());
        };
        // 有 `reverse.tag`：回 VLESS 响应头（官方 `proxy/vless/encoding` 的
        // `ResponseHeader`，明文 2 字节），之后这条连接就是反向通道本体。
        let mut stream = stream;
        if let Err(e) = stream.write_all(&[0u8, 0u8]).await {
            crate::log_inbound_connection_end_with_id(
                sid,
                Some("proxy/vless/inbound"),
                &format!("reverse: failed to write response header > {e}"),
            );
            return Ok(());
        }
        // 通道上跑 mux：portal 是客户端（开子流），bridge 是服务端。
        // `flow: xtls-rprx-vision` 时官方 bridge 的首块带 UUID 填充，
        // 这里按官方 `NewVisionReader` 解上行；下行保持裸流（官方
        // bridge 的 `VisionReader` 初始态对裸流同样透传）。
        let stream = if req.flow.as_deref() == Some("xtls-rprx-vision") {
            crate::vision::UnpadReader::server(stream, req.uuid)
        } else {
            crate::vision::UnpadReader::raw(stream)
        };
        match crate::mux::Worker::new(stream, 0).await {
            Ok(worker) => {
                let active = worker.active();
                crate::app::reverse::register_portal(&tag, worker);
                crate::session::log_info(
                    sid,
                    &format!(
                        "app/reverse: portal worker established for tag {tag} (active {active})"
                    ),
                );
            }
            Err(e) => {
                crate::log_inbound_connection_end_with_id(
                    sid,
                    Some("proxy/vless/inbound"),
                    &format!("reverse: failed to start mux worker > {e}"),
                );
            }
        }
        return Ok(());
    }

    // `flow: xtls-rprx-vision` 会给首批载荷块加填充（并在开头
    // 带上一次用户 UUID）；这里解上行。我们的下行保持裸流，官方
    // vision 客户端会直接透传。
    // 内层字节计量（实时累加，覆盖 udp / mux / tcp 所有分支）。
    let metered = crate::stats::meter(stream, req.email.clone(), req.level);
    let mut stream = if req.flow.as_deref() == Some("xtls-rprx-vision") {
        crate::vision::UnpadReader::new(metered, req.uuid)
    } else {
        crate::vision::UnpadReader::raw(metered)
    };

    if req.udp {
        // 官方 VLESS 入站的 UDP（`Command.UDP`）同样进 `dispatcher`：目标先按 `routing`
        // 判定 block / direct / 交给某个出站，域名再交给解析器；rxray 原先只做直拨。
        let host = req.target.clone();
        let port = req.port;
        stream.write_all(&[0u8, 0u8]).await?;
        if let Some((router, tag)) = udp.as_ref() {
            let udp_meta = crate::route::RouteMeta {
                source: peer.map(|p| p.ip()),
                source_port: peer.map(|p| p.port()).unwrap_or(0),
                user: if req.email.is_empty() {
                    None
                } else {
                    Some(req.email.clone())
                },
                protocol: None,
                local_ip: local.map(|a| a.ip()),
                local_port: local.map(|a| a.port()).unwrap_or(0),
                attrs: None,
                sid: None,
                // 批次 467：服务端 UDP 路径保持原有 Warning 时点（`resolve_inner` 内立即打）。
                defer_out_tag_warning: false,
            };
            match crate::trojan_server::udp_route_with(
                Some(router.as_ref()),
                &host,
                port,
                tag,
                &udp_meta,
            ) {
                crate::trojan_server::UdpVerdict::Drop(out) if out == "block" => {
                    stream.flush().await?;
                    return Ok(());
                }
                crate::trojan_server::UdpVerdict::Drop(out) => {
                    crate::log_line(
                        crate::LogLevel::Warning,
                        &format!("rxray: vless udp {host}:{port} -> outbound {out} not supported in server path, dropped"),
                    );
                    stream.flush().await?;
                    return Ok(());
                }
                crate::trojan_server::UdpVerdict::Forward(p) => {
                    stream.flush().await?;
                    let opened = tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        crate::open_udp_outbound(&p, &host, port, tag, None),
                    )
                    .await;
                    let conn = match opened {
                        Ok(Ok(c)) => c,
                        Ok(Err(e)) => {
                            crate::log_line(
                                crate::LogLevel::Warning,
                                &format!("rxray: vless udp forward {host}:{port}: {e}"),
                            );
                            return Ok(());
                        }
                        Err(_) => {
                            crate::log_line(
                                crate::LogLevel::Warning,
                                &format!("rxray: vless udp forward {host}:{port}: timed out"),
                            );
                            return Ok(());
                        }
                    };
                    crate::log_line(
                        crate::LogLevel::Info,
                        &format!("rxray: vless udp {host}:{port} via outbound {}", p.tag),
                    );
                    let _inflight = p.inflight_guard();
                    return crate::udp::serve_forward(stream, conn).await;
                }
                crate::trojan_server::UdpVerdict::Direct => {}
            }
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            if crate::finalrule::server_gate("udp", port, ip).is_some() {
                stream.flush().await?;
                return Ok(());
            }
        }
        // 官方 cmd=2（真正的 UDP-over-TCP 长度帧隧道）走 dispatcher 默认路由：
        // `app/dispatcher: default route for udp:<dest>`，随后 freedom 拨号成功再打
        // `connection opened to udp:`；access 行的来源只打 `ip:port`（不带 `tcp:` 前缀、
        // 也不带 `[in >> out]` 尾巴）——2026-12-28 与官方 skip 策略用例逐行对拍确认。
        let dest_label = format!("udp:{}", crate::logsink::fmt_host(&host, port));
        crate::session::log_info(
            sid,
            &format!("app/dispatcher: default route for {dest_label}"),
        );
        if let Some(p) = peer {
            crate::logsink::write_access_status(
                &crate::log_timestamp(),
                &crate::logsink::fmt_addr(p.ip(), p.port()),
                "accepted",
                &dest_label,
                None,
                None,
                if req.email.is_empty() {
                    None
                } else {
                    Some(&req.email)
                },
            );
        }
        stream.flush().await?;
        return crate::udp::serve_host(stream, host, port, sid, &dest_label).await;
    }

    if req.target == crate::mux::MUX_COOL_HOST {
        stream.write_all(&[0u8, 0u8]).await?;
        stream.flush().await?;
        let mux_access = peer.map(|p| crate::mux::MuxAccess {
            from: format!("tcp:{p}"),
            in_tag: udp
                .as_ref()
                .map(|(_, t)| t.clone())
                .or_else(|| tcp.as_ref().map(|(_, t)| t.clone()))
                .unwrap_or_default(),
            email: if req.email.is_empty() {
                None
            } else {
                Some(req.email.clone())
            },
            out_tag: crate::logsink::default_out_tag().unwrap_or_else(|| "direct".to_string()),
            sid,
        });
        return crate::mux::serve(stream, udp, mux_access, None).await;
    }

    // 官方 vless 入站 TCP 走 `dispatcher.DispatchLink`：整条流交给统一分发
    // （routing.Context 的 source/user/protocol、嗅探、出站转发都在那里）。
    if let Some((ctx, tag)) = tcp {
        // 官方响应头是惰性冲刷的（见 `LazyHeader` 的说明）：只在首个下行载荷出现时
        // 连同 2 字节一起发出，因此这里不再预先写。
        // 官方明文 vless 的 inbound uplink 含请求头（26.11.9 实测：5 字节回环
        // `firstLen = 31`、uplink 31）；payload 由 dispatcher 的泵另行记账。
        crate::stats::add_inbound(&tag, hdr_len, 0);
        // 官方 access 行：`from <peer> accepted tcp:<host>:<port> [<inTag> >> <outTag>]`，
        // 与 `received request` 同一个 ctx（出站失败行也复用这个 id）。
        let access = peer.map(|p| crate::AccessCtx {
            from: crate::logsink::fmt_addr(p.ip(), p.port()),
            to: if req.target.contains(':') {
                format!("tcp:[{}]:{}", req.target, req.port)
            } else {
                format!("tcp:{}:{}", req.target, req.port)
            },
            detour: true,
            email: if req.email.is_empty() {
                None
            } else {
                Some(req.email.clone())
            },
            sid,
        });
        crate::dispatch_stream(
            ctx,
            crate::stats::meter(
                LazyHeader::new(stream, vec![0u8, 0u8]),
                req.email.clone(),
                req.level,
            ),
            crate::socks::Request {
                host: req.target.clone(),
                port: req.port,
                cmd: 1,
                socks4: false,
                // 官方 vless 入站把请求头的 email 带进 access 行；空则不带尾巴。
                user: (!req.email.is_empty()).then(|| req.email.clone()),
            },
            tag,
            (local.map(|a| a.ip()), peer.map(|p| p.ip())),
            local.map(|a| a.port()).unwrap_or(0),
            if req.email.is_empty() {
                None
            } else {
                Some(req.email.clone())
            },
            access,
            // 批次 473：透传客户端 socket 两端地址给 mux fetch 行。
            local.zip(peer),
        )
        .await;
        return Ok(());
    }

    let addr: SocketAddr = format!("{}:{}", req.target, req.port)
        .parse()
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("vless: bad target: {e}"),
            )
        })?;
    if let Some(delay) = crate::finalrule::server_gate("tcp", addr.port(), addr.ip()) {
        // 官方命中 finalRules 时也是先睡够 blockDelay 才关，期间不发响应头。
        tokio::time::sleep(delay).await;
        return Ok(());
    }
    if std::env::var_os("RXRAY_DBG").is_some() {
        eprintln!("SDBG dialing {addr}");
    }
    // VLESS 响应头：版本 0、无 addons。官方把它缓在 `buf.BufferedWriter` 里，
    // 首个下行载荷才冲刷（`LazyHeader`），这里同样不预先写。
    let stream = LazyHeader::new(stream, vec![0u8, 0u8]);

    let upstream = TcpStream::connect(addr).await?;
    if std::env::var_os("RXRAY_DBG").is_some() {
        eprintln!("SDBG dialed");
    }

    if std::env::var_os("RXRAY_DBG").is_some() {
        eprintln!(
            "SDBG vless request parsed target={} port={}",
            req.target, req.port
        );
    }

    // 两向独立复制：任一方向 EOF 不影响另一方向继续（官方 `buf.Copy` 双向同语义）。
    let (mut cr, mut cw) = tokio::io::split(stream);
    let (mut ur, mut uw) = upstream.into_split();
    let up = async {
        let _ = tokio::io::copy(&mut cr, &mut uw).await;
        let _ = uw.shutdown().await;
    };
    let down = async {
        let _ = tokio::io::copy(&mut ur, &mut cw).await;
        let _ = cw.shutdown().await;
    };
    tokio::pin!(up, down);
    // 任一方向结束即收尾（对方方向随 future drop 关闭），与 `buf.Copy` 双向的退出语义一致。
    tokio::select! {
        _ = &mut up => {}
        _ = &mut down => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn batch406_mux_command_reports_port_zero() {
        // 官方解析 mux 请求后 Port 为 0（wire 上没有 port/address），日志是 `tcp:v1.mux.cool:0`。
        let user = [7u8; 16];
        let users = vec![VlessUser {
            uuid: user,
            email: "u@x".into(),
            level: 0,
            security: None,
            experiments: None,
            reverse: None,
        }];
        let mut req = vec![0u8]; // version
        req.extend_from_slice(&user);
        req.push(0); // addon length
        req.push(3); // command: mux
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&req).await.unwrap();
        let (r, _hdr) = read_request(&mut b, &users).await.unwrap();
        assert_eq!(r.target, crate::mux::MUX_COOL_HOST);
        assert_eq!(r.port, 0);
        assert!(!r.udp);
    }

    #[tokio::test]
    async fn batch475_rvs_command_targets_v1_rvs_cool() {
        // 命令 4（rvs）与 mux 一样 wire 上没有 port/address，官方把它固定成
        // `v1.rvs.cool:0`（`proxy/vless/encoding` 的 switch），是否放行看用户的 `reverse.tag`。
        let user = [8u8; 16];
        let users = vec![VlessUser {
            uuid: user,
            email: "rvs@x".into(),
            level: 0,
            security: None,
            experiments: None,
            reverse: Some("reverse-in".into()),
        }];
        let mut req = vec![0u8]; // version
        req.extend_from_slice(&user);
        req.push(0); // addon length
        req.push(4); // command: rvs
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&req).await.unwrap();
        let (r, hdr) = read_request(&mut b, &users).await.unwrap();
        assert_eq!(r.target, "v1.rvs.cool");
        assert_eq!(r.port, 0);
        assert!(r.rvs);
        assert!(!r.udp);
        assert_eq!(r.reverse.as_deref(), Some("reverse-in"));
        assert_eq!(hdr, 19); // version + uuid + addon_len + cmd
    }

    #[test]
    fn flow_addon_is_parsed() {
        // protobuf：0x0a（field1，string）+ 长度 16 + "xtls-rprx-vision"
        let addon = [
            0x0au8, 16, b'x', b't', b'l', b's', b'-', b'r', b'p', b'r', b'x', b'-', b'v', b'i',
            b's', b'i', b'o', b'n',
        ];
        assert_eq!(
            parse_addon_flow(&addon).as_deref(),
            Some("xtls-rprx-vision")
        );
    }

    #[test]
    fn empty_addon_has_no_flow() {
        assert_eq!(parse_addon_flow(&[]), None);
    }

    fn fb(
        dest: &str,
        name: Option<&str>,
        alpn: Option<&str>,
        path: Option<&str>,
    ) -> crate::config::Fallback {
        crate::config::Fallback {
            dest: dest.to_string(),
            xver: 0,
            name: name.map(|s| s.to_string()),
            alpn: alpn.map(|s| s.to_string()),
            path: path.map(|s| s.to_string()),
            kind: None,
        }
    }

    #[test]
    fn proxy_v2_ipv4_header_matches_official() {
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let got = fallback_prologue(2, Some(peer), Some(local)).unwrap();
        assert_eq!(&got[..12], b"\r\n\r\n\x00\r\nQUIT\n");
        assert_eq!(&got[12..16], &[0x21, 0x11, 0x00, 0x0C]);
        assert_eq!(&got[16..20], &[127, 0, 0, 1]);
        assert_eq!(&got[20..24], &[127, 0, 0, 1]);
        assert_eq!(&got[24..26], &12345u16.to_be_bytes());
        assert_eq!(&got[26..28], &443u16.to_be_bytes());
        assert_eq!(got.len(), 28);
    }

    #[test]
    fn proxy_v2_ipv6_header_uses_36_byte_body() {
        let peer: SocketAddr = "[::1]:12345".parse().unwrap();
        let local: SocketAddr = "[::1]:443".parse().unwrap();
        let got = fallback_prologue(2, Some(peer), Some(local)).unwrap();
        assert_eq!(&got[12..16], &[0x21, 0x21, 0x00, 0x24]);
        assert_eq!(got.len(), 52);
    }

    #[test]
    fn proxy_v2_without_addresses_is_local_unspec() {
        let got = fallback_prologue(2, None, None).unwrap();
        assert_eq!(got.len(), 16);
        assert_eq!(&got[12..16], &[0x20, 0x00, 0x00, 0x00]);
    }

    #[test]
    fn proxy_v1_header_and_unknown_fallback() {
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let got = fallback_prologue(1, Some(peer), Some(local)).unwrap();
        assert_eq!(
            String::from_utf8(got).unwrap(),
            "PROXY TCP4 127.0.0.1 127.0.0.1 12345 443\r\n"
        );
        assert_eq!(
            fallback_prologue(1, None, None).unwrap(),
            b"PROXY UNKNOWN\r\n".to_vec()
        );
        assert!(fallback_prologue(3, Some(peer), Some(local)).is_err());
    }

    #[test]
    fn xver_zero_sends_nothing() {
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        assert!(fallback_prologue(0, Some(peer), Some(peer))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn http_path_is_extracted_like_official() {
        assert_eq!(
            http_path_of(b"GET /a HTTP/1.1\r\nHost: x\r\n\r\n").as_deref(),
            Some("/a")
        );
        assert_eq!(
            http_path_of(b"GET /b?q=1 HTTP/1.1\r\n\r\n").as_deref(),
            Some("/b")
        );
        // h2c preface 不当作请求行处理。
        assert_eq!(http_path_of(b"PRI * HTTP/2.0\r\n\r\n"), None);
        assert_eq!(http_path_of(b"short"), None);
    }

    #[tokio::test]
    async fn batch378_fallback_forward_relays_response() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0u8; 64];
            let n = s.read(&mut b).await.unwrap();
            assert_eq!(&b[..n], b"GET / HTTP/1.1\r\n\r\n");
            s.write_all(b"FB-OK").await.unwrap();
            s.shutdown().await.unwrap();
        });
        let (mut client, server) = tokio::io::duplex(1024);
        let fb = fb(&addr.to_string(), None, None, None);
        let h = tokio::spawn(async move {
            fallback_forward(server, &fb, b"GET / HTTP/1.1\r\n\r\n", None, None)
                .await
                .unwrap();
        });
        let mut buf = [0u8; 5];
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            client.read_exact(&mut buf),
        )
        .await
        .expect("fallback response timeout")
        .unwrap();
        assert_eq!(&buf, b"FB-OK");
        h.await.unwrap();
    }

    #[test]
    fn batch387_fallback_errors_and_dial_text() {
        // 三级选择失败的错误文本（官方三段固定文案）。
        let noname = vec![fb("10.0.0.1:1", Some("a.com"), None, None)];
        assert_eq!(
            select_fallback_ex(&noname, Some("b.com"), None, None).unwrap_err(),
            "failed to find the default \"name\" config"
        );
        let noalpn = vec![fb("10.0.0.1:1", None, Some("h2"), None)];
        assert_eq!(
            select_fallback_ex(&noalpn, None, Some("http/1.1"), None).unwrap_err(),
            "failed to find the default \"alpn\" config"
        );
        let nopath = vec![fb("10.0.0.1:1", None, None, Some("/a"))];
        assert_eq!(
            select_fallback_ex(&nopath, None, None, Some("/b")).unwrap_err(),
            "failed to find the default \"path\" config"
        );

        // realPath 只在 path 层有多项时才有值（官方只在该分支提取请求行）。
        let multi = vec![
            fb("10.0.0.1:1", None, None, Some("/api")),
            fb("10.0.0.2:2", None, None, None),
        ];
        assert_eq!(
            http_path_of(b"GET /api?x=1 HTTP/1.1\r\n").as_deref(),
            Some("/api")
        );
        let pick = select_fallback_ex(&multi, None, None, Some("/api")).unwrap();
        assert_eq!(pick.real_path.as_deref(), Some("/api"));
        assert_eq!(pick.fb.dest, "10.0.0.1:1");
        let only = vec![fb("10.0.0.2:2", None, None, None)];
        assert!(select_fallback_ex(&only, None, None, Some("/x"))
            .unwrap()
            .real_path
            .is_none());

        // Go `dial tcp <addr>: connect: connection refused` 文本。
        let e = std::io::Error::from_raw_os_error(111);
        assert_eq!(
            go_dial_err("tcp", "127.0.0.1:1", &e),
            "dial tcp 127.0.0.1:1: connect: connection refused"
        );
    }

    #[test]
    fn batch386_fallback_three_level() {
        // name 层是「子串包含 + 最长优先」，不是后缀也不是首个命中。
        let list = vec![
            fb("10.0.0.1:1", Some("example.com"), None, None),
            fb("10.0.0.2:2", Some("www.example.com"), None, None),
            fb("10.0.0.9:9", None, None, None),
        ];
        assert_eq!(
            select_fallback(&list, Some("a.www.example.com"), None, None)
                .unwrap()
                .dest,
            "10.0.0.2:2"
        );
        assert_eq!(
            select_fallback(&list, Some("X.Example.COM"), None, None)
                .unwrap()
                .dest,
            "10.0.0.1:1"
        );
        // 子串也匹配中间位置。
        assert_eq!(
            select_fallback(&list, Some("www.example.com.evil"), None, None)
                .unwrap()
                .dest,
            "10.0.0.2:2"
        );
        assert_eq!(
            select_fallback(&list, Some("other.org"), None, None)
                .unwrap()
                .dest,
            "10.0.0.9:9"
        );

        // 没有默认 name 项且不匹配时，官方直接报错（返回 None）。
        let noname = vec![fb("10.0.0.1:1", Some("example.com"), None, None)];
        assert!(select_fallback(&noname, Some("other.org"), None, None).is_none());
        assert!(select_fallback(&noname, None, None, None).is_none());

        // path 层是精确 key，不是前缀。
        let paths = vec![
            fb("10.0.0.3:3", None, None, Some("/api")),
            fb("10.0.0.9:9", None, None, None),
        ];
        assert_eq!(
            select_fallback(&paths, None, None, Some("/api"))
                .unwrap()
                .dest,
            "10.0.0.3:3"
        );
        assert_eq!(
            select_fallback(&paths, None, None, Some("/api/v1"))
                .unwrap()
                .dest,
            "10.0.0.9:9"
        );

        // 只有默认 path 项时忽略提取出来的 path（官方 len(pfb) > 1 条件）。
        let only = vec![fb("10.0.0.9:9", None, None, None)];
        assert_eq!(
            select_fallback(&only, None, None, Some("/whatever"))
                .unwrap()
                .dest,
            "10.0.0.9:9"
        );
    }

    #[test]
    fn fallback_selection_honours_name_alpn_path() {
        let list = vec![
            fb("10.0.0.2:2", None, Some("h2"), Some("/a")),
            fb("10.0.0.1:1", None, None, Some("/a")),
            fb("10.0.0.3:3", Some("www.example.com"), None, None),
            fb("10.0.0.4:4", None, None, None),
        ];
        // 第一条规则命中 h2 + /a，第二条对任意 ALPN 命中 /a。
        assert_eq!(
            select_fallback(&list, None, Some("H2"), Some("/a"))
                .unwrap()
                .dest,
            "10.0.0.2:2"
        );
        assert_eq!(
            select_fallback(&list, None, Some("http/1.1"), Some("/a"))
                .unwrap()
                .dest,
            "10.0.0.1:1"
        );
        assert_eq!(
            select_fallback(&list, Some("WWW.example.com"), None, None)
                .unwrap()
                .dest,
            "10.0.0.3:3"
        );
        // 末条为兜底项
        assert_eq!(
            select_fallback(&list, None, None, None).unwrap().dest,
            "10.0.0.4:4"
        );
        let none = vec![fb("10.0.0.9:9", None, Some("h2"), None)];
        assert!(select_fallback(&none, None, Some("http/1.1"), None).is_none());
    }

    #[test]
    fn process_uuid_clears_version_and_variant_bytes() {
        let raw = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10,
        ];
        let processed = process_uuid(raw);
        // 第 6、7 字节（0-based）被清零，其余字节原样保留。
        assert_eq!(
            processed,
            [1, 2, 3, 4, 5, 6, 0, 0, 9, 10, 11, 12, 13, 14, 15, 16]
        );
        // 幂等：再次处理结果不变。
        assert_eq!(process_uuid(processed), processed);
    }

    #[test]
    fn user_key_is_lower_hex_of_processed_uuid() {
        let raw = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10,
        ];
        assert_eq!(user_key(&raw), "0102030405060000090a0b0c0d0e0f10");
        assert_eq!(user_key(&raw), hex::encode(process_uuid(raw)));
    }

    #[test]
    fn dedup_keeps_first_occurrence_order() {
        assert!(dedup(Vec::<String>::new().into_iter()).is_empty());
        assert_eq!(
            dedup(vec!["a".into(), "b".into(), "c".into()].into_iter()),
            vec!["a", "b", "c"]
        );
        assert_eq!(
            dedup(vec!["a".into(), "b".into(), "a".into(), "c".into(), "b".into()].into_iter()),
            vec!["a", "b", "c"]
        );
    }

    #[test]
    fn ip16_maps_v4_to_ipv6_mapped_bytes() {
        use std::net::IpAddr;
        assert_eq!(
            ip16(IpAddr::V4("127.0.0.1".parse().unwrap())),
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1]
        );
        assert_eq!(
            ip16(IpAddr::V6("::1".parse().unwrap())),
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
    }

    #[test]
    fn ip6_str_renders_v4_mapped_and_native_v6() {
        use std::net::IpAddr;
        assert_eq!(
            ip6_str(IpAddr::V4("127.0.0.1".parse().unwrap())),
            "::ffff:127.0.0.1"
        );
        assert_eq!(ip6_str(IpAddr::V6("::1".parse().unwrap())), "::1");
    }
}

#[cfg(test)]
mod proxy_header_gap_tests {
    use super::*;

    #[test]
    fn pgh_v2_ipv4_header_bytes() {
        let peer: SocketAddr = "192.168.1.10:54321".parse().unwrap();
        let local: SocketAddr = "10.0.0.1:443".parse().unwrap();
        let h = proxy_v2_header(Some(peer), Some(local));
        assert_eq!(h.len(), 28);
        assert_eq!(&h[..12], b"\r\n\r\n\x00\r\nQUIT\n");
        assert_eq!(&h[12..16], &[0x21, 0x11, 0x00, 0x0C]);
        assert_eq!(&h[16..20], &[192, 168, 1, 10]);
        assert_eq!(&h[20..24], &[10, 0, 0, 1]);
        assert_eq!(&h[24..26], &54321u16.to_be_bytes());
        assert_eq!(&h[26..28], &443u16.to_be_bytes());
    }

    #[test]
    fn pgh_v2_ipv6_header_bytes() {
        let peer: SocketAddr = "[2001:db8::1]:1234".parse().unwrap();
        let local: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let h = proxy_v2_header(Some(peer), Some(local));
        assert_eq!(h.len(), 52);
        assert_eq!(&h[12..16], &[0x21, 0x21, 0x00, 0x24]);
        assert_eq!(
            &h[16..32],
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(
            &h[32..48],
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        );
        assert_eq!(&h[48..50], &1234u16.to_be_bytes());
        assert_eq!(&h[50..52], &443u16.to_be_bytes());
    }

    #[test]
    fn pgh_v2_mixed_v4_v6_uses_ipv6_mapped_block() {
        let peer: SocketAddr = "192.168.1.10:54321".parse().unwrap();
        let local: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let h = proxy_v2_header(Some(peer), Some(local));
        assert_eq!(h.len(), 52);
        assert_eq!(&h[12..16], &[0x21, 0x21, 0x00, 0x24]);
        // 源 V4 经 ip16 转 ::ffff:192.168.1.10。
        assert_eq!(
            &h[16..32],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 168, 1, 10]
        );
        assert_eq!(
            &h[32..48],
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
        );
        assert_eq!(&h[48..50], &54321u16.to_be_bytes());
        assert_eq!(&h[50..52], &443u16.to_be_bytes());
    }

    #[test]
    fn pgh_v1_tcp6_text() {
        let peer: SocketAddr = "[2001:db8::1]:1234".parse().unwrap();
        let local: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let h = proxy_v1_header(Some(peer), Some(local));
        assert_eq!(
            String::from_utf8(h).unwrap(),
            "PROXY TCP6 2001:db8::1 2001:db8::2 1234 443\r\n"
        );
    }

    #[test]
    fn pgh_v1_mixed_v4_v6_renders_mapped_source() {
        let peer: SocketAddr = "192.168.1.10:54321".parse().unwrap();
        let local: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let h = proxy_v1_header(Some(peer), Some(local));
        assert_eq!(
            String::from_utf8(h).unwrap(),
            "PROXY TCP6 ::ffff:192.168.1.10 2001:db8::2 54321 443\r\n"
        );
    }

    #[test]
    fn pgh_fallback_prologue_xver2_with_addresses() {
        let peer: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let h = fallback_prologue(2, Some(peer), Some(local)).unwrap();
        assert_eq!(h.len(), 28);
        assert_eq!(&h[..12], b"\r\n\r\n\x00\r\nQUIT\n");
        assert_eq!(&h[12..16], &[0x21, 0x11, 0x00, 0x0C]);
    }
}
