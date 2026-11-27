//! `streamSettings.sockopt` support: apply socket-level options on outbound
//! dials, resolve the target with `sockopt.domainStrategy`, and read the
//! optional PROXY protocol header on inbound accepts.

use crate::config::{Sockopt, StreamSettings};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;

/// Resolve `host:port` honouring `sockopt.domainStrategy`.
async fn resolve(host: &str, port: u16, strategy: Option<&str>) -> io::Result<Vec<SocketAddr>> {
    let strategy = strategy.unwrap_or("AsIs");
    if host.parse::<IpAddr>().is_ok() || strategy == "AsIs" {
        return Ok(vec![]);
    }
    let mut addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("resolve {host}: {e}")))?
        .collect();
    match strategy {
        "UseIPv4" => addrs.retain(|a| a.is_ipv4()),
        "UseIPv6" => addrs.retain(|a| a.is_ipv6()),
        _ => {}
    }
    Ok(addrs)
}

/// 官方 `customSockopt`：按 `system` / `network`（前缀匹配）筛过后原样 `setsockopt`。
/// 出站与入站都是**非致命**：出站只有 `*BindError`（`interface`）才让拨号失败，
/// 其它 socket 选项错误一律 `LogInfoInner` 后继续（`system_dialer.go`）。
#[cfg(target_os = "linux")]
fn apply_custom_sockopt(sock: &socket2::Socket, network: &str, opts: &Sockopt) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let fd = sock.as_raw_fd();
    for c in &opts.custom_sockopt {
        if !c.system.is_empty() && c.system != std::env::consts::OS {
            continue;
        }
        if !network.starts_with(c.network.as_str()) {
            continue;
        }
        if c.opt.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "customSockopt: no opt"));
        }
        let level: i32 = if c.level.is_empty() {
            6 // 官方默认 TCP
        } else {
            c.level.parse().unwrap_or(0)
        };
        let opt: i32 = c.opt.parse().unwrap_or(0);
        match c.kind.as_str() {
            "int" => {
                let v: i32 = c.value.parse().unwrap_or(0);
                let rc = unsafe {
                    libc::setsockopt(
                        fd,
                        level,
                        opt,
                        &v as *const i32 as *const libc::c_void,
                        std::mem::size_of::<i32>() as libc::c_uint,
                    )
                };
                if rc != 0 {
                    return Err(io::Error::new(
                        io::Error::last_os_error().kind(),
                        format!("failed to set CustomSockoptInt {opt} {v}: {}", io::Error::last_os_error()),
                    ));
                }
            }
            "str" => {
                let bytes = c.value.as_bytes();
                let rc = unsafe {
                    libc::setsockopt(
                        fd,
                        level,
                        opt,
                        bytes.as_ptr() as *const libc::c_void,
                        bytes.len() as libc::c_uint,
                    )
                };
                if rc != 0 {
                    return Err(io::Error::new(
                        io::Error::last_os_error().kind(),
                        format!("failed to set CustomSockoptString {opt} {}: {}", c.value, io::Error::last_os_error()),
                    ));
                }
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown CustomSockopt type: {other}"),
                ));
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_options(sock: &socket2::Socket, opts: &Sockopt) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let fd = sock.as_raw_fd();
    unsafe fn set<T>(fd: i32, level: i32, name: i32, value: &T) -> io::Result<()> {
        let rc = libc::setsockopt(
            fd,
            level,
            name,
            value as *const T as *const libc::c_void,
            std::mem::size_of::<T>() as libc::c_uint,
        );
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    // `tcpFastOpen` on the client side means "send data in SYN" (TFO connect).
    if opts.tcp_fast_open == Some(true) {
        let on: i32 = 1;
        if let Err(e) = unsafe { set(fd, libc::IPPROTO_TCP, libc::TCP_FASTOPEN_CONNECT, &on) } {
            eprintln!("rxray: sockopt tcpFastOpen: {e}");
        }
    }
    if opts.tcp_keep_alive == Some(true) || opts.tcp_keep_alive_idle.is_some() {
        let on: i32 = 1;
        unsafe { set(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, &on) }?;
        if let Some(idle) = opts.tcp_keep_alive_idle {
            let v = idle.max(1) as i32;
            unsafe { set(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, &v) }?;
        }
        if let Some(interval) = opts.tcp_keep_alive_interval {
            let v = interval.max(1) as i32;
            unsafe { set(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, &v) }?;
        }
    }
    if let Some(ms) = opts.tcp_user_timeout {
        let v: u32 = ms;
        if let Err(e) = unsafe { set(fd, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, &v) } {
            eprintln!("rxray: sockopt tcpUserTimeout: {e}");
        }
    }
    if let Some(mss) = opts.tcp_max_seg {
        let v: i32 = mss as i32;
        if let Err(e) = unsafe { set(fd, libc::IPPROTO_TCP, libc::TCP_MAXSEG, &v) } {
            eprintln!("rxray: sockopt tcpMaxSeg: {e}");
        }
    }
    if let Some(clamp) = opts.tcp_window_clamp {
        // 官方 `applyOptions` 也设 `TCP_WINDOW_CLAMP`（收窄接收窗口，省内存）。
        let v: i32 = clamp as i32;
        if let Err(e) = unsafe { set(fd, libc::IPPROTO_TCP, libc::TCP_WINDOW_CLAMP, &v) } {
            eprintln!("rxray: sockopt tcpWindowClamp: {e}");
        }
    }
    if let Some(cong) = opts.tcp_congestion.as_deref() {
        if !cong.is_empty() {
            let bytes = cong.as_bytes();
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_CONGESTION,
                    bytes.as_ptr() as *const libc::c_void,
                    bytes.len() as libc::c_uint,
                )
            };
            if rc != 0 {
                eprintln!("rxray: sockopt tcpCongestion {}: {}", cong, io::Error::last_os_error());
            }
        }
    }
    // 官方 `system_dialer.go`：`applyOutboundSocketOptions` 出错只有 `*BindError`（interface）
    // 才让拨号失败，其余（含 customSockopt）都只 `LogInfoInner` 后继续拨。
    if let Err(e) = apply_custom_sockopt(sock, "tcp", opts) {
        eprintln!("rxray: sockopt customSockopt: {e}");
    }
    apply_mark_and_dev(sock, opts)?;
    Ok(())
}

/// `mark` / `interface` 是 tcp 与 udp 共用的两项（官方对两种 socket 都设），失败语义按官方
/// `system_dialer.go:73-100`：`interface` 失败包成 `BindError` 让拨号整体失败（否则配置写了
/// 个不存在的网卡会静默走默认路由），`mark` 失败只记日志。
#[cfg(target_os = "linux")]
fn apply_mark_and_dev(sock: &socket2::Socket, opts: &Sockopt) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let fd = sock.as_raw_fd();
    unsafe fn set<T>(fd: i32, level: i32, name: i32, value: &T) -> io::Result<()> {
        let rc = libc::setsockopt(
            fd,
            level,
            name,
            value as *const T as *const libc::c_void,
            std::mem::size_of::<T>() as libc::c_uint,
        );
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
    if let Some(mark) = opts.mark {
        let v: u32 = mark;
        // 官方 `applyOutboundSocketOptions` 对 mark 失败只 `LogInfoInner`（非致命），
        // 只有 interface 的失败被包成 `BindError` 让拨号整体失败——这里照同一口径。
        if let Err(e) = unsafe { set(fd, libc::SOL_SOCKET, libc::SO_MARK, &v) } {
            eprintln!("rxray: sockopt mark {mark}: {e} (needs CAP_NET_ADMIN)");
        }
    }
    if let Some(dev) = opts.interface.as_deref().filter(|d| !d.is_empty()) {
        let bytes = dev.as_bytes();
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                bytes.as_ptr() as *const libc::c_void,
                bytes.len() as libc::c_uint,
            )
        };
        if rc != 0 {
            let e = io::Error::last_os_error();
            return Err(io::Error::new(e.kind(), format!("sockopt interface {dev}: {e} (needs CAP_NET_ADMIN)")));
        }
    }
    Ok(())
}

/// udp socket 只吃 `mark` / `interface`（tcp 专属项在 dgram socket 上设会 ENOPROTOOPT）。
#[cfg(target_os = "linux")]
pub(crate) fn apply_udp_options(sock: &socket2::Socket, opts: &Sockopt) -> io::Result<()> {
    // UDP 这条路径同时被出站 h3 和入站 quic listener 使用，没法区分两套致命语义；
    // 按官方 inbound 的宽松口径处理（失败只记日志），避免坏选项把监听/拨号直接打死。
    if let Err(e) = apply_custom_sockopt(sock, "udp", opts) {
        eprintln!("rxray: sockopt customSockopt(udp): {e}");
    }
    apply_mark_and_dev(sock, opts)
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn apply_udp_options(_sock: &socket2::Socket, _opts: &Sockopt) -> io::Result<()> {
    Ok(())
}

/// 按 `sockopt` 建监听 socket（官方 `ListenSystem` 的 `tcp` 分支）。
/// 注意 inbound 与 outbound 的选项集**不一样**（`applyInboundSocketOptions`）：
/// listener 上只设 `mark`（失败致命）、`tcpFastOpen` 等，**不设 `interface`**——
/// 官方给 listener 绑网卡这件事根本不存在，写了也只会被忽略。
pub fn bind_tcp_listener(addr: SocketAddr, opts: &Sockopt) -> io::Result<std::net::TcpListener> {
    #[cfg(target_os = "linux")]
    fn apply_inbound(sock: &socket2::Socket, opts: &Sockopt, addr: SocketAddr) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        if let Some(mark) = opts.mark {
            let v: u32 = mark;
            let rc = unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_MARK,
                    &v as *const u32 as *const libc::c_void,
                    std::mem::size_of::<u32>() as libc::c_uint,
                )
            };
            if rc != 0 {
                // 官方 `getControlFunc`：inbound 的 socket 选项失败只 `LogInfoInner`，监听照常起来。
                let e = io::Error::last_os_error();
                eprintln!("rxray: sockopt mark {mark}: {e} (needs CAP_NET_ADMIN)");
            }
        }
        if opts.tcp_fast_open == Some(true) {
            // 官方 `TCP_FASTOPEN`（监听侧的队列长度，布尔真值按 1 传）。
            let v: i32 = 1;
            let rc = unsafe {
                libc::setsockopt(
                    sock.as_raw_fd(),
                    libc::IPPROTO_TCP,
                    libc::TCP_FASTOPEN,
                    &v as *const i32 as *const libc::c_void,
                    std::mem::size_of::<i32>() as libc::c_uint,
                )
            };
            if rc != 0 {
                let e = io::Error::last_os_error();
                eprintln!("rxray: sockopt tcpFastOpen: {e}");
            }
        }
        // 官方 `applyInboundSocketOptions` 的 TCP 项：keepalive / congestion / window clamp /
        // user timeout / max seg，且**全部失败只记日志**（监听照常起来）。
        fn set_i32(fd: i32, level: i32, name: i32, v: i32) -> io::Result<()> {
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    level,
                    name,
                    &v as *const i32 as *const libc::c_void,
                    std::mem::size_of::<i32>() as libc::c_uint,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
        let fd = sock.as_raw_fd();
        let keepalive = opts.tcp_keep_alive == Some(true)
            || opts.tcp_keep_alive_idle.is_some()
            || opts.tcp_keep_alive_interval.is_some();
        if keepalive {
            if let Some(idle) = opts.tcp_keep_alive_idle {
                if let Err(e) = set_i32(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, idle.max(1) as i32) {
                    eprintln!("rxray: sockopt tcpKeepAliveIdle: {e}");
                }
            }
            if let Some(interval) = opts.tcp_keep_alive_interval {
                if let Err(e) = set_i32(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, interval.max(1) as i32) {
                    eprintln!("rxray: sockopt tcpKeepAliveInterval: {e}");
                }
            }
            if let Err(e) = set_i32(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1) {
                eprintln!("rxray: sockopt tcpKeepAlive: {e}");
            }
        }
        if let Some(ms) = opts.tcp_user_timeout {
            let v: u32 = ms;
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_USER_TIMEOUT,
                    &v as *const u32 as *const libc::c_void,
                    std::mem::size_of::<u32>() as libc::c_uint,
                )
            };
            if rc != 0 {
                eprintln!("rxray: sockopt tcpUserTimeout: {}", io::Error::last_os_error());
            }
        }
        if let Some(mss) = opts.tcp_max_seg {
            if let Err(e) = set_i32(fd, libc::IPPROTO_TCP, libc::TCP_MAXSEG, mss as i32) {
                eprintln!("rxray: sockopt tcpMaxSeg: {e}");
            }
        }
        if let Some(cong) = opts.tcp_congestion.as_deref() {
            if !cong.is_empty() {
                let bytes = cong.as_bytes();
                let rc = unsafe {
                    libc::setsockopt(
                        fd,
                        libc::IPPROTO_TCP,
                        libc::TCP_CONGESTION,
                        bytes.as_ptr() as *const libc::c_void,
                        bytes.len() as libc::c_uint,
                    )
                };
                if rc != 0 {
                    eprintln!("rxray: sockopt tcpCongestion {}: {}", cong, io::Error::last_os_error());
                }
            }
        }
        if let Some(clamp) = opts.tcp_window_clamp {
            if let Err(e) = set_i32(fd, libc::IPPROTO_TCP, libc::TCP_WINDOW_CLAMP, clamp as i32) {
                eprintln!("rxray: sockopt tcpWindowClamp: {e}");
            }
        }
        // 官方 inbound 的 `customSockopt` 同样只记日志（`getControlFunc` 非致命）。
        if let Err(e) = apply_custom_sockopt(sock, "tcp", opts) {
            eprintln!("rxray: sockopt customSockopt: {e}");
        }
        // `v6only` 只在入站（`applyInboundSocketOptions` 的 `V6Only`）设置；仅对 IPv6 socket 有意义。
        if opts.v6only == Some(true) && addr.is_ipv6() {
            if let Err(e) = set_i32(fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1) {
                eprintln!("rxray: sockopt v6only: {e}");
            }
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    fn apply_inbound(_sock: &socket2::Socket, _opts: &Sockopt, _addr: SocketAddr) -> io::Result<()> {
        Ok(())
    }
    let domain = if addr.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    apply_inbound(&sock, opts, addr)?;
    sock.bind(&addr.into())?;
    sock.listen(1024)?;
    sock.set_nonblocking(true)?;
    Ok(sock.into())
}

/// 入站语义的 UDP 绑定：比 `bind_udp` 多一个 `v6only`（官方只在 `applyInboundSocketOptions`
/// 设 `IPV6_V6ONLY`，出站不设）。`IPV6_V6ONLY` 必须在 `bind` 之前设，所以走同一个内部函数。
pub(crate) fn bind_udp_inbound(addr: SocketAddr, opts: &Sockopt) -> io::Result<std::net::UdpSocket> {
    bind_udp_impl(addr, opts, true)
}

/// 按 `sockopt` 建一个已绑定的 udp socket（非阻塞），供 quinn 的抽象 socket 使用。
pub(crate) fn bind_udp(addr: SocketAddr, opts: &Sockopt) -> io::Result<std::net::UdpSocket> {
    bind_udp_impl(addr, opts, false)
}

fn bind_udp_impl(addr: SocketAddr, opts: &Sockopt, inbound: bool) -> io::Result<std::net::UdpSocket> {
    let domain = if addr.is_ipv4() { socket2::Domain::IPV4 } else { socket2::Domain::IPV6 };
    let sock = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(socket2::Protocol::UDP))?;
    #[cfg(target_os = "linux")]
    if inbound && opts.v6only == Some(true) && addr.is_ipv6() {
        use std::os::fd::AsRawFd;
        let v: i32 = 1;
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_V6ONLY,
                &v as *const i32 as *const libc::c_void,
                std::mem::size_of::<i32>() as libc::c_uint,
            )
        };
        if rc != 0 {
            eprintln!("rxray: sockopt v6only(udp): {}", io::Error::last_os_error());
        }
    }
    let _ = inbound;
    apply_udp_options(&sock, opts)?;
    sock.bind(&addr.into())?;
    sock.set_nonblocking(true)?;
    Ok(sock.into())
}

#[cfg(not(target_os = "linux"))]
fn apply_options(_sock: &socket2::Socket, _opts: &Sockopt) -> io::Result<()> {
    Ok(())
}

/// Dial `host:port` with the socket options from `ss.sockopt`.
/// 出站 `sendThrough`：`via` 非空时把源地址绑到它（官方 `SenderConfig.Via` → `LocalAddr`）。
pub async fn dial_tcp(
    host: &str,
    port: u16,
    ss: &StreamSettings,
    via: Option<std::net::IpAddr>,
) -> io::Result<TcpStream> {
    let opts = ss.sockopt.clone().unwrap_or_default();
    dial_tcp_opts(host, port, &opts, via).await
}

/// 只要一份 `sockopt` 的版本：masque 这类传输自己保存了 `streamSettings.sockopt`，
/// 没有整份 `StreamSettings` 可用（官方 `masque/dialer.go` 走的是 `DialSystem(ctx, dest, SocketSettings)`）。
pub async fn dial_tcp_opts(
    host: &str,
    port: u16,
    opts: &Sockopt,
    via: Option<std::net::IpAddr>,
) -> io::Result<TcpStream> {
    let mut target = join_host_port(host, port);
    if opts.domain_strategy.as_deref().unwrap_or("AsIs") != "AsIs" {
        match resolve(host, port, opts.domain_strategy.as_deref()).await {
            Ok(addrs) => {
                if let Some(a) = addrs.first() {
                    eprintln!("rxray: sockopt domainStrategy {}: {host} -> {a}", opts.domain_strategy.as_deref().unwrap_or(""));
                    target = a.to_string();
                }
            }
            Err(e) => eprintln!("rxray: sockopt domainStrategy {}: {e}", opts.domain_strategy.as_deref().unwrap_or("")),
        }
    }
    let addr: SocketAddr = tokio::net::lookup_host(&target)
        .await?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("cannot resolve {target}")))?;
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    apply_options(&sock, opts)?;
    if let Some(ip) = via {
        sock.bind(&SocketAddr::new(ip, 0).into())?;
    }
    sock.connect(&addr.into())?;
    sock.set_nonblocking(true)?;
    let std_stream: std::net::TcpStream = sock.into();
    std_stream.set_nodelay(true).ok();
    let stream = TcpStream::from_std(std_stream)?;
    Ok(stream)
}

/// Parse a PROXY protocol v1 header. Returns the client address and the number
/// of bytes consumed. `UNKNOWN` families are accepted with a `None` address.
pub fn parse_proxy_v1(buf: &[u8]) -> Option<(Option<SocketAddr>, usize)> {
    let end = buf.iter().position(|b| *b == b'\n')?;
    let line = std::str::from_utf8(&buf[..end]).ok()?.trim_end_matches('\r');
    let mut parts = line.split(' ');
    if parts.next()? != "PROXY" {
        return None;
    }
    let fam = parts.next()?;
    if fam == "UNKNOWN" {
        return Some((None, end + 1));
    }
    let src = parts.next()?;
    let _dst = parts.next()?;
    let src_port: u16 = parts.next()?.parse().ok()?;
    let ip: IpAddr = src.parse().ok()?;
    Some((Some(SocketAddr::new(ip, src_port)), end + 1))
}

/// Parse a PROXY protocol v2 header. Signature is
/// `\r\n\r\n\0\r\nQUIT\n`; only TCP4/TCP6 are decoded.
pub fn parse_proxy_v2(buf: &[u8]) -> Option<(Option<SocketAddr>, usize)> {
    const SIG: [u8; 12] = [b'\r', b'\n', b'\r', b'\n', 0, b'\r', b'\n', b'Q', b'U', b'I', b'T', b'\n'];
    if buf.len() < 16 || buf[..12] != SIG {
        return None;
    }
    let ver_cmd = buf[12];
    let fam = buf[13] >> 4;
    let len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    let total = 16 + len;
    if buf.len() < total {
        return None;
    }
    let addr = match fam {
        1 => {
            let o: [u8; 4] = buf.get(16..20)?.try_into().ok()?;
            let port = u16::from_be_bytes([buf[24], buf[25]]);
            Some(SocketAddr::new(IpAddr::V4(o.into()), port))
        }
        2 => {
            let src: [u8; 16] = buf.get(16..32)?.try_into().ok()?;
            let port = u16::from_be_bytes([buf[48], buf[49]]);
            Some(SocketAddr::new(IpAddr::V6(src.into()), port))
        }
        _ => None,
    };
    if ver_cmd >> 4 != 2 {
        return None;
    }
    Some((addr, total))
}

/// Read and consume the PROXY protocol header from an inbound TCP stream when
/// `sockopt.acceptProxyProtocol` is enabled. Returns the real client address.
pub async fn accept_proxy_header(
    socket: &mut TcpStream,
    enabled: bool,
) -> io::Result<Option<SocketAddr>> {
    use tokio::io::AsyncReadExt;
    if !enabled {
        return Ok(None);
    }
    let mut first = [0u8; 1];
    socket.read_exact(&mut first).await?;
    if first[0] == b'P' {
        let mut buf = vec![first[0]];
        loop {
            let mut b = [0u8; 1];
            socket.read_exact(&mut b).await?;
            buf.push(b[0]);
            if b[0] == b'\n' || buf.len() > 108 {
                break;
            }
        }
        return match parse_proxy_v1(&buf) {
            Some((addr, _)) => Ok(addr),
            None => Err(io::Error::new(io::ErrorKind::InvalidData, "bad PROXY v1 header")),
        };
    }
    // v2: the first byte is `\r`; read the remaining 15 bytes of the prefix.
    let mut buf = vec![first[0]];
    let mut rest = [0u8; 15];
    socket.read_exact(&mut rest).await?;
    buf.extend_from_slice(&rest);
    if buf[..12] != [b'\r', b'\n', b'\r', b'\n', 0, b'\r', b'\n', b'Q', b'U', b'I', b'T', b'\n'] {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "bad PROXY v2 signature"));
    }
    let len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    let mut tail = vec![0u8; len];
    socket.read_exact(&mut tail).await?;
    buf.extend_from_slice(&tail);
    match parse_proxy_v2(&buf) {
        Some((addr, _)) => Ok(addr),
        None => Err(io::Error::new(io::ErrorKind::InvalidData, "bad PROXY v2 header")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_ipv4() {
        let (addr, used) = parse_proxy_v1(b"PROXY TCP4 192.0.2.1 198.51.100.2 1234 443\r\n").unwrap();
        assert_eq!(addr.unwrap().to_string(), "192.0.2.1:1234");
        assert_eq!(used, 44);
    }

    #[test]
    fn v1_unknown() {
        let (addr, used) = parse_proxy_v1(b"PROXY UNKNOWN\r\n").unwrap();
        assert!(addr.is_none());
        assert_eq!(used, 15);
    }

    #[test]
    fn v2_ipv4() {
        let mut buf = vec![b'\r', b'\n', b'\r', b'\n', 0, b'\r', b'\n', b'Q', b'U', b'I', b'T', b'\n'];
        buf.extend_from_slice(&[0x21, 0x11, 0x00, 0x0c]); // v2 PROXY, TCP4, 12 bytes
        buf.extend_from_slice(&[192, 0, 2, 1, 198, 51, 100, 2]);
        buf.extend_from_slice(&[0x04, 0xd2, 0x01, 0xbb]);
        let (addr, used) = parse_proxy_v2(&buf).unwrap();
        assert_eq!(addr.unwrap().to_string(), "192.0.2.1:1234");
        assert_eq!(used, 28);
    }

    #[test]
    fn domains_only_resolve_for_use_ip() {
        // `AsIs` must leave the target untouched, i.e. produce no addresses.
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            assert!(resolve("localhost", 80, Some("AsIs")).await.unwrap().is_empty());
            let addrs = resolve("localhost", 80, Some("UseIP")).await.unwrap();
            assert!(!addrs.is_empty());
        });
    }

    #[test]
    fn udp_bind_honours_interface_and_mark_is_nonfatal() {
        // 官方口径：interface 失败让拨号整体失败；mark 失败只记日志。
        let o = crate::config::Sockopt { mark: Some(1234), interface: Some("lo".into()), ..Default::default() };
        assert!(bind_udp("127.0.0.1:0".parse().unwrap(), &o).is_ok(), "interface=lo 应能绑定（mark 无权限时只告警）");
        let bad = crate::config::Sockopt { interface: Some("definitely-no-such-if0".into()), ..Default::default() };
        let e = bind_udp("127.0.0.1:0".parse().unwrap(), &bad).unwrap_err();
        assert!(e.to_string().contains("sockopt interface"), "未知网卡应报 interface 失败（官方 BindError 等价）：{e}");
    }

    #[test]
    fn tcp_listener_ignores_interface_and_survives_mark_failure() {
        // 官方 `applyInboundSocketOptions` 不设 interface，且失败只记日志：
        // 写个不存在的网卡、再在无 CAP_NET_ADMIN 的环境里写 mark，监听都必须照样起得来。
        let o = crate::config::Sockopt {
            mark: Some(1234),
            interface: Some("rxray-no-such-if0".into()),
            tcp_fast_open: Some(true),
            ..Default::default()
        };
        let l = bind_tcp_listener("127.0.0.1:0".parse().unwrap(), &o).expect("listener");
        assert_ne!(l.local_addr().unwrap().port(), 0);
    }

    #[test]
    fn udp_bind_can_be_pinned_to_a_source_address() {
        // `sendThrough` 走的就是这条：把 `via` 直接当本地地址绑（官方 `resolveSrcAddr`）。
        let o = crate::config::Sockopt::default();
        let s = bind_udp("127.0.0.2:0".parse().unwrap(), &o).expect("bind 127.0.0.2");
        assert_eq!(s.local_addr().unwrap().ip().to_string(), "127.0.0.2");
        assert_ne!(s.local_addr().unwrap().port(), 0);
    }

    #[test]
    fn sockopt_is_active_only_counts_mark_and_interface() {
        let empty = crate::config::Sockopt::default();
        assert!(!crate::masque::sockopt_is_active(&empty));
        let blank = crate::config::Sockopt { interface: Some(String::new()), ..Default::default() };
        assert!(!crate::masque::sockopt_is_active(&blank));
        let mk = crate::config::Sockopt { mark: Some(7), ..Default::default() };
        assert!(crate::masque::sockopt_is_active(&mk));
    }

    #[test]
    fn join_host_port_brackets_bare_ipv6_only() {
        assert_eq!(join_host_port("::", 8080), "[::]:8080");
        assert_eq!(join_host_port("::1", 8080), "[::1]:8080");
        assert_eq!(join_host_port("[::1]", 8080), "[::1]:8080");
        assert_eq!(join_host_port("127.0.0.1", 8080), "127.0.0.1:8080");
        assert_eq!(join_host_port("example.com", 443), "example.com:443");
    }

    #[test]
    fn v6only_is_parsed_from_json() {
        let opts: crate::config::Sockopt = serde_json::from_str(r#"{"v6only":true}"#).unwrap();
        assert_eq!(opts.v6only, Some(true));
        let opts: crate::config::Sockopt = serde_json::from_str(r#"{"v6only":false}"#).unwrap();
        assert_eq!(opts.v6only, Some(false));
        let opts: crate::config::Sockopt = serde_json::from_str("{}").unwrap();
        assert_eq!(opts.v6only, None);
    }
}

/// `sockopt.dialerProxy` 解析出来的「中转出站」：官方把拨号整体交给这个 outbound 的
/// `Dispatch`（`transport/internet/dialer.go:280` 的 `redirect`），这里用最常见的两类
/// 明文代理（socks5 / http CONNECT）实现同样的链路。
#[derive(Debug, Clone, PartialEq)]
pub enum DialerHopKind {
    Socks,
    Http,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DialerHop {
    pub kind: DialerHopKind,
    /// 已经 `join_host_port` 过的 `host:port`。
    pub addr: String,
    pub user: Option<String>,
    pub pass: Option<String>,
}

/// 官方的 `net.JoinHostPort`：裸 IPv6 字面量（`::` / `2001:db8::1`）要加方括号，
/// 否则 `:::8080` 不是合法 `SocketAddr`。
pub(crate) fn join_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}
