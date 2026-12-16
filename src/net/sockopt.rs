//! `streamSettings.sockopt` 支持：在出站拨号上应用套接字级选项、
//! 按 `sockopt.domainStrategy` 解析目标，以及读取入站接受时
//! 可选的 PROXY protocol 头。

use crate::config::{HappyEyeballs, Sockopt, StreamSettings};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::net::TcpStream;

/// 进程级的配置解析器。官方 `DialSystem` 走的是 xray 自己的 dns client
/// （`dns.servers` / `dns.hosts`），不是系统解析器；`sockopt.domainStrategy`
/// 的解析结果必须与官方一致，所以这里在启动时把 `Ctx.resolver` 挂上来。
static GLOBAL_RESOLVER: std::sync::Mutex<Option<std::sync::Arc<crate::dns::Resolver>>> =
    std::sync::Mutex::new(None);

pub fn set_resolver(r: std::sync::Arc<crate::dns::Resolver>) {
    if let Ok(mut g) = GLOBAL_RESOLVER.lock() {
        *g = Some(r);
    }
}

/// 取进程级的解析器（`dns.script` 里的 `Server:Query` 要回到同一份 servers）。
pub fn resolver() -> Option<std::sync::Arc<crate::dns::Resolver>> {
    GLOBAL_RESOLVER.lock().ok().and_then(|g| g.clone())
}

/// 用配置里的 DNS 解析；`strategy` 决定要哪些地址族（与官方 `LookupForIP` 一致：
/// `UseIPv4` 只要 A，`UseIPv6` 只要 AAAA，其余两者都要）。没有配置 `dns.servers`
/// 时返回 `None`，调用方退回系统解析器。
async fn resolve_with_config(host: &str, strategy: &str) -> Option<Vec<IpAddr>> {
    let resolver = GLOBAL_RESOLVER.lock().ok().and_then(|g| g.clone())?;
    let want4 = strategy != "UseIPv6";
    let want6 = strategy != "UseIPv4";
    let mut ips: Vec<IpAddr> = Vec::new();
    if want4 {
        if let Some(v) = resolver.lookup_type(host, 1).await {
            ips.extend(v.into_iter().filter(|ip| ip.is_ipv4()));
        }
    }
    if want6 {
        if let Some(v) = resolver.lookup_type(host, 28).await {
            ips.extend(v.into_iter().filter(|ip| ip.is_ipv6()));
        }
    }
    if ips.is_empty() {
        None
    } else {
        Some(ips)
    }
}

/// 按 `sockopt.domainStrategy` 解析 `host:port`。
async fn resolve(host: &str, port: u16, strategy: Option<&str>) -> io::Result<Vec<SocketAddr>> {
    let strategy = strategy.unwrap_or("AsIs");
    if host.parse::<IpAddr>().is_ok() || strategy == "AsIs" {
        return Ok(vec![]);
    }
    if let Some(ips) = resolve_with_config(host, strategy).await {
        return Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect());
    }
    let mut addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| io::Error::other(format!("resolve {host}: {e}")))?
        .collect();
    match strategy {
        "UseIPv4" => addrs.retain(|a| a.is_ipv4()),
        "UseIPv6" => addrs.retain(|a| a.is_ipv6()),
        _ => {}
    }
    Ok(addrs)
}

/// 官方 `sortIPs`（RFC 8305）：v4/v6 交替穿插，`prioritizeIPv6` 决定谁先；
/// 只有一种地址族时原样返回。
pub fn sort_ips(ips: Vec<IpAddr>, prioritize_ipv6: bool, interleave: u32) -> Vec<IpAddr> {
    let (ip4, ip6): (Vec<IpAddr>, Vec<IpAddr>) = ips.iter().cloned().partition(|ip| ip.is_ipv4());
    if ip4.is_empty() || ip6.is_empty() {
        return ips;
    }
    let interleave = interleave.max(1) as usize;
    let mut out: Vec<IpAddr> = Vec::with_capacity(ips.len());
    let (mut i4, mut i6) = (0usize, 0usize);
    let mut take4 = !prioritize_ipv6;
    let mut turn = 0usize;
    loop {
        if take4 {
            if i4 == ip4.len() {
                out.extend(ip6[i6..].iter().cloned());
                break;
            }
            out.push(ip4[i4]);
            i4 += 1;
        } else {
            if i6 == ip6.len() {
                out.extend(ip4[i4..].iter().cloned());
                break;
            }
            out.push(ip6[i6]);
            i6 += 1;
        }
        turn += 1;
        if turn == interleave {
            turn = 0;
            take4 = !take4;
        }
    }
    out
}

/// 官方 `tcpTryDial`：一个目标 IP 的一次连接尝试（含出站 socket 选项与 `sendThrough`）。
fn tcp_try_dial(
    addr: SocketAddr,
    opts: &Sockopt,
    via: Option<IpAddr>,
) -> io::Result<std::net::TcpStream> {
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
    Ok(std_stream)
}

/// 官方 `TcpRaceDial`：按 `tryDelayMs` 错峰起拨，最多 `maxConcurrentTry` 条并发，
/// 先连上的胜出，其余（含还在连的）丢弃。返回胜出的**已就绪**连接。
fn race_dial_blocking(
    host: &str,
    addrs: Vec<SocketAddr>,
    opts: &Sockopt,
    via: Option<IpAddr>,
    he: &HappyEyeballs,
) -> io::Result<std::net::TcpStream> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{mpsc, Arc};

    let ips = sort_ips(
        addrs.iter().map(|a| a.ip()).collect(),
        he.prioritize_ipv6,
        he.interleave,
    );
    let sorted: Vec<SocketAddr> = ips
        .iter()
        .map(|ip| SocketAddr::new(*ip, addrs[0].port()))
        .collect();
    eprintln!(
        "rxray: happy eyeballs racing dial for {host} with IPs [{}]",
        sorted
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(", ")
    );

    let (tx, rx) = mpsc::channel::<(usize, io::Result<std::net::TcpStream>)>();
    let done = Arc::new(AtomicBool::new(false));
    let delay = Duration::from_millis(he.try_delay_ms);
    let max_try = he.max_concurrent_try.max(1) as usize;
    let mut next = 0usize;
    let mut active = 0usize;
    let mut last_start = std::time::Instant::now();
    let mut winner: Option<std::net::TcpStream> = None;
    let mut last_err: Option<io::Error> = None;

    loop {
        // 起拨：还有目标、有并发空位、且距离上次起拨已过 tryDelayMs。
        if winner.is_none()
            && next < sorted.len()
            && active < max_try
            && (active == 0 || last_start.elapsed() >= delay)
        {
            let addr = sorted[next];
            let idx = next;
            next += 1;
            active += 1;
            last_start = std::time::Instant::now();
            let tx = tx.clone();
            let done = done.clone();
            let opts = opts.clone();
            std::thread::spawn(move || {
                let r = tcp_try_dial(addr, &opts, via);
                if done.load(Ordering::Relaxed) {
                    drop(r);
                    return;
                }
                let _ = tx.send((idx, r));
            });
            if active < max_try && next < sorted.len() {
                std::thread::sleep(delay.min(Duration::from_millis(50)));
            }
            continue;
        }

        let wait = if winner.is_some() {
            Duration::from_millis(20)
        } else if next < sorted.len() && active < max_try {
            delay
        } else {
            Duration::from_millis(200)
        };
        match rx.recv_timeout(wait) {
            Ok((idx, Ok(conn))) => {
                active -= 1;
                if winner.is_none() {
                    eprintln!(
                        "rxray: happy eyeballs established connection for {host} with IP {}",
                        sorted[idx].ip()
                    );
                    winner = Some(conn);
                    done.store(true, Ordering::Relaxed);
                }
            }
            Ok((_, Err(e))) => {
                active -= 1;
                last_err = Some(e);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        if winner.is_some() && active == 0 {
            break;
        }
        if winner.is_none() && next >= sorted.len() && active == 0 {
            break;
        }
    }

    match winner {
        Some(c) => Ok(c),
        None => {
            eprintln!("rxray: happy eyeballs no connection established for {host}");
            Err(last_err.unwrap_or_else(|| io::Error::other("happy eyeballs: no connection")))
        }
    }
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
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "customSockopt: no opt",
            ));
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
                        format!(
                            "failed to set CustomSockoptInt {opt} {v}: {}",
                            io::Error::last_os_error()
                        ),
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
                        format!(
                            "failed to set CustomSockoptString {opt} {}: {}",
                            c.value,
                            io::Error::last_os_error()
                        ),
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
    // 客户端侧的 `tcpFastOpen` 表示「数据随 SYN 发出」（TFO connect）。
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
                eprintln!(
                    "rxray: sockopt tcpCongestion {}: {}",
                    cong,
                    io::Error::last_os_error()
                );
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
/// `tun` 的 `autoOutboundsInterface`：进程级默认出站网卡（官方
/// `internet.RegisterDialerController` 的等价物）。显式 `sockopt.interface`
/// 优先；没有时所有出站 socket 都 `SO_BINDTODEVICE` 到它，避免系统路由把
/// 出站流量再灌回 tun 形成自环。
static OUTBOUND_INTERFACE: std::sync::OnceLock<std::sync::RwLock<Option<String>>> =
    std::sync::OnceLock::new();

fn outbound_interface_slot() -> &'static std::sync::RwLock<Option<String>> {
    OUTBOUND_INTERFACE.get_or_init(|| std::sync::RwLock::new(None))
}

pub(crate) fn set_outbound_interface(name: Option<String>) {
    let slot = outbound_interface_slot();
    let mut g = slot.write().unwrap_or_else(|e| e.into_inner());
    *g = name.filter(|s| !s.is_empty());
}

pub(crate) fn global_outbound_interface() -> Option<String> {
    outbound_interface_slot()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

fn effective_interface(opts: &Sockopt) -> Option<String> {
    opts.interface
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(global_outbound_interface)
}

#[cfg(target_os = "linux")]
fn set_bind_device(fd: i32, dev: &str) -> io::Result<()> {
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
        return Err(io::Error::new(
            e.kind(),
            format!("sockopt interface {dev}: {e} (needs CAP_NET_ADMIN)"),
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn set_bind_device(_fd: i32, _dev: &str) -> io::Result<()> {
    Ok(())
}

/// 已 bind 的 std UDP socket 补全局网卡；Windows 没有 `SO_BINDTODEVICE`，此处是空操作。
pub(crate) fn apply_global_interface_socket(sock: &std::net::UdpSocket) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        apply_global_interface_fd(sock.as_raw_fd())
    }
    #[cfg(not(unix))]
    {
        let _ = sock;
        Ok(())
    }
}

/// 给已经 bind 过的裸 socket（udphop 这种自己建 socket 的路径）补上全局网卡。
pub(crate) fn apply_global_interface_fd(fd: i32) -> io::Result<()> {
    match global_outbound_interface() {
        Some(dev) => set_bind_device(fd, &dev),
        None => Ok(()),
    }
}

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
        let v: u32 = mark as u32;
        // 官方 `applyOutboundSocketOptions` 对 mark 失败只 `LogInfoInner`（非致命），
        // 只有 interface 的失败被包成 `BindError` 让拨号整体失败——这里照同一口径。
        if let Err(e) = unsafe { set(fd, libc::SOL_SOCKET, libc::SO_MARK, &v) } {
            eprintln!("rxray: sockopt mark {mark}: {e} (needs CAP_NET_ADMIN)");
        }
    }
    if let Some(dev) = effective_interface(opts) {
        set_bind_device(fd, &dev)?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn apply_inbound_mark(sock: &socket2::Socket, opts: &Sockopt) {
    use std::os::fd::AsRawFd;
    if let Some(mark) = opts.mark {
        let v: u32 = mark as u32;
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
            eprintln!(
                "rxray: sockopt mark {mark}: {} (needs CAP_NET_ADMIN)",
                io::Error::last_os_error()
            );
        }
    }
}

/// udp socket 只吃 `mark` / `interface`（tcp 专属项在 dgram socket 上设会 ENOPROTOOPT）。
#[cfg(target_os = "linux")]
pub(crate) fn apply_udp_options(
    sock: &socket2::Socket,
    opts: &Sockopt,
    outbound: bool,
) -> io::Result<()> {
    // UDP 这条路径同时被出站 h3 和入站 quic listener 使用，没法区分两套致命语义；
    // 按官方 inbound 的宽松口径处理（失败只记日志），避免坏选项把监听/拨号直接打死。
    if let Err(e) = apply_custom_sockopt(sock, "udp", opts) {
        eprintln!("rxray: sockopt customSockopt(udp): {e}");
    }
    if outbound {
        apply_mark_and_dev(sock, opts)?;
    } else {
        apply_inbound_mark(sock, opts);
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn apply_udp_options(
    _sock: &socket2::Socket,
    _opts: &Sockopt,
    _outbound: bool,
) -> io::Result<()> {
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
            let v: u32 = mark as u32;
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
                if let Err(e) = set_i32(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_KEEPIDLE,
                    idle.max(1) as i32,
                ) {
                    eprintln!("rxray: sockopt tcpKeepAliveIdle: {e}");
                }
            }
            if let Some(interval) = opts.tcp_keep_alive_interval {
                if let Err(e) = set_i32(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_KEEPINTVL,
                    interval.max(1) as i32,
                ) {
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
                eprintln!(
                    "rxray: sockopt tcpUserTimeout: {}",
                    io::Error::last_os_error()
                );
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
                    eprintln!(
                        "rxray: sockopt tcpCongestion {}: {}",
                        cong,
                        io::Error::last_os_error()
                    );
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
    fn apply_inbound(
        _sock: &socket2::Socket,
        _opts: &Sockopt,
        _addr: SocketAddr,
    ) -> io::Result<()> {
        Ok(())
    }
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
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
pub(crate) fn bind_udp_inbound(
    addr: SocketAddr,
    opts: &Sockopt,
) -> io::Result<std::net::UdpSocket> {
    bind_udp_impl(addr, opts, true)
}

/// 按 `sockopt` 建一个已绑定的 udp socket（非阻塞），供 quinn 的抽象 socket 使用。
pub(crate) fn bind_udp(addr: SocketAddr, opts: &Sockopt) -> io::Result<std::net::UdpSocket> {
    bind_udp_impl(addr, opts, false)
}

fn bind_udp_impl(
    addr: SocketAddr,
    opts: &Sockopt,
    inbound: bool,
) -> io::Result<std::net::UdpSocket> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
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
    apply_udp_options(&sock, opts, !inbound)?;
    let _ = inbound;
    sock.bind(&addr.into())?;
    sock.set_nonblocking(true)?;
    Ok(sock.into())
}

#[cfg(not(target_os = "linux"))]
fn apply_options(_sock: &socket2::Socket, _opts: &Sockopt) -> io::Result<()> {
    Ok(())
}

/// 用 `ss.sockopt` 里的套接字选项拨号 `host:port`。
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

/// 直连目标解析：`sockopt.domainStrategy` 非 AsIs 时走配置解析器，否则退回系统解析。
/// 官方 UDP 与 TCP 共用 `DialSystem`，两边都按 `DialSystem` 的解析路径走。
pub async fn resolve_direct_addr(host: &str, port: u16, opts: &Sockopt) -> io::Result<SocketAddr> {
    if opts.domain_strategy.as_deref().unwrap_or("AsIs") != "AsIs" {
        let addrs = resolve(host, port, opts.domain_strategy.as_deref()).await?;
        if let Some(a) = addrs.first() {
            return Ok(*a);
        }
    }
    let mut it = tokio::net::lookup_host(join_host_port(host, port)).await?;
    it.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            format!("cannot resolve {host}:{port}"),
        )
    })
}

/// 非阻塞 `connect` 的「进行中」判定。
///
/// Unix 上报 `EINPROGRESS` / `EWOULDBLOCK` / `EALREADY`；Windows 的 winsock 对非阻塞
/// connect 报 `WSAEWOULDBLOCK`(10035) / `WSAEINPROGRESS`(10036) / `WSAEALREADY`(10037)，
/// 数值与 libc 常量毫无关系。早期实现直接拿 libc 的数字比较，于是在 Windows 上把
/// 「连接正在进行」当成硬失败抛出（现象：`dial tcp <host>:<port>: os error 10035`，
/// 出站永远建不起来）。
fn connect_in_progress(e: &io::Error) -> bool {
    if let Some(code) = e.raw_os_error() {
        #[cfg(windows)]
        const PENDING: [i32; 3] = [
            10035, // WSAEWOULDBLOCK
            10036, // WSAEINPROGRESS
            10037, // WSAEALREADY
        ];
        #[cfg(not(windows))]
        const PENDING: [i32; 3] = [libc::EINPROGRESS, libc::EWOULDBLOCK, libc::EALREADY];
        if PENDING.contains(&code) {
            return true;
        }
    }
    e.kind() == io::ErrorKind::WouldBlock
}

/// 只要一份 `sockopt` 的版本：masque 这类传输自己保存了 `streamSettings.sockopt`，
/// 没有整份 `StreamSettings` 可用（官方 `masque/dialer.go` 走的是 `DialSystem(ctx, dest, SocketSettings)`）。
pub async fn dial_tcp_opts(
    host: &str,
    port: u16,
    opts: &Sockopt,
    via: Option<std::net::IpAddr>,
) -> io::Result<TcpStream> {
    // 官方 `DialSystem` 先跑 `checkAddressPortStrategy`（按 SRV/TXT 改写目标），
    // 再按 `domainStrategy` 解析 IP。查询失败只打日志、不改目标。
    let (owned_host, port) = match opts
        .address_port_strategy
        .as_deref()
        .and_then(crate::net::resolv::PortStrategy::parse)
    {
        Some(st) => match crate::net::resolv::apply(st, host, port).await {
            Some((h, p)) => {
                eprintln!("rxray: replace destination with {h}:{p}");
                (h, p)
            }
            None => (host.to_string(), port),
        },
        None => (host.to_string(), port),
    };
    let host = owned_host.as_str();
    let mut target = join_host_port(host, port);
    if opts.domain_strategy.as_deref().unwrap_or("AsIs") != "AsIs" {
        match resolve(host, port, opts.domain_strategy.as_deref()).await {
            Ok(addrs) => {
                let he = opts.happy_eyeballs.clone().filter(|h| h.races());
                // 官方只在 TCP、无 dialerProxy、≥2 个 IP 时竞速。
                if let Some(he) = he.filter(|_| {
                    addrs.len() >= 2 && opts.dialer_proxy.as_deref().unwrap_or("").is_empty()
                }) {
                    let host_s = host.to_string();
                    let opts_c = opts.clone();
                    let stream = tokio::task::spawn_blocking(move || {
                        race_dial_blocking(&host_s, addrs, &opts_c, via, &he)
                    })
                    .await
                    .map_err(|e| io::Error::other(format!("happy eyeballs: {e}")))??;
                    return TcpStream::from_std(stream);
                }
                if let Some(a) = addrs.first() {
                    eprintln!(
                        "rxray: sockopt domainStrategy {}: {host} -> {a}",
                        opts.domain_strategy.as_deref().unwrap_or("")
                    );
                    target = a.to_string();
                }
            }
            Err(e) => eprintln!(
                "rxray: sockopt domainStrategy {}: {e}",
                opts.domain_strategy.as_deref().unwrap_or("")
            ),
        }
    }
    let addr: SocketAddr = tokio::net::lookup_host(&target)
        .await?
        .next()
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, format!("cannot resolve {target}"))
        })?;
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
    // 非阻塞 connect：不可达地址会卡在 SYN_SENT，阻塞式 `connect` 会把 tokio worker 占死
    // （批次 451：observatory 探活打到 10.255.255.1 后整个进程不再响应）。
    sock.set_nonblocking(true)?;
    if let Err(e) = sock.connect(&addr.into()) {
        if !connect_in_progress(&e) {
            return Err(e);
        }
        let stream = TcpStream::from_std(std::net::TcpStream::from(sock))?;
        // 等连接完成：可写即表示 SYN 有结果，再用 SO_ERROR 判定成败。
        loop {
            stream.writable().await?;
            match stream.try_io(tokio::io::Interest::WRITABLE, || {
                if let Some(e) = socket2::SockRef::from(&stream).take_error()? {
                    return Err(e);
                }
                Ok(())
            }) {
                Ok(()) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
        stream.set_nodelay(true).ok();
        return Ok(stream);
    }
    let std_stream: std::net::TcpStream = sock.into();
    std_stream.set_nodelay(true).ok();
    let stream = TcpStream::from_std(std_stream)?;
    Ok(stream)
}

/// 解析 PROXY protocol v1 头。返回客户端地址与消耗的
/// 字节数。`UNKNOWN` 族会被接受，此时地址为 `None`。
pub fn parse_proxy_v1(buf: &[u8]) -> Option<(Option<SocketAddr>, usize)> {
    let end = buf.iter().position(|b| *b == b'\n')?;
    let line = std::str::from_utf8(&buf[..end])
        .ok()?
        .trim_end_matches('\r');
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

/// 解析 PROXY protocol v2 头。签名为
/// `\r\n\r\n\0\r\nQUIT\n`；只解 TCP4 / TCP6。
pub fn parse_proxy_v2(buf: &[u8]) -> Option<(Option<SocketAddr>, usize)> {
    const SIG: [u8; 12] = [
        b'\r', b'\n', b'\r', b'\n', 0, b'\r', b'\n', b'Q', b'U', b'I', b'T', b'\n',
    ];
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

/// 当启用 `sockopt.acceptProxyProtocol` 时，从入站 TCP 流中
/// 读取并消费 PROXY protocol 头。返回真实客户端地址。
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
            None => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bad PROXY v1 header",
            )),
        };
    }
    // v2：首字节是 `\r`；再读掉前缀剩下的 15 字节。
    let mut buf = vec![first[0]];
    let mut rest = [0u8; 15];
    socket.read_exact(&mut rest).await?;
    buf.extend_from_slice(&rest);
    if buf[..12]
        != [
            b'\r', b'\n', b'\r', b'\n', 0, b'\r', b'\n', b'Q', b'U', b'I', b'T', b'\n',
        ]
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad PROXY v2 signature",
        ));
    }
    let len = u16::from_be_bytes([buf[14], buf[15]]) as usize;
    let mut tail = vec![0u8; len];
    socket.read_exact(&mut tail).await?;
    buf.extend_from_slice(&tail);
    match parse_proxy_v2(&buf) {
        Some((addr, _)) => Ok(addr),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "bad PROXY v2 header",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sort_ips_interleaves_v4_and_v6() {
        let v4a: IpAddr = "192.0.2.1".parse().unwrap();
        let v4b: IpAddr = "192.0.2.2".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        // RFC 8305：v4 起头、interleave=1 交替，v6 用完后续接剩余 v4。
        assert_eq!(sort_ips(vec![v4a, v4b, v6], false, 1), vec![v4a, v6, v4b]);
        assert_eq!(sort_ips(vec![v4a, v4b, v6], true, 1), vec![v6, v4a, v4b]);
        // interleave=2：v4 连出两个再换 v6。
        assert_eq!(sort_ips(vec![v4a, v4b, v6], false, 2), vec![v4a, v4b, v6]);
        // 单一地址族原样返回。
        assert_eq!(sort_ips(vec![v4a, v4b], false, 1), vec![v4a, v4b]);
    }

    #[test]
    fn happy_eyeballs_defaults_match_official() {
        let he: crate::config::HappyEyeballs = serde_json::from_str("{}").unwrap();
        assert_eq!(he.interleave, 1);
        assert_eq!(he.max_concurrent_try, 4);
        assert_eq!(he.try_delay_ms, 0);
        assert!(!he.races(), "tryDelayMs=0 时官方不竞速");
        let he: crate::config::HappyEyeballs = serde_json::from_str(
            r#"{"tryDelayMs":100,"maxConcurrentTry":2,"prioritizeIPv6":true}"#,
        )
        .unwrap();
        assert!(he.races());
        assert!(he.prioritize_ipv6);
    }

    /// 非阻塞 connect 的「进行中」判定必须覆盖各平台真实错误码：
    /// Windows 上是 10035（WSAEWOULDBLOCK），不是 Unix 的 EINPROGRESS。
    #[test]
    fn connect_in_progress_covers_platform_codes() {
        #[cfg(windows)]
        let pending = [10035, 10036, 10037];
        #[cfg(not(windows))]
        let pending = [libc::EINPROGRESS, libc::EWOULDBLOCK, libc::EALREADY];
        for code in pending {
            let e = io::Error::from_raw_os_error(code);
            assert!(connect_in_progress(&e), "code {code} 应视为连接进行中");
        }
        // 真正的失败码不能被吞掉，否则错误会被延迟到 SO_ERROR 才暴露。
        assert!(!connect_in_progress(&io::Error::from_raw_os_error(61)));
        assert!(!connect_in_progress(&io::Error::from(
            io::ErrorKind::ConnectionRefused
        )));
    }

    #[test]
    fn v1_ipv4() {
        let (addr, used) =
            parse_proxy_v1(b"PROXY TCP4 192.0.2.1 198.51.100.2 1234 443\r\n").unwrap();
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
        let mut buf = vec![
            b'\r', b'\n', b'\r', b'\n', 0, b'\r', b'\n', b'Q', b'U', b'I', b'T', b'\n',
        ];
        buf.extend_from_slice(&[0x21, 0x11, 0x00, 0x0c]); // v2 PROXY, TCP4, 12 bytes
        buf.extend_from_slice(&[192, 0, 2, 1, 198, 51, 100, 2]);
        buf.extend_from_slice(&[0x04, 0xd2, 0x01, 0xbb]);
        let (addr, used) = parse_proxy_v2(&buf).unwrap();
        assert_eq!(addr.unwrap().to_string(), "192.0.2.1:1234");
        assert_eq!(used, 28);
    }

    #[test]
    fn domains_only_resolve_for_use_ip() {
        // `AsIs` 必须保持目标不变，即不产出任何地址。
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            assert!(resolve("localhost", 80, Some("AsIs"))
                .await
                .unwrap()
                .is_empty());
            let addrs = resolve("localhost", 80, Some("UseIP")).await.unwrap();
            assert!(!addrs.is_empty());
        });
    }

    #[test]
    fn udp_bind_honours_interface_and_mark_is_nonfatal() {
        // 官方口径：interface 失败让拨号整体失败；mark 失败只记日志。
        let o = crate::config::Sockopt {
            mark: Some(1234),
            interface: Some("lo".into()),
            ..Default::default()
        };
        assert!(
            bind_udp("127.0.0.1:0".parse().unwrap(), &o).is_ok(),
            "interface=lo 应能绑定（mark 无权限时只告警）"
        );
        let bad = crate::config::Sockopt {
            interface: Some("definitely-no-such-if0".into()),
            ..Default::default()
        };
        let e = bind_udp("127.0.0.1:0".parse().unwrap(), &bad).unwrap_err();
        assert!(
            e.to_string().contains("sockopt interface"),
            "未知网卡应报 interface 失败（官方 BindError 等价）：{e}"
        );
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
        let blank = crate::config::Sockopt {
            interface: Some(String::new()),
            ..Default::default()
        };
        assert!(!crate::masque::sockopt_is_active(&blank));
        let mk = crate::config::Sockopt {
            mark: Some(7),
            ..Default::default()
        };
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

    #[test]
    fn effective_interface_prefers_opt_then_global_and_filters_empty() {
        // 全局出站网卡是进程级静态状态：本测试内串行 set/assert/复位，避免与其它测试并行竞争。
        set_outbound_interface(None);
        let mut opts = crate::config::Sockopt::default();

        // 无 opts.interface、无全局 → None。
        assert_eq!(effective_interface(&opts), None);

        // 全局设置后，opts 未指定时回退到全局。
        set_outbound_interface(Some("wlan0".to_string()));
        assert_eq!(effective_interface(&opts), Some("wlan0".to_string()));
        assert_eq!(global_outbound_interface().as_deref(), Some("wlan0"));

        // opts.interface 优先于全局。
        opts.interface = Some("eth0".to_string());
        assert_eq!(effective_interface(&opts), Some("eth0".to_string()));

        // opts.interface 为空串被过滤，回退到全局。
        opts.interface = Some(String::new());
        assert_eq!(effective_interface(&opts), Some("wlan0".to_string()));

        // 全局空串同样归一为 None（set 侧过滤）。
        set_outbound_interface(Some(String::new()));
        assert_eq!(global_outbound_interface(), None);
        assert_eq!(effective_interface(&opts), None);

        // 复位，避免污染同进程后续测试。
        set_outbound_interface(None);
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
