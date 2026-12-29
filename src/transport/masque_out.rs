//! masque 出站的 TCP 数据面（9-6b-2）：把 SOCKS/HTTP 会话塞进 CONNECT-IP 隧道。
//!
//! 出站侧不能像入站那样做「任意地址监听」，只能主动发起连接，所以这里用
//! smoltcp 的 `tcp::Socket::connect` 主动拨号：
//!
//! - 隧道建立后拿到 `ADDRESS_ASSIGN` 给的 v4 地址，作为栈的本地地址；
//! - 栈挂一条默认路由（`Medium::Ip` 下不解析网关，仅用于路由查表命中）；
//! - 本机开一个 127.0.0.1 的中转监听，调用方连上来先发 6 字节（4B 目标 IPv4 + 2B 端口），
//!   中转侧为该目标建 socket、拨号，并把真实 `TcpStream` 与 socket 缓冲区对拷。

use crate::util::lockok::LockOk;
use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::masque::MasqueClientSettings;
use crate::masque_h2::MasqueH2;

/// 隧道内 MTU：官方 connect-ip 客户端（gVisor netstack）固定 1280，服务端的
/// `masqueSettings.mtu` 下限也是 1280。这里比着官方取 1280，否则本端会发出
/// 超过对端 MTU 的包，只能靠对端回 ICMP PTB 才发现——而 smoltcp 不做 PMTUD。
const MTU: usize = 1280;
const BUFSZ: usize = 64 * 1024;
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

struct RxTok(Vec<u8>);

impl RxToken for RxTok {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, f: F) -> R {
        f(&mut self.0)
    }
}

struct TxTok<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
    mtu: usize,
}

impl TxToken for TxTok<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, size: usize, f: F) -> R {
        let mut buf = vec![0u8; size.min(self.mtu)];
        let r = f(&mut buf);
        let n = ip_total_len(&buf);
        buf.truncate(n);
        self.queue.push_back(buf);
        r
    }
}

struct Dev {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl Device for Dev {
    type RxToken<'a> = RxTok;
    type TxToken<'a> = TxTok<'a>;

    fn receive(&mut self, _t: Instant) -> Option<(RxTok, TxTok<'_>)> {
        let pkt = self.rx.pop_front()?;
        let mtu = self.mtu;
        Some((
            RxTok(pkt),
            TxTok {
                queue: &mut self.tx,
                mtu,
            },
        ))
    }

    fn transmit(&mut self, _t: Instant) -> Option<TxTok<'_>> {
        let mtu = self.mtu;
        Some(TxTok {
            queue: &mut self.tx,
            mtu,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

struct Core {
    iface: Interface,
    sockets: SocketSet<'static>,
    dev: Dev,
}

impl Core {
    fn new(local_ip: Ipv4Address, local_ip6: Option<smoltcp::wire::Ipv6Address>) -> Self {
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = 0x0bad_c0de;
        let mut dev = Dev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu: MTU,
        };
        let mut iface = Interface::new(cfg, &mut dev, Instant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::Ipv4(local_ip), 32))
                .unwrap();
            if let Some(v6) = local_ip6 {
                addrs.push(IpCidr::new(IpAddress::Ipv6(v6), 64)).unwrap();
            }
        });
        // `Medium::Ip` 下不解析下一跳，网关只用于路由查表命中。
        let _ = iface.routes_mut().add_default_ipv4_route(local_ip);
        if let Some(v6) = local_ip6 {
            let _ = iface.routes_mut().add_default_ipv6_route(v6);
        }
        Core {
            iface,
            sockets: SocketSet::new(Vec::new()),
            dev,
        }
    }

    fn poll(&mut self) {
        let _ = self
            .iface
            .poll(Instant::now(), &mut self.dev, &mut self.sockets);
    }

    fn connect(&mut self, dst: SocketAddr, local_port: u16) -> Option<SocketHandle> {
        let peer = match dst.ip() {
            std::net::IpAddr::V4(v4) => IpAddress::Ipv4(Ipv4Address::from(v4)),
            std::net::IpAddr::V6(v6) => IpAddress::Ipv6(smoltcp::wire::Ipv6Address::from(v6)),
        };
        let mut s = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; BUFSZ]),
            tcp::SocketBuffer::new(vec![0u8; BUFSZ]),
        );
        s.set_nagle_enabled(false);
        let endpoint = smoltcp::wire::IpEndpoint::new(peer, dst.port());
        s.connect(self.iface.context(), endpoint, local_port).ok()?;
        Some(self.sockets.add(s))
    }

    fn can_recv(&self, h: SocketHandle) -> bool {
        self.sockets.get::<tcp::Socket>(h).can_recv()
    }

    fn state(&self, h: SocketHandle) -> tcp::State {
        self.sockets.get::<tcp::Socket>(h).state()
    }

    fn send(&mut self, h: SocketHandle, data: &[u8]) -> usize {
        self.sockets
            .get_mut::<tcp::Socket>(h)
            .send_slice(data)
            .unwrap_or(0)
    }

    fn recv(&mut self, h: SocketHandle, max: usize, out: &mut Vec<u8>) {
        let s = self.sockets.get_mut::<tcp::Socket>(h);
        if !s.can_recv() {
            return;
        }
        let mut buf = vec![0u8; max];
        if let Ok(n) = s.recv_slice(&mut buf) {
            if n > 0 {
                buf.truncate(n);
                out.extend_from_slice(&buf);
            }
        }
    }

    fn close(&mut self, h: SocketHandle) {
        self.sockets.get_mut::<tcp::Socket>(h).close();
    }

    fn drain_tx(&mut self) -> Vec<Vec<u8>> {
        self.dev.tx.drain(..).collect()
    }
}

struct Tunnel {
    relay: SocketAddr,
    /// 栈出口包统一走这条队列，由隧道任务串行写出。
    tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    /// 本地端口 → UDP 会话（回包的 dport 就是它）。
    udp: Arc<Mutex<std::collections::HashMap<u16, tokio::sync::mpsc::UnboundedSender<Vec<u8>>>>>,
    next_lport: Arc<AtomicU16>,
    /// 隧道内本端地址（UDP 组包的源地址）。
    local_ip: [u8; 4],
    /// 隧道内本端 v6 地址（没有 v6 分配时为 None）。
    local_ip6: Option<[u8; 16]>,
    /// 隧道是否还活着：读/写失败或连接被对端关掉时由泵任务置 false。
    alive: Arc<AtomicBool>,
    /// 建这条隧道时用的源地址（`sendThrough`），用来判断缓存能不能复用。
    via: Option<std::net::IpAddr>,
    /// 官方 `XmuxClient.UnreusableAt`：到这个时刻之后这条隧道不再复用（`None` 表示不限）。
    /// 官方 masque 只把 `hMaxReusableSecs` 接进运行期，`hMaxRequestTimes` 的计数从不递减。
    unreusable_at: Option<std::time::Instant>,
}

/// 一条隧道内的 UDP 会话（一个目标一条）。
pub struct UdpTunnel {
    lport: u16,
    dst: SocketAddr,
    local_ip: [u8; 4],
    local_ip6: Option<[u8; 16]>,
    tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    sessions:
        Arc<Mutex<std::collections::HashMap<u16, tokio::sync::mpsc::UnboundedSender<Vec<u8>>>>>,
}

impl UdpTunnel {
    pub fn local_port(&self) -> u16 {
        self.lport
    }

    /// 发一个 UDP 载荷：自己组 IPv4+UDP 包塞进隧道。
    pub async fn send(&self, payload: &[u8]) -> std::io::Result<()> {
        let dport = self.dst.port();
        let pkt = match self.dst.ip() {
            std::net::IpAddr::V4(v4) => crate::masque::build_ipv4_udp(
                &self.local_ip,
                &v4.octets(),
                self.lport,
                dport,
                payload,
            ),
            std::net::IpAddr::V6(v6) => {
                let Some(local6) = self.local_ip6 else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        "masque 出站未拿到 IPv6 分配",
                    ));
                };
                crate::masque::build_ipv6_udp(&local6, &v6.octets(), self.lport, dport, payload)
            }
        };
        self.tx
            .send(pkt)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "masque 隧道已关闭"))
    }

    /// 收一个回包载荷（无回包返回 None）。
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }
}

impl Drop for UdpTunnel {
    fn drop(&mut self) {
        if let Ok(mut m) = self.sessions.lock() {
            m.remove(&self.lport);
        }
    }
}

/// masque 出站（一条隧道复用到所有会话）。
pub struct MasqueOutbound {
    settings: MasqueClientSettings,
    /// 隧道是懒建的，但**不能**用 `OnceCell` 永久缓存：隧道被空闲关掉、对端重启或链路中断后
    /// 必须能重拨，否则出站在第一次断链之后就永久不可用。
    tunnel: tokio::sync::Mutex<Option<Arc<Tunnel>>>,
}

impl MasqueOutbound {
    /// 官方 masque 出站建隧道失败的错误链（批次 455、v26.12.22 补 retry 层）：
    /// `proxy/masque: failed to establish CONNECT-IP tunnel > common/retry: [transport/internet/masque:
    ///  failed to dial to dest > dial tcp <addr>: connect: connection refused] > common/retry:
    ///  all retry attempts failed`。
    /// 官方 `common/retry.retryer.On` 把多次尝试的错误去重收进 `[...]` 再 `.Base(ErrRetryFailed)`，
    /// 所以即使重试了多次，括号里也只出现一条。
    /// `proxy/masque` 前缀由调用方 (`app/proxyman/outbound`) 补，这里只拼内层。
    fn go_dial_chain(&self, e: std::io::Error) -> std::io::Error {
        use std::io::ErrorKind as K;
        let go = match e.kind() {
            K::ConnectionRefused => "connect: connection refused",
            K::TimedOut => "i/o timeout",
            K::NetworkUnreachable => "connect: network is unreachable",
            K::HostUnreachable => "connect: no route to host",
            _ => return e,
        };
        std::io::Error::new(
            e.kind(),
            format!(
                "failed to establish CONNECT-IP tunnel > common/retry: [transport/internet/masque: failed to dial to dest > dial tcp {}:{}: {go}] > common/retry: all retry attempts failed",
                self.settings.address, self.settings.port
            ),
        )
    }
}

impl std::fmt::Debug for MasqueOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MasqueOutbound")
    }
}

impl MasqueOutbound {
    /// 取一条可用隧道：缓存里那条还活着、源地址相同、且没过 `xmux.hMaxReusableSecs`
    /// 的到期时刻就直接复用，否则丢掉重拨（官方 `getXmuxClient` 的淘汰条件）。
    /// 官方每次 `Dial` 都把 `Outbound.Gateway`（`sendThrough`）交给系统拨号器，
    /// 所以 `origin` / `srcip` 这类随连接变化的源地址会自然换绑；缓存隧道也必须跟着换。
    async fn tunnel(&self, via: Option<std::net::IpAddr>) -> std::io::Result<Arc<Tunnel>> {
        let mut guard = self.tunnel.lock().await;
        if let Some(t) = guard.as_ref() {
            if t.is_alive() && t.via == via && t.reusable() {
                return Ok(t.clone());
            }
            // 旧隧道已经断了或源地址变了：先置空（Drop 里会 close 连接），再重拨。
            *guard = None;
        }
        let t = Tunnel::start(&self.settings, via)
            .await
            .map_err(|e| self.go_dial_chain(e))?;
        *guard = Some(t.clone());
        Ok(t)
    }

    pub fn new(settings: MasqueClientSettings) -> Self {
        MasqueOutbound {
            settings,
            tunnel: tokio::sync::Mutex::new(None),
        }
    }

    /// 拨一个 UDP 目标：返回隧道会话，`send` 走隧道、`recv` 收回包。
    pub async fn connect_udp(
        &self,
        dst: SocketAddr,
        via: Option<std::net::IpAddr>,
    ) -> std::io::Result<UdpTunnel> {
        let t = self.tunnel(via).await?;
        if dst.is_ipv6() && t.local_ip6.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("masque 出站未拿到 IPv6 分配，无法访问 {dst}"),
            ));
        }
        let lport = 41000 + (t.next_lport.fetch_add(1, Ordering::Relaxed) % 20000);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        t.udp.lock_ok().insert(lport, tx.clone());
        Ok(UdpTunnel {
            lport,
            dst,
            local_ip: t.local_ip,
            local_ip6: t.local_ip6,
            tx: t.tx.clone(),
            rx,
            sessions: t.udp.clone(),
        })
    }

    /// 拨一个目标：返回一条本机 TCP 流，数据由隧道承载。
    pub async fn connect(
        &self,
        dst: SocketAddr,
        via: Option<std::net::IpAddr>,
    ) -> std::io::Result<TcpStream> {
        let t = self.tunnel(via).await?;
        if dst.is_ipv6() && t.local_ip6.is_none() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("masque 出站未拿到 IPv6 分配，无法访问 {dst}"),
            ));
        }
        let mut c = TcpStream::connect(t.relay).await?;
        c.set_nodelay(true).ok();
        // 中转头：1 字节族（4/6）+ 4 或 16 字节目标地址 + 2 字节端口。
        let mut hdr: Vec<u8> = Vec::new();
        match dst.ip() {
            std::net::IpAddr::V4(v4) => {
                hdr.push(4);
                hdr.extend_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                hdr.push(6);
                hdr.extend_from_slice(&v6.octets());
            }
        }
        hdr.extend_from_slice(&dst.port().to_be_bytes());
        c.write_all(&hdr).await?;
        Ok(c)
    }
}

impl Tunnel {
    fn is_alive(&self) -> bool {
        self.alive.load(Ordering::Relaxed)
    }

    /// 官方 `getXmuxClient` 的淘汰条件里与 masque 相关的那条：过了 `UnreusableAt` 就不再复用。
    fn reusable(&self) -> bool {
        match self.unreusable_at {
            Some(t) => std::time::Instant::now() < t,
            None => true,
        }
    }

    async fn start(
        settings: &MasqueClientSettings,
        via: Option<std::net::IpAddr>,
    ) -> std::io::Result<Arc<Tunnel>> {
        let mut tun = if settings.uses_http2() {
            MasqueH2::dial(settings, via).await?
        } else {
            MasqueH2::dial_h3(settings, via).await?
        };
        // ADDRESS_ASSIGN 在 200 之后异步到达，等一小会儿再取。
        let mut local = None;
        for _ in 0..30 {
            if let Some(p) = tun.local_addresses().into_iter().find(|p| p.is_v4()) {
                local = Some(p);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let local = local.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "masque 出站未拿到 IPv4 分配")
        })?;
        let local_ip = match IpAddress::from(to_ip_addr(&local.ip)) {
            IpAddress::Ipv4(v4) => v4,
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "not ipv4",
                ))
            }
        };
        let local_octets = match local.ip.len() {
            4 => [local.ip[0], local.ip[1], local.ip[2], local.ip[3]],
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "not ipv4",
                ))
            }
        };
        let local6 = local_addresses_v6_first(&tun).await;
        let local6_addr =
            local6.map(|v| smoltcp::wire::Ipv6Address::from(std::net::Ipv6Addr::from(v)));
        let _ = local6_addr;
        let core = Arc::new(Mutex::new(Core::new(local_ip, local6_addr)));
        let l = TcpListener::bind("127.0.0.1:0").await?;
        let relay = l.local_addr()?;

        // 隧道 → 栈 → 隧道
        let pump_core = core.clone();
        let (tx, mut tx_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let tx_keep = tx.clone();
        let alive = Arc::new(AtomicBool::new(true));
        let alive_pump = alive.clone();
        let udp_sessions: Arc<
            Mutex<std::collections::HashMap<u16, tokio::sync::mpsc::UnboundedSender<Vec<u8>>>>,
        > = Arc::new(Mutex::new(std::collections::HashMap::new()));
        let udp_for_rx = udp_sessions.clone();
        tokio::spawn(async move {
            'outer: loop {
                while let Ok(p) = tx_rx.try_recv() {
                    if std::env::var("RXRAY_MASQUE_DEBUG").is_ok() {
                        eprintln!(
                            "[dbg] send {}B head={:02x?}",
                            p.len(),
                            &p[..p.len().min(12)]
                        );
                    }
                    if let Err(e) = tun.send_ip(&p).await {
                        eprintln!("rxray: masque 出站隧道写失败: {e}");
                        break 'outer;
                    }
                }
                let pkt =
                    match tokio::time::timeout(std::time::Duration::from_millis(20), tun.recv_ip())
                        .await
                    {
                        Ok(Ok(p)) => p,
                        Ok(Err(e)) => {
                            eprintln!("rxray: masque 出站隧道读失败: {e}");
                            break 'outer;
                        }
                        Err(_) => {
                            // 没有数据不代表隧道还活着：对端关掉 h2 流 / QUIC 连接后 recv 可能一直
                            // 拿不到东西，必须主动问一下传输层。
                            if !tun.is_alive() {
                                eprintln!("rxray: masque 出站隧道已关闭");
                                break 'outer;
                            }
                            continue;
                        }
                    };
                let body = if pkt.len() > 1 && (pkt[1] >> 4 == 4 || pkt[1] >> 4 == 6) {
                    &pkt[1..]
                } else {
                    &pkt[..]
                };
                if std::env::var("RXRAY_MASQUE_DEBUG").is_ok() {
                    eprintln!(
                        "[dbg] rx {}B head={:02x?}",
                        body.len(),
                        &body[..body.len().min(12)]
                    );
                }
                // UDP 回包按 dport 命中会话表，其余包继续进 smoltcp 栈（TCP 路径不变）。
                if let Some(udp) = crate::masque::parse_ipv4_udp(body) {
                    if let Some(sess) = udp_for_rx.lock_ok().get(&udp.dport) {
                        let _ = sess.send(udp.payload);
                        continue;
                    }
                }
                if let Some(udp) = crate::masque::parse_ipv6_udp(body) {
                    if std::env::var("RXRAY_MASQUE_DEBUG").is_ok() {
                        eprintln!(
                            "[dbg] rx v6 udp sport={} dport={} {}B",
                            udp.sport,
                            udp.dport,
                            udp.payload.len()
                        );
                    }
                    if let Some(sess) = udp_for_rx.lock_ok().get(&udp.dport) {
                        let _ = sess.send(udp.payload);
                        continue;
                    }
                }
                let out = {
                    let mut c = pump_core.lock_ok();
                    c.dev.rx.push_back(body.to_vec());
                    c.poll();
                    c.drain_tx()
                };
                if std::env::var("RXRAY_MASQUE_DEBUG").is_ok() {
                    eprintln!("[dbg] tx {} 包", out.len());
                }
                for p in out {
                    if let Err(e) = tx_keep.send(p) {
                        eprintln!("rxray: masque 出站队列关闭: {e}");
                        break 'outer;
                    }
                }
            }
            alive_pump.store(false, Ordering::Relaxed);
        });

        // 本机中转：读 6 字节目标头 → 建 socket → 对拷
        let core2 = core.clone();
        let tx2 = tx.clone();
        let next_port = Arc::new(AtomicU16::new(0));
        let next_port3 = next_port.clone();
        let alive3 = alive.clone();
        tokio::spawn(async move {
            loop {
                let (mut real, _) = match l.accept().await {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("rxray: masque 出站中转 accept: {e}");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                        continue;
                    }
                };
                real.set_nodelay(true).ok();
                let core = core2.clone();
                let tx = tx2.clone();
                let alive_for_conn = alive3.clone();
                let next_port = next_port.clone();
                tokio::spawn(async move {
                    let mut fam = [0u8; 1];
                    if real.read_exact(&mut fam).await.is_err() {
                        return;
                    }
                    let dst = match fam[0] {
                        4 => {
                            let mut a = [0u8; 6];
                            if real.read_exact(&mut a).await.is_err() {
                                return;
                            }
                            SocketAddr::from((
                                std::net::Ipv4Addr::new(a[0], a[1], a[2], a[3]),
                                u16::from_be_bytes([a[4], a[5]]),
                            ))
                        }
                        6 => {
                            let mut a = [0u8; 18];
                            if real.read_exact(&mut a).await.is_err() {
                                return;
                            }
                            let mut ip = [0u8; 16];
                            ip.copy_from_slice(&a[..16]);
                            SocketAddr::from((
                                std::net::Ipv6Addr::from(ip),
                                u16::from_be_bytes([a[16], a[17]]),
                            ))
                        }
                        other => {
                            eprintln!("rxray: masque 出站中转头非法族 {other}");
                            return;
                        }
                    };
                    // 源端口必须每条连接都换：同一条隧道里复用同一 src port 会和上一条
                    // 连接的 TIME_WAIT 撞车，第二次 CONNECT 直接被 RST（表现为 tcp Closed）。
                    let mut lport = 40000 + (next_port.fetch_add(1, Ordering::Relaxed) % 20000);
                    let mut h_opt = None;
                    let mut out = Vec::new();
                    for _ in 0..64 {
                        let mut c = core.lock_ok();
                        match c.connect(dst, lport) {
                            Some(h) => {
                                c.poll();
                                h_opt = Some(h);
                                out = c.drain_tx();
                                break;
                            }
                            None => {
                                out = c.drain_tx();
                                lport = 40000 + (next_port.fetch_add(1, Ordering::Relaxed) % 20000);
                            }
                        }
                    }
                    for p in out {
                        let _ = tx.send(p);
                    }
                    let Some(h) = h_opt else {
                        eprintln!("rxray: masque 出站无法建 socket: {dst}");
                        return;
                    };
                    // 等握手完成
                    let deadline = tokio::time::Instant::now() + CONNECT_TIMEOUT;
                    loop {
                        let (st, out) = {
                            let mut c = core.lock_ok();
                            c.poll();
                            (c.state(h), c.drain_tx())
                        };
                        for p in out {
                            let _ = tx.send(p);
                        }
                        match st {
                            tcp::State::Established => break,
                            tcp::State::Closed | tcp::State::Listen | tcp::State::SynSent
                                if (tokio::time::Instant::now() > deadline
                                    || matches!(st, tcp::State::Closed)) =>
                            {
                                eprintln!("rxray: masque 出站连接 {dst} 失败（{st:?}）");
                                let mut c = core.lock_ok();
                                c.close(h);
                                return;
                            }
                            _ => {}
                        }
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                    pump(&core, &tx, h, &mut real, &alive_for_conn).await;
                });
            }
        });

        Ok(Arc::new(Tunnel {
            relay,
            tx,
            udp: udp_sessions,
            next_lport: next_port3,
            local_ip: local_octets,
            local_ip6: local6,
            alive,
            via,
            unreusable_at: settings.max_reusable.map(|d| std::time::Instant::now() + d),
        }))
    }
}

async fn pump(
    core: &Arc<Mutex<Core>>,
    tx: &tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    h: SocketHandle,
    real: &mut TcpStream,
    alive: &Arc<AtomicBool>,
) {
    let mut pending: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 4096];
    // 本机这一侧半关（读到 EOF）不能直接结束：要先把手里的数据推完，再给隧道发 FIN，
    // 之后继续只读隧道方向，直到对端也关。否则「客户端 shutdown(SHUT_WR)」永远不会
    // 变成真实目标的 EOF（HTTP/1.0、部分 RPC 依赖它）。
    let mut eof = false;
    let mut sent_fin = false;
    let mut deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3600);
    loop {
        // 隧道已经没了（对端关流 / QUIC 连接结束）：这条连接不用再等 60s 兜底，
        // 立刻收尾，让本地这一侧看到 EOF，而不是挂在半关状态上。
        if !alive.load(Ordering::Relaxed) {
            break;
        }
        if !eof {
            match tokio::time::timeout(std::time::Duration::from_millis(5), real.read(&mut buf))
                .await
            {
                Ok(Ok(0)) => {
                    eof = true;
                    deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
                }
                Ok(Ok(n)) => pending.extend_from_slice(&buf[..n]),
                Ok(Err(_)) => break,
                Err(_) => {}
            }
        } else {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let (out, closed, st, tx_pkts, peer_fin) = {
            let mut c = core.lock_ok();
            c.poll();
            if !pending.is_empty() {
                let n = c.send(h, &pending);
                pending.drain(..n);
            }
            if eof && !sent_fin && pending.is_empty() {
                c.close(h);
                sent_fin = true;
            }
            let mut out = Vec::new();
            c.recv(h, 8192, &mut out);
            let st = c.state(h);
            // 对端（服务端）已经关了读方向：栈里再也不会来数据，本机这一侧要跟着收尾，
            // 否则 socks 客户端永远等不到 EOF（目标先关的典型场景）。
            let peer_fin = matches!(
                st,
                tcp::State::CloseWait
                    | tcp::State::LastAck
                    | tcp::State::Closing
                    | tcp::State::Closed
                    | tcp::State::TimeWait
            ) && out.is_empty();
            (
                out,
                matches!(st, tcp::State::Closed | tcp::State::TimeWait),
                st,
                c.drain_tx(),
                peer_fin,
            )
        };
        for p in tx_pkts {
            let _ = tx.send(p);
        }
        if !out.is_empty() && real.write_all(&out).await.is_err() {
            break;
        }
        // 半关之后对端也关了（FIN-WAIT-2 / TIME-WAIT）：本侧数据已写回，可以收尾。
        let half_done = sent_fin && matches!(st, tcp::State::Closing | tcp::State::LastAck);
        if (closed || half_done) && pending.is_empty() {
            break;
        }
        // 服务端发来 FIN 且本地数据都推完了：收尾，让本地连接看到 EOF。
        if peer_fin && pending.is_empty() {
            break;
        }
        // 半关后对端一直不收尾时兜底退出，别把任务挂在隧道里。
        if eof && sent_fin && out.is_empty() && tokio::time::Instant::now() > deadline {
            break;
        }
    }
    {
        let mut c = core.lock_ok();
        c.close(h);
    }
    let _ = real.shutdown().await;
}

fn to_ip_addr(v: &[u8]) -> std::net::IpAddr {
    match v.len() {
        4 => std::net::IpAddr::V4(std::net::Ipv4Addr::new(v[0], v[1], v[2], v[3])),
        16 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(v);
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(a))
        }
        _ => std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
    }
}

fn ip_total_len(buf: &[u8]) -> usize {
    if buf.len() < 20 {
        return buf.len();
    }
    match buf[0] >> 4 {
        4 => {
            let ihl = ((buf[0] & 0x0f) as usize) * 4;
            let total = u16::from_be_bytes([buf[2], buf[3]]) as usize;
            total.max(ihl).min(buf.len())
        }
        6 => {
            if buf.len() < 40 {
                return buf.len();
            }
            let plen = u16::from_be_bytes([buf[4], buf[5]]) as usize;
            (40 + plen).min(buf.len())
        }
        _ => buf.len(),
    }
}

/// 等隧道给出 IPv6 分配（最多 3s，没有就返回 None）。
async fn local_addresses_v6_first(tun: &MasqueH2) -> Option<[u8; 16]> {
    for _ in 0..30 {
        if let Some(p) = tun.local_addresses().into_iter().find(|p| !p.is_v4()) {
            if p.ip.len() == 16 {
                let mut v = [0u8; 16];
                v.copy_from_slice(&p.ip);
                return Some(v);
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    None
}

#[cfg(test)]
mod ip_tests {
    use super::*;

    fn v4(first: u8, total: u16, len: usize) -> Vec<u8> {
        let mut b = vec![0u8; len];
        b[0] = first;
        if len >= 4 {
            b[2..4].copy_from_slice(&total.to_be_bytes());
        }
        b
    }

    fn v6(plen: u16, len: usize) -> Vec<u8> {
        let mut b = vec![0u8; len];
        b[0] = 0x60;
        if len >= 6 {
            b[4..6].copy_from_slice(&plen.to_be_bytes());
        }
        b
    }

    #[test]
    fn to_ip_addr_by_length() {
        assert_eq!(
            to_ip_addr(&[10, 0, 0, 2]),
            std::net::IpAddr::from([10, 0, 0, 2])
        );
        let mut v6 = [0u8; 16];
        v6[15] = 1;
        assert_eq!(
            to_ip_addr(&v6),
            std::net::IpAddr::from(std::net::Ipv6Addr::from(v6))
        );

        // 非 4/16 字节一律退化成 0.0.0.0（不会 panic）。
        for len in [0usize, 1, 3, 5, 8, 15, 17, 32] {
            assert_eq!(
                to_ip_addr(&vec![0xaa; len]),
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                "len={len}"
            );
        }
    }

    #[test]
    fn ip_total_len_short_buffers_pass_through() {
        assert_eq!(ip_total_len(&[]), 0);
        assert_eq!(ip_total_len(&[0x45; 19]), 19, "不足 20 字节不解析");
        // 版本 6 但不足 40 字节。
        assert_eq!(ip_total_len(&v6(100, 30)), 30);
        // 版本 5 之类未知版本原样返回。
        assert_eq!(ip_total_len(&v4(0x55, 40, 24)), 24);
    }

    #[test]
    fn ip_total_len_v4() {
        // 声明 28 字节，实际 40 字节缓冲 → 只取 28。
        assert_eq!(ip_total_len(&v4(0x45, 28, 40)), 28);
        // 声明 28，缓冲只有 24 → 截断到 24。
        assert_eq!(ip_total_len(&v4(0x45, 28, 24)), 24);
        // total 小于头长时退到 ihl（20）。
        assert_eq!(ip_total_len(&v4(0x45, 0, 40)), 20);
        // 带 4 字节选项：ihl=6 → 24。
        assert_eq!(ip_total_len(&v4(0x46, 0, 40)), 24);
    }

    #[test]
    fn ip_total_len_v6() {
        // 40 字节头 + 20 载荷，缓冲正好 → 60。
        assert_eq!(ip_total_len(&v6(20, 60)), 60);
        // 载荷 0 → 只算头。
        assert_eq!(ip_total_len(&v6(0, 40)), 40);
        // 声明超出缓冲 → 截断。
        assert_eq!(ip_total_len(&v6(100, 50)), 50);
    }

    #[test]
    fn go_dial_chain_wraps_known_errno_kinds() {
        let out = MasqueOutbound::new(MasqueClientSettings {
            address: "example.com".into(),
            port: 443,
            ..Default::default()
        });
        for (kind, go) in [
            (
                std::io::ErrorKind::ConnectionRefused,
                "connect: connection refused",
            ),
            (std::io::ErrorKind::TimedOut, "i/o timeout"),
            (
                std::io::ErrorKind::NetworkUnreachable,
                "connect: network is unreachable",
            ),
            (
                std::io::ErrorKind::HostUnreachable,
                "connect: no route to host",
            ),
        ] {
            let wrapped = out.go_dial_chain(std::io::Error::new(kind, "raw"));
            assert_eq!(wrapped.kind(), kind, "错误种类要保留");
            assert_eq!(
                wrapped.to_string(),
                format!(
                    "failed to establish CONNECT-IP tunnel > common/retry: [transport/internet/masque: failed to dial to dest > dial tcp example.com:443: {go}] > common/retry: all retry attempts failed"
                )
            );
        }

        // 其它种类原样返回，不套 masque 前缀。
        let plain = out.go_dial_chain(std::io::Error::other("raw"));
        assert_eq!(plain.to_string(), "raw");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v6_connect_emits_a_packet() {
        let v4 = Ipv4Address::from(std::net::Ipv4Addr::new(10, 0, 0, 2));
        let v6 = smoltcp::wire::Ipv6Address::from("fd00::2".parse::<std::net::Ipv6Addr>().unwrap());
        let mut core = Core::new(v4, Some(v6));
        let dst: std::net::SocketAddr = "[::1]:39398".parse().unwrap();
        let h = core.connect(dst, 41000).expect("socket");
        core.poll();
        let out = core.drain_tx();
        assert!(
            !out.is_empty(),
            "v6 SYN 没有产生任何包（state={:?}）",
            core.state(h)
        );
        assert_eq!(out[0][0] >> 4, 6);
    }

    #[test]
    fn ip_total_len_handles_both_families() {
        let mut v4 = vec![0u8; 24];
        v4[0] = 0x45;
        v4[2..4].copy_from_slice(&28u16.to_be_bytes());
        assert_eq!(ip_total_len(&v4), 24); // 截断到实际长度

        let mut v6 = vec![0u8; 60];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&20u16.to_be_bytes());
        assert_eq!(ip_total_len(&v6), 60);
    }
}
