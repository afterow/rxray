//! masque 入站的 TCP 数据面：smoltcp 用户态栈（AnyIP 透明代理）。
//!
//! 官方用 gVisor 的 netstack 做同样的事：客户端把 IP 包丢进隧道，服务端在用户态
//! 栈里接住「任意目标地址」的连接，再拨真实目标、双向搬运。
//!
//! 这里用 smoltcp：
//! - `Medium::Ip` + `set_any_ip(true)` —— 不需要 TUN 设备，也不需要目标地址是本机地址；
//! - 客户端 SYN 到哪个端口，就按端口动态建一个 `tcp::Socket::listen(port)`；
//! - 建连成功后从 `local_endpoint()` 读回客户端真正想连的 `dst:port`，拨真实目标后 splice。

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

const MTU: usize = 1500;
const BUFSZ: usize = 64 * 1024;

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

/// 用户态设备：入口队列来自 h2 的 DATAGRAM，出口队列写回 h2。
struct Dev {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

impl Device for Dev {
    type RxToken<'a> = RxTok;
    type TxToken<'a> = TxTok<'a>;

    fn receive(&mut self, _t: Instant) -> Option<(RxTok, TxTok)> {
        let pkt = self.rx.pop_front()?;
        let mtu = self.mtu;
        Some((RxTok(pkt), TxTok { queue: &mut self.tx, mtu }))
    }

    fn transmit(&mut self, _t: Instant) -> Option<TxTok> {
        let mtu = self.mtu;
        Some(TxTok { queue: &mut self.tx, mtu })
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
    /// 目标端口 → 已为该端口建的监听 socket
    ports: HashMap<u16, SocketHandle>,
    /// 已经开始 splice 的端口
    flowing: HashMap<u16, bool>,
}

/// 一条 CONNECT-IP 流上的用户态栈句柄。
pub struct NetStack {
    rx: mpsc::UnboundedSender<Vec<u8>>,
}

impl NetStack {
    /// 把一帧 IP 包放进栈（调用方已剥掉 DATAGRAM 的 contextID）。
    pub fn push(&self, pkt: Vec<u8>) {
        let _ = self.rx.send(pkt);
    }
}

/// 起一条栈：`reply` 收到的是要回给客户端的完整 IP 包。
pub fn start(
    local_ip: Ipv4Address,
    local_ip6: Option<smoltcp::wire::Ipv6Address>,
    reply: mpsc::UnboundedSender<Vec<u8>>,
) -> NetStack {
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let core = Arc::new(Mutex::new(Core::new(local_ip, local_ip6)));

    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(5));
        loop {
            tick.tick().await;
            while let Ok(pkt) = in_rx.try_recv() {
                let mut c = core.lock().unwrap();
                c.ensure_port(&pkt);
                c.dev.rx.push_back(pkt);
            }
            let out: Vec<Vec<u8>> = {
                let mut c = core.lock().unwrap();
                c.poll();
                c.dev.tx.drain(..).collect()
            };
            for pkt in out {
                let _ = reply.send(pkt);
            }
            // 建好的连接：拨真实目标并 splice
            let ready = {
                let mut c = core.lock().unwrap();
                c.take_ready_flows()
            };
            for (port, handle, dst) in ready {
                let core = core.clone();
                tokio::spawn(async move {
                    if let Err(e) = splice_flow(core, port, handle, dst).await {
                        eprintln!("rxray: masque tcp flow {dst}: {e}");
                    }
                });
            }
        }
    });

    NetStack { rx: in_tx }
}

impl Core {
    fn new(local_ip: Ipv4Address, local_ip6: Option<smoltcp::wire::Ipv6Address>) -> Self {
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = 0x5eed_1234;
        let mut dev = Dev { rx: VecDeque::new(), tx: VecDeque::new(), mtu: MTU };
        let mut iface = Interface::new(cfg, &mut dev, Instant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            addrs.push(IpCidr::new(IpAddress::Ipv4(local_ip), 24)).unwrap();
            if let Some(v6) = local_ip6 {
                addrs.push(IpCidr::new(IpAddress::Ipv6(v6), 64)).unwrap();
            }
        });
        // 透明代理的关键：接住任意目标地址的包。
        // smoltcp 的 AnyIP 还要求「目标地址能被路由到本机」，所以再挂一条默认路由指向自己。
        iface.set_any_ip(true);
        let _ = iface.routes_mut().add_default_ipv4_route(local_ip);
        if let Some(v6) = local_ip6 {
            let _ = iface.routes_mut().add_default_ipv6_route(v6);
        }
        Core {
            iface,
            sockets: SocketSet::new(Vec::new()),
            dev,
            ports: HashMap::new(),
            flowing: HashMap::new(),
        }
    }

    fn poll(&mut self) {
        let _ = self.iface.poll(Instant::now(), &mut self.dev, &mut self.sockets);
    }

    /// 看到 TCP SYN 就为该目标端口建监听 socket（AnyIP 下可接任意 dst）。
    fn ensure_port(&mut self, pkt: &[u8]) {
        let Some(port) = tcp_syn_dport(pkt) else { return };
        if self.ports.contains_key(&port) {
            return;
        }
        let mut s = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; BUFSZ]),
            tcp::SocketBuffer::new(vec![0u8; BUFSZ]),
        );
        s.set_nagle_enabled(false);
        s.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));
        if s.listen(port).is_err() {
            return;
        }
        let h = self.sockets.add(s);
        self.ports.insert(port, h);
    }

    /// 找出「已建立但还没开始搬运」的连接，返回 (端口, handle, 目标地址)。
    fn take_ready_flows(&mut self) -> Vec<(u16, SocketHandle, std::net::SocketAddr)> {
        let mut out = Vec::new();
        for (port, h) in self.ports.iter() {
            if self.flowing.get(port).copied().unwrap_or(false) {
                continue;
            }
            let s = self.sockets.get_mut::<tcp::Socket>(*h);
            if s.state() != tcp::State::Established {
                continue;
            }
            let (Some(local), Some(_remote)) = (s.local_endpoint(), s.remote_endpoint()) else {
                continue;
            };
            let dst = std::net::SocketAddr::new(to_std_ip(local.addr), local.port);
            self.flowing.insert(*port, true);
            out.push((*port, *h, dst));
        }
        out
    }

    fn recv_from_client(&mut self, h: SocketHandle, max: usize) -> Option<Vec<u8>> {
        let s = self.sockets.get_mut::<tcp::Socket>(h);
        if !s.can_recv() {
            return None;
        }
        let mut buf = vec![0u8; max];
        match s.recv_slice(&mut buf) {
            Ok(n) if n > 0 => {
                buf.truncate(n);
                Some(buf)
            }
            _ => None,
        }
    }

    fn send_to_client(&mut self, h: SocketHandle, data: &[u8]) -> usize {
        let s = self.sockets.get_mut::<tcp::Socket>(h);
        s.send_slice(data).unwrap_or(0)
    }
}

/// 一条已建立的隧道 TCP 连接 ↔ 真实目标。
async fn splice_flow(
    core: Arc<Mutex<Core>>,
    port: u16,
    h: SocketHandle,
    dst: std::net::SocketAddr,
) -> std::io::Result<()> {
    let mut real = tokio::net::TcpStream::connect(dst).await?;
    let (mut r, mut w) = real.split();
    let mut back_buf = vec![0u8; 4096];

    loop {
        // 客户端 → 真实目标
        let mut progressed = false;
        loop {
            let chunk = {
                let mut c = core.lock().unwrap();
                c.recv_from_client(h, 16 * 1024)
            };
            match chunk {
                Some(d) => {
                    w.write_all(&d).await?;
                    progressed = true;
                }
                None => break,
            }
        }
        // 真实目标 → 客户端
        match tokio::time::timeout(std::time::Duration::from_millis(20), r.read(&mut back_buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                let mut off = 0;
                while off < n {
                    let sent = {
                        let mut c = core.lock().unwrap();
                        c.send_to_client(h, &back_buf[off..n])
                    };
                    if sent == 0 {
                        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                        continue;
                    }
                    off += sent;
                }
                progressed = true;
            }
            Ok(Err(_)) => break,
            Err(_) => {}
        }
        if !progressed {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }
    let mut c = core.lock().unwrap();
    c.flowing.remove(&port);
    Ok(())
}

/// 从 IP 包里取 TCP SYN 的目的端口（只认 IPv4/TCP，SYN 且无 ACK）。
fn tcp_syn_dport(pkt: &[u8]) -> Option<u16> {
    let ihl = match pkt.first().map(|b| b >> 4) {
        Some(4) => ((pkt[0] & 0x0f) as usize) << 2,
        Some(6) => 40,
        _ => return None,
    };
    if pkt.len() < ihl + 20 || pkt[9] != 6 {
        return None;
    }
    let flags = pkt[ihl + 13];
    if flags & 0x02 == 0 || flags & 0x10 != 0 {
        return None;
    }
    Some(u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]))
}

fn ip_total_len(pkt: &[u8]) -> usize {
    if pkt.len() >= 4 && pkt[0] >> 4 == 4 {
        let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if total >= 20 && total <= pkt.len() {
            return total;
        }
    }
    pkt.len()
}

fn to_std_ip(ip: IpAddress) -> std::net::IpAddr {
    match ip {
        IpAddress::Ipv4(v4) => std::net::IpAddr::V4(std::net::Ipv4Addr::from(v4.0)),
        IpAddress::Ipv6(v6) => std::net::IpAddr::V6(std::net::Ipv6Addr::from(v6.0)),
    }
}
