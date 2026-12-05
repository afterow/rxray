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
        // 官方 gVisor 的隧道设备对「非 bare」端开启了校验和卸载（TX 不写校验和、RX 不做校验），
        // 所以官方客户端送来的 TCP/UDP 校验和可能是坏的。这里设成只算不收：
        // 收包放行（与官方服务端一致），回包仍由我们算好校验和。
        caps.checksum.ipv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum.tcp = smoltcp::phy::Checksum::Tx;
        caps.checksum.udp = smoltcp::phy::Checksum::Tx;
        caps.checksum.icmpv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum.icmpv6 = smoltcp::phy::Checksum::Tx;
        caps
    }
}

/// 同时搬运的 TCP 连接上限（默认 512）。
const DEFAULT_MAX_FLOWS: usize = 512;

struct Core {
    iface: Interface,
    sockets: SocketSet<'static>,
    dev: Dev,
    /// 合成端口 → 该连接专用的监听 socket
    ports: HashMap<u16, SocketHandle>,
    /// 已经开始 splice 的合成端口
    flowing: HashMap<u16, bool>,
    /// 连接级 NAT 表（按客户端 4 元组分配合成端口）
    nat: Arc<Mutex<NatTable>>,
    next_synth: u16,
    /// 接口的 v6 地址：v6 目标要先把目的地址改写成它才能被 smoltcp 接住（v6 没有 AnyIP）。
    local6: Option<smoltcp::wire::Ipv6Address>,
    /// 同时搬运的连接上限：每条活跃连接都要拨一次真实目标（占一个 fd），不封顶会被
    /// 客户端用并发连接把服务端的 fd/任务数拉爆。到顶就暂时不取新连接（socket 留在栈里等）。
    max_flows: usize,
}

/// 连接级 NAT：客户端每条 TCP 连接（源端口不同）都换成一个独立的合成端口，
/// 这样同一个目标端口上的并发连接不会共用一个 listen socket。
///
/// smoltcp 的 `listen(port)` 只能按本地端口匹配，一条 listen socket 同时只能承载一条连接；
/// 浏览器对同一站点会并行开多条连接，所以必须按连接做端口映射（官方 gVisor 天然支持）。
struct NatTable {
    /// 合成端口 → 客户端眼里的目标地址:端口
    dst: HashMap<u16, std::net::SocketAddr>,
    /// 合成端口 → (客户端源端口, 客户端目标端口, 目标 IP)
    origin: HashMap<u16, (u16, u16, std::net::IpAddr)>,
    /// (客户端源端口, 客户端目标端口, 目标 IP) → 合成端口。
    /// 目标 IP 必须进键：客户端栈可能把同一个源端口复用给「同端口、不同站点」的新连接
    /// （浏览器的 443 就是这样），只按端口做键会把新连接错接到老目标上。
    forward: HashMap<(u16, u16, std::net::IpAddr), u16>,
}

/// 一条 CONNECT-IP 流上的用户态栈句柄。
#[derive(Clone)]
pub struct NetStack {
    rx: mpsc::UnboundedSender<Vec<u8>>,
    /// 连接级 NAT：回包时把「合成端口 + 接口地址」改回「客户端目标端口 + 目标地址」。
    nat: Arc<Mutex<NatTable>>,
}

impl NetStack {
    /// 把 smoltcp 产出的回包改写成人眼里的「目标主机回包」：
    /// 源 IP 从接口地址改成 SYN 的目的地址（官方 gVisor 转发器同样是 spoof 语义），
    /// 并重算 IPv4 头校验和与 TCP 校验和。
    pub fn rewrite_source(&self, pkt: &mut [u8]) {
        rewrite_source(pkt, &self.nat);
    }

    /// 把一帧 IP 包放进栈（调用方已剥掉 DATAGRAM 的 contextID）。
    pub fn push(&self, pkt: Vec<u8>) {
        let _ = self.rx.send(pkt);
    }
}

/// 起一条栈：`reply` 收到的是要回给客户端的完整 IP 包。
pub fn start(
    local_ip: Option<Ipv4Address>,
    local_ip6: Option<smoltcp::wire::Ipv6Address>,
    reply: mpsc::UnboundedSender<Vec<u8>>,
) -> NetStack {
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let nat = Arc::new(Mutex::new(NatTable {
        dst: HashMap::new(),
        origin: HashMap::new(),
        forward: HashMap::new(),
    }));
    let core = Arc::new(Mutex::new(Core::new(local_ip, local_ip6, nat.clone())));

    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(5));
        loop {
            tick.tick().await;
            while let Ok(mut pkt) = in_rx.try_recv() {
                let mut c = core.lock().unwrap();
                if c.prepare(&mut pkt) {
                    c.dev.rx.push_back(pkt);
                }
            }
            let out: Vec<Vec<u8>> = {
                let mut c = core.lock().unwrap();
                c.poll();
                c.gc_closed();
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

    NetStack { rx: in_tx, nat }
}

impl Core {
    fn new(
        local_ip: Option<Ipv4Address>,
        local_ip6: Option<smoltcp::wire::Ipv6Address>,
        nat: Arc<Mutex<NatTable>>,
    ) -> Self {
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = 0x5eed_1234;
        let mut dev = Dev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu: MTU,
        };
        let mut iface = Interface::new(cfg, &mut dev, Instant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            if let Some(v4) = local_ip {
                addrs.push(IpCidr::new(IpAddress::Ipv4(v4), 24)).unwrap();
            }
            if let Some(v6) = local_ip6 {
                addrs.push(IpCidr::new(IpAddress::Ipv6(v6), 64)).unwrap();
            }
        });
        // 透明代理的关键：接住任意目标地址的包。
        // smoltcp 的 AnyIP 还要求「目标地址能被路由到本机」，所以再挂一条默认路由指向自己。
        iface.set_any_ip(true);
        if let Some(v4) = local_ip {
            let _ = iface.routes_mut().add_default_ipv4_route(v4);
        }
        if let Some(v6) = local_ip6 {
            let _ = iface.routes_mut().add_default_ipv6_route(v6);
        }
        Core {
            iface,
            sockets: SocketSet::new(Vec::new()),
            dev,
            ports: HashMap::new(),
            flowing: HashMap::new(),
            nat,
            next_synth: 20000,
            local6: local_ip6,
            max_flows: DEFAULT_MAX_FLOWS,
        }
    }

    #[cfg(test)]
    fn with_max_flows(mut self, n: usize) -> Self {
        self.max_flows = n;
        self
    }

    fn poll(&mut self) {
        let _ = self
            .iface
            .poll(Instant::now(), &mut self.dev, &mut self.sockets);
    }

    /// 回收状态到 Closed 的连接 socket 及其 NAT 映射。
    /// 不回收会一直占着端口，且同一目标端口的后续连接会撞上已关闭的 listen socket（RST）。
    fn gc_closed(&mut self) {
        let dead: Vec<(u16, SocketHandle)> = self
            .ports
            .iter()
            .filter(|(_, h)| {
                // Closed 之外还要收 TimeWait：目标先关、我们发完 FIN 之后，客户端 ACK 就进
                // TimeWait，smoltcp 自己要等满 2MSL 才回 Closed；这段时间合成端口一直占着，
                // 高并发「一问一答」场景会把 20000 个合成端口耗光。
                matches!(
                    self.sockets.get::<tcp::Socket>(**h).state(),
                    tcp::State::Closed | tcp::State::TimeWait
                )
            })
            .map(|(p, h)| (*p, *h))
            .collect();
        for (port, h) in dead {
            self.ports.remove(&port);
            self.flowing.remove(&port);
            self.sockets.remove(h);
            let mut n = self.nat.lock().unwrap();
            if let Some(k) = n.origin.remove(&port) {
                n.forward.remove(&k);
            }
            n.dst.remove(&port);
        }
    }

    /// 每条客户端 TCP 连接映射到一个合成端口，并确保该端口上有 listen socket。
    /// 返回 false 表示这包不归我们处理（非 IPv4/TCP、或没有对应映射）。
    fn prepare(&mut self, pkt: &mut [u8]) -> bool {
        let Some((sport, dport, is_syn, dst)) = tcp_parts(pkt).map(|(s, d, y, a, _)| (s, d, y, a))
        else {
            return true;
        };
        let key = (sport, dport, dst.ip());
        let synth = {
            let mut n = self.nat.lock().unwrap();
            match n.forward.get(&key).copied() {
                Some(s) => s,
                None => {
                    if !is_syn {
                        // 没见过这条连接的 SYN，直接丢给栈也没用。
                        return false;
                    }
                    let mut s = self.next_synth;
                    let mut guard = 0;
                    while n.dst.contains_key(&s) {
                        s = if s >= 40000 { 20000 } else { s + 1 };
                        guard += 1;
                        if guard > 20000 {
                            return false;
                        }
                    }
                    self.next_synth = if s >= 40000 { 20000 } else { s + 1 };
                    n.forward.insert(key, s);
                    n.origin.insert(s, key);
                    n.dst.insert(s, dst);
                    s
                }
            }
        };

        rewrite_dport(pkt, synth);
        if pkt[0] >> 4 == 6 {
            if let Some(v6) = self.local6 {
                if pkt[24..40] != v6.0 {
                    pkt[24..40].copy_from_slice(&v6.0);
                    fix_tcp_checksum(pkt);
                }
            }
        }
        self.ensure_port(synth);
        true
    }

    /// 为合成端口建 listen socket（AnyIP 下可接任意 dst）。
    fn ensure_port(&mut self, port: u16) {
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
            if out.len() + self.flowing.len() >= self.max_flows {
                break;
            }
            if self.flowing.get(port).copied().unwrap_or(false) {
                continue;
            }
            let s = self.sockets.get_mut::<tcp::Socket>(*h);
            // CloseWait 也要收：客户端把「数据 + FIN」几乎同时发完时，握手完成后的状态
            // 已经是 CloseWait，只认 Established 会把这条连接永久跳过。
            if !matches!(s.state(), tcp::State::Established | tcp::State::CloseWait) {
                continue;
            }
            let (Some(local), Some(_remote)) = (s.local_endpoint(), s.remote_endpoint()) else {
                continue;
            };
            let dst = self
                .nat
                .lock()
                .unwrap()
                .dst
                .get(port)
                .copied()
                .unwrap_or_else(|| std::net::SocketAddr::new(to_std_ip(local.addr), local.port));
            self.flowing.insert(*port, true);
            out.push((*port, *h, dst));
        }
        out
    }

    /// 隧道这一侧已经发出 FIN（CloseWait / Closing / LastAck / Closed）。
    fn peer_half_closed(&self, h: SocketHandle) -> bool {
        matches!(
            self.sockets.get::<tcp::Socket>(h).state(),
            tcp::State::CloseWait | tcp::State::Closing | tcp::State::LastAck | tcp::State::Closed
        )
    }

    /// 隧道侧已 FIN 且栈里没有待搬给目标的数据。
    fn peer_half_closed_and_drained(&self, h: SocketHandle) -> bool {
        self.peer_half_closed(h) && !self.sockets.get::<tcp::Socket>(h).can_recv()
    }

    /// socket 还挂在这张表上吗？RST 之后 `gc_closed` 会把 handle 回收，
    /// 搬运任务手里的 handle 就成了野指针（再访问会 panic）。
    fn has_port(&self, port: u16) -> bool {
        self.ports.contains_key(&port)
    }

    fn close_socket(&mut self, h: SocketHandle) {
        self.sockets.get_mut::<tcp::Socket>(h).close();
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
    if std::env::var_os("RXRAY_MASQUE_DEBUG").is_some() {
        eprintln!("rxray: masque tcp flow start -> {dst}");
    }
    let mut real = tokio::net::TcpStream::connect(dst).await?;
    let (mut r, mut w) = real.split();
    let mut back_buf = vec![0u8; 4096];
    let mut sent_fin = false;

    loop {
        // 目标 RST 之后 gc_closed 会回收 socket，手里的 handle 不能再碰。
        if !core.lock().unwrap().has_port(port) {
            break;
        }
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
        // 客户端半关后把 FIN 也交给真实目标，否则「读到 EOF 才回包」的协议永远等不到。
        // 必须等栈里的数据都搬完再 shutdown，否则目标先看到 EOF、数据却还没到。
        if !sent_fin && core.lock().unwrap().peer_half_closed_and_drained(h) {
            let _ = w.shutdown().await;
            sent_fin = true;
        }
        // 真实目标 → 客户端
        match tokio::time::timeout(std::time::Duration::from_millis(20), r.read(&mut back_buf))
            .await
        {
            Ok(Ok(0)) => {
                // 真实目标关了：把 FIN 传给隧道侧（先送达前面已经写进栈的数据，FIN 排在后面），
                // 客户端靠这个 EOF 判断响应结束。之前的做法是保留 socket 等「下一个请求」，
                // 结果 HTTP/1.0 这类靠 EOF 收尾的客户端永远等不到结束（官方这里直接 RST 且丢数据，
                // 我们选择先送达再 FIN）。
                let _ = w.shutdown().await;
                {
                    let mut c = core.lock().unwrap();
                    c.flowing.remove(&port);
                    c.close_socket(h);
                }
                break;
            }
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
    // 客户端已经半关过（CloseWait/LastAck）：这条连接不会再有新请求，该给隧道侧发 FIN，
    // 否则 take_ready_flows 会把它当成「待搬运」反复重新拨目标。
    if c.peer_half_closed(h) {
        c.close_socket(h);
    }
    // 不主动关隧道侧的 TCP：目标先关连接时，客户端可能还在这个连接上发下一个请求
    // （HTTP/1.0 目标也是这种情形）。保留 socket 让下一次 take_ready_flows 重新拨目标即可；
    // 只有客户端自己关了连接，socket 才会走到 Closed，由 gc_closed 回收。
    Ok(())
}

fn ip_total_len(pkt: &[u8]) -> usize {
    if pkt.len() >= 4 && pkt[0] >> 4 == 4 {
        let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if total >= 20 && total <= pkt.len() {
            return total;
        }
    }
    if pkt.len() >= 40 && pkt[0] >> 4 == 6 {
        let total = 40 + u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
        if total <= pkt.len() {
            return total;
        }
    }
    pkt.len()
}

fn inet_csum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from_be_bytes([0, 0, data[i], data[i + 1]]);
        i += 2;
    }
    if i < data.len() {
        sum += u32::from_be_bytes([0, 0, data[i], 0]);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// 解析 IP/TCP 头：返回 (源端口, 目的端口, 是否裸 SYN, 目标地址) 与 TCP 段起始偏移。
/// 只认 v4（无选项以外的扩展）与 v6（无扩展头链路）。
fn tcp_parts(pkt: &[u8]) -> Option<(u16, u16, bool, std::net::SocketAddr, usize)> {
    // 注意：v4 的协议号在 9 号字节，v6 的 Next Header 在 6 号字节，不能共用同一个偏移。
    let (l4, dst_ip) = match pkt.first().map(|b| b >> 4) {
        Some(4) if pkt.len() >= 40 && pkt[9] == 6 => {
            let ihl = ((pkt[0] & 0x0f) as usize) << 2;
            if ihl < 20 || pkt.len() < ihl + 20 {
                return None;
            }
            (
                ihl,
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
            )
        }
        // v6 只认「Next Header = TCP 且无扩展头」这条链路（上层是本地内核协议栈，不会带扩展头）。
        Some(6) if pkt.len() >= 60 && pkt[6] == 6 => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&pkt[24..40]);
            (40, std::net::IpAddr::V6(std::net::Ipv6Addr::from(ip)))
        }
        _ => return None,
    };
    if pkt.len() < l4 + 20 {
        return None;
    }
    let sport = u16::from_be_bytes([pkt[l4], pkt[l4 + 1]]);
    let dport = u16::from_be_bytes([pkt[l4 + 2], pkt[l4 + 3]]);
    let flags = pkt[l4 + 13];
    let syn = flags & 0x02 != 0 && flags & 0x10 == 0;
    Some((
        sport,
        dport,
        syn,
        std::net::SocketAddr::new(dst_ip, dport),
        l4,
    ))
}

/// 重算 IP(v4 头) 与 TCP 校验和。客户端送来的校验和可能是坏的（官方 gVisor 开 TX 卸载），
/// 我们改成「只算不收」，所以改过端口/地址之后必须自己算对。
fn fix_tcp_checksum(pkt: &mut [u8]) {
    let Some((_, _, _, _, l4)) = tcp_parts(pkt) else {
        return;
    };
    match pkt[0] >> 4 {
        4 => {
            pkt[10] = 0;
            pkt[11] = 0;
            let sum = inet_csum(&pkt[..l4]);
            pkt[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        6 => {
            // v6 的 payload length 不随端口改写变化，不动。
        }
        _ => return,
    }
    let total = ip_total_len(pkt);
    if total < l4 + 20 {
        return;
    }
    pkt[l4 + 16] = 0;
    pkt[l4 + 17] = 0;
    let mut buf = Vec::with_capacity(40 + total - l4);
    if pkt[0] >> 4 == 4 {
        buf.extend_from_slice(&pkt[12..20]);
        buf.push(0);
        buf.push(6);
        buf.extend_from_slice(&((total - l4) as u16).to_be_bytes());
    } else {
        buf.extend_from_slice(&pkt[8..40]);
        buf.extend_from_slice(&((total - l4) as u32).to_be_bytes());
        buf.extend_from_slice(&[0, 0, 0, 6]);
    }
    buf.extend_from_slice(&pkt[l4..total]);
    let sum = inet_csum(&buf);
    pkt[l4 + 16..l4 + 18].copy_from_slice(&sum.to_be_bytes());
}

/// 客户端包进栈前把目的端口改写成该连接的合成端口。
fn rewrite_dport(pkt: &mut [u8], synth: u16) {
    let Some((_, _, _, _, l4)) = tcp_parts(pkt) else {
        return;
    };
    pkt[l4 + 2..l4 + 4].copy_from_slice(&synth.to_be_bytes());
    fix_tcp_checksum(pkt);
}

/// 见 `NetStack::rewrite_source`。
fn rewrite_source(pkt: &mut [u8], nat: &Arc<Mutex<NatTable>>) {
    let Some((sport, _, _, _, l4)) = tcp_parts(pkt) else {
        return;
    };
    let (client_dport, dst) = {
        let n = nat.lock().unwrap();
        let Some((_, cd, _)) = n.origin.get(&sport).copied() else {
            return;
        };
        (cd, n.dst.get(&sport).copied())
    };
    let Some(dst) = dst else { return };
    // 源端口：合成端口 → 客户端原本想连的目标端口。
    pkt[l4..l4 + 2].copy_from_slice(&client_dport.to_be_bytes());
    // 源地址：接口地址 → 客户端想连的目标地址。
    match (pkt[0] >> 4, dst.ip()) {
        (4, std::net::IpAddr::V4(target)) => {
            let cur = std::net::Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            if cur != target {
                pkt[12..16].copy_from_slice(&target.octets());
            }
        }
        (6, std::net::IpAddr::V6(target)) => {
            let cur = {
                let mut v = [0u8; 16];
                v.copy_from_slice(&pkt[8..24]);
                std::net::Ipv6Addr::from(v)
            };
            if cur != target {
                pkt[8..24].copy_from_slice(&target.octets());
            }
        }
        _ => return,
    }
    fix_tcp_checksum(pkt);
}

fn to_std_ip(ip: IpAddress) -> std::net::IpAddr {
    match ip {
        IpAddress::Ipv4(v4) => std::net::IpAddr::V4(std::net::Ipv4Addr::from(v4.0)),
        IpAddress::Ipv6(v6) => std::net::IpAddr::V6(std::net::Ipv6Addr::from(v6.0)),
    }
}

/// 造一个 v6 裸 SYN：fd00::2:40000 → ::1:39752。
#[cfg(test)]
fn v6_syn_to(dst: [u8; 16]) -> Vec<u8> {
    let mut p = v6_syn();
    p[24..40].copy_from_slice(&dst);
    p
}

#[cfg(test)]
fn v6_syn() -> Vec<u8> {
    let mut p = vec![0u8; 60];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&20u16.to_be_bytes());
    p[6] = 6;
    p[7] = 64;
    p[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    p[24..40].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    p[40..42].copy_from_slice(&40000u16.to_be_bytes());
    p[42..44].copy_from_slice(&39752u16.to_be_bytes());
    p[44..48].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    p[52] = 0x50;
    p[53] = 0x02;
    p[54..56].copy_from_slice(&4096u16.to_be_bytes());
    p
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 官方客户端（gVisor TX 校验和卸载）送来的 SYN：TCP 校验和可能是坏的。
    /// 我们用「只算不收」的能力设置，仍要能回 SYN-ACK。
    /// 官方客户端（gVisor 开着 TX 校验和卸载）送来的 SYN：TCP 校验和是坏的。
    /// rxray 用「只算不收」的设备能力，仍要能回 SYN-ACK。
    #[test]
    fn syn_with_bad_tcp_checksum_gets_syn_ack() {
        let nat = Arc::new(Mutex::new(NatTable {
            dst: HashMap::new(),
            origin: HashMap::new(),
            forward: HashMap::new(),
        }));
        let mut c = Core::new(Some(Ipv4Address::new(10, 0, 0, 1)), None, nat.clone());
        let mut syn = official_syn();
        assert!(c.prepare(&mut syn), "SYN 应被接受");
        c.dev.rx.push_back(syn);
        c.poll();
        let mut out: Vec<Vec<u8>> = c.dev.tx.drain(..).collect();
        assert!(!out.is_empty(), "SYN 之后应当有 SYN-ACK，实际没有回包");
        let st = &mut out[0];
        rewrite_source(st, &nat);
        assert_eq!(
            &st[12..16],
            &[127, 0, 0, 1],
            "回包源地址应改写成客户端想连的目标"
        );
        assert_eq!(st[9], 6);
        assert_eq!(u16::from_be_bytes([st[20], st[21]]), 39687);
        // IPv4 头校验和、TCP 校验和都必须有效
        assert_eq!(inet_csum(&st[..20]), 0, "IPv4 头校验和应当有效");
        let total = u16::from_be_bytes([st[2], st[3]]) as usize;
        let mut buf = Vec::new();
        buf.extend_from_slice(&st[12..20]);
        buf.extend_from_slice(&[0, 6]);
        buf.extend_from_slice(&((total - 20) as u16).to_be_bytes());
        buf.extend_from_slice(&st[20..total]);
        assert_eq!(inet_csum(&buf), 0, "TCP 校验和应当有效");
    }

    /// v6-only 地址池 + 任意 v6 目标：smoltcp 的 AnyIP 只管 v4，所以进栈前必须把目的地址
    /// 改写成接口自己的 v6 地址，出栈再由 NAT 改回真实目标。
    #[test]
    fn v6_only_pool_accepts_arbitrary_v6_target() {
        let nat = Arc::new(Mutex::new(NatTable {
            dst: HashMap::new(),
            origin: HashMap::new(),
            forward: HashMap::new(),
        }));
        let local6 = smoltcp::wire::Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
        let mut c = Core::new(None, Some(local6), nat.clone());
        let target: [u8; 16] = [0x26, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut syn = v6_syn_to(target);
        assert!(c.prepare(&mut syn), "v6 SYN 应被接受");
        assert_eq!(
            &syn[24..40],
            &local6.0,
            "进栈前目的地址应改写成接口 v6 地址"
        );
        c.dev.rx.push_back(syn);
        c.poll();
        let mut out: Vec<Vec<u8>> = c.dev.tx.drain(..).collect();
        assert!(!out.is_empty(), "应当回 SYN-ACK");
        let st = &mut out[0];
        rewrite_source(st, &nat);
        assert_eq!(&st[8..24], &target, "回包源地址应改回客户端想连的 v6 目标");
        assert_eq!(u16::from_be_bytes([st[40], st[41]]), 39752);
    }

    /// IPv6 目标：v6 的 Next Header 在 6 号字节（v4 的协议号在 9 号字节），
    /// 伪首部是 40 字节 + 32 位长度，源地址改写取 8..24。
    #[test]
    fn ipv6_syn_gets_syn_ack_and_valid_checksum() {
        let nat = Arc::new(Mutex::new(NatTable {
            dst: HashMap::new(),
            origin: HashMap::new(),
            forward: HashMap::new(),
        }));
        let v6 = smoltcp::wire::Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        let mut c = Core::new(Some(Ipv4Address::new(10, 0, 0, 1)), Some(v6), nat.clone());
        let mut syn = v6_syn();
        assert!(c.prepare(&mut syn), "v6 SYN 应被接受");
        c.dev.rx.push_back(syn);
        c.poll();
        let mut out: Vec<Vec<u8>> = c.dev.tx.drain(..).collect();
        assert!(!out.is_empty(), "v6 SYN 之后应当有 SYN-ACK，实际没有回包");
        let st = &mut out[0];
        assert_eq!(st[0] >> 4, 6);
        assert_eq!(st[6], 6, "Next Header 应为 TCP");
        rewrite_source(st, &nat);
        assert_eq!(
            &st[8..24],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            "回包源地址应改写成客户端想连的 ::1"
        );
        assert_eq!(
            u16::from_be_bytes([st[40], st[41]]),
            39752,
            "源端口应改回目标端口"
        );
        let payload = u16::from_be_bytes([st[4], st[5]]) as usize;
        assert_eq!(payload + 40, st.len());
        let mut buf = Vec::new();
        buf.extend_from_slice(&st[8..40]);
        buf.extend_from_slice(&(payload as u32).to_be_bytes());
        buf.extend_from_slice(&[0, 0, 0, 6]);
        buf.extend_from_slice(&st[40..]);
        assert_eq!(inet_csum(&buf), 0, "v6 TCP 校验和应当有效");
    }

    /// 同一个源端口 + 同端口、不同目标 IP：客户端栈会把源端口复用给新站点（浏览器的 443 场景），
    /// NAT 键必须带目标 IP，否则新连接会被错接到老目标上。
    #[test]
    fn same_sport_but_different_dst_ip_gets_own_synth_port() {
        let nat = Arc::new(Mutex::new(NatTable {
            dst: HashMap::new(),
            origin: HashMap::new(),
            forward: HashMap::new(),
        }));
        let mut c = Core::new(Some(Ipv4Address::new(10, 0, 0, 1)), None, nat.clone());
        let mut a = official_syn();
        let mut b = official_syn();
        b[16..20].copy_from_slice(&[127, 0, 0, 2]);
        assert!(c.prepare(&mut a), "第一条 SYN 应被接受");
        assert!(
            c.prepare(&mut b),
            "第二条 SYN（同源端口、不同目标 IP）应被接受"
        );
        let ip1 = std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1));
        let ip2 = std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 2));
        let s1 = {
            let n = nat.lock().unwrap();
            n.forward[&(48138, 39687, ip1)]
        };
        let s2 = {
            let n = nat.lock().unwrap();
            n.forward[&(48138, 39687, ip2)]
        };
        assert_ne!(s1, s2, "不同目标 IP 必须分到不同合成端口");

        // 两条都进栈，各自回 SYN-ACK，出栈后源地址分别是各自的目标。
        c.dev.rx.push_back(a);
        c.dev.rx.push_back(b);
        c.poll();
        let mut out: Vec<Vec<u8>> = c.dev.tx.drain(..).collect();
        assert_eq!(out.len(), 2, "两条连接都应有 SYN-ACK");
        let mut srcs = Vec::new();
        for st in out.iter_mut() {
            rewrite_source(st, &nat);
            srcs.push([st[12], st[13], st[14], st[15]]);
        }
        srcs.sort();
        assert_eq!(
            srcs,
            vec![[127, 0, 0, 1], [127, 0, 0, 2]],
            "回包源地址必须各自对应自己的目标"
        );
    }

    /// 同一个目标端口上的两条连接（客户端源端口不同）必须分到两个合成端口，
    /// 否则它们会共用一个 listen socket，第二条连接被 RST。
    #[test]
    fn concurrent_connections_to_same_dport_get_distinct_synth_ports() {
        let nat = Arc::new(Mutex::new(NatTable {
            dst: HashMap::new(),
            origin: HashMap::new(),
            forward: HashMap::new(),
        }));
        let mut c = Core::new(Some(Ipv4Address::new(10, 0, 0, 1)), None, nat.clone());
        for sport in [40000u16, 40001] {
            let mut pkt = official_syn();
            pkt[20..22].copy_from_slice(&sport.to_be_bytes());
            assert!(c.prepare(&mut pkt), "SYN 应被接受");
            c.dev.rx.push_back(pkt);
        }
        c.poll();
        let mut out: Vec<Vec<u8>> = c.dev.tx.drain(..).collect();
        assert_eq!(out.len(), 2, "两条 SYN 都应有 SYN-ACK");
        let n = nat.lock().unwrap();
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1));
        let a = n.forward[&(40000, 39687, ip)];
        let b = n.forward[&(40001, 39687, ip)];
        assert_ne!(a, b, "两条连接必须分到不同合成端口");
        assert_eq!(n.origin[&a].0, 40000);
        assert_eq!(n.origin[&b].0, 40001);
        drop(n);
        // 回包方向：源端口都改回客户端期望的目标端口 39687。
        for pkt in out.iter_mut() {
            rewrite_source(pkt, &nat);
            assert_eq!(u16::from_be_bytes([pkt[20], pkt[21]]), 39687);
            assert_eq!(&pkt[12..16], &[127, 0, 0, 1]);
        }
    }

    /// 客户端把「数据 + FIN」几乎同时发完：握手完成后状态已经是 `CloseWait`，
    /// `take_ready_flows` 必须把它当成待搬运连接（否则这条连接被永久跳过，见 KNOWN-DIFF #56）。
    #[test]
    fn close_wait_flow_is_taken_with_data_and_fin_together() {
        let nat = Arc::new(Mutex::new(NatTable {
            dst: HashMap::new(),
            origin: HashMap::new(),
            forward: HashMap::new(),
        }));
        let mut c = Core::new(Some(Ipv4Address::new(10, 0, 0, 1)), None, nat.clone());
        let mut syn = official_syn();
        assert!(c.prepare(&mut syn), "SYN 应被接受");
        c.dev.rx.push_back(syn);
        c.poll();
        let synack: Vec<Vec<u8>> = c.dev.tx.drain(..).collect();
        assert_eq!(synack.len(), 1, "应有 SYN-ACK");
        let srv_seq =
            u32::from_be_bytes([synack[0][24], synack[0][25], synack[0][26], synack[0][27]]);
        let cli_seq =
            u32::from_be_bytes([synack[0][28], synack[0][29], synack[0][30], synack[0][31]]);
        let synth = u16::from_be_bytes([synack[0][20], synack[0][21]]);

        // ACK + PSH + FIN，带 2 字节负载。
        let mut pkt = official_tcp(cli_seq, srv_seq.wrapping_add(1), 0x19, 39687, b"hi");
        assert!(c.prepare(&mut pkt), "数据+FIN 应被接受");
        c.dev.rx.push_back(pkt);
        c.poll();

        let st = {
            let h = *c.ports.get(&synth).expect("合成端口应已建 socket");
            c.sockets.get::<tcp::Socket>(h).state()
        };
        assert_eq!(
            st,
            tcp::State::CloseWait,
            "数据+FIN 之后应处于 CloseWait，实际 {st:?}"
        );
        let flows = c.take_ready_flows();
        assert!(
            flows
                .iter()
                .any(|(port, _, dst)| *port == synth && dst.port() == 39687),
            "CloseWait 连接应进搬运队列，实际 flows={flows:?}"
        );
        // 半关判定：栈里数据已经搬空之后才算「可以给目标发 FIN」。
        let h = *c.ports.get(&synth).unwrap();
        assert!(c.peer_half_closed(h));
        let _ = c.recv_from_client(h, 16);
        assert!(
            c.peer_half_closed_and_drained(h),
            "数据搬空后应允许向目标 shutdown"
        );
    }

    /// TimeWait 也要被 `gc_closed` 回收：目标先关、我们发完 FIN，客户端 ACK+FIN 之后
    /// 连接进 TimeWait，合成端口不能继续被占着（否则高并发短连接会耗尽 20000 个端口）。
    #[test]
    fn gc_closed_reclaims_time_wait() {
        let nat = Arc::new(Mutex::new(NatTable {
            dst: HashMap::new(),
            origin: HashMap::new(),
            forward: HashMap::new(),
        }));
        let mut c = Core::new(Some(Ipv4Address::new(10, 0, 0, 1)), None, nat.clone());
        let mut syn = official_syn();
        assert!(c.prepare(&mut syn), "SYN 应被接受");
        c.dev.rx.push_back(syn);
        c.poll();
        let synack: Vec<Vec<u8>> = c.dev.tx.drain(..).collect();
        let srv_seq =
            u32::from_be_bytes([synack[0][24], synack[0][25], synack[0][26], synack[0][27]]);
        let cli_seq =
            u32::from_be_bytes([synack[0][28], synack[0][29], synack[0][30], synack[0][31]]);
        let synth = u16::from_be_bytes([synack[0][20], synack[0][21]]);

        // 握手完成（客户端只发数据、不发 FIN）。
        let mut ack = official_tcp(cli_seq, srv_seq.wrapping_add(1), 0x18, 39687, b"hi");
        assert!(c.prepare(&mut ack));
        c.dev.rx.push_back(ack);
        c.poll();
        let _: Vec<Vec<u8>> = c.dev.tx.drain(..).collect();

        // 目标先关 → 我们发 FIN，进 FinWait1。
        let h = *c.ports.get(&synth).expect("合成端口应已建 socket");
        c.close_socket(h);
        c.poll();
        let fin_pkts: Vec<Vec<u8>> = c.dev.tx.drain(..).collect();
        let fin_seq = fin_pkts
            .iter()
            .map(|p| u32::from_be_bytes([p[24], p[25], p[26], p[27]]))
            .next()
            .expect("close 之后应发出 FIN");
        assert_eq!(
            c.sockets.get::<tcp::Socket>(h).state(),
            tcp::State::FinWait1
        );

        // 客户端 ACK 我们的 FIN 并自己 FIN → TimeWait。
        let mut fin = official_tcp(
            cli_seq.wrapping_add(2),
            fin_seq.wrapping_add(1),
            0x11,
            39687,
            b"",
        );
        assert!(c.prepare(&mut fin));
        c.dev.rx.push_back(fin);
        c.poll();
        let h = *c.ports.get(&synth).unwrap();
        assert_eq!(
            c.sockets.get::<tcp::Socket>(h).state(),
            tcp::State::TimeWait,
            "应为 TimeWait"
        );
        c.gc_closed();
        assert!(!c.ports.contains_key(&synth), "TimeWait 的合成端口应被回收");
        let n = nat.lock().unwrap();
        assert!(!n.dst.contains_key(&synth));
    }

    /// 并发连接上限：到顶之后不再从栈里取新连接，socket 留在栈里等空位（不拨目标、不占 fd）。
    #[test]
    fn take_ready_flows_honors_max_flows() {
        let nat = Arc::new(Mutex::new(NatTable {
            dst: HashMap::new(),
            origin: HashMap::new(),
            forward: HashMap::new(),
        }));
        let mut c =
            Core::new(Some(Ipv4Address::new(10, 0, 0, 1)), None, nat.clone()).with_max_flows(1);
        let mut synths = Vec::new();
        for sport in [40010u16, 40011] {
            let mut syn = official_syn();
            syn[20..22].copy_from_slice(&sport.to_be_bytes());
            assert!(c.prepare(&mut syn), "SYN 应被接受");
            c.dev.rx.push_back(syn);
            c.poll();
            let synack: Vec<Vec<u8>> = c.dev.tx.drain(..).collect();
            assert_eq!(synack.len(), 1, "应有 SYN-ACK");
            let srv_seq =
                u32::from_be_bytes([synack[0][24], synack[0][25], synack[0][26], synack[0][27]]);
            let cli_seq =
                u32::from_be_bytes([synack[0][28], synack[0][29], synack[0][30], synack[0][31]]);
            let synth = u16::from_be_bytes([synack[0][20], synack[0][21]]);
            let mut ack = official_tcp(cli_seq, srv_seq.wrapping_add(1), 0x18, 39687, b"x");
            ack[20..22].copy_from_slice(&sport.to_be_bytes());
            assert!(c.prepare(&mut ack), "ACK 应被接受");
            c.dev.rx.push_back(ack);
            c.poll();
            synths.push(synth);
        }
        let first = c.take_ready_flows();
        assert_eq!(first.len(), 1, "上限=1 时只取一条，实际 {first:?}");
        let second = c.take_ready_flows();
        assert!(second.is_empty(), "已在上限时不取新连接，实际 {second:?}");
        assert_eq!(c.flowing.len(), 1);
        // `ports` 是 HashMap，`take_ready_flows` 取到哪一条不确定（早先这里写死了
        // `synths[1]`，于是 1/5 的概率翻车）。按「实际取走哪条」推剩下的那条。
        let taken = first[0].0;
        let left = if taken == synths[0] {
            synths[1]
        } else {
            synths[0]
        };
        // 剩下的那条 socket 仍在栈里（Established），只是没被取走。
        let h = *c.ports.get(&left).expect("未取走的 socket 应保留");
        assert_eq!(
            c.sockets.get::<tcp::Socket>(h).state(),
            tcp::State::Established
        );
        assert!(!c.flowing.contains_key(&left));
    }

    /// 同一个四元组在旧连接刚关（Closed / TimeWait）时重开：端口表里还留着旧 socket，
    /// `ensure_port` 认为「端口已存在」不再建 listen，新 SYN 就被丢掉了。
    #[test]
    fn new_syn_on_reused_tuple_rebuilds_socket() {
        let nat = Arc::new(Mutex::new(NatTable {
            dst: HashMap::new(),
            origin: HashMap::new(),
            forward: HashMap::new(),
        }));
        let mut c = Core::new(Some(Ipv4Address::new(10, 0, 0, 1)), None, nat.clone());
        let mut syn = official_syn();
        assert!(c.prepare(&mut syn), "SYN 应被接受");
        c.dev.rx.push_back(syn);
        c.poll();
        let synack: Vec<Vec<u8>> = c.dev.tx.drain(..).collect();
        let srv_seq =
            u32::from_be_bytes([synack[0][24], synack[0][25], synack[0][26], synack[0][27]]);
        let cli_seq =
            u32::from_be_bytes([synack[0][28], synack[0][29], synack[0][30], synack[0][31]]);
        let synth = u16::from_be_bytes([synack[0][20], synack[0][21]]);
        let mut ack = official_tcp(cli_seq, srv_seq.wrapping_add(1), 0x10, 39687, b"");
        assert!(c.prepare(&mut ack));
        c.dev.rx.push_back(ack);
        c.poll();
        // 客户端半关：FIN，之后我们这边关掉 → LastAck，客户端再 ACK → Closed。
        let mut fin = official_tcp(cli_seq, srv_seq.wrapping_add(1), 0x11, 39687, b"");
        assert!(c.prepare(&mut fin));
        c.dev.rx.push_back(fin);
        c.poll();
        {
            let h = *c.ports.get(&synth).unwrap();
            assert_eq!(
                c.sockets.get::<tcp::Socket>(h).state(),
                tcp::State::CloseWait
            );
            c.close_socket(h);
        }
        c.poll();
        let mut finack = official_tcp(
            cli_seq.wrapping_add(1),
            srv_seq.wrapping_add(2),
            0x10,
            39687,
            b"",
        );
        assert!(c.prepare(&mut finack));
        c.dev.rx.push_back(finack);
        c.poll();
        {
            let h = *c.ports.get(&synth).unwrap();
            assert_eq!(
                c.sockets.get::<tcp::Socket>(h).state(),
                tcp::State::Closed,
                "旧连接应已关闭"
            );
        }

        // 同一个四元组立刻重开（浏览器/连接池会这么干）。
        let mut syn2 = official_syn();
        assert!(c.prepare(&mut syn2), "重开的 SYN 应被接受");
        c.dev.rx.push_back(syn2);
        c.poll();
        let out: Vec<Vec<u8>> = c.dev.tx.drain(..).collect();
        assert!(
            !out.is_empty(),
            "重开的 SYN 必须拿到新的 SYN-ACK，实际没回包"
        );
    }

    /// 客户端 RST 之后 socket 走到 `Closed`，`gc_closed` 必须把 NAT 三张表和端口表一起清掉，
    /// 否则长时间跑的隧道会慢慢漏合成端口（每次连接都占一个，20000 个之后就没得用了）。
    #[test]
    fn gc_closed_releases_nat_entries() {
        let nat = Arc::new(Mutex::new(NatTable {
            dst: HashMap::new(),
            origin: HashMap::new(),
            forward: HashMap::new(),
        }));
        let mut c = Core::new(Some(Ipv4Address::new(10, 0, 0, 1)), None, nat.clone());
        let mut syn = official_syn();
        assert!(c.prepare(&mut syn), "SYN 应被接受");
        c.dev.rx.push_back(syn);
        c.poll();
        let synack: Vec<Vec<u8>> = c.dev.tx.drain(..).collect();
        assert_eq!(synack.len(), 1);
        let srv_seq =
            u32::from_be_bytes([synack[0][24], synack[0][25], synack[0][26], synack[0][27]]);
        let cli_seq =
            u32::from_be_bytes([synack[0][28], synack[0][29], synack[0][30], synack[0][31]]);
        let synth = u16::from_be_bytes([synack[0][20], synack[0][21]]);

        // 先完成三次握手，socket 才会走到 Established（否则 RST 只会落回 Listen）。
        let mut ack = official_tcp(cli_seq, srv_seq.wrapping_add(1), 0x10, 39687, b"");
        assert!(c.prepare(&mut ack), "ACK 应被接受");
        c.dev.rx.push_back(ack);
        c.poll();
        {
            let h = *c.ports.get(&synth).unwrap();
            assert_eq!(
                c.sockets.get::<tcp::Socket>(h).state(),
                tcp::State::Established
            );
        }
        // RST：客户端直接重置，socket 立刻 Closed。
        let mut rst = official_tcp(cli_seq, srv_seq.wrapping_add(1), 0x04, 39687, b"");
        assert!(c.prepare(&mut rst), "RST 应被接受");
        c.dev.rx.push_back(rst);
        c.poll();
        {
            let h = *c.ports.get(&synth).expect("合始端口仍应在表里，等 GC 处理");
            assert_eq!(
                c.sockets.get::<tcp::Socket>(h).state(),
                tcp::State::Closed,
                "RST 之后应为 Closed"
            );
        }
        c.gc_closed();
        assert!(!c.ports.contains_key(&synth), "端口表应清掉");
        assert!(!c.flowing.contains_key(&synth), "搬运标记应清掉");
        let n = nat.lock().unwrap();
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1));
        assert!(
            !n.forward.contains_key(&(48138, 39687, ip)),
            "forward 表应清掉"
        );
        assert!(!n.origin.contains_key(&synth), "origin 表应清掉");
        assert!(!n.dst.contains_key(&synth), "dst 表应清掉");
    }

    /// 按官方客户端的地址/端口造一个 TCP 包（校验和交给设备，这里填 0）。
    fn official_tcp(seq: u32, ack: u32, flags: u8, dport: u16, payload: &[u8]) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&[10, 0, 0, 2]);
        p[16..20].copy_from_slice(&[127, 0, 0, 1]);
        p[20..22].copy_from_slice(&48138u16.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p[34..36].copy_from_slice(&65535u16.to_be_bytes());
        p[40..].copy_from_slice(payload);
        p
    }

    /// 官方客户端发来的 SYN（10.0.0.2:48266 → 127.0.0.1:39687），TCP 校验和故意是坏的。
    fn official_syn() -> Vec<u8> {
        let mut p = Vec::new();
        for b in "45 00 00 40 00 00 40 00 3f 06 b2 b5 0a 00 00 02 7f 00 00 01 bc 0a 9b 07 44 6f 36 b3 00 00 00 00 b0 02 ff ff 4b cb 00 00 01 01 08 0a bc 97 d2 50 00 00 00 00 02 04 04 d8 01 01 04 02 01 03 03 05".split(' ') {
            p.push(u8::from_str_radix(b, 16).unwrap());
        }
        p
    }
}
