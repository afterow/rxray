//! 入站共享 netstack：IP 包进 → TCP 交给 smoltcp 终结、UDP / ICMP 直处理 → 回调给 rxray 分发。
//!
//! tun 入站与 wireguard 入站共用这一层：两者拿到的都是「对端发来的裸 IP 包」，
//! 差别只在包从哪儿来（TUN 设备 / WireGuard transport 解密）。
//!
//! 与 `transport/masque_netstack.rs` 的关键差异：那边建连后直接 `TcpStream::connect(dst)`
//! 拨真实目标（CONNECT-IP 隧道语义），这里必须把连接交给 `app/dispatch.rs` 的
//! `dispatch_stream` 走完整路由（sniffing / 规则 / 出站 / 统计 / access 日志）。
//!
//! 分工：
//! - TCP：smoltcp `Interface`（`Medium::Ip` + `set_any_ip(true)`）终结连接，按连接级 NAT
//!   映射到合成端口，回调 `on_tcp(TcpFlow)`，由调用方接 `dispatch_stream`。
//! - UDP：不进 smoltcp，直接解析后回调 `on_udp(UdpFlow)`；回包由 [`UdpReply`] 现场
//!   合成「源 = 客户端原目标」的 IP/UDP 包（与官方 gVisor 的 spoof 语义一致）。
//! - ICMP：tun 语义要求「ping 的回复由 Xray 自身生成」，本地回 echo reply；
//!   其余 ICMP 回目的不可达，避免客户端黑洞超时。

use crate::util::lockok::LockOk;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

/// 单条 TCP 连接的收发缓冲（与 masque 侧一致）。
const BUFSZ: usize = 64 * 1024;
/// 同时搬运的 TCP 连接上限：每条活跃连接都要占一个任务与若干 fd，不封顶会被并发打爆。
const DEFAULT_MAX_FLOWS: usize = 512;
/// 合成端口区间（客户端每条连接换一个，避免同目标端口并发共用 listen socket）。
const SYNTH_MIN: u16 = 20000;
const SYNTH_MAX: u16 = 40000;

/// 入站栈的建栈参数。
#[derive(Clone, Debug)]
pub struct StackOpts {
    /// 接口的 v4 地址；`None` 表示不挂 v4（纯 v6 栈）。
    pub local_v4: Option<Ipv4Address>,
    /// 接口的 v6 地址；v6 目标要先改写成它才能被 AnyIP 接住（v6 没有 AnyIP）。
    pub local_v6: Option<smoltcp::wire::Ipv6Address>,
    /// 设备 MTU（tun 默认 1500，wireguard 默认 1420）。
    pub mtu: usize,
    /// 同时搬运的 TCP 连接上限。
    pub max_flows: usize,
}

impl Default for StackOpts {
    fn default() -> Self {
        StackOpts {
            local_v4: Some(Ipv4Address::new(10, 0, 0, 1)),
            local_v6: None,
            mtu: 1500,
            max_flows: DEFAULT_MAX_FLOWS,
        }
    }
}

/// 一条已建立的 TCP 流（客户端 → 任意目标），交给调用方接 `dispatch_stream`。
pub struct TcpFlow {
    /// 客户端侧源地址（对端眼里的自己）。
    pub src: SocketAddr,
    /// 客户端想连的目标地址（原始目的地址，未改写）。
    pub dst: SocketAddr,
    /// 已终结的 TCP 流。
    pub stream: FlowStream,
}

/// 一个 UDP 数据报（客户端 → 任意目标）。
pub struct UdpFlow {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub payload: Vec<u8>,
    /// 回包句柄：`send(payload)` 会合成「源 = `dst`、目的 = `src`」的 IP/UDP 包。
    pub reply: UdpReply,
}

/// UDP 回包句柄（可克隆，跨任务持有）。
#[derive(Clone)]
pub struct UdpReply {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    /// 客户端想连的目标（回包时伪装成它）。
    target: SocketAddr,
    /// 客户端源地址。
    client: SocketAddr,
    mtu: usize,
}

impl UdpReply {
    /// 把 payload 合成 IP/UDP 包送回客户端；超过 MTU 或地址族不匹配时丢弃。
    pub fn send(&self, payload: Vec<u8>) {
        if let Some(pkt) = build_udp_packet(self.target, self.client, &payload, self.mtu) {
            let _ = self.tx.send(pkt);
        }
    }
}

/// 一条 CONNECT-IP 风格的用户态栈句柄。
#[derive(Clone)]
pub struct InboundStack {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    nat: Arc<Mutex<NatTable>>,
}

impl InboundStack {
    /// 把一帧 IP 包放进栈。
    pub fn push(&self, pkt: Vec<u8>) {
        let _ = self.tx.send(pkt);
    }

    /// 把 smoltcp 产出的 TCP 回包改回「客户端眼里的目标主机回包」：
    /// 源端口从合成端口改回客户端原本想连的目标端口，源地址改回目标地址。
    ///
    /// 驱动循环出包前已经调用过一次；这里保留给需要自行改写的调用方（重复调用是幂等的）。
    pub fn rewrite_source(&self, pkt: &mut [u8]) {
        rewrite_source(pkt, &self.nat);
    }
}

/// 起一条栈：`reply` 收到的是要回给客户端的完整 IP 包（已改回客户端视角）。
///
/// - `on_tcp` 在连接建立后于独立任务里调用，**必须**接 `dispatch_stream`（走路由）。
/// - `on_udp` 在驱动循环里同步调用，实现方不应阻塞（建议把 flow 投进自己的会话表）。
pub fn start(
    opts: StackOpts,
    reply: mpsc::UnboundedSender<Vec<u8>>,
    on_tcp: Arc<dyn Fn(TcpFlow) + Send + Sync>,
    on_udp: Arc<dyn Fn(UdpFlow) + Send + Sync>,
) -> InboundStack {
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let nat = Arc::new(Mutex::new(NatTable::default()));
    let core = Arc::new(Mutex::new(Core::new(&opts, nat.clone())));
    let mtu = opts.mtu.clamp(576, 65535);
    // 后台任务里也要改写回包源地址；`nat` 还要留在 `InboundStack` 里给入站用，
    // 所以单独克隆一个句柄进去。
    let task_nat = nat.clone();

    tokio::spawn(async move {
        let mut tick = tokio::time::interval(std::time::Duration::from_millis(5));
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                pkt = in_rx.recv() => {
                    let Some(pkt) = pkt else { break };
                    handle_incoming(&core, pkt, &on_tcp, &on_udp, &reply, mtu);
                    // 一次唤醒里把已到的包都处理掉，避免每包一次 select。
                    while let Ok(pkt) = in_rx.try_recv() {
                        handle_incoming(&core, pkt, &on_tcp, &on_udp, &reply, mtu);
                    }
                }
            }

            // 驱动 netstack，把回包改回客户端视角后交给调用方。
            let (out, wakers) = {
                let mut c = core.lock_ok();
                c.poll();
                c.gc_closed();
                let wakers = c.take_wakers();
                let mut out: Vec<Vec<u8>> = c.dev.tx.drain(..).collect();
                for pkt in out.iter_mut() {
                    rewrite_source(pkt, &task_nat);
                }
                (out, wakers)
            };
            for w in wakers {
                w.wake();
            }
            for pkt in out {
                let _ = reply.send(pkt);
            }

            // 建好的连接：交给 on_tcp（调用方接 dispatch_stream）。
            let ready = {
                let mut c = core.lock_ok();
                c.take_ready_flows()
            };
            for (port, handle, dst, src) in ready {
                let stream = FlowStream {
                    core: core.clone(),
                    port,
                    handle,
                };
                let flow = TcpFlow { src, dst, stream };
                let cb = on_tcp.clone();
                tokio::spawn(async move { (cb)(flow) });
            }
        }
    });

    InboundStack { tx: in_tx, nat }
}

/// 单包入口：UDP / ICMP 直处理，TCP 交给 smoltcp。
fn handle_incoming(
    core: &Arc<Mutex<Core>>,
    mut pkt: Vec<u8>,
    _on_tcp: &Arc<dyn Fn(TcpFlow) + Send + Sync>,
    on_udp: &Arc<dyn Fn(UdpFlow) + Send + Sync>,
    reply: &mpsc::UnboundedSender<Vec<u8>>,
    mtu: usize,
) {
    // UDP：客户端 → 目标，回包由 UdpReply 合成。
    if let Some((src, dst, payload)) = udp_parts(&pkt) {
        (on_udp)(UdpFlow {
            src,
            dst,
            payload,
            reply: UdpReply {
                tx: reply.clone(),
                target: dst,
                client: src,
                mtu,
            },
        });
        return;
    }
    // ICMP：echo 本地回，其余回不可达。
    if let Some(out) = icmp_reply(&pkt, mtu) {
        let _ = reply.send(out);
        return;
    }
    // TCP：改写目的端口/地址后喂进 smoltcp。
    let mut c = core.lock_ok();
    if c.prepare(&mut pkt) {
        c.dev.rx.push_back(pkt);
    }
}

// ---------------------------------------------------------------- smoltcp 设备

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

/// 用户态设备：入口队列来自 tun / wireguard，出口队列写回调用方。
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
        // 对端（官方 gVisor / wireguard-go / 内核 TUN）可能开着校验和卸载，
        // 收包只算不验（与 masque 侧一致），回包由我们算对。
        caps.checksum.ipv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum.tcp = smoltcp::phy::Checksum::Tx;
        caps.checksum.udp = smoltcp::phy::Checksum::Tx;
        caps.checksum.icmpv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum.icmpv6 = smoltcp::phy::Checksum::Tx;
        caps
    }
}

/// 连接级 NAT：客户端每条 TCP 连接（源端口不同）换成一个独立合成端口。
#[derive(Default)]
struct NatTable {
    /// 合成端口 → 客户端眼里的目标地址:端口
    dst: HashMap<u16, SocketAddr>,
    /// 合成端口 → (客户端源地址, 客户端目标端口)
    origin: HashMap<u16, (SocketAddr, u16)>,
    /// (客户端源端口, 客户端 IP, 客户端目标端口, 目标 IP) → 合成端口
    forward: HashMap<(u16, IpAddr, u16, IpAddr), u16>,
}

struct Core {
    iface: Interface,
    sockets: SocketSet<'static>,
    dev: Dev,
    /// 合成端口 → 该连接专用的监听 socket
    ports: HashMap<u16, SocketHandle>,
    /// 已经开始搬运的合成端口
    flowing: HashMap<u16, bool>,
    nat: Arc<Mutex<NatTable>>,
    next_synth: u16,
    local6: Option<smoltcp::wire::Ipv6Address>,
    max_flows: usize,
    /// 合成端口 → (读侧 waker, 写侧 waker)
    wakers: HashMap<u16, (Option<Waker>, Option<Waker>)>,
}

impl Core {
    fn new(opts: &StackOpts, nat: Arc<Mutex<NatTable>>) -> Self {
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = 0x5eed_1234;
        let mut dev = Dev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu: opts.mtu.clamp(576, 65535),
        };
        let mut iface = Interface::new(cfg, &mut dev, Instant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            if let Some(v4) = opts.local_v4 {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(v4), 24));
            }
            if let Some(v6) = opts.local_v6 {
                let _ = addrs.push(IpCidr::new(IpAddress::Ipv6(v6), 64));
            }
        });
        // 透明代理的关键：接住任意目标地址的包。
        iface.set_any_ip(true);
        if let Some(v4) = opts.local_v4 {
            let _ = iface.routes_mut().add_default_ipv4_route(v4);
        }
        if let Some(v6) = opts.local_v6 {
            let _ = iface.routes_mut().add_default_ipv6_route(v6);
        }
        Core {
            iface,
            sockets: SocketSet::new(Vec::new()),
            dev,
            ports: HashMap::new(),
            flowing: HashMap::new(),
            nat,
            next_synth: SYNTH_MIN,
            local6: opts.local_v6,
            max_flows: opts.max_flows.max(1),
            wakers: HashMap::new(),
        }
    }

    fn poll(&mut self) {
        let _ = self
            .iface
            .poll(Instant::now(), &mut self.dev, &mut self.sockets);
    }

    /// 回收 Closed / TimeWait 的连接 socket 及其 NAT 映射。
    fn gc_closed(&mut self) {
        let dead: Vec<(u16, SocketHandle)> = self
            .ports
            .iter()
            .filter(|(_, h)| {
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
            self.wakers.remove(&port);
            self.sockets.remove(h);
            let mut n = self.nat.lock_ok();
            let dst = n.dst.remove(&port);
            if let Some((client, dport)) = n.origin.remove(&port) {
                if let Some(dst) = dst {
                    n.forward
                        .remove(&(client.port(), client.ip(), dport, dst.ip()));
                }
            }
        }
    }

    /// 客户端 TCP 包进栈前：按连接分配合成端口并改写目的端口。
    /// 返回 false 表示这包不归我们处理。
    fn prepare(&mut self, pkt: &mut [u8]) -> bool {
        let Some((src, dst, is_syn, _)) = tcp_parts(pkt) else {
            return false;
        };
        let key = (src.port(), src.ip(), dst.port(), dst.ip());
        let synth = {
            let mut n = self.nat.lock_ok();
            match n.forward.get(&key).copied() {
                Some(s) => s,
                None => {
                    if !is_syn {
                        // 没见过这条连接的 SYN，丢给栈也没用。
                        return false;
                    }
                    let mut s = self.next_synth;
                    let mut guard = 0;
                    while n.dst.contains_key(&s) {
                        s = if s >= SYNTH_MAX { SYNTH_MIN } else { s + 1 };
                        guard += 1;
                        if guard > 20000 {
                            return false;
                        }
                    }
                    self.next_synth = if s >= SYNTH_MAX { SYNTH_MIN } else { s + 1 };
                    n.forward.insert(key, s);
                    n.origin.insert(s, (src, dst.port()));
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

    /// 找出「已建立但还没开始搬运」的连接，返回 (合成端口, handle, 目标地址, 客户端源地址)。
    fn take_ready_flows(&mut self) -> Vec<(u16, SocketHandle, SocketAddr, SocketAddr)> {
        let mut out = Vec::new();
        for (port, h) in self.ports.iter() {
            if out.len() + self.flowing.len() >= self.max_flows {
                break;
            }
            if self.flowing.get(port).copied().unwrap_or(false) {
                continue;
            }
            let s = self.sockets.get_mut::<tcp::Socket>(*h);
            // CloseWait 也要收：客户端「数据 + FIN」几乎同时到时，握手后状态已是 CloseWait。
            if !matches!(s.state(), tcp::State::Established | tcp::State::CloseWait) {
                continue;
            }
            let Some(local) = s.local_endpoint() else {
                continue;
            };
            let (dst, src) = {
                let n = self.nat.lock_ok();
                let dst = n
                    .dst
                    .get(port)
                    .copied()
                    .unwrap_or_else(|| SocketAddr::new(to_std_ip(local.addr), local.port));
                let src = n
                    .origin
                    .get(port)
                    .map(|(client, _)| *client)
                    .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));
                (dst, src)
            };
            self.flowing.insert(*port, true);
            out.push((*port, *h, dst, src));
        }
        out
    }

    /// 该合成端口仍归这个 handle 所有吗（gc 之后 handle 会失效）。
    fn owns(&self, port: u16, h: SocketHandle) -> bool {
        self.ports.get(&port).copied() == Some(h)
    }

    /// 隧道这一侧已经发出 FIN。
    fn peer_half_closed(&self, h: SocketHandle) -> bool {
        matches!(
            self.sockets.get::<tcp::Socket>(h).state(),
            tcp::State::CloseWait | tcp::State::Closing | tcp::State::LastAck | tcp::State::Closed
        )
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

    fn set_read_waker(&mut self, port: u16, w: Waker) {
        self.wakers.entry(port).or_default().0 = Some(w);
    }

    fn set_write_waker(&mut self, port: u16, w: Waker) {
        self.wakers.entry(port).or_default().1 = Some(w);
    }

    /// 取走并清空所有 waker（每次 poll 后唤醒一次，避免空转）。
    fn take_wakers(&mut self) -> Vec<Waker> {
        let mut out = Vec::new();
        for (r, w) in self.wakers.values_mut() {
            if let Some(wk) = r.take() {
                out.push(wk);
            }
            if let Some(wk) = w.take() {
                out.push(wk);
            }
        }
        out
    }
}

/// 一条已终结的 TCP 流，交给 `dispatch_stream` 当客户端流用。
pub struct FlowStream {
    core: Arc<Mutex<Core>>,
    port: u16,
    handle: SocketHandle,
}

impl AsyncRead for FlowStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut c = this.core.lock_ok();
        // 栈已回收该连接（RST / TimeWait 结束）→ 视为 EOF。
        if !c.owns(this.port, this.handle) {
            return Poll::Ready(Ok(()));
        }
        if let Some(data) = c.recv_from_client(this.handle, buf.remaining()) {
            buf.put_slice(&data);
            return Poll::Ready(Ok(()));
        }
        if c.peer_half_closed(this.handle) {
            return Poll::Ready(Ok(()));
        }
        c.set_read_waker(this.port, cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for FlowStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let mut c = this.core.lock_ok();
        if !c.owns(this.port, this.handle) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "flow closed",
            )));
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let n = c.send_to_client(this.handle, buf);
        if n == 0 {
            c.set_write_waker(this.port, cx.waker().clone());
            return Poll::Pending;
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let mut c = this.core.lock_ok();
        if c.owns(this.port, this.handle) {
            c.close_socket(this.handle);
        }
        Poll::Ready(Ok(()))
    }
}

impl Drop for FlowStream {
    fn drop(&mut self) {
        if let Ok(mut c) = self.core.lock() {
            if c.owns(self.port, self.handle) {
                c.close_socket(self.handle);
            }
        }
    }
}

// ---------------------------------------------------------------- 报文工具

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
fn tcp_parts(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr, bool, usize)> {
    let (l4, src_ip, dst_ip) = match pkt.first().map(|b| b >> 4) {
        Some(4) if pkt.len() >= 40 && pkt[9] == 6 => {
            let ihl = ((pkt[0] & 0x0f) as usize) << 2;
            if ihl < 20 || pkt.len() < ihl + 20 {
                return None;
            }
            (
                ihl,
                IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
                IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
            )
        }
        Some(6) if pkt.len() >= 60 && pkt[6] == 6 => {
            let mut src = [0u8; 16];
            let mut dst = [0u8; 16];
            src.copy_from_slice(&pkt[8..24]);
            dst.copy_from_slice(&pkt[24..40]);
            (
                40,
                IpAddr::V6(Ipv6Addr::from(src)),
                IpAddr::V6(Ipv6Addr::from(dst)),
            )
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
        SocketAddr::new(src_ip, sport),
        SocketAddr::new(dst_ip, dport),
        syn,
        l4,
    ))
}

/// 重算 IP(v4 头) 与 TCP 校验和（收包只算不验，改过端口/地址后必须自己算对）。
fn fix_tcp_checksum(pkt: &mut [u8]) {
    let Some((_, _, _, l4)) = tcp_parts(pkt) else {
        return;
    };
    if pkt[0] >> 4 == 4 {
        pkt[10] = 0;
        pkt[11] = 0;
        let sum = inet_csum(&pkt[..l4]);
        pkt[10..12].copy_from_slice(&sum.to_be_bytes());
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
    let Some((_, _, _, l4)) = tcp_parts(pkt) else {
        return;
    };
    pkt[l4 + 2..l4 + 4].copy_from_slice(&synth.to_be_bytes());
    fix_tcp_checksum(pkt);
}

/// 见 [`InboundStack::rewrite_source`]。
fn rewrite_source(pkt: &mut [u8], nat: &Arc<Mutex<NatTable>>) {
    let Some((_, _, _, l4)) = tcp_parts(pkt) else {
        return;
    };
    let sport = u16::from_be_bytes([pkt[l4], pkt[l4 + 1]]);
    let (client, client_dport, dst) = {
        let n = nat.lock_ok();
        let Some((client, cd)) = n.origin.get(&sport).copied() else {
            return;
        };
        (client, cd, n.dst.get(&sport).copied())
    };
    let Some(dst) = dst else { return };
    pkt[l4..l4 + 2].copy_from_slice(&client_dport.to_be_bytes());
    match (pkt[0] >> 4, dst.ip(), client.ip()) {
        (4, IpAddr::V4(target), IpAddr::V4(client_ip)) => {
            let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            if src != target {
                pkt[12..16].copy_from_slice(&target.octets());
            }
            let cur = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            if cur != client_ip {
                pkt[16..20].copy_from_slice(&client_ip.octets());
            }
        }
        (6, IpAddr::V6(target), IpAddr::V6(client_ip)) => {
            let src = {
                let mut v = [0u8; 16];
                v.copy_from_slice(&pkt[8..24]);
                Ipv6Addr::from(v)
            };
            if src != target {
                pkt[8..24].copy_from_slice(&target.octets());
            }
            let cur = {
                let mut v = [0u8; 16];
                v.copy_from_slice(&pkt[24..40]);
                Ipv6Addr::from(v)
            };
            if cur != client_ip {
                pkt[24..40].copy_from_slice(&client_ip.octets());
            }
        }
        _ => return,
    }
    fix_tcp_checksum(pkt);
}

fn to_std_ip(ip: IpAddress) -> IpAddr {
    match ip {
        IpAddress::Ipv4(v4) => IpAddr::V4(Ipv4Addr::from(v4.0)),
        IpAddress::Ipv6(v6) => IpAddr::V6(Ipv6Addr::from(v6.0)),
    }
}

/// 解析 IP/UDP：返回 (源地址, 目的地址, payload)。
fn udp_parts(pkt: &[u8]) -> Option<(SocketAddr, SocketAddr, Vec<u8>)> {
    let (l4, src_ip, dst_ip) = match pkt.first().map(|b| b >> 4) {
        Some(4) if pkt.len() >= 28 && pkt[9] == 17 => {
            let ihl = ((pkt[0] & 0x0f) as usize) << 2;
            if ihl < 20 || pkt.len() < ihl + 8 {
                return None;
            }
            (
                ihl,
                IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
                IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
            )
        }
        Some(6) if pkt.len() >= 48 && pkt[6] == 17 => {
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&pkt[8..24]);
            d.copy_from_slice(&pkt[24..40]);
            (
                40,
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
            )
        }
        _ => return None,
    };
    let total = ip_total_len(pkt);
    if total < l4 + 8 {
        return None;
    }
    let sport = u16::from_be_bytes([pkt[l4], pkt[l4 + 1]]);
    let dport = u16::from_be_bytes([pkt[l4 + 2], pkt[l4 + 3]]);
    let ulen = u16::from_be_bytes([pkt[l4 + 4], pkt[l4 + 5]]) as usize;
    let end = if ulen >= 8 && l4 + ulen <= total {
        l4 + ulen
    } else {
        total
    };
    let payload = pkt[l4 + 8..end].to_vec();
    Some((
        SocketAddr::new(src_ip, sport),
        SocketAddr::new(dst_ip, dport),
        payload,
    ))
}

/// 合成一个「源 = `from`、目的 = `to`」的 IP/UDP 包（回包 spoof 用）。
fn build_udp_packet(
    from: SocketAddr,
    to: SocketAddr,
    payload: &[u8],
    mtu: usize,
) -> Option<Vec<u8>> {
    let ulen = 8 + payload.len();
    match (from.ip(), to.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total = 20 + ulen;
            if total > mtu || total > 65535 {
                return None;
            }
            let mut pkt = vec![0u8; total];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&s.octets());
            pkt[16..20].copy_from_slice(&d.octets());
            let ipc = inet_csum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ipc.to_be_bytes());
            pkt[20..22].copy_from_slice(&from.port().to_be_bytes());
            pkt[22..24].copy_from_slice(&to.port().to_be_bytes());
            pkt[24..26].copy_from_slice(&(ulen as u16).to_be_bytes());
            pkt[28..].copy_from_slice(payload);
            let mut buf = Vec::with_capacity(12 + ulen);
            buf.extend_from_slice(&s.octets());
            buf.extend_from_slice(&d.octets());
            buf.push(0);
            buf.push(17);
            buf.extend_from_slice(&(ulen as u16).to_be_bytes());
            buf.extend_from_slice(&pkt[20..]);
            let csum = inet_csum(&buf);
            let csum = if csum == 0 { 0xffff } else { csum };
            pkt[26..28].copy_from_slice(&csum.to_be_bytes());
            Some(pkt)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let total = 40 + ulen;
            if total > mtu || ulen > 65535 {
                return None;
            }
            let mut pkt = vec![0u8; total];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(ulen as u16).to_be_bytes());
            pkt[6] = 17;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&s.octets());
            pkt[24..40].copy_from_slice(&d.octets());
            pkt[40..42].copy_from_slice(&from.port().to_be_bytes());
            pkt[42..44].copy_from_slice(&to.port().to_be_bytes());
            pkt[44..46].copy_from_slice(&(ulen as u16).to_be_bytes());
            pkt[48..].copy_from_slice(payload);
            let mut buf = Vec::with_capacity(40 + ulen);
            buf.extend_from_slice(&s.octets());
            buf.extend_from_slice(&d.octets());
            buf.extend_from_slice(&(ulen as u32).to_be_bytes());
            buf.extend_from_slice(&[0, 0, 0, 17]);
            buf.extend_from_slice(&pkt[40..]);
            let csum = inet_csum(&buf);
            let csum = if csum == 0 { 0xffff } else { csum };
            pkt[46..48].copy_from_slice(&csum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

/// ICMP：echo request 本地生成 reply（tun 语义：ping 回复由 Xray 自身生成）；
/// 其余回目的不可达，避免客户端黑洞超时。非 ICMP 返回 `None`。
fn icmp_reply(pkt: &[u8], mtu: usize) -> Option<Vec<u8>> {
    match pkt.first().map(|b| b >> 4) {
        Some(4) if pkt.len() >= 28 && pkt[9] == 1 => {
            let ihl = ((pkt[0] & 0x0f) as usize) << 2;
            let total = ip_total_len(pkt);
            if ihl < 20 || total < ihl + 8 {
                return None;
            }
            let icmp = &pkt[ihl..total];
            let is_echo = icmp[0] == 8;
            let body_len = total - ihl - 8;
            // echo：原样回 id/seq/payload；其余：目的不可达（code 4 端口不可达）+ 原 IP 头 8 字节。
            let out_icmp_len = if is_echo { 8 + body_len } else { 8 + 20 + 8 };
            let out_total = 20 + out_icmp_len;
            if out_total > mtu {
                return None;
            }
            let mut out = vec![0u8; out_total];
            out[0] = 0x45;
            out[2..4].copy_from_slice(&(out_total as u16).to_be_bytes());
            out[8] = 64;
            out[9] = 1;
            out[12..16].copy_from_slice(&pkt[16..20]);
            out[16..20].copy_from_slice(&pkt[12..16]);
            let ipc = inet_csum(&out[..20]);
            out[10..12].copy_from_slice(&ipc.to_be_bytes());
            if is_echo {
                out[20] = 0; // echo reply
                out[21] = 0;
                out[24..28].copy_from_slice(&icmp[4..8]);
                out[28..28 + body_len].copy_from_slice(&icmp[8..8 + body_len]);
            } else {
                out[20] = 3; // destination unreachable
                out[21] = 4; // port unreachable
                out[28..28 + 20].copy_from_slice(&pkt[..20]);
                let copy = (total - ihl).min(8);
                out[48..48 + copy].copy_from_slice(&pkt[ihl..ihl + copy]);
            }
            out[22..24].copy_from_slice(&[0, 0]);
            let csum = inet_csum(&out[20..]);
            out[22..24].copy_from_slice(&csum.to_be_bytes());
            Some(out)
        }
        Some(6) if pkt.len() >= 48 && pkt[6] == 58 => {
            let total = ip_total_len(pkt);
            if total < 48 {
                return None;
            }
            let icmp = &pkt[40..total];
            let is_echo = icmp[0] == 128;
            let body_len = total - 40 - 8;
            let out_icmp_len = if is_echo { 8 + body_len } else { 8 + 40 + 8 };
            let out_total = 40 + out_icmp_len;
            if out_total > mtu {
                return None;
            }
            let mut out = vec![0u8; out_total];
            out[0] = 0x60;
            out[4..6].copy_from_slice(&(out_icmp_len as u16).to_be_bytes());
            out[6] = 58;
            out[7] = 64;
            out[8..24].copy_from_slice(&pkt[24..40]);
            out[24..40].copy_from_slice(&pkt[8..24]);
            if is_echo {
                out[40] = 129; // echo reply
                out[41] = 0;
                out[44..48].copy_from_slice(&icmp[4..8]);
                out[48..48 + body_len].copy_from_slice(&icmp[8..8 + body_len]);
            } else {
                out[40] = 1; // destination unreachable
                out[41] = 4; // port unreachable
                out[48..48 + 40].copy_from_slice(&pkt[..40]);
                let copy = (total - 40).min(8);
                out[88..88 + copy].copy_from_slice(&pkt[40..40 + copy]);
            }
            out[42..44].copy_from_slice(&[0, 0]);
            // ICMPv6 校验和带伪首部。
            let mut buf = Vec::with_capacity(40 + out_icmp_len);
            buf.extend_from_slice(&out[8..24]);
            buf.extend_from_slice(&out[24..40]);
            buf.extend_from_slice(&(out_icmp_len as u32).to_be_bytes());
            buf.extend_from_slice(&[0, 0, 0, 58]);
            buf.extend_from_slice(&out[40..]);
            let csum = inet_csum(&buf);
            out[42..44].copy_from_slice(&csum.to_be_bytes());
            Some(out)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 造一个 v4 TCP 段（校验和留 0：设备收包只算不验）。
    fn v4_tcp(
        src: SocketAddr,
        dst: SocketAddr,
        flags: u8,
        seq: u32,
        ack: u32,
        payload: &[u8],
    ) -> Vec<u8> {
        let (IpAddr::V4(s), IpAddr::V4(d)) = (src.ip(), dst.ip()) else {
            panic!("v4 only");
        };
        let total = 20 + 20 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&s.octets());
        p[16..20].copy_from_slice(&d.octets());
        p[20..22].copy_from_slice(&src.port().to_be_bytes());
        p[22..24].copy_from_slice(&dst.port().to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = 0x50;
        p[33] = flags;
        p[34..36].copy_from_slice(&65535u16.to_be_bytes());
        p[40..].copy_from_slice(payload);
        p
    }

    /// 完成三次握手：发 SYN → 等 SYN-ACK → 回 ACK，返回服务端初始序号 + 1。
    /// 栈要到 `Established` 才回调 `on_tcp`，所以必须先回 ACK 再等 flow。
    async fn complete_handshake(
        stack: &InboundStack,
        reply_rx: &mut mpsc::UnboundedReceiver<Vec<u8>>,
        client: SocketAddr,
        target: SocketAddr,
        seq: u32,
    ) -> u32 {
        stack.push(v4_tcp(client, target, 0x02, seq, 0, &[]));
        let syn_ack = tokio::time::timeout(std::time::Duration::from_secs(2), reply_rx.recv())
            .await
            .expect("应回 SYN-ACK")
            .expect("pkt");
        let l4 = 20;
        let server_seq = u32::from_be_bytes([
            syn_ack[l4 + 4],
            syn_ack[l4 + 5],
            syn_ack[l4 + 6],
            syn_ack[l4 + 7],
        ]);
        stack.push(v4_tcp(client, target, 0x10, seq + 1, server_seq + 1, &[]));
        server_seq + 1
    }

    fn v4_udp(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
        let (IpAddr::V4(s), IpAddr::V4(d)) = (src.ip(), dst.ip()) else {
            panic!("v4 only");
        };
        let ulen = 8 + payload.len();
        let total = 20 + ulen;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&s.octets());
        p[16..20].copy_from_slice(&d.octets());
        p[20..22].copy_from_slice(&src.port().to_be_bytes());
        p[22..24].copy_from_slice(&dst.port().to_be_bytes());
        p[24..26].copy_from_slice(&(ulen as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        p
    }

    fn v4_icmp_echo(
        src: SocketAddr,
        dst: SocketAddr,
        id: u16,
        seq: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let (IpAddr::V4(s), IpAddr::V4(d)) = (src.ip(), dst.ip()) else {
            panic!("v4 only");
        };
        let total = 20 + 8 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 1;
        p[12..16].copy_from_slice(&s.octets());
        p[16..20].copy_from_slice(&d.octets());
        p[20] = 8;
        p[21] = 0;
        p[24..26].copy_from_slice(&id.to_be_bytes());
        p[26..28].copy_from_slice(&seq.to_be_bytes());
        p[28..].copy_from_slice(payload);
        p
    }

    #[tokio::test]
    async fn tcp_syn_yields_flow_with_original_dst_and_reads_payload() {
        let (reply_tx, mut reply_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (flow_tx, mut flow_rx) = mpsc::unbounded_channel::<TcpFlow>();
        let stack = start(
            StackOpts::default(),
            reply_tx,
            Arc::new(move |f| {
                let _ = flow_tx.send(f);
            }),
            Arc::new(|_| {}),
        );

        let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 50000);
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 443);
        let server_seq = complete_handshake(&stack, &mut reply_rx, client, target, 1000).await;

        let mut flow = tokio::time::timeout(std::time::Duration::from_secs(2), flow_rx.recv())
            .await
            .expect("on_tcp 应被调用")
            .expect("flow");
        assert_eq!(flow.dst, target, "目标地址必须是客户端原始目的地址");
        assert_eq!(flow.src, client, "源地址必须是客户端地址");

        // 握手完成后客户端发数据；回包源地址/端口由栈改回目标视角。
        let l4 = 20;
        stack.push(v4_tcp(client, target, 0x18, 1001, server_seq, b"hello"));

        let mut buf = [0u8; 16];
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            flow.stream.read(&mut buf),
        )
        .await
        .expect("读超时")
        .expect("read");
        assert_eq!(&buf[..n], b"hello");

        // 回包必须看起来来自客户端原目标。
        flow.stream.write_all(b"world").await.expect("write");
        let out = tokio::time::timeout(std::time::Duration::from_secs(2), reply_rx.recv())
            .await
            .expect("应回数据")
            .expect("pkt");
        assert_eq!(&out[12..16], &[1, 2, 3, 4], "回包源地址应为目标地址");
        assert_eq!(&out[16..20], &[10, 0, 0, 2], "回包目的地址应为客户端地址");
        assert_eq!(
            u16::from_be_bytes([out[l4], out[l4 + 1]]),
            443,
            "回包源端口应为目标端口"
        );
    }

    #[tokio::test]
    async fn udp_flow_gets_payload_and_reply_is_spoofed_from_target() {
        let (reply_tx, mut reply_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (udp_tx, mut udp_rx) = mpsc::unbounded_channel::<UdpFlow>();
        let stack = start(
            StackOpts::default(),
            reply_tx,
            Arc::new(|_| {}),
            Arc::new(move |f| {
                let _ = udp_tx.send(f);
            }),
        );

        let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 53000);
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 53);
        stack.push(v4_udp(client, target, b"query"));

        let flow = tokio::time::timeout(std::time::Duration::from_secs(2), udp_rx.recv())
            .await
            .expect("on_udp 应被调用")
            .expect("flow");
        assert_eq!(flow.src, client);
        assert_eq!(flow.dst, target);
        assert_eq!(flow.payload, b"query");

        flow.reply.send(b"answer".to_vec());
        let out = tokio::time::timeout(std::time::Duration::from_secs(2), reply_rx.recv())
            .await
            .expect("应回 UDP 包")
            .expect("pkt");
        assert_eq!(&out[12..16], &[8, 8, 8, 8], "回包源地址应为目标地址");
        assert_eq!(&out[16..20], &[10, 0, 0, 2], "回包目的地址应为客户端");
        assert_eq!(u16::from_be_bytes([out[20], out[21]]), 53);
        assert_eq!(u16::from_be_bytes([out[22], out[23]]), 53000);
        assert_eq!(&out[28..], b"answer");
    }

    #[tokio::test]
    async fn icmp_echo_request_gets_local_reply() {
        let (reply_tx, mut reply_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let stack = start(
            StackOpts::default(),
            reply_tx,
            Arc::new(|_| {}),
            Arc::new(|_| {}),
        );
        let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 0);
        let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 0);
        stack.push(v4_icmp_echo(client, target, 0x1234, 7, b"ping"));

        let out = tokio::time::timeout(std::time::Duration::from_secs(2), reply_rx.recv())
            .await
            .expect("应回 echo reply")
            .expect("pkt");
        assert_eq!(out[20], 0, "type 应为 echo reply");
        assert_eq!(&out[12..16], &[1, 1, 1, 1], "回包源地址应为目标地址");
        assert_eq!(u16::from_be_bytes([out[24], out[25]]), 0x1234);
        assert_eq!(u16::from_be_bytes([out[26], out[27]]), 7);
        assert_eq!(&out[28..], b"ping");
    }

    #[tokio::test]
    async fn max_flows_caps_concurrent_tcp_flows() {
        let (reply_tx, mut reply_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (flow_tx, mut flow_rx) = mpsc::unbounded_channel::<TcpFlow>();
        let stack = start(
            StackOpts {
                max_flows: 2,
                ..StackOpts::default()
            },
            reply_tx,
            Arc::new(move |f| {
                let _ = flow_tx.send(f);
            }),
            Arc::new(|_| {}),
        );
        for i in 0..4u16 {
            let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 50000 + i);
            let target = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 443);
            complete_handshake(&stack, &mut reply_rx, client, target, 1000).await;
        }
        let first = tokio::time::timeout(std::time::Duration::from_secs(2), flow_rx.recv())
            .await
            .expect("至少一条流")
            .expect("flow");
        drop(first);
        let second = tokio::time::timeout(std::time::Duration::from_secs(2), flow_rx.recv())
            .await
            .expect("第二条流")
            .expect("flow");
        drop(second);
        // 第三条应被 max_flows 挡住（短时间内不再回调）。
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(300), flow_rx.recv())
                .await
                .is_err(),
            "max_flows=2 时不应出现第三条流"
        );
    }

    #[test]
    fn build_udp_packet_respects_mtu() {
        let from = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 53);
        let to = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 53000);
        assert!(build_udp_packet(from, to, &[0u8; 10], 1500).is_some());
        assert!(build_udp_packet(from, to, &[0u8; 2000], 1500).is_none());
    }

    #[test]
    fn inet_csum_known_vectors_and_odd_length() {
        // 空数据校验和为全 1
        assert_eq!(inet_csum(&[]), 0xFFFF);
        // RFC 1071 经典向量
        assert_eq!(
            inet_csum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
            0x220d
        );
        // 奇数长度末字节按高字节补零
        assert_eq!(inet_csum(&[0x00, 0x01, 0x02]), 0xFDFE);
    }

    #[test]
    fn ip_total_len_v4_v6_and_fallback() {
        let client: SocketAddr = "10.0.0.1:1234".parse().unwrap();
        let target: SocketAddr = "192.168.1.1:443".parse().unwrap();
        let p = v4_tcp(client, target, 0x02, 1, 0, &[1, 2, 3]);
        assert_eq!(ip_total_len(&p), 43);

        // v4 总长度字段非法（<20）回退实际长度
        let mut bad = p.clone();
        bad[2..4].copy_from_slice(&10u16.to_be_bytes());
        assert_eq!(ip_total_len(&bad), p.len());
        // 总长度字段大于实际长度也回退
        let mut over = p.clone();
        over[2..4].copy_from_slice(&1000u16.to_be_bytes());
        assert_eq!(ip_total_len(&over), p.len());

        // v6：40 字节固定头 + payload 长度
        let mut v6 = vec![0u8; 40 + 5];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&5u16.to_be_bytes());
        assert_eq!(ip_total_len(&v6), 45);

        // 非 IP / 过短包回退自身长度
        assert_eq!(ip_total_len(&[0x00; 40]), 40);
        assert_eq!(ip_total_len(&[0x45, 0x00, 0x00]), 3);
    }

    #[test]
    fn tcp_parts_v4_syn_ack_and_reject() {
        let client: SocketAddr = "10.0.0.1:1234".parse().unwrap();
        let target: SocketAddr = "192.168.1.1:443".parse().unwrap();

        let syn = v4_tcp(client, target, 0x02, 100, 0, &[]);
        let (s, d, is_syn, l4) = tcp_parts(&syn).unwrap();
        assert_eq!(s, client);
        assert_eq!(d, target);
        assert!(is_syn);
        assert_eq!(l4, 20);

        let ack = v4_tcp(client, target, 0x10, 100, 101, &[]);
        let (_, _, is_syn, _) = tcp_parts(&ack).unwrap();
        assert!(!is_syn);

        // 非 TCP（UDP）与过短包返回 None
        let udp = v4_udp(client, target, b"x");
        assert!(tcp_parts(&udp).is_none());
        assert!(tcp_parts(&[0x45; 30]).is_none());
    }

    #[test]
    fn tcp_parts_v6_parses_addresses_and_ports() {
        let mut p = vec![0u8; 60];
        p[0] = 0x60;
        p[6] = 6;
        p[7] = 64;
        p[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p[40..42].copy_from_slice(&1234u16.to_be_bytes());
        p[42..44].copy_from_slice(&443u16.to_be_bytes());
        p[53] = 0x02; // SYN
        let (s, d, is_syn, l4) = tcp_parts(&p).unwrap();
        assert_eq!(s, "[2001:db8::1]:1234".parse::<SocketAddr>().unwrap());
        assert_eq!(d, "[2001:db8::2]:443".parse::<SocketAddr>().unwrap());
        assert!(is_syn);
        assert_eq!(l4, 40);
    }

    #[test]
    fn to_std_ip_maps_smoltcp_v4_v6() {
        assert_eq!(
            to_std_ip(IpAddress::Ipv4(Ipv4Address::new(192, 168, 1, 1))),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(
            to_std_ip(IpAddress::Ipv6(smoltcp::wire::Ipv6Address::new(
                0x2001, 0x0db8, 0, 0, 0, 0, 0, 1
            ))),
            IpAddr::V6(Ipv6Addr::from([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
            ]))
        );
    }

    #[test]
    fn rewrite_dport_changes_port_and_ignores_non_tcp() {
        let client: SocketAddr = "10.0.0.1:1234".parse().unwrap();
        let target: SocketAddr = "192.168.1.1:443".parse().unwrap();
        let mut p = v4_tcp(client, target, 0x02, 1, 0, &[]);
        rewrite_dport(&mut p, 8080);
        let (_, d, _, _) = tcp_parts(&p).unwrap();
        assert_eq!(d.port(), 8080);

        // 非 TCP 包直接返回，内容不变
        let mut u = v4_udp(client, target, b"hi");
        let before = u.clone();
        rewrite_dport(&mut u, 9999);
        assert_eq!(u, before);
    }

    #[test]
    fn fix_tcp_checksum_makes_ip_and_tcp_checksums_self_consistent() {
        let client: SocketAddr = "10.0.0.1:1234".parse().unwrap();
        let target: SocketAddr = "192.168.1.1:443".parse().unwrap();
        let mut p = v4_tcp(client, target, 0x02, 100, 0, &[1, 2, 3, 4]);
        fix_tcp_checksum(&mut p);

        // IP 头校验和自洽
        assert_eq!(inet_csum(&p[..20]), 0);

        // 伪头 + TCP 段（含已填校验和）整体校验和为 0
        let total = ip_total_len(&p);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&p[12..20]);
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&((total - 20) as u16).to_be_bytes());
        pseudo.extend_from_slice(&p[20..total]);
        assert_eq!(inet_csum(&pseudo), 0);
    }

    #[test]
    fn udp_parts_v4_v6_and_reject() {
        let client: SocketAddr = "10.0.0.1:1234".parse().unwrap();
        let target: SocketAddr = "192.168.1.1:53".parse().unwrap();

        let p = v4_udp(client, target, b"hello");
        let (s, d, payload) = udp_parts(&p).unwrap();
        assert_eq!(s, client);
        assert_eq!(d, target);
        assert_eq!(payload, b"hello");

        // 非 UDP 与过短包
        assert!(udp_parts(&v4_tcp(client, target, 0x02, 1, 0, &[])).is_none());
        assert!(udp_parts(&[0x45; 20]).is_none());

        // v6 UDP
        let mut p6 = vec![0u8; 48 + 5];
        p6[0] = 0x60;
        p6[4..6].copy_from_slice(&13u16.to_be_bytes());
        p6[6] = 17;
        p6[7] = 64;
        p6[8..24].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p6[24..40].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        p6[40..42].copy_from_slice(&1234u16.to_be_bytes());
        p6[42..44].copy_from_slice(&53u16.to_be_bytes());
        p6[44..46].copy_from_slice(&13u16.to_be_bytes());
        p6[48..53].copy_from_slice(b"hello");
        let (s6, d6, pl6) = udp_parts(&p6).unwrap();
        assert_eq!(s6, "[2001:db8::1]:1234".parse::<SocketAddr>().unwrap());
        assert_eq!(d6, "[2001:db8::2]:53".parse::<SocketAddr>().unwrap());
        assert_eq!(pl6, b"hello");
    }
}

#[cfg(test)]
mod icmp_reply_tests {
    use super::*;

    /// 造一个 v4 ICMP 报文（校验和留 0：`icmp_reply` 只算不验）。
    fn v4_icmp(kind: u8, code: u8, id: u16, seq: u16, payload: &[u8]) -> Vec<u8> {
        let mut icmp = vec![kind, code, 0, 0];
        icmp.extend_from_slice(&id.to_be_bytes());
        icmp.extend_from_slice(&seq.to_be_bytes());
        icmp.extend_from_slice(payload);
        let total = 20 + icmp.len();
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 1;
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt.extend_from_slice(&icmp);
        pkt
    }

    /// 造一个 v6 ICMPv6 报文（40 字节固定头 + ICMPv6）。
    fn v6_icmp(kind: u8, code: u8, payload: &[u8]) -> Vec<u8> {
        let mut icmp = vec![kind, code, 0, 0, 0x12, 0x34, 0x00, 0x01];
        icmp.extend_from_slice(payload);
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(icmp.len() as u16).to_be_bytes());
        pkt[6] = 58;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pkt[24..40].copy_from_slice(&[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        pkt.extend_from_slice(&icmp);
        pkt
    }

    #[test]
    fn v4_echo_becomes_echo_reply() {
        let pkt = v4_icmp(8, 0, 0x1234, 0x0007, b"hello");
        let out = icmp_reply(&pkt, 1500).expect("应当回包");
        assert_eq!(out.len(), 20 + 8 + 5);
        assert_eq!(out[0], 0x45);
        assert_eq!(out[8], 64);
        assert_eq!(out[9], 1);
        // 源/目的互换。
        assert_eq!(&out[12..16], &pkt[16..20]);
        assert_eq!(&out[16..20], &pkt[12..16]);
        // IP 与 ICMP 校验和自洽（含校验和字段再算为 0）。
        assert_eq!(inet_csum(&out[..20]), 0);
        assert_eq!(inet_csum(&out[20..]), 0);
        assert_eq!(out[20], 0);
        assert_eq!(&out[24..28], &pkt[24..28]);
        assert_eq!(&out[28..], b"hello");
    }

    #[test]
    fn v4_non_echo_becomes_port_unreachable() {
        // 非 echo 请求（如 UDP 触发的 icmp 回包）走目的不可达 code 4。
        let pkt = v4_icmp(3, 1, 0, 0, &[0u8; 6]);
        let out = icmp_reply(&pkt, 1500).expect("应当回包");
        assert_eq!(out.len(), 20 + 8 + 20 + 8);
        assert_eq!(out[20], 3);
        assert_eq!(out[21], 4);
        assert_eq!(inet_csum(&out[..20]), 0);
        assert_eq!(inet_csum(&out[20..]), 0);
        // 内嵌原 IP 头与 8 字节负载。
        assert_eq!(&out[28..48], &pkt[..20]);
        assert_eq!(&out[48..], &pkt[20..28]);
    }

    #[test]
    fn v4_returns_none_when_it_does_not_fit_or_not_icmp() {
        let pkt = v4_icmp(8, 0, 1, 1, b"0123456789");
        // 需要 20 + 8 + 10 = 38 字节，MTU 37 放不下。
        assert!(icmp_reply(&pkt, 37).is_none());
        assert!(icmp_reply(&pkt, 38).is_some());
        // 非 ICMP 协议号、过短包、非 IP 版本都直接放弃。
        let mut tcp_like = pkt.clone();
        tcp_like[9] = 6;
        assert!(icmp_reply(&tcp_like, 1500).is_none());
        assert!(icmp_reply(&pkt[..27], 1500).is_none());
        let mut bad_ihl = pkt.clone();
        bad_ihl[0] = 0x44; // ihl = 16 → 64 > total
        assert!(icmp_reply(&bad_ihl, 1500).is_none());
    }

    #[test]
    fn v6_echo_becomes_echo_reply_with_pseudo_header_checksum() {
        let pkt = v6_icmp(128, 0, b"abc");
        let out = icmp_reply(&pkt, 1500).expect("应当回包");
        assert_eq!(out.len(), 40 + 8 + 3);
        assert_eq!(out[0], 0x60);
        assert_eq!(out[6], 58);
        assert_eq!(out[7], 64);
        // 地址互换。
        assert_eq!(&out[8..24], &pkt[24..40]);
        assert_eq!(&out[24..40], &pkt[8..24]);
        assert_eq!(out[40], 129);
        assert_eq!(&out[44..48], &pkt[44..48]);
        assert_eq!(&out[48..], b"abc");
        // 伪首部 + ICMPv6 再算校验和应为 0。
        let mut buf = Vec::new();
        buf.extend_from_slice(&out[8..24]);
        buf.extend_from_slice(&out[24..40]);
        buf.extend_from_slice(&((out.len() - 40) as u32).to_be_bytes());
        buf.extend_from_slice(&[0, 0, 0, 58]);
        buf.extend_from_slice(&out[40..]);
        assert_eq!(inet_csum(&buf), 0);
    }

    #[test]
    fn v6_non_echo_becomes_port_unreachable() {
        let pkt = v6_icmp(1, 4, &[0u8; 4]);
        let out = icmp_reply(&pkt, 1500).expect("应当回包");
        assert_eq!(out.len(), 40 + 8 + 40 + 8);
        assert_eq!(out[40], 1);
        assert_eq!(out[41], 4);
        assert_eq!(&out[48..88], &pkt[..40]);
        assert_eq!(&out[88..], &pkt[40..48]);
        // MTU 不足时放弃。
        assert!(icmp_reply(&pkt, out.len() - 1).is_none());
    }
}
