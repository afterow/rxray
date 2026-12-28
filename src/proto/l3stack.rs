//! TUN / WireGuard 入站共用的 L3 数据面：smoltcp 用户态栈 + dispatcher 接线。
//!
//! 入站侧（TUN 设备读出的 IP 包 / WireGuard 解密出的内层 IP 包）调用 `L3Handle::inject`；
//! 栈按协议分流：
//! - **TCP**：smoltcp 接住（按连接做端口 NAT，与 `masque_netstack` 同构），建连后用
//!   `dispatch_stream` 走完整的路由 / 出站选择 / access 日志；回包在出栈前由 NAT 改回
//!   客户端眼里的目标地址。地址元数据（`conn_ips` / `client_addrs`）传真实内层地址，
//!   避免路由脚本拿到 0.0.0.0（TCP 地址元数据问题）。
//! - **UDP**：不进 smoltcp，手动解析后按五元组建会话，`resolve` → 出站 UDP 或本地直连；
//!   每条会话独立任务，空闲超时自删（UDP 会话清理问题）。
//! - **ICMP echo**：目的地址是本端地址时直接构造 echo reply 回给调用方（不进 dispatcher），
//!   让 `ping 本端隧道地址` 可用。
//!
//! 栈产出的回包（完整 IP 包）经 `reply_rx` 交回调用方：TUN 写设备、WireGuard 按回包
//! 目的地址选 peer 加密。

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpCidr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::util::lockok::LockOk;
use crate::*;

const BUFSZ: usize = 64 * 1024;
const MAX_TCP_FLOWS: usize = 1024;
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

// ---------------------------------------------------------------------------
// smoltcp 用户态设备（与 masque_netstack 同构）
// ---------------------------------------------------------------------------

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
    fn receive(&mut self, _t: SmolInstant) -> Option<(RxTok, TxTok<'_>)> {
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
    fn transmit(&mut self, _t: SmolInstant) -> Option<TxTok<'_>> {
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
        caps.checksum.ipv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum.tcp = smoltcp::phy::Checksum::Tx;
        caps.checksum.udp = smoltcp::phy::Checksum::Tx;
        caps.checksum.icmpv4 = smoltcp::phy::Checksum::Tx;
        caps.checksum.icmpv6 = smoltcp::phy::Checksum::Tx;
        caps
    }
}

// ---------------------------------------------------------------------------
// TCP 连接级 NAT（与 masque_netstack 同构）
// ---------------------------------------------------------------------------

/// 一条 TCP 流的原始五元组（客户端视角）：
/// 合成端口 → 客户端源地址 + 客户端眼里的目标地址。
///
/// 客户端源 IP 必须单独记下来：IPv6 入包在 `prepare_tcp` 里会被改写成接口地址，
/// 之后从 smoltcp socket 的 `remote_endpoint()` 只能读到改写后的地址，
/// 路由脚本 / access 日志就会拿到假的源 IP（TCP 地址元数据问题）。
#[derive(Clone, Copy, Debug)]
struct FlowOrigin {
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
}

struct TcpNat {
    dst: HashMap<u16, SocketAddr>,
    origin: HashMap<u16, FlowOrigin>,
    forward: HashMap<(IpAddr, u16, IpAddr, u16), u16>,
}

// ---------------------------------------------------------------------------
// 栈配置 / 句柄
// ---------------------------------------------------------------------------

pub struct L3Config {
    pub mtu: usize,
    /// 本端隧道地址（ICMP echo 应答目标 + smoltcp 接口地址锚点）。
    pub local_addrs: Vec<IpAddr>,
    pub inbound_tag: String,
}

#[derive(Clone)]
pub struct L3Handle {
    inject_tx: mpsc::UnboundedSender<Vec<u8>>,
}
impl L3Handle {
    pub fn inject(&self, pkt: Vec<u8>) {
        let _ = self.inject_tx.send(pkt);
    }
}

/// 启动 L3 栈。返回 (注入句柄, 回包接收端)。
pub fn start(ctx: Arc<Ctx>, cfg: L3Config) -> (L3Handle, mpsc::UnboundedReceiver<Vec<u8>>) {
    let (inject_tx, inject_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (reply_tx, reply_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(run_stack(ctx, cfg, inject_rx, reply_tx));
    (L3Handle { inject_tx }, reply_rx)
}

// ---------------------------------------------------------------------------
// Core：smoltcp 状态（线程内由 Mutex 保护，与 masque_netstack 同构）
// ---------------------------------------------------------------------------

struct Core {
    iface: Interface,
    sockets: SocketSet<'static>,
    dev: Dev,
    tcp_ports: HashMap<u16, SocketHandle>,
    tcp_flowing: HashMap<u16, bool>,
    tcp_nat: Arc<Mutex<TcpNat>>,
    next_synth: u16,
    local_v4: Option<smoltcp::wire::Ipv4Address>,
    local_v6: Option<smoltcp::wire::Ipv6Address>,
}

impl Core {
    fn new(
        mtu: usize,
        local_v4: Option<smoltcp::wire::Ipv4Address>,
        local_v6: Option<smoltcp::wire::Ipv6Address>,
    ) -> Self {
        // `tun` / `wireguard` 入站没有「本端隧道地址」配置（官方同样只建设备，地址与
        // 路由交给用户侧的 `ip`），但 smoltcp 需要一个本机地址当锚点：地址集合为空时
        // AnyIP 校验（`process_ipv4`）要求「目的地址命中路由且网关是本机地址」，
        // 两个条件都不成立，**入包会被静默丢弃、回包也无路可出**，接口再也没活干。
        // 这里补一对固定锚点并挂默认路由；真实源/目的地址由 NAT 记录，出包时
        // `rewrite_source_tcp` 会把源地址复原成客户端原本要连的目标地址。
        let synthetic = local_v4.is_none() && local_v6.is_none();
        let local_v4 = local_v4.or(if synthetic {
            Some(smoltcp::wire::Ipv4Address::new(10, 0, 0, 1))
        } else {
            None
        });
        let local_v6 = local_v6.or(if synthetic {
            Some(smoltcp::wire::Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 1))
        } else {
            None
        });
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = 0x5eed_1234;
        let mut dev = Dev {
            rx: VecDeque::new(),
            tx: VecDeque::new(),
            mtu,
        };
        let mut iface = Interface::new(cfg, &mut dev, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            if let Some(v4) = local_v4 {
                let _ = addrs.push(IpCidr::new(smoltcp::wire::IpAddress::Ipv4(v4), 24));
            }
            if let Some(v6) = local_v6 {
                let _ = addrs.push(IpCidr::new(smoltcp::wire::IpAddress::Ipv6(v6), 64));
            }
        });
        iface.set_any_ip(true);
        if let Some(v4) = local_v4 {
            let _ = iface.routes_mut().add_default_ipv4_route(v4);
        }
        if let Some(v6) = local_v6 {
            let _ = iface.routes_mut().add_default_ipv6_route(v6);
        }
        Core {
            iface,
            sockets: SocketSet::new(Vec::new()),
            dev,
            tcp_ports: HashMap::new(),
            tcp_flowing: HashMap::new(),
            tcp_nat: Arc::new(Mutex::new(TcpNat {
                dst: HashMap::new(),
                origin: HashMap::new(),
                forward: HashMap::new(),
            })),
            next_synth: 20000,
            local_v4,
            local_v6,
        }
    }

    fn poll(&mut self) {
        let _ = self
            .iface
            .poll(SmolInstant::now(), &mut self.dev, &mut self.sockets);
    }

    fn gc_closed(&mut self) {
        let dead: Vec<(u16, SocketHandle)> = self
            .tcp_ports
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
            self.tcp_ports.remove(&port);
            self.tcp_flowing.remove(&port);
            self.sockets.remove(h);
            let mut n = self.tcp_nat.lock_ok();
            if let Some(o) = n.origin.remove(&port) {
                n.forward
                    .remove(&(o.src_ip, o.src_port, o.dst_ip, o.dst_port));
            }
            n.dst.remove(&port);
        }
    }

    /// 预处理一个 IP 包：
    /// - TCP：分配/查找合成端口、改写目的端口（v6 改目的地址），返回 true 表示应入栈；
    /// - 非 TCP：返回 true（交给上层决定是否入栈；UDP/ICMP 由 run_stack 旁路处理）。
    fn prepare_tcp(&mut self, pkt: &mut [u8]) -> bool {
        let Some((sport, dport, is_syn, dst, _, src)) = tcp_parts(pkt) else {
            return true;
        };
        let key = (src, sport, dst.ip(), dport);
        let synth = {
            let mut n = self.tcp_nat.lock_ok();
            match n.forward.get(&key).copied() {
                Some(s) => s,
                None => {
                    if !is_syn {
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
                    n.origin.insert(
                        s,
                        FlowOrigin {
                            src_ip: src,
                            src_port: sport,
                            dst_ip: dst.ip(),
                            dst_port: dport,
                        },
                    );
                    n.dst.insert(s, dst);
                    s
                }
            }
        };
        rewrite_dport(pkt, synth);
        if pkt[0] >> 4 == 6 {
            if let Some(v6) = self.local_v6 {
                if pkt[24..40] != v6.0 {
                    pkt[24..40].copy_from_slice(&v6.0);
                    fix_tcp_checksum(pkt);
                }
            }
        }
        self.ensure_port(synth);
        true
    }

    fn ensure_port(&mut self, port: u16) {
        if self.tcp_ports.contains_key(&port) {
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
        self.tcp_ports.insert(port, h);
    }

    fn take_ready_flows(&mut self) -> Vec<(u16, SocketHandle, SocketAddr)> {
        let mut out = Vec::new();
        for (port, h) in self.tcp_ports.iter() {
            if out.len() + self.tcp_flowing.len() >= MAX_TCP_FLOWS {
                break;
            }
            if self.tcp_flowing.get(port).copied().unwrap_or(false) {
                continue;
            }
            let s = self.sockets.get_mut::<tcp::Socket>(*h);
            if !matches!(s.state(), tcp::State::Established | tcp::State::CloseWait) {
                continue;
            }
            let (Some(_local), Some(_remote)) = (s.local_endpoint(), s.remote_endpoint()) else {
                continue;
            };
            let dst = self
                .tcp_nat
                .lock()
                .unwrap()
                .dst
                .get(port)
                .copied()
                .unwrap_or_else(|| SocketAddr::new(to_std_ip(_local.addr), _local.port));
            self.tcp_flowing.insert(*port, true);
            out.push((*port, *h, dst));
        }
        out
    }

    fn has_port(&self, port: u16) -> bool {
        self.tcp_ports.contains_key(&port)
    }
    /// 句柄是否还活着。`run_stack` 的 `gc_closed` 会删掉已关闭的 socket，
    /// 而搬运任务在 `.await` 期间可能被回收，之后再按旧句柄取 socket
    /// （`SocketSet::get` 对失效句柄是 panic）就会打死整个任务。
    fn socket_alive(&self, port: u16, h: SocketHandle) -> bool {
        self.tcp_ports.get(&port) == Some(&h)
    }
    fn close_socket(&mut self, port: u16, h: SocketHandle) {
        if self.socket_alive(port, h) {
            self.sockets.get_mut::<tcp::Socket>(h).close();
        }
    }
    fn peer_half_closed(&self, port: u16, h: SocketHandle) -> bool {
        if !self.socket_alive(port, h) {
            return false;
        }
        matches!(
            self.sockets.get::<tcp::Socket>(h).state(),
            tcp::State::CloseWait | tcp::State::Closing | tcp::State::LastAck | tcp::State::Closed
        )
    }
    fn peer_half_closed_drained(&self, port: u16, h: SocketHandle) -> bool {
        self.peer_half_closed(port, h) && !self.sockets.get::<tcp::Socket>(h).can_recv()
    }
    fn recv_from_client(&mut self, port: u16, h: SocketHandle, max: usize) -> Option<Vec<u8>> {
        if !self.socket_alive(port, h) {
            return None;
        }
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
    /// 返回 `None` 表示该连接已经被回收（调用方应结束搬运任务），
    /// 与「缓冲区满、暂时发不出去」的 `Some(0)` 区分开。
    fn send_to_client(&mut self, port: u16, h: SocketHandle, data: &[u8]) -> Option<usize> {
        if !self.socket_alive(port, h) {
            return None;
        }
        Some(
            self.sockets
                .get_mut::<tcp::Socket>(h)
                .send_slice(data)
                .unwrap_or(0),
        )
    }
}

// ---------------------------------------------------------------------------
// UDP 会话（五元组 → 独立任务）
// ---------------------------------------------------------------------------

type UdpKey = (IpAddr, u16, IpAddr, u16); // src_ip, src_port, dst_ip, dst_port

struct UdpFlows {
    /// key → (代次, 收包口)。代次用来避免「旧任务退出时删掉新会话」：
    /// 同一条五元组在旧任务收尾期间可能已经建了新会话，旧任务只能删自己那一代。
    map: HashMap<UdpKey, (u64, mpsc::UnboundedSender<Vec<u8>>)>,
    next_id: u64,
}

impl UdpFlows {
    /// 只在当前表项仍是 `id` 这一代时才移除，返回是否真删掉了。
    fn remove_if(&mut self, key: &UdpKey, id: u64) -> bool {
        match self.map.get(key) {
            Some((cur, _)) if *cur == id => {
                self.map.remove(key);
                true
            }
            _ => false,
        }
    }
}

/// UDP 会话出站侧拆成互不借用冲突的句柄：
/// - `direct`：直连时的 `Arc<UdpSocket>`（send/recv 都是 `&self`）；
/// - `proxy_tx` / `proxy_rx`：代理出站的发送/接收端，分别归 inbox 臂与回包臂持有。
struct UdpOutbound {
    direct: Option<Arc<tokio::net::UdpSocket>>,
    proxy_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    proxy_rx: Option<mpsc::UnboundedReceiver<Vec<u8>>>,
}

async fn run_udp_flow(
    ctx: Arc<Ctx>,
    tag: String,
    key: UdpKey,
    flow_id: u64,
    mut inbox: mpsc::UnboundedReceiver<Vec<u8>>,
    reply_tx: mpsc::UnboundedSender<Vec<u8>>,
    flows: Arc<Mutex<UdpFlows>>,
) {
    let (src_ip, src_port, dst_ip, dst_port) = key;
    let host = dst_ip.to_string();
    // 解析目标：直连本地 socket，或经出站 UDP。
    let mut req = socks::Request {
        host: host.clone(),
        port: dst_port,
        cmd: 3,
        socks4: false,
        user: None,
    };
    let outbound = match ctx.resolve(&mut req, &tag, "udp").await {
        Target::Proxy(p) => {
            match tokio::time::timeout(
                Duration::from_secs(10),
                crate::app::udp::open_udp_outbound(&p, &host, dst_port, &tag, None),
            )
            .await
            {
                Ok(Ok(o)) => {
                    let (tx, rx, _) = o.into_parts();
                    Some(UdpOutbound {
                        direct: None,
                        proxy_tx: Some(tx),
                        proxy_rx: Some(rx),
                    })
                }
                _ => None,
            }
        }
        // socks 出站承载 UDP 目标：官方 `proxy/socks/client.go` 对 UDP 自动切
        // `cmd=3`（UDP ASSOCIATE）。走与代理出站同一条 `open_socks_udp_stream`，
        // 避免以前落到下面的「直连」兜底：那会把内层报文直接 UDP 发往目标地址，
        // 等于绕过出站（wireguard 入站打公网目标时表现为无回包、无任何日志）。
        Target::Misc(MiscOutbound::Socks { addr, user, pass, .. }, _) => {
            match tokio::time::timeout(
                Duration::from_secs(10),
                crate::app::udp::open_socks_udp_stream(
                    &addr,
                    user.as_deref(),
                    pass.as_deref(),
                    &host,
                    dst_port,
                ),
            )
            .await
            {
                Ok(Ok(o)) => {
                    let (tx, rx, _) = o.into_parts();
                    Some(UdpOutbound {
                        direct: None,
                        proxy_tx: Some(tx),
                        proxy_rx: Some(rx),
                    })
                }
                _ => None,
            }
        }
        Target::Block
        | Target::BlockDelay(_)
        | Target::MissingTag(_)
        | Target::Misc(MiscOutbound::Blackhole { .. }, _)
        // http 出站没有 UDP 数据面（官方 `proxy/http` 同样不支持）。
        | Target::Misc(MiscOutbound::Http { .. }, _) => None,
        Target::Direct | Target::DirectTag(_) | Target::Misc(..) => {
            // 直连：按目标族绑定本地 socket 并 connect。
            let bind = if dst_ip.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            match tokio::net::UdpSocket::bind(bind).await {
                Ok(s) => {
                    if s.connect(SocketAddr::new(dst_ip, dst_port)).await.is_ok() {
                        Some(UdpOutbound {
                            direct: Some(Arc::new(s)),
                            proxy_tx: None,
                            proxy_rx: None,
                        })
                    } else {
                        None
                    }
                }
                Err(_) => None,
            }
        }
    };
    let Some(out) = outbound else {
        let _ = flows.lock_ok().remove_if(&key, flow_id);
        return;
    };
    let UdpOutbound {
        direct,
        proxy_tx,
        mut proxy_rx,
    } = out;

    let mut last = Instant::now();
    let mut buf = vec![0u8; 65536];
    loop {
        // 空闲超时：防会话/端口泄漏。
        if last.elapsed() > UDP_IDLE_TIMEOUT {
            break;
        }
        tokio::select! {
            p = inbox.recv() => {
                let Some(p) = p else { break };
                last = Instant::now();
                let ok = if let Some(s) = &direct {
                    s.send(&p).await.is_ok()
                } else if let Some(tx) = &proxy_tx {
                    tx.send(p).is_ok()
                } else {
                    false
                };
                if !ok { break; }
            }
            data = async {
                if let Some(s) = &direct {
                    s.recv(&mut buf).await.ok().map(|n| buf[..n].to_vec())
                } else if let Some(rx) = &mut proxy_rx {
                    rx.recv().await
                } else {
                    None
                }
            } => {
                let Some(data) = data else { break };
                last = Instant::now();
                let reply = build_udp_reply(src_ip, src_port, dst_ip, dst_port, &data);
                if reply_tx.send(reply).is_err() { break; }
            }
            _ = tokio::time::sleep(Duration::from_secs(1)) => {}
        }
    }
    let _ = flows.lock_ok().remove_if(&key, flow_id);
}

// ---------------------------------------------------------------------------
// 主循环
// ---------------------------------------------------------------------------

async fn run_stack(
    ctx: Arc<Ctx>,
    cfg: L3Config,
    mut inject_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    reply_tx: mpsc::UnboundedSender<Vec<u8>>,
) {
    let local_v4 = cfg.local_addrs.iter().find_map(|a| match a {
        IpAddr::V4(v) => Some(smoltcp::wire::Ipv4Address::from(*v)),
        _ => None,
    });
    let local_v6 = cfg.local_addrs.iter().find_map(|a| match a {
        IpAddr::V6(v) => Some(smoltcp::wire::Ipv6Address::from(*v)),
        _ => None,
    });
    let local_set: HashSet<IpAddr> = cfg.local_addrs.iter().copied().collect();
    let tag = cfg.inbound_tag.clone();
    let core = Arc::new(Mutex::new(Core::new(cfg.mtu.max(576), local_v4, local_v6)));
    let udp_flows = Arc::new(Mutex::new(UdpFlows {
        map: HashMap::new(),
        next_id: 1,
    }));
    let mut tick = tokio::time::interval(Duration::from_millis(5));

    loop {
        tick.tick().await;
        // 1. 注入的包：ICMP 本地 echo 直接回；UDP 旁路；TCP 入栈。
        while let Ok(mut pkt) = inject_rx.try_recv() {
            if let Some(reply) = icmp_echo_reply(&pkt, &local_set) {
                let _ = reply_tx.send(reply);
                continue;
            }
            if let Some((src_ip, src_port, dst_ip, dst_port, payload, total)) = udp_parts(&pkt) {
                let key: UdpKey = (src_ip, src_port, dst_ip, dst_port);
                let sender = {
                    let mut f = udp_flows.lock_ok();
                    match f.map.get(&key) {
                        Some((_, s)) => Some(s.clone()),
                        None => {
                            let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
                            let flow_id = f.next_id;
                            f.next_id = f.next_id.wrapping_add(1);
                            f.map.insert(key, (flow_id, tx.clone()));
                            // 首包先存下来，任务起来后再发。
                            let ctx = ctx.clone();
                            let tag = tag.clone();
                            let reply_tx = reply_tx.clone();
                            let flows = udp_flows.clone();
                            tokio::spawn(run_udp_flow(ctx, tag, key, flow_id, rx, reply_tx, flows));
                            Some(tx)
                        }
                    }
                };
                if let Some(s) = sender {
                    let _ = s.send(pkt[payload..total].to_vec());
                }
                continue;
            }
            let mut c = core.lock_ok();
            if c.prepare_tcp(&mut pkt) {
                c.dev.rx.push_back(pkt);
            }
        }

        // 2. 驱动 smoltcp，回收已关闭连接，取走回包。
        let out: Vec<Vec<u8>> = {
            let mut c = core.lock_ok();
            c.poll();
            c.gc_closed();
            c.dev.tx.drain(..).collect()
        };
        for mut pkt in out {
            rewrite_source_tcp(&mut pkt, &core.lock_ok().tcp_nat);
            let _ = reply_tx.send(pkt);
        }

        // 3. 已建连的 TCP：交给 dispatcher 搬运。
        let ready = {
            let mut c = core.lock_ok();
            c.take_ready_flows()
        };
        for (port, h, dst) in ready {
            let ctx = ctx.clone();
            let tag = tag.clone();
            let core = core.clone();
            tokio::spawn(async move {
                if let Err(e) = pump_tcp_flow(ctx, tag, core, port, h, dst).await {
                    eprintln!("rxray: l3 tcp flow {dst}: {e}");
                }
            });
        }
    }
}

// ---------------------------------------------------------------------------
// TCP 流 ↔ dispatcher（duplex 桥接）
// ---------------------------------------------------------------------------

async fn pump_tcp_flow(
    ctx: Arc<Ctx>,
    tag: String,
    core: Arc<Mutex<Core>>,
    port: u16,
    h: SocketHandle,
    dst: SocketAddr,
) -> std::io::Result<()> {
    // 地址元数据全部取 NAT 里记下的原始五元组：
    // - `conn_ips.0`（本端）= 客户端原本要连的目标地址（隧道里的对端）；
    // - `conn_ips.1`（客户端源）= 内层报文的真实源地址。
    // 不能从 smoltcp socket 的 remote_endpoint 取源地址：IPv6 入包在 `prepare_tcp`
    // 里已被改写成接口地址，那样路由脚本会拿到假源 IP（TCP 地址元数据问题）。
    let origin = {
        let cg = core.lock_ok();
        let nat = cg.tcp_nat.lock_ok();
        nat.origin.get(&port).copied()
    };
    let (local_ip, client_src_ip, client_src_port) = match origin {
        Some(o) => (Some(o.dst_ip), Some(o.src_ip), o.src_port),
        None => {
            let c = core.lock_ok();
            let local = c
                .local_v4
                .map(|v| IpAddr::V4(Ipv4Addr::from(v.0)))
                .or_else(|| c.local_v6.map(|v| IpAddr::V6(Ipv6Addr::from(v.0))));
            let src = c
                .sockets
                .get::<tcp::Socket>(h)
                .remote_endpoint()
                .map(|e| to_std_ip(e.addr));
            (local, src, 0)
        }
    };
    let conn_ips = (local_ip, client_src_ip);
    let client_addrs = match (local_ip, client_src_ip) {
        (Some(l), Some(s)) => Some((
            SocketAddr::new(l, dst.port()),
            SocketAddr::new(s, client_src_port),
        )),
        _ => None,
    };
    let req = socks::Request {
        host: dst.ip().to_string(),
        port: dst.port(),
        cmd: 1,
        socks4: false,
        user: None,
    };

    let (l3_end, dispatch_end) = tokio::io::duplex(BUFSZ);
    let dispatch_ctx = ctx.clone();
    let dispatch_tag = tag.clone();
    tokio::spawn(async move {
        let _ = crate::app::dispatch::dispatch_stream(
            dispatch_ctx,
            dispatch_end,
            req,
            dispatch_tag,
            conn_ips,
            dst.port(),
            None,
            None,
            client_addrs,
        )
        .await;
    });

    let mut l3 = l3_end;
    let mut back = vec![0u8; 16 * 1024];
    let mut sent_fin = false;
    loop {
        if !core.lock_ok().has_port(port) {
            break;
        }
        let mut progressed = false;
        // 客户端 → dispatcher
        loop {
            let chunk = {
                let mut c = core.lock_ok();
                c.recv_from_client(port, h, 16 * 1024)
            };
            match chunk {
                Some(d) => {
                    l3.write_all(&d).await?;
                    progressed = true;
                }
                None => break,
            }
        }
        if !sent_fin && core.lock_ok().peer_half_closed_drained(port, h) {
            let _ = l3.shutdown().await;
            sent_fin = true;
        }
        // dispatcher → 客户端
        match tokio::time::timeout(Duration::from_millis(20), l3.read(&mut back)).await {
            Ok(Ok(0)) => {
                let _ = l3.shutdown().await;
                let mut c = core.lock_ok();
                c.tcp_flowing.remove(&port);
                c.close_socket(port, h);
                break;
            }
            Ok(Ok(n)) => {
                let mut off = 0;
                while off < n {
                    let sent = {
                        let mut c = core.lock_ok();
                        c.send_to_client(port, h, &back[off..n])
                    };
                    match sent {
                        // 连接已被 gc_closed 回收：结束搬运，外层按 has_port 退出。
                        None => break,
                        Some(0) => {
                            tokio::time::sleep(Duration::from_millis(5)).await;
                            continue;
                        }
                        Some(s) => off += s,
                    }
                }
                progressed = true;
            }
            Ok(Err(_)) => break,
            Err(_) => {}
        }
        if !progressed {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    let mut c = core.lock_ok();
    c.tcp_flowing.remove(&port);
    if c.peer_half_closed(port, h) {
        c.close_socket(port, h);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// IP / 校验和工具
// ---------------------------------------------------------------------------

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

/// 解析 TCP 报文：`(源端口, 目的端口, 是否 SYN, 目的地址, L4 偏移, 源 IP)`。
fn tcp_parts(pkt: &[u8]) -> Option<(u16, u16, bool, SocketAddr, usize, IpAddr)> {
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
            let mut s = [0u8; 16];
            s.copy_from_slice(&pkt[8..24]);
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&pkt[24..40]);
            (
                40,
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(ip)),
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
        sport,
        dport,
        syn,
        SocketAddr::new(dst_ip, dport),
        l4,
        src_ip,
    ))
}

fn fix_tcp_checksum(pkt: &mut [u8]) {
    let Some((_, _, _, _, l4, _)) = tcp_parts(pkt) else {
        return;
    };
    match pkt[0] >> 4 {
        4 => {
            pkt[10] = 0;
            pkt[11] = 0;
            let sum = inet_csum(&pkt[..l4]);
            pkt[10..12].copy_from_slice(&sum.to_be_bytes());
        }
        6 => {}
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

fn rewrite_dport(pkt: &mut [u8], synth: u16) {
    let Some((_, _, _, _, l4, _)) = tcp_parts(pkt) else {
        return;
    };
    pkt[l4 + 2..l4 + 4].copy_from_slice(&synth.to_be_bytes());
    fix_tcp_checksum(pkt);
}

fn rewrite_source_tcp(pkt: &mut [u8], nat: &Arc<Mutex<TcpNat>>) {
    let Some((sport, _, _, _, l4, _)) = tcp_parts(pkt) else {
        return;
    };
    let Some(dst) = nat.lock_ok().dst.get(&sport).copied() else {
        return;
    };
    pkt[l4..l4 + 2].copy_from_slice(&dst.port().to_be_bytes());
    match (pkt[0] >> 4, dst.ip()) {
        (4, IpAddr::V4(target)) => {
            let cur = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            if cur != target {
                pkt[12..16].copy_from_slice(&target.octets());
            }
        }
        (6, IpAddr::V6(target)) => {
            let mut cur = [0u8; 16];
            cur.copy_from_slice(&pkt[8..24]);
            if Ipv6Addr::from(cur) != target {
                pkt[8..24].copy_from_slice(&target.octets());
            }
        }
        _ => return,
    }
    fix_tcp_checksum(pkt);
}

fn to_std_ip(ip: smoltcp::wire::IpAddress) -> IpAddr {
    match ip {
        smoltcp::wire::IpAddress::Ipv4(v4) => IpAddr::V4(Ipv4Addr::from(v4.0)),
        smoltcp::wire::IpAddress::Ipv6(v6) => IpAddr::V6(Ipv6Addr::from(v6.0)),
    }
}

// ---------------------------------------------------------------------------
// UDP 解析 / 构造
// ---------------------------------------------------------------------------

/// UDP 校验和校验：`total` 是 IP 头里声明的报文总长。
fn udp_checksum_ok(pkt: &[u8], l4: usize, src: IpAddr, dst: IpAddr, total: usize) -> bool {
    if total > pkt.len() || total < l4 + 8 {
        return false;
    }
    let csum = u16::from_be_bytes([pkt[l4 + 6], pkt[l4 + 7]]);
    let seg = &pkt[l4..total];
    let mut buf = Vec::with_capacity(40 + seg.len());
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            // IPv4：0 表示发送端不做校验（RFC 768 允许）。
            if csum == 0 {
                return true;
            }
            buf.extend_from_slice(&s.octets());
            buf.extend_from_slice(&d.octets());
            buf.push(0);
            buf.push(17);
            buf.extend_from_slice(&(seg.len() as u16).to_be_bytes());
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            // IPv6：校验和强制，0 就是错。
            buf.extend_from_slice(&s.octets());
            buf.extend_from_slice(&d.octets());
            buf.extend_from_slice(&(seg.len() as u32).to_be_bytes());
            buf.extend_from_slice(&[0, 0, 0, 17]);
        }
        _ => return false,
    }
    buf.extend_from_slice(seg);
    inet_csum(&buf) == 0
}

fn udp_parts(pkt: &[u8]) -> Option<(IpAddr, u16, IpAddr, u16, usize, usize)> {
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
            s.copy_from_slice(&pkt[8..24]);
            let mut d = [0u8; 16];
            d.copy_from_slice(&pkt[24..40]);
            (
                40,
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
            )
        }
        _ => return None,
    };
    if pkt.len() < l4 + 8 {
        return None;
    }
    let sport = u16::from_be_bytes([pkt[l4], pkt[l4 + 1]]);
    let dport = u16::from_be_bytes([pkt[l4 + 2], pkt[l4 + 3]]);
    let payload = l4 + 8;
    let total = ip_total_len(pkt).min(pkt.len());
    // IP 头的 total length 与 UDP 头不一致（伪造/截断报文）时 total 会小于
    // payload，调用方按 `pkt[payload..total]` 取载荷会直接 panic 打死整个
    // L3 栈任务。这种包本身就不合法，直接丢弃。
    if total < payload {
        return None;
    }
    // 校验和：官方入站走 gVisor netstack，IPv4 的 UDP 校验和为 0 视为「不校验」，
    // 非 0 则必须算对；IPv6 的 UDP 校验和是强制的，0 同样非法。这里与官方一致，
    // 校验失败直接丢包（否则会把伪造/损坏的报文当正常数据转发出去）。
    if !udp_checksum_ok(pkt, l4, src_ip, dst_ip, total) {
        return None;
    }
    Some((src_ip, sport, dst_ip, dport, payload, total))
}

fn build_udp_reply(
    src_ip: IpAddr,
    src_port: u16,
    dst_ip: IpAddr,
    dst_port: u16,
    data: &[u8],
) -> Vec<u8> {
    // 注意：调用方语义是「对客户端回包」，所以源 = 原目标(dst)，目的 = 原源(src)。
    match (dst_ip, src_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => build_ipv4_udp(s, dst_port, d, src_port, data),
        (IpAddr::V6(s), IpAddr::V6(d)) => build_ipv6_udp(s, dst_port, d, src_port, data),
        _ => Vec::new(),
    }
}

pub(crate) fn build_ipv4_udp(
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    data: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + data.len();
    let total = 20 + udp_len;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    // IP 头校验和
    let csum = inet_csum(&p[..20]).to_be_bytes();
    p[10..12].copy_from_slice(&csum);
    p[20..22].copy_from_slice(&src_port.to_be_bytes());
    p[22..24].copy_from_slice(&dst_port.to_be_bytes());
    p[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    p[28..].copy_from_slice(data);
    // UDP 校验和（v4 允许 0 = 不校验，这里算出正确值）
    let mut pseudo = Vec::with_capacity(12 + udp_len);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&p[20..total]);
    let csum = inet_csum(&pseudo);
    let csum = if csum == 0 { 0xffff } else { csum };
    p[26..28].copy_from_slice(&csum.to_be_bytes());
    p
}

fn build_ipv6_udp(
    src: Ipv6Addr,
    src_port: u16,
    dst: Ipv6Addr,
    dst_port: u16,
    data: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + data.len();
    let total = 40 + udp_len;
    let mut p = vec![0u8; total];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    p[6] = 17;
    p[7] = 64;
    p[8..24].copy_from_slice(&src.octets());
    p[24..40].copy_from_slice(&dst.octets());
    p[40..42].copy_from_slice(&src_port.to_be_bytes());
    p[42..44].copy_from_slice(&dst_port.to_be_bytes());
    p[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    p[48..].copy_from_slice(data);
    let mut pseudo = Vec::with_capacity(40 + udp_len);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 17]);
    pseudo.extend_from_slice(&p[40..total]);
    p[46..48].copy_from_slice(&inet_csum(&pseudo).to_be_bytes());
    p
}

// ---------------------------------------------------------------------------
// ICMP echo 应答
// ---------------------------------------------------------------------------

fn icmp_echo_reply(pkt: &[u8], local: &HashSet<IpAddr>) -> Option<Vec<u8>> {
    match pkt.first().map(|b| b >> 4) {
        Some(4) if pkt.len() >= 28 && pkt[9] == 1 => {
            let dst = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            if !local.contains(&dst) {
                return None;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) << 2;
            if pkt.len() < ihl + 8 || pkt[ihl] != 8 {
                return None; // 非 echo request
            }
            let total = ip_total_len(pkt);
            let mut r = pkt[..total].to_vec();
            // 交换源/目的
            r[12..16].copy_from_slice(&pkt[16..20]);
            r[16..20].copy_from_slice(&pkt[12..16]);
            r[ihl] = 0; // echo reply
            r[ihl + 1] = 0;
            // ICMP 校验和
            r[ihl + 2] = 0;
            r[ihl + 3] = 0;
            let csum = inet_csum(&r[ihl..total]);
            r[ihl + 2..ihl + 4].copy_from_slice(&csum.to_be_bytes());
            // IP 头校验和
            r[10] = 0;
            r[11] = 0;
            let csum = inet_csum(&r[..20]).to_be_bytes();
            r[10..12].copy_from_slice(&csum);
            Some(r)
        }
        Some(6) if pkt.len() >= 48 && pkt[6] == 58 => {
            let mut d = [0u8; 16];
            d.copy_from_slice(&pkt[24..40]);
            let dst = IpAddr::V6(Ipv6Addr::from(d));
            if !local.contains(&dst) {
                return None;
            }
            if pkt.len() < 48 || pkt[40] != 128 {
                return None; // 非 echo request
            }
            let total = ip_total_len(pkt);
            let mut r = pkt[..total].to_vec();
            r[8..24].copy_from_slice(&pkt[24..40]);
            r[24..40].copy_from_slice(&pkt[8..24]);
            r[40] = 129; // echo reply
            r[41] = 0;
            r[42] = 0;
            r[43] = 0;
            let mut pseudo = Vec::with_capacity(40 + (total - 40));
            pseudo.extend_from_slice(&r[8..40]);
            pseudo.extend_from_slice(&((total - 40) as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 58]);
            pseudo.extend_from_slice(&r[40..total]);
            r[42..44].copy_from_slice(&inet_csum(&pseudo).to_be_bytes());
            Some(r)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 单测
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn local_set() -> HashSet<IpAddr> {
        let mut s = HashSet::new();
        s.insert(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        s
    }

    /// 客户端 ping 10.0.0.1：栈应直接回 echo reply，源/目的互换、类型置 0、校验和正确。
    #[test]
    fn icmp_echo_to_local_gets_reply() {
        let req = icmp_echo_request_v4(
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(10, 0, 0, 1),
            1,
            7,
            b"hello",
        );
        let reply = icmp_echo_reply(&req, &local_set()).expect("应回 echo reply");
        assert_eq!(reply[0] >> 4, 4);
        assert_eq!(reply[9], 1);
        assert_eq!(&reply[12..16], &[10, 0, 0, 1], "源应是被 ping 的本端地址");
        assert_eq!(&reply[16..20], &[10, 0, 0, 2], "目的应是客户端");
        let ihl = ((reply[0] & 0x0f) as usize) << 2;
        assert_eq!(reply[ihl], 0, "类型应为 echo reply");
        assert_eq!(inet_csum(&reply[..20]), 0, "IPv4 头校验和应有效");
        assert_eq!(inet_csum(&reply[ihl..]), 0, "ICMP 校验和应有效");
        // 标识符/序列号/负载应保留
        assert_eq!(u16::from_be_bytes([reply[ihl + 4], reply[ihl + 5]]), 1);
        assert_eq!(u16::from_be_bytes([reply[ihl + 6], reply[ihl + 7]]), 7);
        assert_eq!(&reply[ihl + 8..], b"hello");
    }

    /// ping 一个非本端地址：不应回包（交给路由/dispatcher 或丢弃）。
    #[test]
    fn icmp_echo_to_non_local_is_not_answered() {
        let req = icmp_echo_request_v4(
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(8, 8, 8, 8),
            1,
            1,
            b"x",
        );
        assert!(icmp_echo_reply(&req, &local_set()).is_none());
    }

    /// UDP 解析 → 构造回包：五元组与校验和自洽。
    #[test]
    fn udp_parse_and_reply_roundtrip() {
        let pkt = build_ipv4_udp(
            Ipv4Addr::new(10, 0, 0, 2),
            50000,
            Ipv4Addr::new(10, 0, 0, 1),
            53,
            b"dns-query",
        );
        let (src_ip, src_port, dst_ip, dst_port, payload_off, total) = udp_parts(&pkt).unwrap();
        assert_eq!(src_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(src_port, 50000);
        assert_eq!(dst_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(dst_port, 53);
        assert_eq!(&pkt[payload_off..total], b"dns-query");
        let reply = build_udp_reply(src_ip, src_port, dst_ip, dst_port, b"dns-resp");
        let (r_src, r_sport, r_dst, r_dport, rp_off, r_total) = udp_parts(&reply).unwrap();
        assert_eq!(r_src, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(r_dst, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(r_sport, 53);
        assert_eq!(r_dport, 50000);
        assert_eq!(&reply[rp_off..r_total], b"dns-resp");
    }

    /// UDP 校验和：IPv4 的 0 表示不校验、非 0 必须算对；IPv6 强制校验。
    #[test]
    fn udp_checksum_v4_and_v6() {
        let src4 = Ipv4Addr::new(10, 0, 0, 2);
        let dst4 = Ipv4Addr::new(10, 0, 0, 1);
        let good = build_ipv4_udp(src4, 50000, dst4, 53, b"payload");
        assert!(udp_parts(&good).is_some());

        // 校验和清 0：IPv4 允许，仍应通过。
        let mut zero = good.clone();
        zero[26..28].copy_from_slice(&[0, 0]);
        assert!(udp_parts(&zero).is_some());

        // 校验和错（改一个载荷字节）：必须丢。
        let mut bad = good.clone();
        bad[28] ^= 0xff;
        assert!(udp_parts(&bad).is_none());

        // IPv6：正常包通过，校验和置 0 必须丢。
        let src6: Ipv6Addr = "fd00::2".parse().unwrap();
        let dst6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let v6 = build_ipv6_udp(src6, 50000, dst6, 53, b"payload");
        assert!(udp_parts(&v6).is_some());
        let mut v6zero = v6.clone();
        v6zero[46..48].copy_from_slice(&[0, 0]);
        assert!(udp_parts(&v6zero).is_none());
    }

    /// IP 头 total length 与 UDP 头不一致时必须丢弃，
    /// 不能让调用方按 `pkt[payload..total]` 切片而 panic。
    #[test]
    fn udp_parts_rejects_inconsistent_total_len() {
        let mut pkt = build_ipv4_udp(
            Ipv4Addr::new(10, 0, 0, 2),
            50000,
            Ipv4Addr::new(10, 0, 0, 1),
            53,
            b"payload",
        );
        // 把 total length 改小到 20（只剩 IP 头），UDP 头仍在报文里。
        pkt[2..4].copy_from_slice(&20u16.to_be_bytes());
        assert!(udp_parts(&pkt).is_none());
        // IPv6 同理：payload length 字段为 0 时只剩 40 字节头。
        let mut v6 = build_ipv6_udp(
            "fd00::2".parse().unwrap(),
            50000,
            "fd00::1".parse().unwrap(),
            53,
            b"payload",
        );
        v6[4..6].copy_from_slice(&0u16.to_be_bytes());
        assert!(udp_parts(&v6).is_none());
    }

    /// socket 被 `gc_closed` 回收后，搬运任务再用旧句柄访问不能 panic
    /// （`SocketSet::get` 对失效句柄是 panic）。
    #[test]
    fn stale_socket_handle_is_not_fatal() {
        let mut c = Core::new(1500, None, None);
        let port = 20000u16;
        c.ensure_port(port);
        let h = *c.tcp_ports.get(&port).expect("应建好 socket");
        // 模拟 gc_closed 删除该连接。
        c.tcp_ports.remove(&port);
        assert!(c.recv_from_client(port, h, 1024).is_none());
        assert_eq!(c.send_to_client(port, h, b"x"), None);
        assert!(!c.peer_half_closed(port, h));
        assert!(!c.peer_half_closed_drained(port, h));
        c.close_socket(port, h);
    }

    /// 没有本端隧道地址的栈（`tun` / `wireguard` 入站的常态）必须能接住 TCP SYN
    /// 并回 SYN-ACK。`ip_addrs` 为空时 smoltcp 的 AnyIP 校验会把入包全丢，
    /// 这条用例就是那个缺陷的回归点。
    #[test]
    fn tcp_syn_accepted_without_local_addr() {
        let mut c = Core::new(1500, None, None);
        let mut pkt = tcp_syn_v4(
            Ipv4Addr::new(10, 0, 0, 2),
            50000,
            Ipv4Addr::new(1, 1, 1, 1),
            80,
        );
        assert!(c.prepare_tcp(&mut pkt), "SYN 应被接受进栈");
        c.dev.rx.push_back(pkt);
        c.poll();
        let out: Vec<Vec<u8>> = c.dev.tx.drain(..).collect();
        assert!(!out.is_empty(), "没有产生 SYN-ACK：入包被 AnyIP 校验丢弃");
        assert_eq!(out[0][9], 6, "回包应是 TCP");
    }

    /// 构造一条 IPv4 TCP SYN（IP 头 + TCP 头校验和都算对，避免被 smoltcp 校验掉）。
    fn tcp_syn_v4(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16) -> Vec<u8> {
        let total = 40usize;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[6] = 0x40; // DF
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        let ip_csum = inet_csum(&p[..20]).to_be_bytes();
        p[10..12].copy_from_slice(&ip_csum);
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..28].copy_from_slice(&0x1234_5678u32.to_be_bytes()); // seq
        p[32] = 0x50; // data offset = 5
        p[33] = 0x02; // SYN
        p[34..36].copy_from_slice(&65535u16.to_be_bytes()); // window
        let mut pseudo = Vec::with_capacity(12 + 20);
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.extend_from_slice(&[0, 0, 0, 6]);
        pseudo.extend_from_slice(&(20u16).to_be_bytes());
        pseudo.extend_from_slice(&p[20..40]);
        p[36..38].copy_from_slice(&inet_csum(&pseudo).to_be_bytes());
        p
    }

    fn icmp_echo_request_v4(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        id: u16,
        seq: u16,
        data: &[u8],
    ) -> Vec<u8> {
        let icmp_len = 8 + data.len();
        let total = 20 + icmp_len;
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 1;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        let csum = inet_csum(&p[..20]).to_be_bytes();
        p[10..12].copy_from_slice(&csum);
        p[20] = 8;
        p[21] = 0;
        p[22] = 0;
        p[23] = 0;
        p[24..26].copy_from_slice(&id.to_be_bytes());
        p[26..28].copy_from_slice(&seq.to_be_bytes());
        p[28..].copy_from_slice(data);
        let csum = inet_csum(&p[20..total]).to_be_bytes();
        p[22..24].copy_from_slice(&csum);
        p
    }

    #[test]
    fn inet_csum_known_vectors_and_odd_length() {
        assert_eq!(inet_csum(&[]), 0xFFFF);
        assert_eq!(
            inet_csum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
            0x220d
        );
        assert_eq!(inet_csum(&[0x00, 0x01, 0x02]), 0xFDFE);
    }

    #[test]
    fn ip_total_len_v4_v6_and_fallback() {
        let tcp = tcp_syn_v4(
            Ipv4Addr::new(10, 0, 0, 2),
            50000,
            Ipv4Addr::new(1, 1, 1, 1),
            80,
        );
        assert_eq!(ip_total_len(&tcp), 40);

        // v4 总长度字段非法时回退实际长度
        let mut bad = tcp.clone();
        bad[2..4].copy_from_slice(&10u16.to_be_bytes());
        assert_eq!(ip_total_len(&bad), tcp.len());

        // v6 UDP 包：40 + UDP 长度
        let v6 = build_ipv6_udp(
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2),
            50000,
            Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1),
            53,
            b"hello",
        );
        assert_eq!(ip_total_len(&v6), 40 + 8 + 5);

        assert_eq!(ip_total_len(&[0x00; 40]), 40);
        assert_eq!(ip_total_len(&[0x45, 0x00, 0x00]), 3);
    }

    #[test]
    fn tcp_parts_v4_returns_tuple_and_rejects_udp() {
        let pkt = tcp_syn_v4(
            Ipv4Addr::new(10, 0, 0, 2),
            50000,
            Ipv4Addr::new(1, 1, 1, 1),
            80,
        );
        let (sport, dport, syn, dst, l4, src_ip) = tcp_parts(&pkt).unwrap();
        assert_eq!(sport, 50000);
        assert_eq!(dport, 80);
        assert!(syn);
        assert_eq!(dst, "1.1.1.1:80".parse::<SocketAddr>().unwrap());
        assert_eq!(l4, 20);
        assert_eq!(src_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)));

        // UDP 包不是 TCP
        let udp = build_ipv4_udp(
            Ipv4Addr::new(10, 0, 0, 2),
            50000,
            Ipv4Addr::new(10, 0, 0, 1),
            53,
            b"x",
        );
        assert!(tcp_parts(&udp).is_none());
    }

    #[test]
    fn fix_tcp_checksum_makes_ip_and_tcp_checksums_self_consistent() {
        let mut pkt = tcp_syn_v4(
            Ipv4Addr::new(10, 0, 0, 2),
            50000,
            Ipv4Addr::new(1, 1, 1, 1),
            80,
        );
        fix_tcp_checksum(&mut pkt);

        // IPv4 头校验和自洽
        assert_eq!(inet_csum(&pkt[..20]), 0);

        // 标准 IPv4 TCP 伪头 + TCP 段（含已填校验和）整体为 0
        let total = ip_total_len(&pkt);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&pkt[12..20]);
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&((total - 20) as u16).to_be_bytes());
        pseudo.extend_from_slice(&pkt[20..total]);
        assert_eq!(inet_csum(&pseudo), 0);
    }

    #[test]
    fn rewrite_dport_changes_port_and_ignores_non_tcp() {
        let mut pkt = tcp_syn_v4(
            Ipv4Addr::new(10, 0, 0, 2),
            50000,
            Ipv4Addr::new(1, 1, 1, 1),
            80,
        );
        rewrite_dport(&mut pkt, 8080);
        let (_, dport, _, _, _, _) = tcp_parts(&pkt).unwrap();
        assert_eq!(dport, 8080);

        let mut udp = build_ipv4_udp(
            Ipv4Addr::new(10, 0, 0, 2),
            50000,
            Ipv4Addr::new(10, 0, 0, 1),
            53,
            b"x",
        );
        let before = udp.clone();
        rewrite_dport(&mut udp, 9999);
        assert_eq!(udp, before);
    }

    #[test]
    fn to_std_ip_maps_smoltcp_v4_v6() {
        assert_eq!(
            to_std_ip(smoltcp::wire::IpAddress::Ipv4(
                smoltcp::wire::Ipv4Address::new(192, 168, 1, 1)
            )),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))
        );
        assert_eq!(
            to_std_ip(smoltcp::wire::IpAddress::Ipv6(
                smoltcp::wire::Ipv6Address::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)
            )),
            IpAddr::V6(Ipv6Addr::from([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
            ]))
        );
    }

    #[test]
    fn build_ipv6_udp_fields_and_checksum_self_consistent() {
        let src = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
        let dst = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        let pkt = build_ipv6_udp(src, 50000, dst, 53, b"hello");

        let (s, sport, d, dport, off, total) = udp_parts(&pkt).unwrap();
        assert_eq!(s, IpAddr::V6(src));
        assert_eq!(sport, 50000);
        assert_eq!(d, IpAddr::V6(dst));
        assert_eq!(dport, 53);
        assert_eq!(&pkt[off..total], b"hello");

        // IPv6 UDP 校验和必须正确（无 v4 的 0 豁免），伪头 + UDP 段整体为 0
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&pkt[8..24]);
        pseudo.extend_from_slice(&pkt[24..40]);
        pseudo.extend_from_slice(&((8 + 5) as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        pseudo.extend_from_slice(&pkt[40..total]);
        assert_eq!(inet_csum(&pseudo), 0);
    }

    #[test]
    fn build_udp_reply_rejects_mixed_address_family() {
        // 源 v6、目的 v4 无法用同一族构造，返回空包
        let mixed = build_udp_reply(
            IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)),
            1,
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
            2,
            b"x",
        );
        assert!(mixed.is_empty());
    }
}
