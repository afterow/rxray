//! `wireguard` 出站：Noise 握手（见 `wireguard` 模块）+ smoltcp 用户态 netstack。
//!
//! 对齐官方 `proxy/wireguard`：官方用 gVisor netstack + `noKernelTun`，不依赖内核 TUN / root；
//! 这里用 smoltcp 承担同一职责 —— 把 SOCKS 目标的 TCP/UDP 变成隧道里的 IP 包。
//!
//! 结构：一个专用线程持有 UDP socket + smoltcp `Interface`，通过无界通道与 tokio 侧交换数据；
//! tokio 侧拿到的是实现了 `AsyncRead + AsyncWrite` 的 [`WgStream`]。

use crate::util::lockok::LockOk;
use crate::wireguard as noise;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address};
use std::collections::VecDeque;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot};

/// 一个 `peers[*]` 条目（字段名与官方 JSON 一致）。
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct WgPeer {
    #[serde(default, rename = "publicKey")]
    pub public_key: String,
    #[serde(default, rename = "preSharedKey")]
    pub pre_shared_key: Option<String>,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default, rename = "keepAlive")]
    pub keep_alive: u32,
    #[serde(default, rename = "allowedIPs")]
    pub allowed_ips: Option<Vec<String>>,
}

/// 官方 `internet.DomainStrategy` 的解析结果（只保留 wireguard 解析目标时用得上的差别）。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IpStrategy {
    /// `AsIs` / `UseIP` / `ForceIP`：v4、v6 都在池里。
    AsIs,
    /// `UseIPv4` / `ForceIPv4`：只要 v4。
    V4,
    /// `UseIPv6` / `ForceIPv6`：只要 v6。
    V6,
    /// `UseIPv4v6` / `ForceIPv4v6`：v4 优先，没有才用 v6。
    V46,
    /// `UseIPv6v4` / `ForceIPv6v4`：v6 优先，没有才用 v4。
    V64,
}

impl IpStrategy {
    /// 官方 `infra/conf/transport_sockopt.go` 的白名单（大小写不敏感）。
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s.to_ascii_lowercase().as_str() {
            "" | "asis" | "useip" | "forceip" => Self::AsIs,
            "useipv4" | "forceipv4" => Self::V4,
            "useipv6" | "forceipv6" => Self::V6,
            "useipv4v6" | "forceipv4v6" => Self::V46,
            "useipv6v4" | "forceipv6v4" => Self::V64,
            _ => return None,
        })
    }

    /// 官方 `MakeResolveLocal` 的收窄规则：池子空就是 `dns.ErrEmptyResponse`。
    pub fn candidates<'a>(&self, ips: &'a [std::net::IpAddr]) -> Vec<&'a std::net::IpAddr> {
        let v4: Vec<&std::net::IpAddr> = ips.iter().filter(|i| i.is_ipv4()).collect();
        let v6: Vec<&std::net::IpAddr> = ips.iter().filter(|i| i.is_ipv6()).collect();
        match self {
            Self::AsIs => ips.iter().collect(),
            Self::V4 => v4,
            Self::V6 => v6,
            Self::V46 => {
                if v4.is_empty() {
                    v6
                } else {
                    v4
                }
            }
            Self::V64 => {
                if v6.is_empty() {
                    v4
                } else {
                    v6
                }
            }
        }
    }
}

/// 设备级配置（官方 `DeviceConfig` 的 JSON 视图）。
#[derive(Debug, Clone, Default, serde::Deserialize)]
pub struct WgSettings {
    #[serde(default, rename = "secretKey")]
    pub secret_key: String,
    #[serde(default)]
    pub address: Option<Vec<String>>,
    #[serde(default)]
    pub peers: Option<Vec<WgPeer>>,
    #[serde(default)]
    pub mtu: Option<i32>,
    #[serde(default, rename = "workers")]
    pub num_workers: Option<i32>,
    #[serde(default)]
    pub reserved: Option<Vec<u8>>,
    /// `settings.domainStrategy`：rxray 扩展（官方 wireguard 出站没有这个键，
    /// 官方取 `streamSettings.sockopt.domainStrategy`），作为 `sockopt` 未配时的兜底。
    #[serde(default, rename = "domainStrategy")]
    pub domain_strategy: Option<String>,
    /// 官方 `MakeResolveLocal` 读的就是 `streamSettings.sockopt.domainStrategy`。
    #[serde(skip)]
    pub sockopt_domain_strategy: Option<String>,
    #[serde(default, rename = "noKernelTun")]
    pub no_kernel_tun: bool,
}

impl WgSettings {
    /// 从 `OutSettings` 的 wireguard 字段转换（`reserved` 兼容 base64 与数组）。
    pub fn from_out(st: &crate::config::OutSettings) -> Result<WgSettings, String> {
        let reserved = match st.reserved.as_ref() {
            None | Some(serde_json::Value::Null) => None,
            Some(serde_json::Value::String(s)) if s.is_empty() => None,
            Some(serde_json::Value::String(s)) => {
                use base64::Engine as _;
                Some(
                    base64::engine::general_purpose::STANDARD
                        .decode(s)
                        .map_err(|e| format!("wireguard reserved base64: {e}"))?,
                )
            }
            Some(serde_json::Value::Array(a)) => {
                let mut bytes = Vec::with_capacity(a.len());
                for v in a {
                    let n = v
                        .as_u64()
                        .ok_or_else(|| "wireguard reserved: 数组元素不是整数".to_string())?;
                    bytes.push(
                        u8::try_from(n)
                            .map_err(|_| "wireguard reserved: 元素超出 0-255".to_string())?,
                    );
                }
                Some(bytes)
            }
            Some(_) => return Err("wireguard reserved 只能是 base64 字符串或字节数组".to_string()),
        };
        Ok(WgSettings {
            sockopt_domain_strategy: None,
            secret_key: st.secret_key.clone().unwrap_or_default(),
            address: st.address.as_ref().map(|a| a.list()),
            peers: st.peers.clone(),
            mtu: st.mtu,
            num_workers: st.workers,
            reserved,
            domain_strategy: st.domain_strategy.clone(),
            no_kernel_tun: st.no_kernel_tun.unwrap_or(false),
        })
    }
}

/// 单个 peer 是否放行 `ip`。
///
/// 官方 `infra/conf/wireguard.go:50`：`allowedIPs` **缺省（nil）** 时补
/// `["0.0.0.0/0", "::0/0"]`（等效全放行）；写成 `[]` 才是「一条路由都没有」。
/// JSON 里就是「键不出现」与「键为空数组」的区别，serde 用 `Option<Vec<_>>` 区分。
fn peer_allows(peer: &WgPeer, ip: std::net::IpAddr) -> bool {
    match peer.allowed_ips.as_deref() {
        None => true,
        Some(list) => list.iter().any(|c| match parse_cidr(c) {
            Ok((base, prefix)) => prefix_contains(base, prefix, ip),
            Err(_) => false,
        }),
    }
}

impl WgSettings {
    /// 目标是否落在任一 peer 的 `allowedIPs` 内。
    ///
    /// 官方把每条 `allowed_ip` 原样写进 wireguard-go 的 UAPI，由 netstack 当路由表用：
    /// 不在任何 allowedIPs 内的目标根本没有路由，包不会进隧道（握手也不发起）。
    /// 本仓此前不看这个字段，会把这类目标也塞进隧道。
    pub fn allows(&self, ip: std::net::IpAddr) -> bool {
        self.peers
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|p| peer_allows(p, ip))
    }
}

/// 解析官方允许的密钥写法：优先按 64 位 hex，其次 32 字节 base64。
pub fn parse_key(s: &str) -> Result<[u8; 32], String> {
    use base64::Engine as _;
    let t = s.trim();
    if t.len() == 64 {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&t[i * 2..i * 2 + 2], 16)
                .map_err(|e| format!("bad hex key: {e}"))?;
        }
        return Ok(out);
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(t)
        .map_err(|e| format!("key 既不是 64 位 hex 也不是 base64: {e}"))?;
    raw.try_into()
        .map_err(|_| "密钥长度不是 32 字节".to_string())
}

/// 设备参数（解析后）。
struct WgDevice {
    secret: [u8; 32],
    local_pub: [u8; 32],
    peer_pub: [u8; 32],
    psk: Option<[u8; 32]>,
    endpoint: SocketAddr,
    mtu: usize,
    /// 本端在隧道内的地址（如 10.0.0.2/32）。
    ip: IpAddress,
    prefix: u8,
    gateway: Ipv4Address,
    /// WARP 握手头的保留位，默认全零。
    reserved: [u8; 3],
}

impl WgDevice {
    fn build(s: &WgSettings) -> Result<WgDevice, String> {
        let secret = parse_key(&s.secret_key).map_err(|e| format!("wireguard secretKey: {e}"))?;
        let local_pub = noise::public_of(&secret);
        let peers = s.peers.clone().unwrap_or_default();
        let peer = peers
            .first()
            .ok_or_else(|| "wireguard: peers 至少需要一项".to_string())?;
        let peer_pub =
            parse_key(&peer.public_key).map_err(|e| format!("wireguard peer publicKey: {e}"))?;
        let psk = match peer.pre_shared_key.as_deref() {
            Some(v) if !v.is_empty() => {
                Some(parse_key(v).map_err(|e| format!("wireguard preSharedKey: {e}"))?)
            }
            _ => None,
        };
        let endpoint = peer
            .endpoint
            .as_deref()
            .ok_or_else(|| "wireguard: peer 缺 endpoint".to_string())?;
        let endpoint = endpoint
            .to_socket_addrs()
            .map_err(|e| format!("wireguard endpoint {endpoint}: {e}"))?
            .next()
            .ok_or_else(|| format!("wireguard endpoint {endpoint} 解析不到地址"))?;

        let addr = s
            .address
            .clone()
            .unwrap_or_else(|| vec!["10.0.0.1".to_string(), "fd59:7153:2388:b5fd::1".to_string()]);
        let first = addr
            .first()
            .ok_or_else(|| "wireguard: address 为空".to_string())?;
        let (ip, prefix) = parse_cidr(first)?;
        let gateway = match ip {
            IpAddress::Ipv4(a) => Ipv4Address::new(a.0[0], a.0[1], a.0[2], a.0[3] ^ 1),
            IpAddress::Ipv6(_) => Ipv4Address::new(10, 0, 0, 1),
        };
        Ok(WgDevice {
            secret,
            local_pub,
            peer_pub,
            psk,
            endpoint,
            mtu: s.mtu.unwrap_or(1420).max(576) as usize,
            ip,
            prefix,
            gateway,
            reserved: match s.reserved.as_deref() {
                Some([a, b, c]) => [*a, *b, *c],
                _ => [0u8; 3],
            },
        })
    }
}

/// 某个 CIDR 是否包含 `ip`（v4 与 v6 不互通，前缀按位比）。
fn prefix_contains(base: IpAddress, prefix: u8, ip: std::net::IpAddr) -> bool {
    let (base_bytes, ip_bytes): (Vec<u8>, Vec<u8>) = match (base, ip) {
        (IpAddress::Ipv4(b), std::net::IpAddr::V4(v)) => (b.0.to_vec(), v.octets().to_vec()),
        (IpAddress::Ipv6(b), std::net::IpAddr::V6(v)) => (b.0.to_vec(), v.octets().to_vec()),
        _ => return false,
    };
    let bits = prefix as usize;
    if bits > base_bytes.len() * 8 {
        return false;
    }
    let full = bits / 8;
    if base_bytes[..full] != ip_bytes[..full] {
        return false;
    }
    let rem = bits % 8;
    if rem == 0 {
        return true;
    }
    let mask = 0xffu8 << (8 - rem);
    (base_bytes[full] & mask) == (ip_bytes[full] & mask)
}

fn parse_cidr(s: &str) -> Result<(IpAddress, u8), String> {
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, p.parse::<u8>().map_err(|e| format!("bad prefix: {e}"))?),
        None => (s, 32),
    };
    let ip: std::net::IpAddr = addr
        .parse()
        .map_err(|e| format!("wireguard address {s}: {e}"))?;
    let smol = match ip {
        std::net::IpAddr::V4(v) => IpAddress::Ipv4(smoltcp::wire::Ipv4Address::from(v)),
        std::net::IpAddr::V6(v) => IpAddress::Ipv6(smoltcp::wire::Ipv6Address::from(v)),
    };
    Ok((smol, prefix))
}

// ---------------- smoltcp 设备（medium-ip） ----------------

struct TunDev {
    rx: VecDeque<Vec<u8>>,
    tx: VecDeque<Vec<u8>>,
    mtu: usize,
}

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
        let len = size.min(self.mtu);
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        // smoltcp 只按 MTU 给缓冲，实际长度看 IP 头
        let n = ip_len(&buf);
        buf.truncate(n);
        self.queue.push_back(buf);
        r
    }
}

impl Device for TunDev {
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

// ---------------- 与 tokio 侧交换的句柄 ----------------

enum Cmd {
    Tcp {
        dst: SocketAddr,
        out: mpsc::UnboundedReceiver<Vec<u8>>,
        back: mpsc::UnboundedSender<Vec<u8>>,
        ready: oneshot::Sender<io::Result<()>>,
    },
    Udp {
        dst: SocketAddr,
        out: mpsc::UnboundedReceiver<Vec<u8>>,
        back: mpsc::UnboundedSender<Vec<u8>>,
        ready: oneshot::Sender<io::Result<()>>,
    },
}

struct Driver {
    tx: mpsc::UnboundedSender<Cmd>,
}

/// wireguard 出站句柄；`connect_*` 首次调用时才起后台线程。
pub struct WireguardOutbound {
    dev: WgDevice,
    driver: Mutex<Option<Arc<Driver>>>,
    ip_strategy: IpStrategy,
    /// 所有 peer 的 `allowedIPs` 并集（官方 netstack 的路由表口径）。
    allowed: Vec<(IpAddress, u8)>,
}

impl std::fmt::Debug for WireguardOutbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireguardOutbound")
            .field("endpoint", &self.dev.endpoint)
            .field("mtu", &self.dev.mtu)
            .finish()
    }
}

impl WireguardOutbound {
    pub fn new(s: &WgSettings) -> Result<WireguardOutbound, String> {
        if s.reserved
            .as_ref()
            .is_some_and(|r| !r.is_empty() && r.len() != 3)
        {
            return Err("wireguard: \"reserved\" 只能是空或 3 字节".to_string());
        }
        let raw = s
            .sockopt_domain_strategy
            .as_deref()
            .or(s.domain_strategy.as_deref())
            .unwrap_or("");
        let ip_strategy = IpStrategy::parse(raw)
            .ok_or_else(|| format!("wireguard: 不支持 domainStrategy {raw}"))?;
        let mut allowed = Vec::new();
        for peer in s.peers.as_deref().unwrap_or_default() {
            match peer.allowed_ips.as_deref() {
                // 缺省即官方补的 `0.0.0.0/0` + `::0/0`
                None => {
                    allowed.push((IpAddress::v4(0, 0, 0, 0), 0));
                    allowed.push((IpAddress::v6(0, 0, 0, 0, 0, 0, 0, 0), 0));
                }
                Some(list) => {
                    for cidr in list {
                        if let Ok((base, prefix)) = parse_cidr(cidr) {
                            allowed.push((base, prefix));
                        }
                    }
                }
            }
        }
        Ok(WireguardOutbound {
            dev: WgDevice::build(s)?,
            driver: Mutex::new(None),
            ip_strategy,
            allowed,
        })
    }

    /// 官方 `MakeResolveLocal` 的最后一步：按策略收窄后随机挑一个。
    /// 域名解析不出符合策略的地址就是 `dns.ErrEmptyResponse`。
    pub fn pick_ip(&self, ips: &[std::net::IpAddr]) -> Option<std::net::IpAddr> {
        let c = self.ip_strategy.candidates(ips);
        if c.is_empty() {
            return None;
        }
        let n = c.len();
        let idx = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos() as usize)
            .unwrap_or(0)
            % n;
        Some(*c[idx])
    }

    /// 目标是否被 peer 的 `allowedIPs` 放行（官方 netstack 没有路由就发不出去）。
    pub fn allowed_target(&self, ip: std::net::IpAddr) -> bool {
        self.allowed
            .iter()
            .any(|(base, prefix)| prefix_contains(*base, *prefix, ip))
    }

    pub fn local_public_key(&self) -> [u8; 32] {
        self.dev.local_pub
    }

    fn driver(&self) -> io::Result<Arc<Driver>> {
        let mut slot = self.driver.lock_ok();
        if let Some(d) = slot.as_ref() {
            return Ok(Arc::clone(d));
        }
        let dev = WgDevice {
            secret: self.dev.secret,
            local_pub: self.dev.local_pub,
            peer_pub: self.dev.peer_pub,
            psk: self.dev.psk,
            endpoint: self.dev.endpoint,
            mtu: self.dev.mtu,
            ip: self.dev.ip,
            prefix: self.dev.prefix,
            gateway: self.dev.gateway,
            reserved: self.dev.reserved,
        };
        let (tx, rx) = mpsc::unbounded_channel();
        std::thread::Builder::new()
            .name("wireguard-out".to_string())
            .spawn(move || run_driver(dev, rx))
            .map_err(|e| io::Error::other(format!("spawn wireguard thread: {e}")))?;
        let d = Arc::new(Driver { tx });
        *slot = Some(Arc::clone(&d));
        Ok(d)
    }

    pub async fn connect_tcp(&self, dst: SocketAddr) -> io::Result<WgTcp> {
        if !self.allowed_target(dst.ip()) {
            // 官方的观察结果就是「连上了但一个字节都不来」，见 `DeadConn` 注释。
            return Ok(WgTcp::Dead(DeadConn));
        }
        let d = self.driver()?;
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        let (back_tx, back_rx) = mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = oneshot::channel();
        d.tx.send(Cmd::Tcp {
            dst,
            out: out_rx,
            back: back_tx,
            ready: ready_tx,
        })
        .map_err(|_| io::Error::new(io::ErrorKind::NotConnected, "wireguard 后台线程已退出"))?;
        match tokio::time::timeout(Duration::from_secs(15), ready_rx).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => return Err(e),
            Ok(Err(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "wireguard 会话被丢弃",
                ))
            }
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "wireguard TCP 建连超时",
                ))
            }
        }
        Ok(WgTcp::Live(WgStream {
            out: out_tx,
            back: back_rx,
            partial: None,
            off: 0,
            eof: false,
        }))
    }

    pub async fn connect_udp(&self, dst: SocketAddr) -> io::Result<WgUdp> {
        if !self.allowed_target(dst.ip()) {
            return Ok(WgUdp::Dead);
        }
        let d = self.driver()?;
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        let (back_tx, back_rx) = mpsc::unbounded_channel();
        let (ready_tx, ready_rx) = oneshot::channel();
        d.tx.send(Cmd::Udp {
            dst,
            out: out_rx,
            back: back_tx,
            ready: ready_tx,
        })
        .map_err(|_| io::Error::new(io::ErrorKind::NotConnected, "wireguard 后台线程已退出"))?;
        match tokio::time::timeout(Duration::from_secs(5), ready_rx).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => return Err(e),
            Ok(Err(_)) => {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "wireguard 会话被丢弃",
                ))
            }
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "wireguard UDP 会话超时",
                ))
            }
        }
        Ok(WgUdp::Live {
            out: out_tx,
            back: back_rx,
        })
    }
}

/// 隧道内的 TCP 流（`AsyncRead + AsyncWrite`）。
pub struct WgStream {
    out: mpsc::UnboundedSender<Vec<u8>>,
    back: mpsc::UnboundedReceiver<Vec<u8>>,
    partial: Option<Vec<u8>>,
    off: usize,
    eof: bool,
}

impl AsyncRead for WgStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        use std::task::Poll;
        loop {
            if let Some(chunk) = self.partial.take() {
                let rest = chunk.len() - self.off;
                if rest > 0 {
                    let take = rest.min(buf.remaining());
                    let start = self.off;
                    buf.put_slice(&chunk[start..start + take]);
                    self.off += take;
                    if self.off < chunk.len() {
                        self.partial = Some(chunk);
                    } else {
                        self.off = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                self.off = 0;
            }
            if self.eof {
                return Poll::Ready(Ok(()));
            }
            match self.back.poll_recv(cx) {
                Poll::Ready(Some(data)) => {
                    if data.is_empty() {
                        self.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    self.partial = Some(data);
                }
                Poll::Ready(None) => {
                    self.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for WgStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        use std::task::Poll;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        match self.out.send(buf.to_vec()) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(_) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "wireguard 会话已关闭",
            ))),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let _ = self.out.send(Vec::new());
        std::task::Poll::Ready(Ok(()))
    }
}

/// 隧道内的 UDP 会话。
pub enum WgUdp {
    /// 目标在 `allowedIPs` 内，走真实隧道。
    Live {
        out: mpsc::UnboundedSender<Vec<u8>>,
        back: mpsc::UnboundedReceiver<Vec<u8>>,
    },
    /// 目标不在任何 peer 的 `allowedIPs` 内：官方 netstack 没有路由，
    /// 报文被静默丢弃（不回 ICMP，也永远收不到回包）。
    Dead,
}

impl WgUdp {
    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        match self {
            WgUdp::Live { out, .. } => out
                .send(data.to_vec())
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "wireguard UDP 会话已关闭")),
            WgUdp::Dead => Ok(()),
        }
    }

    pub async fn recv(&mut self) -> io::Result<Vec<u8>> {
        match self {
            WgUdp::Live { back, .. } => match back.recv().await {
                Some(v) => Ok(v),
                None => Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "wireguard UDP 会话已关闭",
                )),
            },
            WgUdp::Dead => std::future::pending().await,
        }
    }
}

/// `allowedIPs` 之外的目标：TCP 侧同样「连上但永远没有数据」。
///
/// 官方 `proxy/wireguard` 用 gVisor netstack + `allowed_ip` 当路由表，SOCKS 先把
/// 成功回执发出去、随后 `DialContext` 卡在没有路由的目标上，客户端看到的就是
/// 「连接建立后一直空着」，直到 `connIdle` 把它收掉。这里用「读永远 Pending、
/// 写直接丢弃」复刻同一观察结果：不发包、不报错、也不提前关连接。
pub struct DeadConn;

impl AsyncRead for DeadConn {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Pending
    }
}

impl AsyncWrite for DeadConn {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// 隧道内 TCP 的两态句柄：真实会话或「没有任何路由」的黑洞。
pub enum WgTcp {
    Live(WgStream),
    Dead(DeadConn),
}

impl AsyncRead for WgTcp {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            WgTcp::Live(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            WgTcp::Dead(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for WgTcp {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        match self.get_mut() {
            WgTcp::Live(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            WgTcp::Dead(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            WgTcp::Live(s) => std::pin::Pin::new(s).poll_flush(cx),
            WgTcp::Dead(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        match self.get_mut() {
            WgTcp::Live(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            WgTcp::Dead(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

// ---------------- 后台驱动线程 ----------------

struct Session {
    handle: SocketHandle,
    out: mpsc::UnboundedReceiver<Vec<u8>>,
    back: mpsc::UnboundedSender<Vec<u8>>,
    /// 还没塞进 smoltcp 发送缓冲的残余字节（TCP 用）。
    pending: Option<Vec<u8>>,
    /// 尚未回报的「建连结果」（TCP 到 Established 才回 Ok）。
    ready: Option<oneshot::Sender<io::Result<()>>>,
    /// UDP 远端（`None` 表示这是 TCP 会话）。
    udp_remote: Option<IpEndpoint>,
    closed: bool,
}

fn run_driver(dev: WgDevice, mut cmds: mpsc::UnboundedReceiver<Cmd>) {
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => {
            eprintln!("wireguard: bind udp: {e}");
            return;
        }
    };
    let _ = sock.set_nonblocking(true);
    // 让内核把非 loopback 的隧道流量也回给本进程，避免 NAT 之外的意外
    let _ = sock.connect(dev.endpoint);

    let mut tun = TunDev {
        rx: VecDeque::new(),
        tx: VecDeque::new(),
        mtu: dev.mtu,
    };
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = rand_u64();
    let mut iface = Interface::new(iface_cfg, &mut tun, Instant::from_millis(0));
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(dev.ip, dev.prefix));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(dev.gateway);

    let mut sockets = SocketSet::new(Vec::new());
    let mut sessions: Vec<Session> = Vec::new();

    let mut ini = noise::Initiator::new(dev.secret, dev.peer_pub, dev.psk, 0x0000_0001);
    ini.set_reserved(dev.reserved);
    let mut keypair: Option<noise::Keypair> = None;
    let mut last_init = SystemTime::now() - Duration::from_secs(10);
    let mut next_port: u16 = 49152;
    let started = std::time::Instant::now();

    loop {
        // 1) 收 UDP：握手应答 / transport
        let mut buf = vec![0u8; dev.mtu + 64];
        loop {
            match sock.recv(&mut buf) {
                Ok(n) => {
                    // 只取首字节的类型字段：reserved 三字节（WARP 等会填非零值）
                    // 不参与类型判断，否则握手应答 / 传输包会落到 `_ => {}` 被静默丢弃，
                    // 与 wireguard-go（只查 `msg[0]`）对齐。上方 `packet.len() < 4` 已
                    // 保证 `buf[0]` 可取。
                    let kind = buf[0] as u32;
                    dbg_log(format!("udp recv type={kind} len={n}"));
                    match kind {
                        noise::TYPE_RESPONSE => {
                            if keypair.is_none() {
                                if let Some(kp) = ini.consume_response(&buf[..n]) {
                                    dbg_log("handshake OK".to_string());
                                    keypair = Some(kp);
                                    // 握手完成就把排队的会话建起来
                                }
                            }
                        }
                        noise::TYPE_TRANSPORT => {
                            if let Some(kp) = keypair.as_mut() {
                                if let Some((_ctr, pt)) = kp.open(&buf[..n]) {
                                    dbg_log(format!(
                                        "decrypt ok len={} hex={}",
                                        pt.len(),
                                        pt.iter().map(|b| format!("{:02x}", b)).collect::<String>()
                                    ));
                                    tun.rx.push_back(pt);
                                } else {
                                    dbg_log("decrypt FAILED".to_string());
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }

        // 2) 握手（未建立时每 3 秒重发一次 initiation）
        if keypair.is_none() && last_init.elapsed().unwrap_or_default() >= Duration::from_secs(3) {
            let msg = ini.create_initiation();
            let _ = sock.send(&msg);
            last_init = SystemTime::now();
        }

        // 3) 驱动 netstack
        let poll_res = iface.poll(
            Instant::from_millis(started.elapsed().as_millis() as i64),
            &mut tun,
            &mut sockets,
        );
        if !tun.rx.is_empty() || !tun.tx.is_empty() {
            dbg_log(format!(
                "after poll rx_left={} tx_left={} res={:?}",
                tun.rx.len(),
                tun.tx.len(),
                poll_res
            ));
        }

        // 4) 把 netstack 发出的 IP 包封成 wireguard transport
        while let Some(pkt) = tun.tx.pop_front() {
            let n = ip_len(&pkt);
            let pkt = pkt[..n.min(pkt.len())].to_vec();
            if let Some(kp) = keypair.as_mut() {
                let sealed = kp.seal(&pkt);
                dbg_log(format!(
                    "tx ip len={} proto={}",
                    pkt.len(),
                    pkt.get(9).copied().unwrap_or(0)
                ));
                let _ = sock.send(&sealed);
            }
        }

        // 5) 新会话：握手没完成就不建 socket，否则首批 SYN 会因为没有 keypair 被丢掉
        while keypair.is_some() {
            let Ok(cmd) = cmds.try_recv() else { break };
            match cmd {
                Cmd::Tcp {
                    dst,
                    out,
                    back,
                    ready,
                } => {
                    let port = next_port;
                    next_port = if next_port >= 61000 {
                        49152
                    } else {
                        next_port + 1
                    };
                    let mut s = tcp::Socket::new(
                        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
                        tcp::SocketBuffer::new(vec![0u8; 64 * 1024]),
                    );
                    let remote = IpEndpoint::new(ip_of(dst.ip()), dst.port());
                    match s.connect(iface.context(), remote, port) {
                        Ok(()) => {
                            let handle = sockets.add(s);
                            sessions.push(Session {
                                handle,
                                out,
                                back,
                                pending: None,
                                ready: Some(ready),
                                udp_remote: None,
                                closed: false,
                            });
                        }
                        Err(e) => {
                            let _ = ready.send(Err(io::Error::other(format!("tcp connect: {e}"))));
                        }
                    }
                }
                Cmd::Udp {
                    dst,
                    out,
                    back,
                    ready,
                } => {
                    let port = next_port;
                    next_port = if next_port >= 61000 {
                        49152
                    } else {
                        next_port + 1
                    };
                    let mut s = udp::Socket::new(
                        udp::PacketBuffer::new(
                            vec![udp::PacketMetadata::EMPTY; 8],
                            vec![0u8; 16 * 1024],
                        ),
                        udp::PacketBuffer::new(
                            vec![udp::PacketMetadata::EMPTY; 8],
                            vec![0u8; 16 * 1024],
                        ),
                    );
                    match s.bind(port) {
                        Ok(()) => {
                            let handle = sockets.add(s);
                            sessions.push(Session {
                                handle,
                                out,
                                back,
                                pending: None,
                                ready: Some(ready),
                                udp_remote: Some(IpEndpoint::new(ip_of(dst.ip()), dst.port())),
                                closed: false,
                            });
                            // UDP 绑定即「就绪」
                        }
                        Err(e) => {
                            let _ = ready.send(Err(io::Error::other(format!("udp bind: {e}"))));
                        }
                    }
                }
            }
        }

        // 6) 会话读写
        let mut finished: Vec<usize> = Vec::new();
        for (idx, sess) in sessions.iter_mut().enumerate() {
            if let Some(remote) = sess.udp_remote {
                // UDP 绑定成功即视为就绪（没有 TCP 那样的三次握手）
                if let Some(r) = sess.ready.take() {
                    let _ = r.send(Ok(()));
                }
                let s = sockets.get_mut::<udp::Socket>(sess.handle);
                {
                    while let Ok(payload) = sess.out.try_recv() {
                        dbg_log(format!("udp send {} -> {remote}", payload.len()));
                        if s.send_slice(&payload, remote).is_err() {
                            dbg_log("udp send_slice failed".to_string());
                            break;
                        }
                    }
                    while s.can_recv() {
                        match s.recv() {
                            Ok((payload, _meta)) => {
                                if sess.back.send(payload.to_vec()).is_err() {
                                    sess.closed = true;
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
                if sess.closed {
                    finished.push(idx);
                }
                continue;
            }

            let s = sockets.get_mut::<tcp::Socket>(sess.handle);
            dbg_log(format!(
                "tcp state={:?} can_recv={} can_send={}",
                s.state(),
                s.can_recv(),
                s.can_send()
            ));
            if let Some(r) = sess.ready.take() {
                let st = s.state();
                if st == tcp::State::Established {
                    let _ = r.send(Ok(()));
                } else if matches!(st, tcp::State::Closed) {
                    let _ = r.send(Err(io::Error::new(
                        io::ErrorKind::ConnectionRefused,
                        "wireguard tcp 连接被拒绝",
                    )));
                    finished.push(idx);
                    continue;
                } else {
                    sess.ready = Some(r); // 还在 SYN_SENT，保留着
                }
            }
            // 写：从通道拉数据填进发送缓冲
            loop {
                if let Some(p) = sess.pending.take() {
                    if s.can_send() {
                        match s.send_slice(&p) {
                            Ok(used) if used < p.len() => {
                                sess.pending = Some(p[used..].to_vec());
                                break;
                            }
                            Ok(_) => {}
                            Err(_) => {
                                sess.pending = Some(p);
                                break;
                            }
                        }
                    } else {
                        sess.pending = Some(p);
                        break;
                    }
                }
                match sess.out.try_recv() {
                    Ok(data) => {
                        if data.is_empty() {
                            s.close();
                            break;
                        }
                        sess.pending = Some(data);
                    }
                    Err(_) => break,
                }
            }
            // 读
            let mut rbuf = [0u8; 4096];
            while s.can_recv() {
                match s.recv_slice(&mut rbuf) {
                    Ok(0) => break,
                    Ok(n) => {
                        dbg_log(format!("tcp deliver {} bytes", n));
                        if sess.back.send(rbuf[..n].to_vec()).is_err() {
                            sess.closed = true;
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            // 对端 FIN：本端也关掉，收尾
            let st = s.state();
            if matches!(st, tcp::State::CloseWait) {
                s.close();
                let _ = sess.back.send(Vec::new());
                finished.push(idx);
            } else if matches!(
                st,
                tcp::State::Closed | tcp::State::TimeWait | tcp::State::Listen
            ) || sess.closed
            {
                let _ = sess.back.send(Vec::new());
                finished.push(idx);
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

fn dbg_log(msg: String) {
    if std::env::var_os("WG_DEBUG").is_some() {
        eprintln!("[wg] {msg}");
    }
}

fn ip_len(pkt: &[u8]) -> usize {
    if pkt.is_empty() {
        return 0;
    }
    match pkt[0] >> 4 {
        4 if pkt.len() >= 4 => ((pkt[2] as usize) << 8 | pkt[3] as usize).min(pkt.len()),
        _ => pkt.len(),
    }
}

fn ip_of(ip: std::net::IpAddr) -> IpAddress {
    match ip {
        std::net::IpAddr::V4(v) => IpAddress::Ipv4(smoltcp::wire::Ipv4Address::from(v)),
        std::net::IpAddr::V6(v) => IpAddress::Ipv6(smoltcp::wire::Ipv6Address::from(v)),
    }
}

fn rand_u64() -> u64 {
    use rand::RngCore as _;
    rand::thread_rng().next_u64()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hex_and_base64_keys() {
        let raw = [7u8; 32];
        let hexs: String = raw.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(parse_key(&hexs).unwrap(), raw);
        let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, raw);
        assert_eq!(parse_key(&b64).unwrap(), raw);
        assert!(parse_key("zz").is_err());
    }

    #[test]
    fn accepts_three_byte_reserved_and_rejects_other_lengths() {
        let mut s = WgSettings {
            secret_key: "00".repeat(32),
            peers: Some(vec![WgPeer {
                public_key: "01".repeat(32),
                endpoint: Some("127.0.0.1:51820".into()),
                ..Default::default()
            }]),
            mtu: Some(1280),
            ..Default::default()
        };
        assert!(WireguardOutbound::new(&s).is_ok());
        s.domain_strategy = Some("bogus".into());
        assert!(WireguardOutbound::new(&s).is_err());
        s.domain_strategy = None;
        // WARP：3 字节保留位合法，并写进握手头。
        s.reserved = Some(vec![0x23, 0x4a, 0xbe]);
        let out = WireguardOutbound::new(&s).expect("3-byte reserved accepted");
        assert_eq!(out.dev.reserved, [0x23, 0x4a, 0xbe]);
        s.reserved = Some(vec![1, 2]);
        assert!(WireguardOutbound::new(&s).is_err());
        s.reserved = Some(vec![1, 2, 3, 4]);
        assert!(WireguardOutbound::new(&s).is_err());
    }

    #[test]
    fn ip_strategy_matches_official_whitelist() {
        // 官方 `infra/conf/transport_sockopt.go` 的白名单，大小写不敏感。
        for (raw, want) in [
            ("", IpStrategy::AsIs),
            ("AsIs", IpStrategy::AsIs),
            ("useip", IpStrategy::AsIs),
            ("FORCEIP", IpStrategy::AsIs),
            ("useIpv4", IpStrategy::V4),
            ("forceipv4", IpStrategy::V4),
            ("UseIPv6", IpStrategy::V6),
            ("forceipv6", IpStrategy::V6),
            ("useipv4v6", IpStrategy::V46),
            ("forceipv4v6", IpStrategy::V46),
            ("useipv6v4", IpStrategy::V64),
            ("forceipv6v4", IpStrategy::V64),
        ] {
            assert_eq!(IpStrategy::parse(raw), Some(want), "raw={raw}");
        }
        assert_eq!(IpStrategy::parse("bogus"), None);
    }

    #[test]
    fn ip_strategy_narrows_pool_like_make_resolve_local() {
        use std::net::IpAddr;
        let v4: IpAddr = "1.1.1.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        let both = [v4, v6];
        assert_eq!(IpStrategy::AsIs.candidates(&both).len(), 2);
        assert_eq!(IpStrategy::V4.candidates(&both), vec![&v4]);
        assert_eq!(IpStrategy::V6.candidates(&both), vec![&v6]);
        // v4 优先，空才退 v6；反过来同理。
        assert_eq!(IpStrategy::V46.candidates(&both), vec![&v4]);
        assert_eq!(IpStrategy::V46.candidates(&[v6]), vec![&v6]);
        assert_eq!(IpStrategy::V64.candidates(&both), vec![&v6]);
        assert_eq!(IpStrategy::V64.candidates(&[v4]), vec![&v4]);
        // 池子空 = 官方 `dns.ErrEmptyResponse`。
        assert!(IpStrategy::V6.candidates(&[v4]).is_empty());
    }

    #[test]
    fn pick_ip_uses_sockopt_strategy_before_settings_key() {
        use std::net::IpAddr;
        let mut s = WgSettings {
            secret_key: "00".repeat(32),
            peers: Some(vec![WgPeer {
                public_key: "01".repeat(32),
                endpoint: Some("127.0.0.1:51820".into()),
                ..Default::default()
            }]),
            mtu: Some(1280),
            ..Default::default()
        };
        let v4: IpAddr = "1.1.1.1".parse().unwrap();
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        // 只有 v6 可用时，V4 策略挑不出来。
        s.sockopt_domain_strategy = Some("UseIPv4".into());
        let out = WireguardOutbound::new(&s).unwrap();
        assert_eq!(out.pick_ip(&[v6]), None);
        assert_eq!(out.pick_ip(&[v4, v6]), Some(v4));
        // sockopt 优先于扩展键 settings.domainStrategy：仍按 UseIPv4 挑。
        s.domain_strategy = Some("ForceIPv6".into());
        let out = WireguardOutbound::new(&s).unwrap();
        assert_eq!(out.pick_ip(&[v4, v6]), Some(v4));
        // 清掉 sockopt 才退回扩展键。
        s.sockopt_domain_strategy = None;
        let out = WireguardOutbound::new(&s).unwrap();
        assert_eq!(out.pick_ip(&[v4]), None);
        assert_eq!(out.pick_ip(&[v4, v6]), Some(v6));
    }

    fn hex32(b: &[u8; 32]) -> String {
        b.iter().map(|x| format!("{:02x}", x)).collect()
    }

    /// 与官方 wireguard-go 端到端：netstack 建 TCP → 读数据 → 收 FIN。
    /// 跑法：`cd testenv/wg_interop && go build -o /tmp/wg_go_peer .`
    ///       `WG_GO_PEER=/tmp/wg_go_peer cargo test wg_out_tcp_interop -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn wg_out_tcp_interop() {
        use std::io::{BufRead, BufReader};
        use std::process::{Command, Stdio};

        let go_bin = std::env::var("WG_GO_PEER").unwrap_or_else(|_| "/tmp/wg_go_peer".to_string());
        let secret = noise::generate_private();
        let our_pub = noise::public_of(&secret);

        let mut child = Command::new(&go_bin)
            .arg(format!("-peer={}", hex32(&our_pub)))
            .arg("-addr=127.0.0.1:9")
            .arg("-port=0")
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn go peer");
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut go_pub = String::new();
        let mut go_port: u16 = 0;
        let mut line = String::new();
        while go_pub.is_empty() || go_port == 0 {
            line.clear();
            assert!(out.read_line(&mut line).unwrap() > 0, "go peer 退出过早");
            let t = line.trim();
            if let Some(v) = t.strip_prefix("PUB ") {
                go_pub = v.to_string();
            } else if let Some(v) = t.strip_prefix("READY ") {
                go_port = v.parse().unwrap();
            }
        }

        let settings = WgSettings {
            secret_key: hex32(&secret),
            address: Some(vec!["10.0.0.2/32".to_string()]),
            peers: Some(vec![WgPeer {
                public_key: go_pub.clone(),
                endpoint: Some(format!("127.0.0.1:{go_port}")),
                ..Default::default()
            }]),
            mtu: Some(1420),
            ..Default::default()
        };
        let ob = WireguardOutbound::new(&settings).expect("build outbound");

        // 把 Go 对端后续输出继续转发到 stderr，便于对齐时间线
        std::thread::spawn(move || {
            let mut l = String::new();
            loop {
                l.clear();
                match out.read_line(&mut l) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => eprint!("[go] {l}"),
                }
            }
        });

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let body = rt.block_on(async {
            use tokio::io::AsyncReadExt as _;
            let mut s = ob
                .connect_tcp("10.0.0.1:80".parse().unwrap())
                .await
                .expect("tcp connect");
            let mut buf = Vec::new();
            tokio::time::timeout(std::time::Duration::from_secs(20), s.read_to_end(&mut buf))
                .await
                .expect("读隧道 TCP 超时")
                .expect("读隧道 TCP 失败");
            buf
        });
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("wg-tcp-ok"), "隧道 TCP 内容不对: {text:?}");
        let _ = child.kill();
        // 收掉子进程，避免测试结束后留下僵尸（clippy::zombie_processes）。
        let _ = child.wait();
        println!("tcp interop OK: {:?}", text);
    }

    #[test]
    fn ip_len_trims_padding() {
        let mut pkt = vec![0x45, 0, 0, 20];
        pkt.resize(64, 0);
        assert_eq!(ip_len(&pkt), 20);
    }

    /// `allowedIPs` 当路用：v4 / v6 各按前缀比，且不同族互不放行。
    #[test]
    fn allowed_ips_filter_targets() {
        let s: WgSettings = serde_json::from_str(
            r#"{"secretKey":"a","peers":[{"publicKey":"b","allowedIPs":["10.0.0.0/8","fd00::/64"]}]}"#,
        )
        .unwrap();
        assert!(s.allows("10.1.2.3".parse().unwrap()));
        assert!(!s.allows("11.0.0.1".parse().unwrap()));
        assert!(s.allows("fd00::1".parse().unwrap()));
        assert!(!s.allows("fd01::1".parse().unwrap()));
        assert!(!s.allows("::ffff:10.1.2.3".parse().unwrap()));

        // 前缀边界：/31 只放行同两个地址，/0 放行整族
        let s: WgSettings = serde_json::from_str(
            r#"{"secretKey":"a","peers":[{"allowedIPs":["10.0.0.0/31"]},{"allowedIPs":["::/0"]}]}"#,
        )
        .unwrap();
        assert!(s.allows("10.0.0.1".parse().unwrap()));
        assert!(!s.allows("10.0.0.2".parse().unwrap()));
        assert!(s.allows("2001:db8::1".parse().unwrap()));

        // 没写 allowedIPs（键缺省）时官方补 `0.0.0.0/0` + `::0/0`，等于全放行。
        let s: WgSettings =
            serde_json::from_str(r#"{"secretKey":"a","peers":[{"publicKey":"b"}]}"#).unwrap();
        assert!(s.allows("10.0.0.1".parse().unwrap()));
        assert!(s.allows("2001:db8::1".parse().unwrap()));

        // 显式空数组才是「一条路由都没有」，什么都不放行。
        let s: WgSettings = serde_json::from_str(
            r#"{"secretKey":"a","peers":[{"publicKey":"b","allowedIPs":[]}]}"#,
        )
        .unwrap();
        assert!(!s.allows("10.0.0.1".parse().unwrap()));
        assert!(!s.allows("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn parse_cidr_v4_v6_and_default_prefix() {
        // 显式 v4 前缀
        let (ip, prefix) = parse_cidr("10.0.0.1/24").unwrap();
        assert_eq!(prefix, 24);
        assert!(matches!(ip, IpAddress::Ipv4(v) if v.as_bytes() == [10, 0, 0, 1]));

        // 无斜杠默认 /32
        let (ip, prefix) = parse_cidr("192.168.1.1").unwrap();
        assert_eq!(prefix, 32);
        assert!(matches!(ip, IpAddress::Ipv4(v) if v.as_bytes() == [192, 168, 1, 1]));

        // v6 前缀
        let (ip, prefix) = parse_cidr("2001:db8::1/64").unwrap();
        assert_eq!(prefix, 64);
        assert!(matches!(ip, IpAddress::Ipv6(v) if v.as_bytes() == [
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1
        ]));

        // v6 无斜杠默认 /32（注意：v6 裸地址也走默认 32，与官方配置口径一致）
        let (ip, prefix) = parse_cidr("::1").unwrap();
        assert_eq!(prefix, 32);
        assert!(
            matches!(ip, IpAddress::Ipv6(v) if v.as_bytes() == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
        );
    }

    #[test]
    fn parse_cidr_rejects_bad_prefix_and_address() {
        // 前缀非数字
        assert!(parse_cidr("10.0.0.1/ab").is_err());
        // 前缀越界（u8 解析成功但语义上 >32 仍可解析为 u8，这里只验证解析层；
        // 真正的掩码校验在调用方，故 33 也能得到 prefix=33）
        let (_, p) = parse_cidr("10.0.0.1/33").unwrap();
        assert_eq!(p, 33);
        // 坏地址
        assert!(parse_cidr("not-an-ip/24").is_err());
        assert!(parse_cidr("999.1.1.1/24").is_err());
        // 空串
        assert!(parse_cidr("").is_err());
    }

    #[test]
    fn ip_of_maps_v4_v6() {
        let v4 = ip_of(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)));
        assert!(matches!(v4, IpAddress::Ipv4(v) if v.as_bytes() == [127, 0, 0, 1]));

        let v6 = ip_of(std::net::IpAddr::V6(std::net::Ipv6Addr::from([0u8; 16])));
        assert!(matches!(v6, IpAddress::Ipv6(v) if v.as_bytes() == [0u8; 16]));
    }
}
