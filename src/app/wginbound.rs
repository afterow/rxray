//! `wireguard` 入站：用户态 WireGuard 服务端。
//!
//! 官方 `proxy/wireguard` 的入站侧语义：客户端与服务器先做 NoiseIK 握手，
//! 之后所有内层 IP 包都在 `type=4` 的 transport 报文里；服务器把解出来的内层包
//! 当成代理请求处理，回包再按 `allowedIPs` 选回对应 peer 加密发回去。
//!
//! 本模块只做「协议 + 会话」，内层 IP 的三层处理（TCP 用 smoltcp 接住、
//! UDP 按五元组建会话、ICMP）全部交给 [`crate::proto::l3stack`]，与 `tun` 入站共用。
//!
//! 与出站 `wireguard_out` 的分工：握手原语（`Initiator`/`Responder`/`Keypair`）
//! 都在 `proto/wireguard.rs`，这里不重复实现密码学。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::UdpSocket;

use crate::proto::l3stack;
use crate::wireguard as wg;
use crate::*;

/// 单个 `peers[*]` 条目的生效配置。
pub(crate) struct PeerCfg {
    /// 对端静态公钥（官方 `peers[].publicKey`，必填）。
    pub(crate) public_key: [u8; 32],
    /// 官方 `peers[].preSharedKey`，不填即 32 字节全零。
    pub(crate) psk: Option<[u8; 32]>,
    /// 该 peer 允许的内层源地址网段；同样用于回包选 peer。
    pub(crate) allowed: Vec<(IpAddr, u8)>,
    /// 官方 `peers[].keepAlive`：服务器主动保活间隔（秒），0 表示不发。
    pub(crate) keep_alive: u32,
}

impl PeerCfg {
    fn allows(&self, ip: IpAddr) -> bool {
        self.allowed.iter().any(|(net, p)| ip_in_cidr(ip, *net, *p))
    }

    /// 命中的最长前缀长度（回包选 peer 时用，避免 allowedIPs 重叠时选错）。
    fn match_len(&self, ip: IpAddr) -> Option<u8> {
        self.allowed
            .iter()
            .filter(|(net, p)| ip_in_cidr(ip, *net, *p))
            .map(|(_, p)| *p)
            .max()
    }
}

/// `wireguard` 入站的生效配置（官方 `WireGuardConfig` 的子集）。
pub(crate) struct WgInboundCfg {
    pub(crate) secret_key: [u8; 32],
    pub(crate) peers: Vec<PeerCfg>,
    pub(crate) mtu: usize,
}

impl WgInboundCfg {
    /// 从 `inbounds[].settings` 构建。缺 `secretKey` / `peers` 直接报错，
    /// 不静默退化成一个「起来了但没有 peer」的监听。
    pub(crate) fn from_settings(st: &config::InSettings) -> Result<Self, String> {
        let secret_key = st
            .secret_key
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "wireguard inbound: missing settings.secretKey".to_string())?;
        let secret_key = crate::wireguard_out::parse_key(secret_key)
            .map_err(|e| format!("wireguard inbound: settings.secretKey: {e}"))?;
        let peers_raw = st
            .peers
            .as_ref()
            .filter(|p| !p.is_empty())
            .ok_or_else(|| "wireguard inbound: settings.peers is empty".to_string())?;
        let mut peers = Vec::with_capacity(peers_raw.len());
        for (i, p) in peers_raw.iter().enumerate() {
            let public_key = crate::wireguard_out::parse_key(&p.public_key)
                .map_err(|e| format!("wireguard inbound: peers[{i}].publicKey: {e}"))?;
            let psk = match p.pre_shared_key.as_deref().map(str::trim) {
                None | Some("") => None,
                Some(k) => Some(
                    crate::wireguard_out::parse_key(k)
                        .map_err(|e| format!("wireguard inbound: peers[{i}].preSharedKey: {e}"))?,
                ),
            };
            let allowed = match p.allowed_ips.as_ref().filter(|a| !a.is_empty()) {
                None => default_allowed(),
                Some(list) => {
                    let mut out = Vec::with_capacity(list.len());
                    for c in list {
                        out.push(parse_cidr(c).map_err(|e| {
                            format!("wireguard inbound: peers[{i}].allowedIPs: {e}")
                        })?);
                    }
                    out
                }
            };
            peers.push(PeerCfg {
                public_key,
                psk,
                allowed,
                keep_alive: p.keep_alive,
            });
        }
        // 官方 `WireGuardConfig.mtu` 缺省 1420（IPv6 endpoint 下的安全值）。
        let mtu = match st.mtu.unwrap_or(0) {
            0 => 1420,
            v => v as usize,
        };
        Ok(WgInboundCfg {
            secret_key,
            peers,
            mtu,
        })
    }
}

fn default_allowed() -> Vec<(IpAddr, u8)> {
    vec![
        (IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), 0),
        (IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
    ]
}

fn parse_cidr(s: &str) -> Result<(IpAddr, u8), String> {
    let t = s.trim();
    let (ip, prefix) = match t.split_once('/') {
        Some((ip, p)) => {
            let ip: IpAddr = ip.parse().map_err(|_| format!("bad address {ip:?}"))?;
            let p: u8 = p.parse().map_err(|_| format!("bad prefix {p:?}"))?;
            (ip, p)
        }
        None => {
            let ip: IpAddr = t.parse().map_err(|_| format!("bad address {t:?}"))?;
            let p = if ip.is_ipv4() { 32 } else { 128 };
            (ip, p)
        }
    };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        return Err(format!("prefix {prefix} out of range for {ip}"));
    }
    Ok((ip, prefix))
}

fn ip_in_cidr(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let p = u32::from(prefix.min(32));
            let mask = if p == 0 { 0 } else { u32::MAX << (32 - p) };
            (u32::from(a) & mask) == (u32::from(n) & mask)
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let p = u32::from(prefix.min(128));
            let mask = if p == 0 { 0 } else { u128::MAX << (128 - p) };
            (u128::from(a) & mask) == (u128::from(n) & mask)
        }
        _ => false,
    }
}

/// 内层 IP 包的源地址（握手后的 `allowedIPs` 校验用）。
fn inner_src(pkt: &[u8]) -> Option<IpAddr> {
    match pkt.first().map(|b| b >> 4) {
        Some(4) if pkt.len() >= 20 => Some(IpAddr::V4(std::net::Ipv4Addr::new(
            pkt[12], pkt[13], pkt[14], pkt[15],
        ))),
        Some(6) if pkt.len() >= 40 => {
            let mut s = [0u8; 16];
            s.copy_from_slice(&pkt[8..24]);
            Some(IpAddr::V6(std::net::Ipv6Addr::from(s)))
        }
        _ => None,
    }
}

fn inner_dst(pkt: &[u8]) -> Option<IpAddr> {
    match pkt.first().map(|b| b >> 4) {
        Some(4) if pkt.len() >= 20 => Some(IpAddr::V4(std::net::Ipv4Addr::new(
            pkt[16], pkt[17], pkt[18], pkt[19],
        ))),
        Some(6) if pkt.len() >= 40 => {
            let mut d = [0u8; 16];
            d.copy_from_slice(&pkt[24..40]);
            Some(IpAddr::V6(std::net::Ipv6Addr::from(d)))
        }
        _ => None,
    }
}

/// 一条已建立的传输会话（一次成功握手一条）。
struct Session {
    peer: usize,
    keypair: wg::Keypair,
    /// 对端地址；合法报文会更新它（WireGuard 的 roaming）。
    endpoint: SocketAddr,
    keep_alive: u32,
    last_sent: Instant,
}

struct State {
    cfg: Arc<WgInboundCfg>,
    /// 每个 peer 一个常驻 `Responder`：`last_timestamp` 跨握手保留，重放握手直接拒绝。
    responders: Vec<wg::Responder>,
    /// 会话索引 = peer 序号 + 1（回包报文的 `receiver index`）。
    sessions: HashMap<u32, Session>,
}

impl State {
    fn new(cfg: Arc<WgInboundCfg>) -> Self {
        let responders = cfg
            .peers
            .iter()
            .enumerate()
            .map(|(i, p)| wg::Responder::new(cfg.secret_key, p.psk, index_of(i)))
            .collect();
        State {
            cfg,
            responders,
            sessions: HashMap::new(),
        }
    }

    /// 收一个 UDP 报文：握手、传输数据各自分流。
    async fn handle_datagram(
        &mut self,
        sock: &UdpSocket,
        l3: &l3stack::L3Handle,
        msg: &[u8],
        from: SocketAddr,
    ) {
        let Some(&kind) = msg.first() else { return };
        match kind as u32 {
            wg::TYPE_INITIATION => self.handshake(sock, msg, from).await,
            wg::TYPE_TRANSPORT => self.transport(l3, msg, from),
            // 2 = response / 3 = cookie：入站侧不需要
            _ => {}
        }
    }

    async fn handshake(&mut self, sock: &UdpSocket, msg: &[u8], from: SocketAddr) {
        let peers = &self.cfg.peers;
        for (i, resp) in self.responders.iter_mut().enumerate() {
            // 只允许本 peer 自己的公钥：官方按 peer 逐个校验，不存在「任意已知 peer 互串」。
            if resp
                .consume_initiation(msg, &[peers[i].public_key])
                .is_none()
            {
                continue;
            }
            let response = resp.create_response();
            let keypair = resp.take_keypair();
            let idx = index_of(i);
            self.sessions.insert(
                idx,
                Session {
                    peer: i,
                    keypair,
                    endpoint: from,
                    keep_alive: peers[i].keep_alive,
                    last_sent: Instant::now(),
                },
            );
            if sock.send_to(&response, from).await.is_err() {
                self.sessions.remove(&idx);
            }
            return;
        }
    }

    fn transport(&mut self, l3: &l3stack::L3Handle, msg: &[u8], from: SocketAddr) {
        if msg.len() < 16 {
            return;
        }
        let idx = u32::from_le_bytes([msg[4], msg[5], msg[6], msg[7]]);
        let Some(sess) = self.sessions.get_mut(&idx) else {
            return;
        };
        let Some((_, plain)) = sess.keypair.open(msg) else {
            return;
        };
        // 保活包（空内层负载）只用来刷新地址，不进数据面。
        if plain.is_empty() {
            sess.endpoint = from;
            return;
        }
        let Some(src) = inner_src(&plain) else { return };
        if !self.cfg.peers[sess.peer].allows(src) {
            // 源地址不在该 peer 的 allowedIPs 里：丢弃，不注入栈。
            return;
        }
        sess.endpoint = from;
        l3.inject(plain);
    }

    /// 回包按「目的地址落在哪个 peer 的 allowedIPs」选会话加密。
    ///
    /// 这是官方 `allowedIPs` 在入站侧的第二个用途：不是所有 peer 共用一条会话，
    /// 也不能按「最后握手的那条」硬发 —— 多客户端时会把 A 的回包发给 B。
    async fn send_reply(&mut self, sock: &UdpSocket, pkt: &[u8]) {
        let Some(dst) = inner_dst(pkt) else { return };
        let mut best: Option<(usize, u8)> = None;
        for (i, p) in self.cfg.peers.iter().enumerate() {
            if let Some(len) = p.match_len(dst) {
                if best.is_none_or(|(_, cur)| len > cur) {
                    best = Some((i, len));
                }
            }
        }
        let Some((peer, _)) = best else { return };
        let idx = index_of(peer);
        let Some(sess) = self.sessions.get_mut(&idx) else {
            return;
        };
        let sealed = sess.keypair.seal(pkt);
        if sock.send_to(&sealed, sess.endpoint).await.is_ok() {
            sess.last_sent = Instant::now();
        }
    }

    /// 保活：`keepAlive` 非 0 的 peer 到点发一个空 transport 包。
    async fn tick(&mut self, sock: &UdpSocket) {
        let now = Instant::now();
        for sess in self.sessions.values_mut() {
            if sess.keep_alive == 0 {
                continue;
            }
            if now.duration_since(sess.last_sent) < Duration::from_secs(u64::from(sess.keep_alive))
            {
                continue;
            }
            let sealed = sess.keypair.seal(&[]);
            if sock.send_to(&sealed, sess.endpoint).await.is_ok() {
                sess.last_sent = now;
            }
        }
    }
}

fn index_of(peer: usize) -> u32 {
    // 0 留给「没有会话」，与 WireGuard 的 receiver index 0 不会被选中一致。
    peer as u32 + 1
}

/// 启动 `wireguard` 入站。返回的句柄收进 `run()` 的 tasks，避免监听任务被提前回收；
/// 同时回传实际绑定地址（`listen` 用 `:0` 时调用方/测试需要知道落在哪个端口）。
pub(crate) async fn start(
    ctx: Arc<Ctx>,
    cfg: WgInboundCfg,
    listen: &str,
    tag: &str,
) -> Result<(tokio::task::JoinHandle<()>, SocketAddr), String> {
    let sock = UdpSocket::bind(listen)
        .await
        .map_err(|e| format!("wireguard inbound bind {listen}: {e}"))?;
    let bound = sock
        .local_addr()
        .map_err(|e| format!("wireguard inbound local_addr: {e}"))?;
    // 官方 wireguard 入站不走 `app/proxyman/inbound` 的 UDP worker，也就没有
    // `listening UDP on` 这一行（实测 26.12.22 只有 wireguard-go 内部的 Debug 行）。
    let sock = Arc::new(sock);
    let cfg = Arc::new(cfg);
    let tag = tag.to_string();
    let h = tokio::spawn(async move {
        if let Err(e) = run(ctx, cfg, sock, tag).await {
            eprintln!("rxray: wireguard inbound: {e}");
        }
    });
    Ok((h, bound))
}

async fn run(
    ctx: Arc<Ctx>,
    cfg: Arc<WgInboundCfg>,
    sock: Arc<UdpSocket>,
    tag: String,
) -> Result<(), String> {
    let (l3, mut reply_rx) = l3stack::start(
        ctx,
        l3stack::L3Config {
            mtu: cfg.mtu.max(576),
            // WireGuard 入站没有「本端隧道地址」配置：内层包的目的地址一律是
            // 客户端要访问的对端，所以不登记本端地址（ICMP echo 不接管）。
            local_addrs: Vec::new(),
            inbound_tag: tag,
        },
    );
    let mut state = State::new(cfg);
    let mut buf = vec![0u8; 65536];
    let mut tick = tokio::time::interval(Duration::from_millis(200));
    loop {
        tokio::select! {
            r = sock.recv_from(&mut buf) => match r {
                Ok((n, from)) => state.handle_datagram(&sock, &l3, &buf[..n], from).await,
                Err(e) => eprintln!("rxray: wireguard inbound recv: {e}"),
            },
            Some(pkt) = reply_rx.recv() => state.send_reply(&sock, &pkt).await,
            _ = tick.tick() => state.tick(&sock).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn cidr_match_covers_v4_and_v6() {
        assert!(ip_in_cidr(
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            24
        ));
        assert!(!ip_in_cidr(
            IpAddr::V4(Ipv4Addr::new(10, 0, 1, 2)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)),
            24
        ));
        // /0 匹配一切；前缀 0 的掩码不能左移 32 位
        assert!(ip_in_cidr(
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            0
        ));
        assert!(ip_in_cidr(
            IpAddr::V6("fd00::2".parse().unwrap()),
            IpAddr::V6("fd00::".parse().unwrap()),
            64
        ));
        assert!(!ip_in_cidr(
            IpAddr::V6("fd00:1::2".parse().unwrap()),
            IpAddr::V6("fd00::".parse().unwrap()),
            64
        ));
        assert!(ip_in_cidr(
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            0
        ));
        // 族不同不匹配
        assert!(!ip_in_cidr(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            0
        ));
    }

    #[test]
    fn parse_cidr_defaults_and_errors() {
        assert_eq!(
            parse_cidr("10.0.0.2").unwrap(),
            (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 32)
        );
        assert_eq!(parse_cidr("::/0").unwrap().1, 0);
        assert!(parse_cidr("10.0.0.0/33").is_err());
        assert!(parse_cidr("nope/24").is_err());
    }

    /// 回包选 peer：allowedIPs 重叠时取最长前缀，族不匹配不命中。
    #[test]
    fn reply_peer_picks_longest_prefix() {
        let wide = PeerCfg {
            public_key: [1u8; 32],
            psk: None,
            allowed: vec![(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)],
            keep_alive: 0,
        };
        let narrow = PeerCfg {
            public_key: [2u8; 32],
            psk: None,
            allowed: vec![(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 24)],
            keep_alive: 0,
        };
        let target = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7));
        assert_eq!(wide.match_len(target), Some(0));
        assert_eq!(narrow.match_len(target), Some(24));
        let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(narrow.match_len(other), None);
        assert_eq!(wide.match_len(other), Some(0));
    }

    /// 内层包源/目的解析：v4 / v6 各自取对偏移。
    #[test]
    fn inner_packet_addrs() {
        let mut v4 = vec![0u8; 24];
        v4[0] = 0x45;
        v4[12..16].copy_from_slice(&[10, 0, 0, 2]);
        v4[16..20].copy_from_slice(&[1, 1, 1, 1]);
        assert_eq!(inner_src(&v4), Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))));
        assert_eq!(inner_dst(&v4), Some(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));

        let mut v6 = vec![0u8; 44];
        v6[0] = 0x60;
        v6[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6[24..40].copy_from_slice(&"2001:db8::1".parse::<Ipv6Addr>().unwrap().octets());
        assert_eq!(inner_src(&v6), Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert_eq!(
            inner_dst(&v6),
            Some(IpAddr::V6("2001:db8::1".parse().unwrap()))
        );
    }

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse().unwrap())
    }

    #[test]
    fn cidr_boundary_prefixes_and_family() {
        // /32 精确：同址命中、异址不命中。
        assert!(ip_in_cidr(v4(10, 0, 0, 1), v4(10, 0, 0, 1), 32));
        assert!(!ip_in_cidr(v4(10, 0, 0, 2), v4(10, 0, 0, 1), 32));
        // /1：128.0.0.0/1 覆盖 128-255，127.x 不覆盖。
        assert!(ip_in_cidr(v4(128, 0, 0, 1), v4(128, 0, 0, 0), 1));
        assert!(ip_in_cidr(v4(200, 1, 2, 3), v4(128, 0, 0, 0), 1));
        assert!(!ip_in_cidr(v4(127, 255, 255, 255), v4(128, 0, 0, 0), 1));
        // /24 网络地址与广播地址都按掩码命中（不做主机位清零）。
        assert!(ip_in_cidr(v4(10, 0, 0, 0), v4(10, 0, 0, 0), 24));
        assert!(ip_in_cidr(v4(10, 0, 0, 255), v4(10, 0, 0, 0), 24));
        // v6 /128 精确与 /1 粗粒度。
        assert!(ip_in_cidr(v6("2001:db8::1"), v6("2001:db8::1"), 128));
        assert!(!ip_in_cidr(v6("2001:db8::2"), v6("2001:db8::1"), 128));
        assert!(ip_in_cidr(v6("8000::1"), v6("8000::"), 1));
        assert!(!ip_in_cidr(v6("7fff::1"), v6("8000::"), 1));
        // prefix 超过地址族上限时被钳制，不 panic。
        assert!(ip_in_cidr(v4(10, 0, 0, 1), v4(10, 0, 0, 1), 99));
        assert!(!ip_in_cidr(v4(10, 0, 0, 2), v4(10, 0, 0, 1), 99));
        assert!(ip_in_cidr(v6("::1"), v6("::1"), 200));
    }

    #[test]
    fn parse_cidr_v6_default_trim_and_errors() {
        // v6 无掩码 → /128；显式 v4/v6 前缀。
        assert_eq!(parse_cidr("2001:db8::1").unwrap(), (v6("2001:db8::1"), 128));
        assert_eq!(parse_cidr("10.0.0.0/24").unwrap().1, 24);
        assert_eq!(parse_cidr("fd00::/64").unwrap().1, 64);
        // 前后空白被 trim。
        assert_eq!(
            parse_cidr("  10.0.0.0/24  ").unwrap(),
            (v4(10, 0, 0, 0), 24)
        );
        // 主机位非零不做网络地址清零（原样保留 IP）。
        assert_eq!(parse_cidr("10.0.0.5/24").unwrap().0, v4(10, 0, 0, 5));
        // 坏前缀：非数字、空、负数、v6 越界。
        assert!(parse_cidr("10.0.0.0/ab").is_err());
        assert!(parse_cidr("10.0.0.0/").is_err());
        assert!(parse_cidr("10.0.0.0/-1").is_err());
        assert!(parse_cidr("::/129").is_err());
    }

    #[test]
    fn inner_packet_addrs_reject_malformed() {
        // 空包与错误版本号。
        assert_eq!(inner_src(&[]), None);
        assert_eq!(inner_dst(&[]), None);
        let bad_ver = [0x70u8; 30]; // 版本 7
        assert_eq!(inner_src(&bad_ver), None);
        assert_eq!(inner_dst(&bad_ver), None);
        // v4 不足 20 字节、v6 不足 40 字节。
        assert_eq!(inner_src(&[0x45u8; 19]), None);
        assert_eq!(inner_dst(&[0x45u8; 19]), None);
        assert_eq!(inner_src(&[0x60u8; 39]), None);
        assert_eq!(inner_dst(&[0x60u8; 39]), None);
        // 恰好最小长度：v4=20、v6=40 可解析。
        let mut v4pkt = vec![0u8; 20];
        v4pkt[0] = 0x45;
        v4pkt[12..16].copy_from_slice(&[10, 0, 0, 2]);
        v4pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        assert_eq!(inner_src(&v4pkt), Some(v4(10, 0, 0, 2)));
        assert_eq!(inner_dst(&v4pkt), Some(v4(1, 1, 1, 1)));
        let mut v6pkt = vec![0u8; 40];
        v6pkt[0] = 0x60;
        v6pkt[8..24].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        v6pkt[24..40]
            .copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        assert_eq!(inner_src(&v6pkt), Some(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert_eq!(inner_dst(&v6pkt), Some(v6("2001:db8::1")));
    }

    #[test]
    fn peer_allows_and_longest_prefix_in_one_cfg() {
        let p = PeerCfg {
            public_key: [9u8; 32],
            psk: None,
            allowed: vec![
                (v4(0, 0, 0, 0), 0),
                (v4(10, 0, 0, 0), 24),
                (v6("fd00::"), 64),
            ],
            keep_alive: 0,
        };
        assert!(p.allows(v4(10, 0, 0, 9)));
        assert!(p.allows(v4(192, 168, 1, 1))); // 命中 /0
        assert!(p.allows(v6("fd00::1")));
        assert!(!p.allows(v6("2001:db8::1"))); // 不在 v6 /64，v4 /0 族不同
                                               // 同一 peer 内重叠网段取最长前缀。
        assert_eq!(p.match_len(v4(10, 0, 0, 9)), Some(24));
        assert_eq!(p.match_len(v4(192, 168, 1, 1)), Some(0));
        assert_eq!(p.match_len(v6("fd00::1")), Some(64));
        assert_eq!(p.match_len(v6("2001:db8::1")), None);
        // 空 allowed：什么都不命中。
        let empty = PeerCfg {
            public_key: [0u8; 32],
            psk: None,
            allowed: vec![],
            keep_alive: 0,
        };
        assert!(!empty.allows(v4(8, 8, 8, 8)));
        assert_eq!(empty.match_len(v4(8, 8, 8, 8)), None);
    }

    #[test]
    fn index_of_skips_zero_and_default_allowed_dual_stack() {
        assert_eq!(index_of(0), 1);
        assert_eq!(index_of(1), 2);
        assert_eq!(index_of(7), 8);
        // 默认 allowedIPs 为双栈 /0，任意 v4/v6 都命中。
        let d = default_allowed();
        assert!(d.iter().any(|(n, p)| matches!(n, IpAddr::V4(_)) && *p == 0));
        assert!(d.iter().any(|(n, p)| matches!(n, IpAddr::V6(_)) && *p == 0));
        assert!(d.iter().any(|(n, p)| ip_in_cidr(v4(8, 8, 8, 8), *n, *p)));
        assert!(d.iter().any(|(n, p)| ip_in_cidr(v6("2001:db8::1"), *n, *p)));
    }

    fn wg_peer(
        allowed: Option<Vec<&str>>,
        psk: Option<&str>,
        keep_alive: u32,
    ) -> crate::wireguard_out::WgPeer {
        crate::wireguard_out::WgPeer {
            public_key: "1".repeat(64),
            pre_shared_key: psk.map(str::to_string),
            endpoint: None,
            keep_alive,
            allowed_ips: allowed.map(|v| v.into_iter().map(str::to_string).collect()),
        }
    }

    fn wg_settings(
        secret: Option<&str>,
        peers: Option<Vec<crate::wireguard_out::WgPeer>>,
        mtu: Option<u32>,
    ) -> crate::config::InSettings {
        crate::config::InSettings {
            secret_key: secret.map(str::to_string),
            peers,
            mtu,
            ..Default::default()
        }
    }

    #[test]
    fn from_settings_validates_and_applies_defaults() {
        let key = "0".repeat(64);
        // 缺 secretKey。
        let st = wg_settings(None, Some(vec![wg_peer(None, None, 0)]), None);
        assert!(WgInboundCfg::from_settings(&st).is_err());
        // 缺 peers（None 与空 vec）。
        let st = wg_settings(Some(key.as_str()), None, None);
        assert!(WgInboundCfg::from_settings(&st).is_err());
        let st = wg_settings(Some(key.as_str()), Some(vec![]), None);
        assert!(WgInboundCfg::from_settings(&st).is_err());
        // 坏 secretKey。
        let st = wg_settings(Some("not-a-key"), Some(vec![wg_peer(None, None, 0)]), None);
        assert!(WgInboundCfg::from_settings(&st).is_err());
        // 坏 peer publicKey。
        let mut bad_peer = wg_peer(None, None, 0);
        bad_peer.public_key = "zzz".to_string();
        let st = wg_settings(Some(key.as_str()), Some(vec![bad_peer]), None);
        assert!(WgInboundCfg::from_settings(&st).is_err());
        // 合法最小配置：mtu 默认 1420、allowed 默认双栈 /0、psk None。
        let st = wg_settings(Some(key.as_str()), Some(vec![wg_peer(None, None, 0)]), None);
        let cfg = WgInboundCfg::from_settings(&st).unwrap();
        assert_eq!(cfg.mtu, 1420);
        assert_eq!(cfg.secret_key, [0u8; 32]);
        assert_eq!(cfg.peers.len(), 1);
        assert_eq!(cfg.peers[0].allowed.len(), 2);
        assert_eq!(cfg.peers[0].psk, None);
        // 显式 mtu / allowedIPs / psk / keepAlive。
        let psk = "2".repeat(64);
        let st = wg_settings(
            Some(key.as_str()),
            Some(vec![wg_peer(
                Some(vec!["10.0.0.0/24", "fd00::/64"]),
                Some(psk.as_str()),
                25,
            )]),
            Some(1500),
        );
        let cfg = WgInboundCfg::from_settings(&st).unwrap();
        assert_eq!(cfg.mtu, 1500);
        let p = &cfg.peers[0];
        assert_eq!(p.keep_alive, 25);
        assert_eq!(p.psk, Some([0x22u8; 32]));
        assert_eq!(p.allowed, vec![(v4(10, 0, 0, 0), 24), (v6("fd00::"), 64),]);
        // 空白 psk 归一为 None。
        let st = wg_settings(
            Some(key.as_str()),
            Some(vec![wg_peer(None, Some("   "), 0)]),
            None,
        );
        let cfg = WgInboundCfg::from_settings(&st).unwrap();
        assert_eq!(cfg.peers[0].psk, None);
        // 非法 allowedIPs 报错并带 peer 索引。
        let st = wg_settings(
            Some(key.as_str()),
            Some(vec![wg_peer(Some(vec!["bad"]), None, 0)]),
            None,
        );
        let err = match WgInboundCfg::from_settings(&st) {
            Ok(_) => panic!("非法 allowedIPs 应当报错"),
            Err(e) => e,
        };
        assert!(err.contains("peers[0].allowedIPs"), "{err}");
    }
}
