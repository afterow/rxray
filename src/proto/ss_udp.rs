//! Legacy shadowsocks（AEAD）UDP 中继：SIP002 包格式。
//!
//! 每个数据报相互独立：`salt | AEAD(subkey, nonce=0, plaintext)`，
//! 其中 `plaintext = ATYP addr port | payload`，`subkey` 是对主密钥与
//! 包 salt 做 HKDF-SHA1（"ss-subkey"，与 TCP 流一致）。

use crate::shadowsocks::{open_udp, seal_udp, Method};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

/// SOCKS 风格地址头（`ATYP | addr | port`），不含载荷。
pub fn encode_addr(host: &str, port: u16) -> Vec<u8> {
    let mut out = Vec::new();
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            out.push(1);
            out.extend_from_slice(&v4.octets());
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            out.push(4);
            out.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            out.push(3);
            out.push(host.len() as u8);
            out.extend_from_slice(host.as_bytes());
        }
    }
    out.extend_from_slice(&port.to_be_bytes());
    out
}

pub fn parse_addr(buf: &[u8]) -> Option<(String, u16, usize)> {
    match *buf.first()? {
        1 => {
            if buf.len() < 7 {
                return None;
            }
            let ip = std::net::Ipv4Addr::from([buf[1], buf[2], buf[3], buf[4]]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Some((ip.to_string(), port, 7))
        }
        4 => {
            if buf.len() < 19 {
                return None;
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&buf[1..17]);
            let ip = std::net::Ipv6Addr::from(oct);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Some((ip.to_string(), port, 19))
        }
        3 => {
            let len = *buf.get(1)? as usize;
            if buf.len() < 2 + len + 2 {
                return None;
            }
            let host = String::from_utf8_lossy(&buf[2..2 + len]).to_string();
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Some((host, port, 2 + len + 2))
        }
        _ => None,
    }
}

/// 面向单个 legacy shadowsocks 服务端的客户端会话。
///
/// 官方 `shadowsocks/client.go` 以 `network = UDP` 连到服务端
/// （已连接的套接字），并在整个关联期间复用该套接字：每个
/// 请求都是自包含的 `salt | AEAD(addr+payload)` 数据报，每个
/// 回复都重复带上地址头，因此一个 fd 就能服务多个目标。照此实现
/// 既得到解复用，也能做到每个服务端只有一个 NAT 表项，而不是
/// 每个数据报一个套接字。
pub struct SsUdpClient {
    sock: Arc<UdpSocket>,
    method: Method,
    password: String,
    routes: Arc<Mutex<HashMap<(String, u16), tokio::sync::mpsc::UnboundedSender<Vec<u8>>>>>,
}

impl SsUdpClient {
    /// 本端地址，用于断言 `sendThrough` 的绑源行为。
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sock.local_addr()
    }

    pub async fn connect(
        server: &str,
        method: Method,
        password: &str,
        via: Option<std::net::IpAddr>,
    ) -> io::Result<Arc<Self>> {
        // 无 `sendThrough` 时绑通配地址，绝不绑 `127.0.0.1`：同机服务端会从
        // `127.0.0.1:<port>` 回包，被 connected socket 当成外来 peer 丢弃。官方
        // 由内核选源地址；`sendThrough` 给出固定地址时才绑它（族不匹配 bind 失败，
        // 与 Go `UDPConn.LocalAddr` 一致）。
        let sa: SocketAddr = server.parse().or_else(|_| {
            std::net::ToSocketAddrs::to_socket_addrs(server)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))
                .and_then(|mut it| {
                    it.next().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "ss udp: no address")
                    })
                })
        })?;
        let bind = match via {
            Some(ip) => SocketAddr::new(ip, 0),
            None => crate::send_through::wildcard_for(sa),
        };
        let sock = UdpSocket::bind(bind).await?;
        sock.connect(sa).await?;
        let client = Arc::new(Self {
            sock: Arc::new(sock),
            method,
            password: password.to_string(),
            routes: Arc::new(Mutex::new(HashMap::new())),
        });
        let weak = Arc::downgrade(&client);
        let sock2 = Arc::clone(&client.sock);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                match tokio::time::timeout(Duration::from_secs(30), sock2.recv(&mut buf)).await {
                    Ok(Ok(n)) => {
                        let Some(c) = weak.upgrade() else { break };
                        let Some(plain) = open_udp(c.method, &c.password, &buf[..n]) else {
                            continue;
                        };
                        let Some((host, port, off)) = parse_addr(&plain) else {
                            continue;
                        };
                        let key = (host, port);
                        let mut map = c.routes.lock().await;
                        if let Some(tx) = map.get(&key) {
                            if tx.send(plain[off..].to_vec()).is_err() {
                                map.remove(&key);
                            }
                        }
                    }
                    Ok(Err(_)) => break,
                    Err(_) => {
                        if weak.upgrade().is_none() {
                            break;
                        }
                    }
                }
            }
        });
        Ok(client)
    }

    /// 为某个目标登记回复流；同一目标再次调用会
    /// 替换掉先前的订阅者。
    pub async fn subscribe(
        &self,
        host: &str,
        port: u16,
    ) -> tokio::sync::mpsc::UnboundedReceiver<Vec<u8>> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        self.routes
            .lock()
            .await
            .insert((host.to_string(), port), tx);
        rx
    }

    pub async fn send(&self, host: &str, port: u16, payload: &[u8]) -> bool {
        let mut plain = encode_addr(host, port);
        plain.extend_from_slice(payload);
        let packet = seal_udp(self.method, &self.password, &plain);
        self.sock.send(&packet).await.is_ok()
    }
}

/// 会话复用：每个 `(client, target)` 一条上游套接字，空闲 `ttl`
/// 后回收（官方 shadowsocks 默认 300s）。没有它的话
/// 每个数据报都会新开套接字，20 个包的突发就产生 20 个
/// 套接字和 20 个上游 NAT 表项。
pub struct Sessions {
    map: Mutex<HashMap<(SocketAddr, String, u16), Arc<Session>>>,
    created: AtomicU64,
    ttl: Duration,
}

struct Session {
    up: Arc<UdpSocket>,
    last: AtomicU64,
    alive: AtomicBool,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl Default for Sessions {
    fn default() -> Self {
        Self::new()
    }
}

impl Sessions {
    pub fn new() -> Self {
        Self {
            map: Mutex::new(HashMap::new()),
            created: AtomicU64::new(0),
            ttl: Duration::from_secs(300),
        }
    }

    pub fn created(&self) -> u64 {
        self.created.load(Ordering::Relaxed)
    }

    /// 把 `(peer, target)` 解析成一条活跃上游套接字，不做逐包
    /// 绑定，然后经它发一个数据报。
    pub async fn forward(
        &self,
        server: &Arc<UdpSocket>,
        peer: SocketAddr,
        host: &str,
        port: u16,
        payload: &[u8],
        method: Method,
        password: &str,
    ) -> bool {
        let key = (peer, host.to_string(), port);
        let sess = {
            let mut map = self.map.lock().await;
            match map.get(&key) {
                Some(s) => {
                    s.last.store(now_ms(), Ordering::Relaxed);
                    Arc::clone(s)
                }
                None => {
                    // 官方先解析再拨号，回封用的地址是**解析后的 IP**（实测域名目标
                    // 客户端收到 ATYP=1 而不是域名），所以这里也先解析。
                    let Some((target_ip, target_port)) = resolve_target(host, port).await else {
                        return false;
                    };
                    let target = SocketAddr::new(target_ip, target_port);
                    let Ok(up0) = UdpSocket::bind("0.0.0.0:0").await else {
                        return false;
                    };
                    if up0.connect(target).await.is_err() {
                        return false;
                    }
                    let up = Arc::new(up0);
                    let srv = Arc::clone(server);
                    let host2 = target_ip.to_string();
                    let pass2 = password.to_string();
                    let up2 = Arc::clone(&up);
                    let sess = Arc::new(Session {
                        up,
                        last: AtomicU64::new(now_ms()),
                        alive: AtomicBool::new(true),
                    });
                    let alive2 = Arc::clone(&sess);
                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65536];
                        loop {
                            match tokio::time::timeout(Duration::from_secs(30), up2.recv(&mut rbuf))
                                .await
                            {
                                Ok(Ok(n)) if n > 0 => {
                                    let mut plain = encode_addr(&host2, port);
                                    plain.extend_from_slice(&rbuf[..n]);
                                    let sealed = seal_udp(method, &pass2, &plain);
                                    if srv.send_to(&sealed, peer).await.is_err() {
                                        break;
                                    }
                                }
                                Ok(Ok(_)) => continue,
                                Ok(Err(_)) => break,
                                Err(_) => {
                                    if !alive2.alive.load(Ordering::Relaxed) {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                    self.created.fetch_add(1, Ordering::Relaxed);
                    if std::env::var("RXRAY_DBG").is_ok() {
                        eprintln!("SSUDP session created {peer} -> {host}:{port}");
                    }
                    map.insert(key, Arc::clone(&sess));
                    sess
                }
            }
        };
        sess.up.send(payload).await.is_ok()
    }

    /// 回收空闲会话；其读任务会看到 `alive == false` 后退出。
    pub async fn sweep(&self) {
        let cutoff = now_ms().saturating_sub(self.ttl.as_millis() as u64);
        let mut map = self.map.lock().await;
        map.retain(|_, s| {
            let keep = s.last.load(Ordering::Relaxed) >= cutoff;
            if !keep {
                s.alive.store(false, Ordering::Relaxed);
            }
            keep
        });
    }
}

/// 服务端：逐包解密，中继到目标，再把回复加密。
pub async fn serve(
    listen: String,
    method: Method,
    password: String,
    udp: Option<crate::trojan_server::UdpRouteCtx>,
) -> io::Result<()> {
    let sock = Arc::new(UdpSocket::bind(&listen).await?);
    crate::log_udp_listening(&listen);
    let sessions = Arc::new(Sessions::new());
    let sweeper = Arc::clone(&sessions);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            sweeper.sweep().await;
        }
    });
    let mut buf = vec![0u8; 65536];
    loop {
        let (n, peer) = sock.recv_from(&mut buf).await?;
        let packet = buf[..n].to_vec();
        let sock = Arc::clone(&sock);
        let password = password.clone();
        let sessions = Arc::clone(&sessions);
        let udp = udp.clone();
        tokio::spawn(async move {
            let Some(plain) = open_udp(method, &password, &packet) else {
                eprintln!("rxray: shadowsocks udp: bad packet from {peer}");
                return;
            };
            let Some((host, port, off)) = parse_addr(&plain) else {
                eprintln!("rxray: shadowsocks udp: bad address header");
                return;
            };
            let payload = &plain[off..];
            // 官方 shadowsocks 入站的 UDP 同样过 `dispatcher`：`routing` 的 block /
            // direct / 出站转发三态都要生效（此前只做了 freedom `finalRules` 门禁）。
            if let Some((router, tag)) = udp.as_ref() {
                match crate::trojan_server::udp_route(Some(router.as_ref()), &host, port, tag) {
                    crate::trojan_server::UdpVerdict::Drop(_) => return,
                    crate::trojan_server::UdpVerdict::Forward(p) => {
                        forward_via_outbound(
                            &sock, peer, &host, port, payload, method, &password, &p,
                        )
                        .await;
                        return;
                    }
                    crate::trojan_server::UdpVerdict::Direct => {}
                }
            }
            // 逐包做 finalRules 检查：每个数据报都重新
            // 评估，而不是整个会话只评一次。
            if let Some((host_ip, _)) = resolve_target(&host, port).await {
                if let Some(delay) = crate::finalrule::server_gate("udp", port, host_ip) {
                    tokio::time::sleep(delay).await;
                    return;
                }
            }
            let _ = sessions
                .forward(&sock, peer, &host, port, payload, method, &password)
                .await;
        });
    }
}

/// 判给 proxy 出站的 datagram：按出站开通道 → 发一包 → 收一包 → 用 ss 头回封给客户端。
async fn forward_via_outbound(
    server: &Arc<UdpSocket>,
    peer: SocketAddr,
    host: &str,
    port: u16,
    payload: &[u8],
    method: Method,
    password: &str,
    p: &std::sync::Arc<crate::ProxyOut>,
) {
    let opened = tokio::time::timeout(
        Duration::from_secs(10),
        crate::open_udp_outbound(p, host, port, "", None),
    )
    .await;
    let mut conn = match opened {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            crate::log_line(
                crate::LogLevel::Warning,
                &format!("rxray: shadowsocks udp forward {host}:{port}: {e}"),
            );
            return;
        }
        Err(_) => {
            crate::log_line(
                crate::LogLevel::Warning,
                &format!("rxray: shadowsocks udp forward {host}:{port}: timed out"),
            );
            return;
        }
    };
    let _guard = p.inflight_guard();
    conn.send(payload.to_vec());
    let reply = tokio::time::timeout(Duration::from_secs(3), conn.recv()).await;
    let Some(Some(data)) = reply.ok() else {
        return;
    };
    let mut out = encode_addr(host, port);
    out.extend_from_slice(&data);
    let sealed = seal_udp(method, password, &out);
    let _ = server.send_to(&sealed, peer).await;
}

async fn resolve_target(host: &str, port: u16) -> Option<(std::net::IpAddr, u16)> {
    if let Ok(ip) = host.parse() {
        return Some((ip, port));
    }
    let addrs = tokio::net::lookup_host((host, port)).await.ok()?;
    addrs
        .into_iter()
        .next()
        .map(|a: SocketAddr| (a.ip(), a.port()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::net::{Ipv4Addr, Ipv6Addr};

    // ---------- encode_addr / parse_addr 地址头编解码（SIP002 / SOCKS 风格） ----------

    #[test]
    fn encode_ipv4_layout() {
        // ATYP=1 + 4 字节地址 + 2 字节大端端口，共 7 字节。
        let out = encode_addr("192.168.1.10", 8388);
        // 8388 = 0x20C4，大端为 [0x20, 0xC4]。
        assert_eq!(out, vec![1, 192, 168, 1, 10, 0x20, 0xc4]);
        assert_eq!(out.len(), 7);
    }

    #[test]
    fn encode_ipv6_layout() {
        // ATYP=4 + 16 字节地址 + 2 字节大端端口，共 19 字节。
        let out = encode_addr("2001:db8::1", 443);
        assert_eq!(out[0], 4);
        assert_eq!(
            &out[1..17],
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01]
        );
        assert_eq!(&out[17..19], &[0x01, 0xbb]);
        assert_eq!(out.len(), 19);
    }

    #[test]
    fn encode_domain_layout() {
        // ATYP=3 + 1 字节长度 + 域名 + 2 字节端口。
        let out = encode_addr("example.com", 80);
        assert_eq!(out[0], 3);
        assert_eq!(out[1], 11);
        assert_eq!(&out[2..13], b"example.com");
        assert_eq!(&out[13..15], &[0x00, 0x50]);
        assert_eq!(out.len(), 15);
    }

    #[test]
    fn encode_domain_uses_ascii_bytes() {
        // 非 IP 字面量一律走域名分支，按 UTF-8 字节原样写入（不做 DNS 解析）。
        let out = encode_addr("localhost", 1080);
        assert_eq!(out[0], 3);
        assert_eq!(&out[2..2 + "localhost".len()], b"localhost");
    }

    #[test]
    fn roundtrip_ipv4_ports() {
        for (host, port) in [
            ("127.0.0.1", 0u16),
            ("127.0.0.1", 1),
            ("10.0.0.255", 65535),
            ("8.8.8.8", 53),
        ] {
            let out = encode_addr(host, port);
            let (got_host, got_port, consumed) = parse_addr(&out).expect("IPv4 地址应可解析");
            assert_eq!(got_host, host);
            assert_eq!(got_port, port);
            assert_eq!(consumed, 7);
        }
    }

    #[test]
    fn roundtrip_ipv6_addresses() {
        for (host, port) in [
            ("::1", 443u16),
            ("2001:db8::1", 8443),
            ("fe80::1", 53),
            ("::", 0),
        ] {
            let out = encode_addr(host, port);
            let (got_host, got_port, consumed) = parse_addr(&out).expect("IPv6 地址应可解析");
            assert_eq!(got_host, host);
            assert_eq!(got_port, port);
            assert_eq!(consumed, 19);
        }
    }

    #[test]
    fn roundtrip_domain_names() {
        for (host, port) in [
            ("localhost", 1080u16),
            ("a.b.c.example.org", 443),
            ("x.io", 65535),
        ] {
            let out = encode_addr(host, port);
            let (got_host, got_port, consumed) = parse_addr(&out).expect("域名应可解析");
            assert_eq!(got_host, host);
            assert_eq!(got_port, port);
            assert_eq!(consumed, 2 + host.len() + 2);
        }
    }

    #[test]
    fn parse_empty_buffer_is_none() {
        assert_eq!(parse_addr(&[]), None);
    }

    #[test]
    fn parse_unknown_atyp_is_none() {
        // 0x02 是已废弃的 IPv6 旧类型，0x05/0xff 未定义，均不得误解析。
        for atyp in [2u8, 5, 0xff] {
            let mut buf = vec![atyp; 20];
            buf[1..5].fill(0x7f);
            assert_eq!(parse_addr(&buf), None, "ATYP={atyp:#04x} 应被拒绝");
        }
    }

    #[test]
    fn parse_truncated_ipv4_is_none() {
        // ATYP=1 至少需要 7 字节（1+4+2）。
        assert_eq!(parse_addr(&[1, 127, 0, 0, 1, 0x1f]), None); // 仅 6 字节，缺端口末字节
        assert_eq!(parse_addr(&[1, 127, 0, 0]), None);
        assert_eq!(parse_addr(&[1]), None);
    }

    #[test]
    fn parse_truncated_ipv6_is_none() {
        // ATYP=4 至少需要 19 字节（1+16+2）。
        let mut buf = vec![4u8; 18];
        assert_eq!(parse_addr(&buf), None);
        buf.truncate(1);
        assert_eq!(parse_addr(&buf), None);
    }

    #[test]
    fn parse_truncated_domain_is_none() {
        // 声明长度 10，但缓冲里域名/端口字节不足。
        let mut buf = vec![3u8, 10];
        buf.extend_from_slice(b"short"); // 仅 5 字节，远不足 10+2
        assert_eq!(parse_addr(&buf), None);

        // 长度为 0 的域名仍需 2 字节端口；只有 ATYP+len 也不够。
        assert_eq!(parse_addr(&[3, 0]), None);
    }

    #[test]
    fn parse_consumes_only_address_header_and_keeps_payload() {
        // 地址头后紧跟 UDP 载荷：parse_addr 只消费地址头，剩余字节原样保留，
        // 供上层 `&plain[off..]` 取载荷（echo 测试也依赖这一偏移）。
        let mut buf = encode_addr("127.0.0.1", 8388);
        buf.extend_from_slice(b"hello-payload");
        let (host, port, off) = parse_addr(&buf).expect("应解析");
        assert_eq!((host.as_str(), port, off), ("127.0.0.1", 8388, 7));
        assert_eq!(&buf[off..], b"hello-payload");

        // 域名分支同样如此。
        let mut buf = encode_addr("example.com", 443);
        buf.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        let (_, _, off) = parse_addr(&buf).expect("应解析");
        assert_eq!(&buf[off..], &[0xde, 0xad, 0xbe, 0xef]);
    }

    #[test]
    fn parse_ipv4_matches_std_ipaddr_format() {
        // 解析结果必须与 std 的 Ipv4Addr 显示一致（前导零/规范化由 std 负责）。
        let out = encode_addr("0.0.0.0", 0);
        let (host, port, _) = parse_addr(&out).unwrap();
        assert_eq!(host, Ipv4Addr::UNSPECIFIED.to_string());
        assert_eq!(port, 0);

        let out = encode_addr("::1", 0);
        let (host, _, _) = parse_addr(&out).unwrap();
        assert_eq!(host, Ipv6Addr::LOCALHOST.to_string());
    }

    /// 极简 legacy-ss 中继，原样回写 `addr | payload`，
    /// 便于测试断言客户端会剥掉回复头。
    async fn spawn_echo_ss(password: &'static str) -> (String, Arc<Mutex<HashSet<SocketAddr>>>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let peers = Arc::new(Mutex::new(HashSet::new()));
        let peers2 = Arc::clone(&peers);
        tokio::spawn(async move {
            let mut b = vec![0u8; 65536];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut b).await else {
                    break;
                };
                peers2.lock().await.insert(peer);
                let Some(plain) = open_udp(Method::Aes128Gcm, password, &b[..n]) else {
                    continue;
                };
                let Some((host, port, off)) = parse_addr(&plain) else {
                    continue;
                };
                let mut out = encode_addr(&host, port);
                out.extend_from_slice(&plain[off..]);
                let sealed = seal_udp(Method::Aes128Gcm, password, &out);
                let _ = sock.send_to(&sealed, peer).await;
            }
        });
        (addr.to_string(), peers)
    }

    /// 一条连接必须能承载一串数据报（对应一个服务端 peer），
    /// 且每个回复都要带上地址头、再由客户端剥掉。
    #[tokio::test]
    async fn connect_binds_send_through_src() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap().to_string();
        let cli = SsUdpClient::connect(
            &addr,
            Method::Aes128Gcm,
            "pw",
            Some("127.0.0.2".parse().unwrap()),
        )
        .await
        .unwrap();
        assert_eq!(cli.local_addr().unwrap().ip().to_string(), "127.0.0.2");
        // 不绑源时交给内核选源：connect 之后即显现为到服务端的那条路由源地址。
        let cli = SsUdpClient::connect(&addr, Method::Aes128Gcm, "pw", None)
            .await
            .unwrap();
        assert_eq!(cli.local_addr().unwrap().ip().to_string(), "127.0.0.1");
    }

    #[tokio::test]
    async fn client_burst_shares_one_socket() {
        let (server, peers) = spawn_echo_ss("pw").await;
        let cli = SsUdpClient::connect(&server, Method::Aes128Gcm, "pw", None)
            .await
            .unwrap();
        let mut rx = cli.subscribe("echo.test", 7000).await;
        for i in 0..20u8 {
            assert!(cli.send("echo.test", 7000, &[i, i]).await, "send {i}");
        }
        let mut got = Vec::new();
        for _ in 0..20 {
            got.push(rx.recv().await.unwrap());
        }
        got.sort();
        let want: Vec<Vec<u8>> = (0..20u8).map(|i| vec![i, i]).collect();
        assert_eq!(got, want);
        assert_eq!(
            peers.lock().await.len(),
            1,
            "one socket must serve the whole burst"
        );
    }

    /// 不同目标的回复按地址头路由。
    #[tokio::test]
    async fn client_demuxes_by_target() {
        let (server, _) = spawn_echo_ss("pw").await;
        let cli = SsUdpClient::connect(&server, Method::Aes128Gcm, "pw", None)
            .await
            .unwrap();
        let mut a = cli.subscribe("a.test", 1).await;
        let mut b = cli.subscribe("b.test", 2).await;
        assert!(cli.send("a.test", 1, b"A").await);
        assert!(cli.send("b.test", 2, b"B").await);
        assert_eq!(a.recv().await.unwrap(), b"A".to_vec());
        assert_eq!(b.recv().await.unwrap(), b"B".to_vec());
    }

    /// 单个客户端朝单个目标的 20 个数据报突发，必须只产生
    /// 一条上游套接字。
    #[tokio::test]
    async fn concurrent_packets_reuse_one_socket() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = [0u8; 64];
            loop {
                if let Ok((n, p)) = echo.recv_from(&mut b).await {
                    let _ = echo.send_to(&b[..n], p).await;
                }
            }
        });

        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer = server.local_addr().unwrap();
        let sessions = Arc::new(Sessions::new());
        let mut handles = Vec::new();
        for i in 0..20u8 {
            let sessions = Arc::clone(&sessions);
            let server = Arc::clone(&server);
            handles.push(tokio::spawn(async move {
                sessions
                    .forward(
                        &server,
                        peer,
                        "127.0.0.1",
                        echo_addr.port(),
                        &[i],
                        Method::Aes128Gcm,
                        "pw",
                    )
                    .await
            }));
        }
        for h in handles {
            assert!(h.await.unwrap(), "send should succeed");
        }
        assert_eq!(
            sessions.created(),
            1,
            "20 packets must share one upstream socket"
        );
        assert_eq!(sessions.map.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn sweep_drops_idle_sessions() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        let server = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let peer = server.local_addr().unwrap();
        let mut s = Sessions::new();
        s.ttl = Duration::from_millis(1);
        assert!(
            s.forward(
                &server,
                peer,
                "127.0.0.1",
                echo_addr.port(),
                b"x",
                Method::Aes128Gcm,
                "pw"
            )
            .await
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
        s.sweep().await;
        assert_eq!(s.map.lock().await.len(), 0, "idle session must be evicted");
    }
}
