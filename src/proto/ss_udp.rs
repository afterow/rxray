//! Legacy shadowsocks (AEAD) UDP relay: SIP002 packet format.
//!
//! Every datagram is independent: `salt | AEAD(subkey, nonce=0, plaintext)`
//! where `plaintext = ATYP addr port | payload`, and `subkey` is HKDF-SHA1 of
//! the master key with the packet salt ("ss-subkey", as in the TCP stream).

use crate::shadowsocks::{open_udp, seal_udp, Method};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

/// SOCKS-style address header (`ATYP | addr | port`), no payload.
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

/// Client-side session against one legacy shadowsocks server.
///
/// Official `shadowsocks/client.go` dials the server with `network = UDP`
/// (a connected socket) and keeps that socket for the whole association: every
/// request is a self-contained `salt | AEAD(addr+payload)` datagram and every
/// reply repeats the address header, so one fd serves mixed targets. Mirroring
/// that gives both demultiplexing and one NAT entry per server instead of one
/// socket per datagram.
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

    /// Register the reply stream for one target; a later call for the same
    /// target replaces the previous subscriber.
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

/// Session reuse: one upstream socket per `(client, target)` pair, aged out
/// after `ttl` of inactivity (official shadowsocks default: 300s). Without
/// this every datagram opened its own socket, so a 20-packet burst created 20
/// sockets and 20 upstream NAT entries.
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

    /// Resolve `(peer, target)` to a live upstream socket without a per-packet
    /// bind, then send one datagram through it.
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
                    let target = format!("{host}:{port}");
                    let Ok(up0) = UdpSocket::bind("0.0.0.0:0").await else {
                        return false;
                    };
                    if up0.connect(&target).await.is_err() {
                        return false;
                    }
                    let up = Arc::new(up0);
                    let srv = Arc::clone(server);
                    let host2 = host.to_string();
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

    /// Drop idle sessions; their reader tasks notice `alive == false` and exit.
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

/// Server side: decrypt each datagram, relay it to the target, encrypt the reply.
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
            // Per-packet finalRules check (roadmap 7-g-3): re-evaluated on every
            // datagram, not once per session.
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

    /// Minimal legacy-ss relay that echoes `addr | payload` straight back, so
    /// tests can assert the client strips the reply header.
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

    /// One connection must carry a burst of datagrams (one server-side peer),
    /// and every reply must come back with its address header stripped.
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

    /// Replies for different targets are routed by the address header.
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

    /// A burst of 20 datagrams from one client to one target must create exactly
    /// one upstream socket (roadmap 7-g-2 acceptance shape).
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
