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

/// One request/reply exchange used by the client side (`socks` UDP associate
/// through a legacy shadowsocks outbound).
pub async fn client_round_trip(
    server: &str,
    method: Method,
    password: &str,
    host: &str,
    port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.ok()?;
    sock.connect(server).await.ok()?;
    let mut plain = encode_addr(host, port);
    plain.extend_from_slice(payload);
    let packet = seal_udp(method, password, &plain);
    sock.send(&packet).await.ok()?;
    let mut buf = vec![0u8; 65536];
    let n = tokio::time::timeout(std::time::Duration::from_secs(5), sock.recv(&mut buf))
        .await
        .ok()?
        .ok()?;
    let plain = open_udp(method, password, &buf[..n])?;
    // The reply header repeats the target; strip it.
    let (_, _, off) = parse_addr(&plain)?;
    Some(plain[off..].to_vec())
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
                            match tokio::time::timeout(Duration::from_secs(30), up2.recv(&mut rbuf)).await {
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
pub async fn serve(listen: String, method: Method, password: String) -> io::Result<()> {
    let sock = Arc::new(UdpSocket::bind(&listen).await?);
    println!("rxray: shadowsocks udp listening on {listen}");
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

async fn resolve_target(host: &str, port: u16) -> Option<(std::net::IpAddr, u16)> {
    if let Ok(ip) = host.parse() {
        return Some((ip, port));
    }
    let addrs = tokio::net::lookup_host((host, port)).await.ok()?;
    addrs.into_iter().next().map(|a: SocketAddr| (a.ip(), a.port()))
}

#[cfg(test)]
mod tests {
    use super::*;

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
                    .forward(&server, peer, "127.0.0.1", echo_addr.port(), &[i], Method::Aes128Gcm, "pw")
                    .await
            }));
        }
        for h in handles {
            assert!(h.await.unwrap(), "send should succeed");
        }
        assert_eq!(sessions.created(), 1, "20 packets must share one upstream socket");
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
        assert!(s
            .forward(&server, peer, "127.0.0.1", echo_addr.port(), b"x", Method::Aes128Gcm, "pw")
            .await);
        tokio::time::sleep(Duration::from_millis(5)).await;
        s.sweep().await;
        assert_eq!(s.map.lock().await.len(), 0, "idle session must be evicted");
    }
}
