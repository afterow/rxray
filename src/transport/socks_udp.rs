//! `sockopt.dialerProxy` 指向 SOCKS 出站时的 UDP 承载：SOCKS5 `UDP ASSOCIATE`。
//! 官方 `internet.UDPDialer`（socks 出站）就是这么实现的：先建 TCP 控制连接做
//! ASSOCIATE 拿中继地址，再把每个 UDP 报文套上 SOCKS5 UDP 头发给中继。
//! 这里包成 `quinn::AsyncUdpSocket`，供 masque h3 的 QUIC 用。

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

use crate::sockopt::DialerHop;

fn io_err(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

async fn read_reply_addr(tcp: &mut TcpStream) -> io::Result<std::net::SocketAddr> {
    let mut head = [0u8; 4];
    tcp.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Err(io_err(format!("socks5: bad reply version {}", head[0])));
    }
    if head[1] != 0x00 {
        return Err(io_err(format!("socks5: UDP ASSOCIATE failed: {}", head[1])));
    }
    let addr = match head[3] {
        0x01 => {
            let mut b = [0u8; 4];
            tcp.read_exact(&mut b).await?;
            let ip = std::net::Ipv4Addr::from(b);
            let port = read_port(tcp).await?;
            std::net::SocketAddr::from((ip, port))
        }
        0x04 => {
            let mut b = [0u8; 16];
            tcp.read_exact(&mut b).await?;
            let ip = std::net::Ipv6Addr::from(b);
            let port = read_port(tcp).await?;
            std::net::SocketAddr::from((ip, port))
        }
        0x03 => {
            let mut len = [0u8; 1];
            tcp.read_exact(&mut len).await?;
            let mut name = vec![0u8; len[0] as usize];
            tcp.read_exact(&mut name).await?;
            let port = read_port(tcp).await?;
            let text = String::from_utf8_lossy(&name).to_string();
            tokio::net::lookup_host(format!("{text}:{port}"))
                .await?
                .next()
                .ok_or_else(|| io_err("socks5: bad relay host"))?
        }
        other => return Err(io_err(format!("socks5: bad relay atyp {other}"))),
    };
    Ok(addr)
}

async fn read_port(tcp: &mut TcpStream) -> io::Result<u16> {
    let mut b = [0u8; 2];
    tcp.read_exact(&mut b).await?;
    Ok(u16::from_be_bytes(b))
}

fn udp_header(dest: std::net::SocketAddr) -> Vec<u8> {
    let mut h = Vec::with_capacity(22);
    h.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV + FRAG
    match dest.ip() {
        std::net::IpAddr::V4(ip) => {
            h.push(0x01);
            h.extend_from_slice(&ip.octets());
        }
        std::net::IpAddr::V6(ip) => {
            h.push(0x04);
            h.extend_from_slice(&ip.octets());
        }
    }
    h.extend_from_slice(&dest.port().to_be_bytes());
    h
}

/// 去掉 SOCKS5 UDP 头，返回负载；`FRAG != 0` 的分片直接丢弃（官方同样不支持重组）。
fn strip_header(pkt: &[u8]) -> Option<&[u8]> {
    if pkt.len() < 4 || pkt[2] != 0 {
        return None;
    }
    let (hlen, _) = match pkt[3] {
        0x01 => (4 + 4 + 2, ()),
        0x04 => (4 + 16 + 2, ()),
        0x03 => {
            let n = *pkt.get(4)? as usize;
            (4 + 1 + n + 2, ())
        }
        _ => return None,
    };
    if pkt.len() < hlen {
        return None;
    }
    Some(&pkt[hlen..])
}

/// 通过 SOCKS 出站建立 UDP 承载。`dest` 是 QUIC 对端（每个报文都发到它）。
pub(crate) async fn connect(
    hop: &DialerHop,
    dest: std::net::SocketAddr,
) -> io::Result<Arc<Socks5UdpSocket>> {
    let mut ctrl = TcpStream::connect(&hop.addr).await?;
    ctrl.set_nodelay(true).ok();
    // 问候：有凭据时同时提供 no-auth 与 user/pass，服务端挑一个。
    let mut methods = vec![0x00u8];
    if hop.user.is_some() {
        methods.push(0x02);
    }
    let mut greet = vec![0x05u8, methods.len() as u8];
    greet.extend_from_slice(&methods);
    ctrl.write_all(&greet).await?;
    let mut sel = [0u8; 2];
    ctrl.read_exact(&mut sel).await?;
    if sel[0] != 0x05 {
        return Err(io_err(format!("socks5: bad greet version {}", sel[0])));
    }
    match sel[1] {
        0x00 => {}
        0x02 => {
            let user = hop.user.clone().unwrap_or_default();
            let pass = hop.pass.clone().unwrap_or_default();
            let mut auth = vec![0x01u8, user.len() as u8];
            auth.extend_from_slice(user.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass.as_bytes());
            ctrl.write_all(&auth).await?;
            let mut ok = [0u8; 2];
            ctrl.read_exact(&mut ok).await?;
            if ok[1] != 0x00 {
                return Err(io_err("socks5: authentication failed"));
            }
        }
        0xff => return Err(io_err("socks5: no acceptable auth method")),
        other => return Err(io_err(format!("socks5: unsupported auth method {other}"))),
    }
    // UDP ASSOCIATE：请求里给 0.0.0.0:0，真实承载地址由服务端回。
    ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut relay = read_reply_addr(&mut ctrl).await?;
    if relay.ip().is_unspecified() || relay.port() == 0 {
        let proxy_ip = ctrl.peer_addr()?.ip();
        relay = std::net::SocketAddr::new(proxy_ip, relay.port());
    }
    // 控制连接必须一直挂着，否则服务端回收 ASSOCIATE。
    tokio::spawn(async move {
        let _hold = ctrl;
        std::future::pending::<()>().await;
    });
    let bind: std::net::SocketAddr = if dest.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let io = UdpSocket::bind(bind).await?;
    Ok(Arc::new(Socks5UdpSocket { io, relay, dest }))
}

pub(crate) struct Socks5UdpSocket {
    io: UdpSocket,
    relay: std::net::SocketAddr,
    dest: std::net::SocketAddr,
}

impl std::fmt::Debug for Socks5UdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Socks5UdpSocket").finish()
    }
}

impl std::fmt::Debug for SocksPoller {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SocksPoller").finish()
    }
}

struct SocksPoller {
    sock: Arc<Socks5UdpSocket>,
}

impl UdpPoller for SocksPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sock.io.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for Socks5UdpSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(SocksPoller { sock: self })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let mut pkt = udp_header(self.dest);
        pkt.extend_from_slice(transmit.contents);
        self.io.try_send_to(&pkt, self.relay)?;
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            match self.io.poll_recv_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
            let mut tmp = vec![0u8; 1500];
            match self.io.try_recv_from(&mut tmp) {
                Ok((n, _from)) => {
                    let Some(payload) = strip_header(&tmp[..n]) else {
                        continue;
                    };
                    let cap = bufs[0].len();
                    if payload.len() > cap {
                        continue;
                    }
                    bufs[0][..payload.len()].copy_from_slice(payload);
                    meta[0] = RecvMeta {
                        addr: self.dest,
                        len: payload.len(),
                        stride: payload.len(),
                        ecn: None,
                        dst_ip: Some(self.dest.ip()),
                    };
                    return Poll::Ready(Ok(1));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.io.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_roundtrip_v4() {
        let dest: std::net::SocketAddr = "1.2.3.4:9000".parse().unwrap();
        let mut pkt = udp_header(dest);
        pkt.extend_from_slice(b"payload");
        assert_eq!(strip_header(&pkt), Some(&b"payload"[..]));
    }

    #[test]
    fn header_roundtrip_v6() {
        let dest: std::net::SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let mut pkt = udp_header(dest);
        pkt.extend_from_slice(b"x");
        assert_eq!(strip_header(&pkt), Some(&b"x"[..]));
    }

    #[test]
    fn fragmented_and_short_packets_dropped() {
        let dest: std::net::SocketAddr = "1.2.3.4:80".parse().unwrap();
        let mut pkt = udp_header(dest);
        pkt[2] = 1; // FRAG != 0
        pkt.extend_from_slice(b"payload");
        assert_eq!(strip_header(&pkt), None);
        assert_eq!(strip_header(&[0, 0, 0]), None);
    }

    #[test]
    fn udp_header_v4_byte_layout() {
        let h = udp_header("1.2.3.4:9000".parse().unwrap());
        assert_eq!(h.len(), 10);
        // RSV(2)+FRAG(1)+ATYP(1)+IPv4(4)+端口(2)，端口大端 9000=0x2328。
        assert_eq!(h, vec![0x00, 0x00, 0x00, 0x01, 1, 2, 3, 4, 0x23, 0x28]);
    }

    #[test]
    fn udp_header_v6_byte_layout() {
        let h = udp_header("[2001:db8::1]:443".parse().unwrap());
        assert_eq!(h.len(), 22);
        let mut expect = vec![0x00, 0x00, 0x00, 0x04];
        expect.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        expect.extend_from_slice(&[0x01, 0xbb]); // 443 = 0x01BB
        assert_eq!(h, expect);
    }

    #[test]
    fn strip_header_domain_atyp() {
        // ATYP=0x03：域名变长地址，头长 = 4 + 1 + 名字长度 + 2。
        let name = b"example.com"; // 11 字节
        let mut pkt = vec![0x00, 0x00, 0x00, 0x03, name.len() as u8];
        pkt.extend_from_slice(name);
        pkt.extend_from_slice(&53u16.to_be_bytes());
        pkt.extend_from_slice(b"dns-payload");
        let payload = strip_header(&pkt).expect("domain 头应可剥离");
        assert_eq!(payload, b"dns-payload");
        assert_eq!(pkt[18..], b"dns-payload"[..]);
    }

    #[test]
    fn strip_header_rejects_unknown_atyp_and_truncation() {
        // 未知 ATYP。
        let mut unknown = vec![0x00, 0x00, 0x00, 0x02];
        unknown.extend_from_slice(&[0u8; 6]);
        assert_eq!(strip_header(&unknown), None);
        // 包长不足 4。
        assert_eq!(strip_header(&[0x00, 0x00]), None);
        assert_eq!(strip_header(&[]), None);
        // v4 声明 10 字节头但截断到 9（缺端口末字节）。
        let v4short = vec![0x00, 0x00, 0x00, 0x01, 1, 2, 3, 4, 0x23];
        assert_eq!(strip_header(&v4short), None);
        // v6 声明 22 字节头但地址只给 15 字节。
        let mut v6short = vec![0x00, 0x00, 0x00, 0x04];
        v6short.extend_from_slice(&[0u8; 15]);
        assert_eq!(strip_header(&v6short), None);
        // domain 声明名字长度 10 但实际只给 5 字节。
        let mut domshort = vec![0x00, 0x00, 0x00, 0x03, 10];
        domshort.extend_from_slice(b"short");
        assert_eq!(strip_header(&domshort), None);
    }

    #[test]
    fn strip_header_ignores_rsv_bytes() {
        // 实现只校验 FRAG（index 2），不校验 RSV（index 0/1）。
        let mut pkt = udp_header("1.2.3.4:80".parse().unwrap());
        pkt[0] = 0xAA;
        pkt[1] = 0xBB;
        pkt.extend_from_slice(b"x");
        assert_eq!(strip_header(&pkt), Some(&b"x"[..]));
    }

    #[test]
    fn io_err_carries_message() {
        let e = io_err("boom");
        assert_eq!(e.kind(), io::ErrorKind::Other);
        assert!(e.to_string().contains("boom"));
    }
}
