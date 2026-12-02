use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Debug)]
pub struct Request {
    pub host: String,
    pub port: u16,
    /// 1 = CONNECT, 3 = UDP ASSOCIATE.
    pub cmd: u8,
}

pub async fn accept(listener: &TcpListener) -> io::Result<(TcpStream, Request)> {
    accept_auth(listener, &[]).await
}

/// SOCKS5 accept with optional RFC 1929 username/password accounts.
pub async fn accept_auth(
    listener: &TcpListener,
    auth: &[(String, String)],
) -> io::Result<(TcpStream, Request)> {
    let (s, _) = listener.accept().await?;
    handshake(s, auth).await
}

/// SOCKS5 握手，作用在已经 accept 好的流上（`mixed` 入站先看首字节再决定走哪条）。
/// 官方 `server.go:129` 的 rejected 行只在用户名/密码校验失败时出现，Reason 固定为
/// `proxy/socks: invalid username or password`。
pub fn is_bad_credentials(e: &std::io::Error) -> bool {
    e.to_string() == "socks: bad credentials"
}

pub async fn handshake(mut s: TcpStream, auth: &[(String, String)]) -> io::Result<(TcpStream, Request)> {
    let mut hdr = [0u8; 2];
    s.read_exact(&mut hdr).await?;
    if hdr[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "socks: bad version"));
    }
    let n = hdr[1] as usize;
    let mut methods = vec![0u8; n];
    s.read_exact(&mut methods).await?;
    if auth.is_empty() {
        if !methods.contains(&0) {
            s.write_all(&[5, 0xff]).await?;
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "socks: no acceptable auth"));
        }
        s.write_all(&[5, 0]).await?;
    } else {
        if !methods.contains(&2) {
            // Tell the client we only take username/password.
            s.write_all(&[5, 0x02]).await?;
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "socks: auth required"));
        }
        s.write_all(&[5, 2]).await?;
        let mut ver = [0u8; 2];
        s.read_exact(&mut ver).await?;
        if ver[0] != 1 {
            s.write_all(&[1, 1]).await?;
            return Err(io::Error::new(io::ErrorKind::InvalidData, "socks: bad auth version"));
        }
        // RFC 1929: [VER=1][ULEN] then the user name.
        let mut user = vec![0u8; ver[1] as usize];
        s.read_exact(&mut user).await?;
        let mut pl = [0u8; 1];
        s.read_exact(&mut pl).await?;
        let mut pass = vec![0u8; pl[0] as usize];
        s.read_exact(&mut pass).await?;
        let u = String::from_utf8_lossy(&user).to_string();
        let pw = String::from_utf8_lossy(&pass).to_string();
        if !auth.iter().any(|(eu, ep)| *eu == u && *ep == pw) {
            s.write_all(&[1, 1]).await?;
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "socks: bad credentials"));
        }
        s.write_all(&[1, 0]).await?;
    }
    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    if req[0] != 5 || req[1] != 1 && req[1] != 3 {
        s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
        return Err(io::Error::new(io::ErrorKind::Unsupported, "socks: only CONNECT/UDP"));
    }
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut d = vec![0u8; l[0] as usize];
            s.read_exact(&mut d).await?;
            String::from_utf8_lossy(&d).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "socks: bad atyp")),
    };
    let mut p = [0u8; 2];
    s.read_exact(&mut p).await?;
    let port = u16::from_be_bytes(p);
    Ok((s, Request { host, port, cmd: req[1] }))
}

pub async fn reply_ok<W: tokio::io::AsyncWrite + Unpin>(s: &mut W) -> io::Result<()> {
    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

/// 带 `BND.ADDR/BND.PORT` 的成功响应。官方在握手阶段就把入站 Gateway（监听地址+端口）
/// 填进 CONNECT 的成功响应（`proxy/socks/protocol.go` 的 `handshake5`），UDP associate
/// 则填 UDP hub 的实际地址。
pub async fn reply_addr<W: tokio::io::AsyncWrite + Unpin>(
    s: &mut W,
    addr: std::net::SocketAddr,
) -> io::Result<()> {
    let mut r = vec![5u8, 0, 0, 1];
    match addr {
        std::net::SocketAddr::V4(a) => {
            r.extend_from_slice(&a.ip().octets());
            r.extend_from_slice(&a.port().to_be_bytes());
        }
        std::net::SocketAddr::V6(a) => {
            r[3] = 4;
            r.extend_from_slice(&a.ip().octets());
            r.extend_from_slice(&a.port().to_be_bytes());
        }
    }
    s.write_all(&r).await?;
    s.flush().await
}

/// UDP associate 的回复：`BND` 填 hub 的实际地址（官方 `udpHub.LocalAddr()`）。
pub async fn reply_udp_bind(s: &mut TcpStream, addr: std::net::SocketAddr) -> io::Result<()> {
    reply_addr(s, addr).await
}

/// Split a SOCKS5 UDP datagram: returns (host, port, payload).
pub fn parse_udp(d: &[u8]) -> Option<(String, u16, Vec<u8>)> {
    if d.len() < 4 || d[2] != 0 {
        return None;
    }
    let mut off = 4usize;
    let host = match d[3] {
        1 => {
            let a = d.get(off..off + 4)?;
            off += 4;
            std::net::Ipv4Addr::from([a[0], a[1], a[2], a[3]]).to_string()
        }
        3 => {
            let l = *d.get(off)? as usize;
            off += 1;
            let a = d.get(off..off + l)?;
            off += l;
            String::from_utf8_lossy(a).into_owned()
        }
        4 => {
            let a = d.get(off..off + 16)?;
            off += 16;
            let mut b = [0u8; 16];
            b.copy_from_slice(a);
            std::net::Ipv6Addr::from(b).to_string()
        }
        _ => return None,
    };
    let p = d.get(off..off + 2)?;
    off += 2;
    let port = u16::from_be_bytes([p[0], p[1]]);
    Some((host, port, d[off..].to_vec()))
}

/// Build the SOCKS5 UDP reply header for a destination.
pub fn udp_header(host: &str, port: u16) -> Vec<u8> {
    let mut h = vec![0u8, 0, 0];
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        h.push(1);
        h.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        h.push(4);
        h.extend_from_slice(&ip.octets());
    } else {
        h.push(3);
        h.push(host.len() as u8);
        h.extend_from_slice(host.as_bytes());
    }
    h.extend_from_slice(&port.to_be_bytes());
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_datagram_round_trip() {
        let hdr = udp_header("1.2.3.4", 53);
        let mut d = hdr.clone();
        d.extend_from_slice(b"PING");
        let (host, port, payload) = parse_udp(&d).expect("parse");
        assert_eq!(host, "1.2.3.4");
        assert_eq!(port, 53);
        assert_eq!(payload, b"PING");
    }

    #[tokio::test]
    async fn reply_addr_writes_bnd() {
        let mut out = Vec::new();
        reply_addr(&mut out, "127.0.0.1:24801".parse().unwrap()).await.unwrap();
        assert_eq!(out, [5, 0, 0, 1, 127, 0, 0, 1, 0x60, 0xe1]);
        let mut out = Vec::new();
        reply_addr(&mut out, "[::1]:24801".parse().unwrap()).await.unwrap();
        assert_eq!(&out[..4], &[5, 0, 0, 4]);
        assert_eq!(out.len(), 4 + 16 + 2);
        // 无 Gateway 时（`listen` 是域名等解析不出来的情况）保持官方早期行为：全零。
        let mut out = Vec::new();
        reply_ok(&mut out).await.unwrap();
        assert_eq!(out, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    }
}
