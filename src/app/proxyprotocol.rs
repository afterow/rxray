//! `finalmask.tcp.proxy-protocol`（26.12.22 新增）。
//!
//! 官方 `transport/internet/finalmask/proxyprotocol`：
//! - 客户端 `WrapConnClient` 在连接建立后立刻把 PROXY 头写进 socket，源地址是
//!   `conn.LocalAddr()`（`dialer.Source` 存在时优先），目标是 `conn.RemoteAddr()`。
//! - 服务端 `WrapConnServer` 用 `proxyproto.NewConn(..., REQUIRE)`：要求对端先发头，
//!   并从头部还原真实源地址。
//!
//! 头部字节完全由 `github.com/pires/go-proxyproto` 决定，这里按它的 v1/v2 编码复刻。

use std::io;
use std::net::{IpAddr, SocketAddr};

/// 官方 `addProxyProtocolMask` 的注释：头直接写 socket，位于其它 mask 之前。
pub fn version_of(settings: Option<&serde_json::Value>) -> u8 {
    let v = settings
        .and_then(|s| s.get("version"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    match v {
        1 => 1,
        2 => 2,
        // 0（缺省/显式 0）在 `Build` 里被抬成 2；其余值已在配置校验阶段拒绝。
        _ => 2,
    }
}

/// `proxyproto.HeaderProxyFromAddrs` 的 v1 形态：
/// `PROXY TCP4 <src ip> <dst ip> <src port> <dst port>\r\n`；
/// 两端家族不一致（含 unix/未知）时退化成 `PROXY UNKNOWN\r\n`。
pub fn v1_header(source: SocketAddr, dest: SocketAddr) -> Vec<u8> {
    let fam = match (source, dest) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) => "TCP4",
        (SocketAddr::V6(_), SocketAddr::V6(_)) => "TCP6",
        _ => return b"PROXY UNKNOWN\r\n".to_vec(),
    };
    format!(
        "PROXY {fam} {} {} {} {}\r\n",
        source.ip(),
        dest.ip(),
        source.port(),
        dest.port()
    )
    .into_bytes()
}

/// v2 形态：12 字节固定签名 + 版本/命令 + 家族 + 长度 + 地址。
pub const V2_SIGNATURE: [u8; 12] = [
    0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a,
];

pub fn v2_header(source: SocketAddr, dest: SocketAddr) -> Vec<u8> {
    let mut out = V2_SIGNATURE.to_vec();
    match (source, dest) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            out.push(0x21); // version 2 | PROXY
            out.push(0x11); // AF_INET | SOCK_STREAM
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&d.ip().octets());
            out.extend_from_slice(&s.port().to_be_bytes());
            out.extend_from_slice(&d.port().to_be_bytes());
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            out.push(0x21);
            out.push(0x21); // AF_INET6 | SOCK_STREAM
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&s.ip().octets());
            out.extend_from_slice(&d.ip().octets());
            out.extend_from_slice(&s.port().to_be_bytes());
            out.extend_from_slice(&d.port().to_be_bytes());
        }
        _ => {
            // go-proxyproto：家族不一致时写 `LOCAL` 命令、AF_UNSPEC、长度 0。
            out.push(0x20);
            out.push(0x00);
            out.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    out
}

pub fn header(version: u8, source: SocketAddr, dest: SocketAddr) -> Vec<u8> {
    if version == 1 {
        v1_header(source, dest)
    } else {
        v2_header(source, dest)
    }
}

/// 服务端：官方 `WrapConnServer` = `proxyproto.NewConn(conn, REQUIRE)`。
///
/// go-proxyproto 是**懒解析**（首次 Read 时读头），语义等价于在第一次读前把
/// 头读掉。这里由各个入站分支在 accept 之后立刻调用（此时业务还没读任何字节）。
///
/// 返回头里声明的真实来源地址；v1 `UNKNOWN` 与 v2 `LOCAL` 不改写地址（`None`）。
/// 缺头 / 头格式错时返回官方 go-proxyproto 的错误串（`proxyproto: …`）。
pub async fn server_accept<S: tokio::io::AsyncRead + Unpin>(
    s: &mut S,
) -> std::io::Result<Option<SocketAddr>> {
    use tokio::io::AsyncReadExt as _;
    // 官方 `proxyproto.Read`：先 Peek(1)，`0x0D` 走 v2，其余按 v1 逐行读。
    let mut first = [0u8; 1];
    s.read_exact(&mut first).await?;
    if first[0] == 0x0d {
        let mut sig = [0u8; 11];
        s.read_exact(&mut sig).await?;
        let mut all = [0u8; 12];
        all[0] = 0x0d;
        all[1..].copy_from_slice(&sig);
        if all != V2_SIGNATURE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "proxyproto: invalid signature",
            ));
        }
        let mut hdr = [0u8; 4];
        s.read_exact(&mut hdr).await?;
        let cmd = hdr[0] & 0x0f;
        let fam = hdr[1] >> 4;
        let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        let mut body = vec![0u8; len];
        if len > 0 {
            s.read_exact(&mut body).await?;
        }
        // `0x0` 是 LOCAL（健康检查，官方不改写地址）。
        if cmd == 0 {
            return Ok(None);
        }
        match fam {
            1 if len >= 12 => {
                let src = SocketAddr::new(
                    IpAddr::V4(std::net::Ipv4Addr::new(body[0], body[1], body[2], body[3])),
                    u16::from_be_bytes([body[8], body[9]]),
                );
                Ok(Some(src))
            }
            2 if len >= 36 => {
                let mut o = [0u8; 16];
                o.copy_from_slice(&body[0..16]);
                let src = SocketAddr::new(
                    IpAddr::V6(std::net::Ipv6Addr::from(o)),
                    u16::from_be_bytes([body[32], body[33]]),
                );
                Ok(Some(src))
            }
            _ => Ok(None),
        }
    } else {
        // v1：官方逐字节核对 `PROXY ` 前缀 —— 实测首字节不是 `P` 就立刻报
        // `signature not present`（不等整行、也不等够 5/6 字节）。
        let mut line = vec![first[0]];
        let bad_sig = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "proxyproto: proxy protocol signature not present",
            )
        };
        if first[0] != b'P' {
            return Err(bad_sig());
        }
        for want in b"ROXY ".iter() {
            let mut b = [0u8; 1];
            if s.read_exact(&mut b).await.is_err() || &b[0] != want {
                return Err(bad_sig());
            }
            line.push(b[0]);
        }
        // 之后是一行文本，最大 107 字节（go-proxyproto 的上限）。
        loop {
            if line.len() >= 107 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "proxyproto: header too long",
                ));
            }
            let mut b = [0u8; 1];
            s.read_exact(&mut b).await?;
            line.push(b[0]);
            if b[0] == b'\n' {
                break;
            }
        }
        parse_v1_line(&line)
    }
}

fn parse_v1_line(line: &[u8]) -> std::io::Result<Option<SocketAddr>> {
    let text = std::str::from_utf8(line)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "proxyproto: invalid header"))?;
    let text = text.trim_end_matches(['\r', '\n']);
    let mut it = text.split(' ');
    if it.next() != Some("PROXY") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proxyproto: proxy protocol signature not present",
        ));
    }
    match it.next() {
        Some("UNKNOWN") => Ok(None),
        Some(fam @ ("TCP4" | "TCP6")) => {
            let mut next = || {
                it.next()
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "proxyproto: invalid address")
                    })
                    .map(|v| v.to_string())
            };
            let src_ip: IpAddr = next()?.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "proxyproto: invalid address")
            })?;
            let _dst_ip: IpAddr = next()?.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "proxyproto: invalid address")
            })?;
            let src_port: u16 = next()?.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "proxyproto: invalid port")
            })?;
            let _dst_port: u16 = next()?.parse().map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "proxyproto: invalid port")
            })?;
            let want_v6 = fam == "TCP6";
            if src_ip.is_ipv6() != want_v6 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "proxyproto: invalid address family",
                ));
            }
            Ok(Some(SocketAddr::new(src_ip, src_port)))
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "proxyproto: invalid header",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn v1_matches_captured_official_bytes() {
        // 实测官方 socks→freedom(proxy-protocol v1)→echo 收到的首行。
        assert_eq!(
            v1_header(sa("127.0.0.1:56194"), sa("127.0.0.1:19990")),
            b"PROXY TCP4 127.0.0.1 127.0.0.1 56194 19990\r\n".to_vec()
        );
        assert_eq!(
            v1_header(sa("[2001:db8::7]:12345"), sa("[2001:db8::9]:443")),
            b"PROXY TCP6 2001:db8::7 2001:db8::9 12345 443\r\n".to_vec()
        );
        assert_eq!(
            v1_header(sa("127.0.0.1:1"), sa("[::1]:2")),
            b"PROXY UNKNOWN\r\n".to_vec()
        );
    }

    #[test]
    fn v2_matches_captured_official_bytes() {
        // 实测官方 v2：签名 + 0x21 0x11 0x000c + 两个 v4 地址 + 两个端口。
        assert_eq!(
            v2_header(sa("127.0.0.1:34090"), sa("127.0.0.1:19990")),
            vec![
                0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21, 0x11,
                0x00, 0x0c, 127, 0, 0, 1, 127, 0, 0, 1, 0x85, 0x2a, 0x4e, 0x16,
            ]
        );
    }

    #[tokio::test]
    async fn server_reads_v1_header() {
        let mut buf: &[u8] = b"PROXY TCP4 1.2.3.4 5.6.7.8 1111 2222\r\nPAYLOAD";
        let src = server_accept(&mut buf).await.unwrap();
        assert_eq!(src, Some(sa("1.2.3.4:1111")));
        // 头被剥掉，剩下的是业务数据。
        assert_eq!(buf, b"PAYLOAD");
    }

    #[tokio::test]
    async fn server_reads_v2_header() {
        let mut hdr = v2_header(sa("1.2.3.4:1111"), sa("5.6.7.8:2222"));
        hdr.extend_from_slice(b"PAYLOAD");
        let mut buf: &[u8] = &hdr;
        let src = server_accept(&mut buf).await.unwrap();
        assert_eq!(src, Some(sa("1.2.3.4:1111")));
        assert_eq!(buf, b"PAYLOAD");
    }

    #[tokio::test]
    async fn server_unknown_and_local_keep_source() {
        let mut buf: &[u8] = b"PROXY UNKNOWN\r\nrest";
        assert_eq!(server_accept(&mut buf).await.unwrap(), None);
        assert_eq!(buf, b"rest");

        // v2 LOCAL 命令（健康检查）：不改写地址。
        let mut hdr = V2_SIGNATURE.to_vec();
        hdr.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
        hdr.extend_from_slice(b"rest");
        let mut buf: &[u8] = &hdr;
        assert_eq!(server_accept(&mut buf).await.unwrap(), None);
        assert_eq!(buf, b"rest");
    }

    #[tokio::test]
    async fn server_missing_signature_matches_official_text() {
        // 实测官方：socks5 greeting 首字节直接送进来也是这条。
        let mut buf: &[u8] = b"\x05\x01\x00";
        let err = server_accept(&mut buf).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "proxyproto: proxy protocol signature not present"
        );
        // 只有 1 字节时同样立即报（官方逐字节核对 `PROXY `）。
        let mut buf: &[u8] = b"H";
        let err = server_accept(&mut buf).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "proxyproto: proxy protocol signature not present"
        );
    }

    #[test]
    fn version_defaults_to_two() {
        assert_eq!(version_of(None), 2);
        assert_eq!(version_of(Some(&serde_json::json!({}))), 2);
        assert_eq!(version_of(Some(&serde_json::json!({"version": 0}))), 2);
        assert_eq!(version_of(Some(&serde_json::json!({"version": 1}))), 1);
        assert_eq!(version_of(Some(&serde_json::json!({"version": 2}))), 2);
    }
}
