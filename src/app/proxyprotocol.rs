//! `finalmask.tcp.proxy-protocol`（26.12.22 新增）。
//!
//! 官方 `transport/internet/finalmask/proxyprotocol`：
//! - 客户端 `WrapConnClient` 在连接建立后立刻把 PROXY 头写进 socket，源地址是
//!   `conn.LocalAddr()`（`dialer.Source` 存在时优先），目标是 `conn.RemoteAddr()`。
//! - 服务端 `WrapConnServer` 用 `proxyproto.NewConn(..., REQUIRE)`：要求对端先发头，
//!   并从头部还原真实源地址。
//!
//! 头部字节完全由 `github.com/pires/go-proxyproto` 决定，这里按它的 v1/v2 编码复刻。

use std::net::SocketAddr;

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

    #[test]
    fn version_defaults_to_two() {
        assert_eq!(version_of(None), 2);
        assert_eq!(version_of(Some(&serde_json::json!({}))), 2);
        assert_eq!(version_of(Some(&serde_json::json!({"version": 0}))), 2);
        assert_eq!(version_of(Some(&serde_json::json!({"version": 1}))), 1);
        assert_eq!(version_of(Some(&serde_json::json!({"version": 2}))), 2);
    }
}
