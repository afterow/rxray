//! Trojan client framing: `<hex(sha224(password))>\r\n` + command + address + port + `\r\n`.

use std::io;

use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 官方 `protocol.maxLength`：单个 UDP 报文上限 8192，超过视为协议错误。
const MAX_PACKET: usize = 8192;

pub fn password_hex(password: &str) -> String {
    let mut h = Sha224::new();
    h.update(password.as_bytes());
    hex::encode(h.finalize())
}

/// 官方 `addrParser` 的地址编码：IPv4=0x01、域名=0x03、IPv6=0x04，后跟 2 字节端口。
fn push_addr(buf: &mut Vec<u8>, host: &str, port: u16) {
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        buf.push(0x01);
        buf.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        buf.push(0x04);
        buf.extend_from_slice(&ip.octets());
    } else {
        buf.push(0x03);
        buf.push(host.len() as u8);
        buf.extend_from_slice(host.as_bytes());
    }
    buf.extend_from_slice(&port.to_be_bytes());
}

/// 官方 `ConnWriter { Target: UDP }`：命令换成 0x03（UDP ASSOCIATE），后续每包自带地址。
pub async fn write_request_udp<W: AsyncWrite + Unpin>(
    w: &mut W,
    password: &str,
    host: &str,
    port: u16,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(80);
    buf.extend_from_slice(password_hex(password).as_bytes());
    buf.extend_from_slice(b"\r\n");
    buf.push(0x03); // UDP ASSOCIATE
    push_addr(&mut buf, host, port);
    buf.extend_from_slice(b"\r\n");
    w.write_all(&buf).await?;
    w.flush().await
}

/// 官方 `PacketWriter.writePacket`：`addr|port|len(u16 BE)|CRLF|payload`。
pub async fn write_packet<W: AsyncWrite + Unpin>(
    w: &mut W,
    host: &str,
    port: u16,
    payload: &[u8],
) -> io::Result<()> {
    if payload.len() > MAX_PACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "trojan: oversize payload",
        ));
    }
    let mut buf = Vec::with_capacity(payload.len() + 32);
    push_addr(&mut buf, host, port);
    buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    buf.extend_from_slice(b"\r\n");
    buf.extend_from_slice(payload);
    w.write_all(&buf).await?;
    w.flush().await
}

/// 官方 `PacketReader.ReadMultiBuffer`：读一包，返回 `(addr, port, payload)`。
pub async fn read_packet<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(String, u16, Vec<u8>)> {
    let mut atyp = [0u8; 1];
    r.read_exact(&mut atyp).await?;
    let host = match atyp[0] {
        0x01 => {
            let mut a = [0u8; 4];
            r.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        0x04 => {
            let mut a = [0u8; 16];
            r.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        0x03 => {
            let mut l = [0u8; 1];
            r.read_exact(&mut l).await?;
            let mut d = vec![0u8; l[0] as usize];
            r.read_exact(&mut d).await?;
            String::from_utf8_lossy(&d).to_string()
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "trojan: bad atyp",
            ))
        }
    };
    let mut port = [0u8; 2];
    r.read_exact(&mut port).await?;
    let mut len = [0u8; 2];
    r.read_exact(&mut len).await?;
    let n = u16::from_be_bytes(len) as usize;
    if n > MAX_PACKET {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trojan: oversize payload",
        ));
    }
    let mut crlf = [0u8; 2];
    r.read_exact(&mut crlf).await?;
    if &crlf != b"\r\n" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trojan: missing CRLF before payload",
        ));
    }
    let mut payload = vec![0u8; n];
    r.read_exact(&mut payload).await?;
    Ok((host, u16::from_be_bytes(port), payload))
}

/// Writes a CONNECT request for `host:port`. The payload follows immediately.
pub async fn write_request<W: AsyncWrite + Unpin>(
    w: &mut W,
    password: &str,
    host: &str,
    port: u16,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(80);
    buf.extend_from_slice(password_hex(password).as_bytes());
    buf.extend_from_slice(b"\r\n");
    buf.push(0x01); // CONNECT
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        buf.push(0x01);
        buf.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        buf.push(0x04);
        buf.extend_from_slice(&ip.octets());
    } else {
        buf.push(0x03);
        buf.push(host.len() as u8);
        buf.extend_from_slice(host.as_bytes());
    }
    buf.extend_from_slice(&port.to_be_bytes());
    buf.push(b'\r');
    buf.push(b'\n');
    w.write_all(&buf).await?;
    w.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_shape() {
        let hexed = password_hex("password");
        assert_eq!(hexed.len(), 56);
        assert!(hexed.chars().all(|c| c.is_ascii_hexdigit()));
    }

    /// 官方 `ConnWriter{Target: UDP}`：命令字节 0x03 + 首个目标地址 + 结尾 CRLF。
    #[tokio::test]
    async fn udp_header_shape() {
        const DOMAIN: &str = "example.com";
        const N: usize = 56 + 2 + 1 + 1 + 1 + DOMAIN.len() + 2 + 2;
        let (mut w, mut r) = tokio::io::duplex(256);
        let h = tokio::spawn(async move {
            write_request_udp(&mut w, "password", DOMAIN, 53)
                .await
                .unwrap();
        });
        let mut got = vec![0u8; N];
        r.read_exact(&mut got).await.unwrap();
        h.await.unwrap();
        assert_eq!(&got[..56], password_hex("password").as_bytes());
        assert_eq!(&got[56..58], b"\r\n");
        assert_eq!(got[58], 0x03, "UDP ASSOCIATE");
        assert_eq!(got[59], 0x03, "域名 atyp");
        assert_eq!(got[60] as usize, DOMAIN.len());
        assert_eq!(&got[61..61 + DOMAIN.len()], DOMAIN.as_bytes());
        let p = &got[61 + DOMAIN.len()..];
        assert_eq!(u16::from_be_bytes([p[0], p[1]]), 53);
        assert_eq!(&p[2..4], b"\r\n");
    }

    /// 官方 `PacketWriter` / `PacketReader` 对称：`addr|port|len|CRLF|payload` 往返。
    #[tokio::test]
    async fn udp_packet_round_trip() {
        let (mut w, mut r) = tokio::io::duplex(4096);
        let cases = [
            ("example.com", 53u16, b"hello".to_vec()),
            ("1.2.3.4", 5353, vec![7u8; 1400]),
            ("2001:db8::1", 853, vec![0u8, 1]),
        ];
        for (h, port, payload) in &cases {
            write_packet(&mut w, h, *port, payload).await.unwrap();
        }
        for (h, port, payload) in &cases {
            let (gh, gp, gp2) = read_packet(&mut r).await.unwrap();
            assert_eq!(&gh, h);
            assert_eq!(gp, *port);
            assert_eq!(&gp2, payload);
        }
    }

    /// 官方 `maxLength=8192`：超长长度字段直接报 `oversize payload`，不读 payload。
    #[tokio::test]
    async fn udp_packet_rejects_oversize() {
        let (mut w, mut r) = tokio::io::duplex(64);
        let mut raw = vec![0x01, 127, 0, 0, 1, 0, 53];
        raw.extend_from_slice(&(MAX_PACKET as u16 + 1).to_be_bytes());
        raw.extend_from_slice(b"\r\n");
        w.write_all(&raw).await.unwrap();
        let err = read_packet(&mut r).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("oversize payload"));
    }
}
