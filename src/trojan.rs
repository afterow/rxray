//! Trojan client framing: `<hex(sha224(password))>\r\n` + command + address + port + `\r\n`.

use std::io;

use sha2::{Digest, Sha224};
use tokio::io::{AsyncWrite, AsyncWriteExt};

pub fn password_hex(password: &str) -> String {
    let mut h = Sha224::new();
    h.update(password.as_bytes());
    hex::encode(h.finalize())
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
}
