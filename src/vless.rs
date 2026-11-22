use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt, AsyncRead, AsyncWrite};

#[allow(dead_code)]
pub struct Target {
    pub port: u16,
    pub addr: Vec<u8>, // already encoded address bytes (atyp + payload)
}

pub fn encode_target(host: &str, port: u16) -> Vec<u8> {
    let mut out = Vec::new();
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        out.push(1);
        out.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        out.push(3);
        out.extend_from_slice(&v6.octets());
    } else {
        out.push(2);
        out.push(host.len() as u8);
        out.extend_from_slice(host.as_bytes());
    }
    let mut req = Vec::new();
    req.extend_from_slice(&[1u8]); // version
    req.extend_from_slice(&out);
    req.extend_from_slice(&port.to_be_bytes());
    req
}

pub async fn write_request<W: AsyncWrite + Unpin>(
    w: &mut W,
    uuid: &[u8; 16],
    host: &str,
    port: u16,
) -> io::Result<()> {
    let mut header = Vec::with_capacity(64);
    header.push(1u8); // version
    header.extend_from_slice(uuid);
    header.push(0); // addon length
    header.push(1); // command: tcp
    // VLESS wire order is: cmd, port(u16), then atyp+address.
    header.extend_from_slice(&port.to_be_bytes());
    header.extend_from_slice(&encode_target(host, port));
    w.write_all(&header).await?;
    w.flush().await
}

pub async fn read_response<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<()> {
    let mut ver = [0u8; 1];
    r.read_exact(&mut ver).await?;
    let mut addon_len = [0u8; 1];
    r.read_exact(&mut addon_len).await?;
    if ver[0] != 1 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "vless: bad response version"));
    }
    if addon_len[0] > 0 {
        let mut buf = vec![0u8; addon_len[0] as usize];
        r.read_exact(&mut buf).await?;
    }
    Ok(())
}
