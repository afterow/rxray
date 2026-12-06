use std::io;
use tokio::io::{AsyncWrite, AsyncWriteExt};

/// atyp + address only — the version and the port are written by the caller,
/// because the wire order is `cmd, port, atyp+address`.
fn encode_addr(host: &str) -> Vec<u8> {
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
    out
}

/// VLESS mux request: version 0 + uuid + empty addons + command 3, no address.
pub async fn write_mux_request<W: AsyncWrite + Unpin>(
    w: &mut W,
    uuid: &[u8; 16],
    flow: Option<&str>,
) -> io::Result<()> {
    let mut header = Vec::with_capacity(24);
    header.push(0u8);
    header.extend_from_slice(uuid);
    match flow {
        Some(f) => {
            header.push((2 + f.len()) as u8);
            header.push(0x0a);
            header.push(f.len() as u8);
            header.extend_from_slice(f.as_bytes());
        }
        None => header.push(0),
    }
    header.push(3); // command: mux
    w.write_all(&header).await?;
    w.flush().await
}

pub async fn write_udp_request<W: AsyncWrite + Unpin>(
    w: &mut W,
    uuid: &[u8; 16],
    flow: Option<&str>,
    host: &str,
    port: u16,
) -> io::Result<()> {
    let mut header = Vec::with_capacity(64);
    header.push(0u8);
    header.extend_from_slice(uuid);
    match flow {
        Some(f) => {
            header.push((2 + f.len()) as u8);
            header.push(0x0a);
            header.push(f.len() as u8);
            header.extend_from_slice(f.as_bytes());
        }
        None => header.push(0),
    }
    header.push(2); // command: udp
    header.extend_from_slice(&port.to_be_bytes());
    header.extend_from_slice(&encode_addr(host));
    w.write_all(&header).await?;
    w.flush().await
}

pub async fn write_request<W: AsyncWrite + Unpin>(
    w: &mut W,
    uuid: &[u8; 16],
    flow: Option<&str>,
    host: &str,
    port: u16,
) -> io::Result<()> {
    let mut header = Vec::with_capacity(64);
    header.push(0u8); // version: VLESS request/response version is 0
    header.extend_from_slice(uuid);
    match flow {
        Some(f) => {
            // protobuf Addons: field 1 (flow, string) = 0x0a <len> <value>
            header.push((2 + f.len()) as u8);
            header.push(0x0a);
            header.push(f.len() as u8);
            header.extend_from_slice(f.as_bytes());
        }
        None => header.push(0), // addon length
    }
    header.push(1); // command: tcp
                    // VLESS wire order is: cmd, port(u16), then atyp+address.
    header.extend_from_slice(&port.to_be_bytes());
    header.extend_from_slice(&encode_addr(host));
    w.write_all(&header).await?;
    w.flush().await
}

/// VLESS 反向代理请求：命令 4（rvs），与 mux 一样不带 port/地址。
///
/// 官方 `proxy/vless/encoding` 把目标固定成 `v1.rvs.cool:0`，wire 上只留
/// `版本 + uuid + addons + 命令`。
pub async fn write_rvs_request<W: AsyncWrite + Unpin>(
    w: &mut W,
    uuid: &[u8; 16],
    flow: Option<&str>,
) -> io::Result<()> {
    let mut header = Vec::with_capacity(24);
    header.push(0u8);
    header.extend_from_slice(uuid);
    match flow {
        Some(f) => {
            header.push((2 + f.len()) as u8);
            header.push(0x0a);
            header.push(f.len() as u8);
            header.extend_from_slice(f.as_bytes());
        }
        None => header.push(0),
    }
    header.push(4); // command: rvs
    w.write_all(&header).await?;
    w.flush().await
}
