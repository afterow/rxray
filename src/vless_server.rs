//! VLESS server (inbound) — mirrors the wire format used by `src/vless.rs`.

use std::io;
use std::net::SocketAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use tokio::io::{AsyncRead, AsyncWrite};

pub struct Request {
    pub uuid: [u8; 16],
    pub target: String,
    pub port: u16,
    pub flow: Option<String>,
    pub udp: bool,
}

fn parse_uuid(users: &[[u8; 16]], id: &[u8]) -> bool {
    users.iter().any(|u| u[..] == id[..])
}

pub async fn read_request<S: AsyncRead + Unpin>(
    stream: &mut S,
    users: &[[u8; 16]],
) -> io::Result<Request> {
    let mut head = [0u8; 18];
    stream.read_exact(&mut head).await?;
    if head[0] != 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "vless: bad version"));
    }
    if !parse_uuid(users, &head[1..17]) {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "vless: unknown user"));
    }
    let addon_len = head[17] as usize;
    let mut flow = None;
    if addon_len > 0 {
        let mut addon = vec![0u8; addon_len];
        stream.read_exact(&mut addon).await?;
        // addons are a length-prefixed map: [len][key][len][value]
        if let Some(flow_bytes) = parse_addon_flow(&addon) {
            flow = Some(flow_bytes);
        }
    }

    let mut cmd = [0u8; 1];
    stream.read_exact(&mut cmd).await?;
    if std::env::var_os("RXRAY_DBG").is_some() {
        eprintln!("SDBG addon_len={addon_len} cmd={cmd:?}");
    }
    if cmd[0] == 3 {
        // Command mux carries no port/address; the dispatcher is `v1.mux.cool`.
        let mut user = [0u8; 16];
        user.copy_from_slice(&head[1..17]);
        return Ok(Request {
            uuid: user,
            target: crate::mux::MUX_COOL_HOST.to_string(),
            port: crate::mux::MUX_COOL_PORT,
            flow,
            udp: false,
        });
    }
    if cmd[0] != 1 && cmd[0] != 2 {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "vless: bad command"));
    }
    let udp = cmd[0] == 2;
    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    let port = u16::from_be_bytes(port_bytes);

    let mut atyp = [0u8; 1];
    stream.read_exact(&mut atyp).await?;
    let target = match atyp[0] {
        1 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            std::net::Ipv4Addr::from(b).to_string()
        }
        2 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize];
            stream.read_exact(&mut b).await?;
            String::from_utf8_lossy(&b).into_owned()
        }
        3 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            std::net::Ipv6Addr::from(b).to_string()
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("vless: bad address type {other}"),
            ))
        }
    };

    let mut user = [0u8; 16];
    user.copy_from_slice(&head[1..17]);
    Ok(Request { uuid: user, target, port, flow, udp })
}

fn parse_addon_flow(addon: &[u8]) -> Option<String> {
    // VLESS addons are protobuf: `Addons { string flow = 1; }`
    let mut off = 0usize;
    while off < addon.len() {
        let tag = addon[off];
        off += 1;
        match tag {
            0x0a => {
                // field 1, wire type 2 (string)
                if off >= addon.len() {
                    return None;
                }
                let mut len = addon[off] as usize;
                off += 1;
                if len & 0x80 != 0 {
                    // multi-byte varint length (long flow names are not expected)
                    let mut shift = 7;
                    let mut val = (len & 0x7f) as usize;
                    while off < addon.len() && addon[off] & 0x80 != 0 {
                        val |= ((addon[off] & 0x7f) as usize) << shift;
                        shift += 7;
                        off += 1;
                    }
                    if off < addon.len() {
                        val |= (addon[off] as usize) << shift;
                        off += 1;
                    }
                    len = val;
                }
                if off + len > addon.len() {
                    return None;
                }
                return Some(String::from_utf8_lossy(&addon[off..off + len]).into_owned());
            }
            0x08 => {
                // unknown varint field: skip
                while off < addon.len() && addon[off] & 0x80 != 0 {
                    off += 1;
                }
                off += 1;
            }
            other => {
                // unknown field with wire type 2: skip length + payload
                let wt = other & 0x07;
                if wt == 2 {
                    if off >= addon.len() {
                        return None;
                    }
                    let mut len = addon[off] as usize;
                    off += 1;
                    if len & 0x80 != 0 {
                        let mut shift = 7;
                        let mut val = (len & 0x7f) as usize;
                        while off < addon.len() && addon[off] & 0x80 != 0 {
                            val |= ((addon[off] & 0x7f) as usize) << shift;
                            shift += 7;
                            off += 1;
                        }
                        if off < addon.len() {
                            val |= (addon[off] as usize) << shift;
                            off += 1;
                        }
                        len = val;
                    }
                    off += len;
                } else {
                    return None;
                }
            }
        }
    }
    None
}

pub async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    users: &[[u8; 16]],
) -> io::Result<()> {
    if std::env::var_os("RXRAY_DBG").is_some() {
        eprintln!("SDBG serve start");
    }
    let mut stream = stream;
    let req = read_request(&mut stream, users).await?;
    handle_request(stream, req).await
}

/// A VLESS inbound with `settings.fallbacks`: a plain TLS client that speaks
/// anything other than VLESS is relayed to `fallbacks[0].dest` instead of
/// being dropped.
pub async fn serve_with_fallback<S>(
    mut stream: S,
    users: &[[u8; 16]],
    fallbacks: &[crate::config::Fallback],
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Some(fb) = fallbacks.first() else {
        return serve(stream, users).await;
    };
    let mut tee = Tee { inner: &mut stream, log: Vec::new() };
    match read_request(&mut tee, users).await {
        Ok(req) => {
            let captured = std::mem::take(&mut tee.log);
            drop(tee);
            if std::env::var_os("RXRAY_DBG").is_some() {
                eprintln!("SDBG vless ok after {} fallback probe bytes", captured.len());
            }
            handle_request(stream, req).await
        }
        Err(e) => {
            let captured = tee.log.clone();
            drop(tee);
            if std::env::var_os("RXRAY_DBG").is_some() {
                eprintln!("SDBG fallback -> {} ({e})", fb.dest);
            }
            fallback_forward(stream, fb, &captured, peer, local).await
        }
    }
}

struct Tee<'a, S> {
    inner: &'a mut S,
    log: Vec<u8>,
}

impl<S: AsyncRead + Unpin> AsyncRead for Tee<'_, S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let before = buf.filled().len();
        match std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf) {
            std::task::Poll::Ready(Ok(())) => {
                let after = buf.filled().len();
                self.log.extend_from_slice(&buf.filled()[before..after]);
                std::task::Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

async fn fallback_forward<S>(
    mut stream: S,
    fb: &crate::config::Fallback,
    captured: &[u8],
    peer: Option<SocketAddr>,
    local: Option<SocketAddr>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut upstream = tokio::net::TcpStream::connect(fb.dest.as_str()).await?;
    match fb.xver {
        0 => {}
        1 => {
            // PROXY protocol v1
            let (src, dst) = match (peer, local) {
                (Some(p), Some(l)) => (p.to_string(), l.to_string()),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "fallback xver=1 needs peer/local addresses",
                    ))
                }
            };
            let line = format!("PROXY TCP4 {src} {dst}
");
            upstream.write_all(line.as_bytes()).await?;
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("fallback xver={other} not implemented"),
            ))
        }
    }
    if !captured.is_empty() {
        upstream.write_all(captured).await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
    Ok(())
}

async fn handle_request<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    req: Request,
) -> io::Result<()> {
    // `flow: xtls-rprx-vision` pads the first payload blocks (and prefixes the
    // user UUID once); decode the uplink. Our downlink stays raw, which an
    // official vision client passes straight through.
    let mut stream = if req.flow.as_deref() == Some("xtls-rprx-vision") {
        crate::vision::UnpadReader::new(stream, req.uuid)
    } else {
        crate::vision::UnpadReader::raw(stream)
    };

    if req.udp {
        let addr: SocketAddr = format!("{}:{}", req.target, req.port)
            .parse()
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("vless: bad udp target: {e}")))?;
        stream.write_all(&[0u8, 0u8]).await?;
        if crate::finalrule::server_gate("udp", addr.port(), addr.ip()).is_some() {
            stream.flush().await?;
            return Ok(());
        }
        stream.flush().await?;
        return crate::udp::serve(stream, addr).await;
    }

    if req.target == crate::mux::MUX_COOL_HOST {
        stream.write_all(&[0u8, 0u8]).await?;
        stream.flush().await?;
        return crate::mux::serve(stream).await;
    }

    let addr: SocketAddr = format!("{}:{}", req.target, req.port)
        .parse()
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("vless: bad target: {e}")))?;
    if let Some(delay) = crate::finalrule::server_gate("tcp", addr.port(), addr.ip()) {
        stream.write_all(&[0u8, 0u8]).await?;
        stream.flush().await?;
        tokio::time::sleep(delay).await;
        return Ok(());
    }
    if std::env::var_os("RXRAY_DBG").is_some() {
        eprintln!("SDBG dialing {addr}");
    }
    // VLESS response header: version 0, no addons. Xray's client always reads this
    // before accepting payload, so it must be sent right after a valid request.
    stream.write_all(&[0u8, 0u8]).await?;
    stream.flush().await?;

    let mut upstream = TcpStream::connect(addr).await?;
    if std::env::var_os("RXRAY_DBG").is_some() {
        eprintln!("SDBG dialed");
    }

    if std::env::var_os("RXRAY_DBG").is_some() {
        eprintln!("SDBG vless request parsed target={} port={}", req.target, req.port);
    }

    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_addon_is_parsed() {
        // protobuf: 0x0a (field1, string) + len 16 + "xtls-rprx-vision"
        let addon = [0x0au8, 16, b'x', b't', b'l', b's', b'-', b'r', b'p', b'r', b'x', b'-', b'v', b'i', b's', b'i', b'o', b'n'];
        assert_eq!(parse_addon_flow(&addon).as_deref(), Some("xtls-rprx-vision"));
    }

    #[test]
    fn empty_addon_has_no_flow() {
        assert_eq!(parse_addon_flow(&[]), None);
    }
}
