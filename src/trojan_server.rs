//! Trojan server: `<56 hex chars>\r\n` + command + address + port + `\r\n`,
//! then the payload; replies are raw bytes (no acknowledgement header).

use std::io;

use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpStream;

/// trojan 入站账号：官方 `protocol.MemoryUser` 以 password 认证，email/level 用于统计。
#[derive(Clone, Debug)]
pub struct TrojanUser {
    pub password: String,
    pub email: String,
    pub level: u32,
}

pub async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    users: &[TrojanUser],
    peer: Option<std::net::SocketAddr>,
) -> io::Result<()> {
    // Read the 56-byte hex password, then CRLF.
    let mut pass = [0u8; 56];
    stream.read_exact(&mut pass).await?;
    let mut crlf = [0u8; 2];
    stream.read_exact(&mut crlf).await?;
    if &crlf != b"\r\n" {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "trojan: missing CRLF after password"));
    }
    let hex_pass = String::from_utf8_lossy(&pass).to_ascii_lowercase();
    let account = users.iter().find(|p| {
        let mut h = Sha224::new();
        h.update(p.password.as_bytes());
        hex::encode(h.finalize()) == hex_pass
    });
    let Some((email, level)) = account.map(|a| (a.email.clone(), a.level)) else {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "trojan: bad password"));
    };
    // `statsUserOnline`：与 vless/vmess 同口径。
    let _online = if crate::stats::tracks_online(level) && !email.is_empty() {
        crate::stats::OnlineGuard::new(&email, &peer.map(|p| p.to_string()).unwrap_or_default())
    } else {
        crate::stats::OnlineGuard::disabled()
    };

    let mut cmd = [0u8; 1];
    stream.read_exact(&mut cmd).await?;
    if cmd[0] != 1 {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "trojan: only CONNECT"));
    }
    let mut atyp = [0u8; 1];
    stream.read_exact(&mut atyp).await?;
    let target = match atyp[0] {
        1 => {
            let mut a = [0u8; 4];
            stream.read_exact(&mut a).await?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            stream.read_exact(&mut l).await?;
            let mut d = vec![0u8; l[0] as usize];
            stream.read_exact(&mut d).await?;
            String::from_utf8_lossy(&d).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            stream.read_exact(&mut a).await?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, "trojan: bad atyp")),
    };
    let mut port = [0u8; 2];
    stream.read_exact(&mut port).await?;
    let mut crlf2 = [0u8; 2];
    stream.read_exact(&mut crlf2).await?;

    let addr = format!("{target}:{}", u16::from_be_bytes(port));
    if let Ok(ip) = target.parse::<std::net::IpAddr>() {
        if let Some(delay) = crate::finalrule::server_gate("tcp", u16::from_be_bytes(port), ip) {
            tokio::time::sleep(delay).await;
            return Ok(());
        }
    }
    let mut up = TcpStream::connect(&addr).await?;
    let mut stream = crate::stats::meter(stream, email, level);
    let _ = tokio::io::copy_bidirectional(&mut stream, &mut up).await;
    Ok(())
}
