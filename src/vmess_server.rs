//! VMess server (inbound): AEAD authID match → sealed request header → sealed
//! response header → chunked relay. Mirrors `proxy/vmess/encoding/server.go`.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::vmess::{self, BodyReader, BodyWriter};

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    users: &[[u8; 16]],
) -> io::Result<()> {
    let mut auth = [0u8; 16];
    stream.read_exact(&mut auth).await?;

    let mut found: Option<[u8; 16]> = None;
    for u in users {
        let key = vmess::cmd_key(u);
        if let Some((time, _)) = vmess::decode_auth_id(&key, &auth) {
            // xray tolerates ±120s of clock drift.
            if (time - now_secs()).abs() <= 120 {
                found = Some(key);
                break;
            }
        }
    }
    let cmd_key = found.ok_or_else(|| {
        io::Error::new(io::ErrorKind::PermissionDenied, "vmess: unknown user")
    })?;

    let header = vmess::open_request_header(&mut stream, &cmd_key, &auth).await?;
    if header.command != vmess::CMD_TCP {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "vmess: only tcp command",
        ));
    }
    if header.security != vmess::SEC_NONE
        && header.security != vmess::SEC_AES128_GCM
        && header.security != vmess::SEC_CHACHA20
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "vmess: security"));
    }

    let addr = format!("{}:{}", header.host, header.port);
    let upstream = tokio::net::TcpStream::connect(&addr).await?;
    upstream.set_nodelay(true).ok();

    // Response header must be the first thing the client can read.
    let response = vmess::seal_response_header(&header.body_key, &header.body_iv, header.response_header, 0);
    stream.write_all(&response).await?;
    stream.flush().await?;

    let mut reader = BodyReader::new(header.security, &header.body_key, &header.body_iv, header.option)?;
    let (resp_key, resp_iv) = {
        use sha2::{Digest, Sha256};
        let mut k = [0u8; 16];
        k.copy_from_slice(&Sha256::digest(&header.body_key)[..16]);
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&Sha256::digest(&header.body_iv)[..16]);
        (k, iv)
    };
    let mut writer = BodyWriter::new(header.security, &resp_key, &resp_iv, header.option)?;

    let (mut sr, mut sw) = tokio::io::split(stream);
    let (mut ur, mut uw) = tokio::io::split(upstream);

    let uplink = async {
        let mut buf = Vec::with_capacity(8192);
        loop {
            buf.clear();
            let more = reader.read_chunk(&mut sr, &mut buf).await?;
            if !more {
                let _ = uw.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            uw.write_all(&buf).await?;
        }
    };
    let downlink = async {
        let mut buf = vec![0u8; 8192];
        loop {
            let n = ur.read(&mut buf).await?;
            if n == 0 {
                let _ = sw.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            writer.write_chunk(&mut sw, &buf[..n]).await?;
            sw.flush().await?;
        }
    };
    let (a, b) = tokio::join!(uplink, downlink);
    a?;
    b?;
    Ok(())
}
