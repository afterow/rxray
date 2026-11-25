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
    users: &[crate::stats::InboundUser],
    peer: Option<std::net::SocketAddr>,
) -> io::Result<()> {
    let mut auth = [0u8; 16];
    stream.read_exact(&mut auth).await?;

    let mut found: Option<([u8; 16], String, u32)> = None;
    for u in users {
        let key = vmess::cmd_key(&u.uuid);
        if let Some((time, _)) = vmess::decode_auth_id(&key, &auth) {
            // xray tolerates ±120s of clock drift.
            if (time - now_secs()).abs() <= 120 {
                found = Some((key, u.email.clone(), u.level));
                break;
            }
        }
    }
    let (cmd_key, email, level) = found.ok_or_else(|| {
        io::Error::new(io::ErrorKind::PermissionDenied, "vmess: unknown user")
    })?;
    // `statsUserOnline`：与 vless 一样按连接生命周期登记。
    let _online = if crate::stats::tracks_online(level) && !email.is_empty() {
        crate::stats::OnlineGuard::new(&email, &peer.map(|p| p.to_string()).unwrap_or_default())
    } else {
        crate::stats::OnlineGuard::disabled()
    };

    let header = vmess::open_request_header(&mut stream, &cmd_key, &auth).await?;
    // Anti-replay: official keeps `(user, requestBodyKey, requestBodyIV)` for
    // three minutes and drops a repeated request header.
    if !crate::session_history::check_session(&cmd_key, &header.body_key, &header.body_iv) {
        eprintln!("rxray: vmess duplicated session id (possible replay), connection dropped");
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "vmess: duplicated session id, possibly under replay attack",
        ));
    }
    if header.command != vmess::CMD_TCP
        && header.command != vmess::CMD_UDP
        && header.command != vmess::CMD_MUX
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("vmess: command {} not supported", header.command),
        ));
    }
    if header.security != vmess::SEC_NONE
        && header.security != vmess::SEC_AES128_GCM
        && header.security != vmess::SEC_CHACHA20
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "vmess: security"));
    }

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
    // Response body is encrypted with the response keys, but its chunk lengths
    // are authenticated with the *request* body key/IV (official
    // `EncodeResponseBody`).
    let mut writer = BodyWriter::new_with_len(
        header.security,
        &resp_key,
        &resp_iv,
        &header.body_key,
        &header.body_iv,
        header.option,
    )?;
    let (mut sr, mut sw) = tokio::io::split(stream);

    if std::env::var("RXRAY_DBG").is_ok() {
        eprintln!(
            "VDBG cmd={} host={} port={} opt={} sec={}",
            header.command, header.host, header.port, header.option, header.security
        );
    }
    match header.command {
        vmess::CMD_MUX => {
            // xray sends UDP over the mux protocol (`v1.mux.cool:666`, xudp).
            eprintln!("rxray: vmess mux transport accepted");
            let (ours, theirs) = tokio::io::duplex(256 * 1024);
            tokio::spawn(async move {
                let (mut dr, mut dw) = tokio::io::split(theirs);
                let uplink = async {
                    let mut buf = Vec::with_capacity(8192);
                    loop {
                        buf.clear();
                        let more = reader.read_chunk(&mut sr, &mut buf).await?;
                        if !more {
                            let _ = dw.shutdown().await;
                            return Ok::<(), io::Error>(());
                        }
                        crate::stats::add_user(&email, level, buf.len() as u64, 0);
                        dw.write_all(&buf).await?;
                    }
                };
                let downlink = async {
                    let mut buf = vec![0u8; 8192];
                    loop {
                        let n = dr.read(&mut buf).await?;
                        if n == 0 {
                            return Ok::<(), io::Error>(());
                        }
                        writer.write_chunk(&mut sw, &buf[..n]).await?;
                        sw.flush().await?;
                        crate::stats::add_user(&email, level, 0, n as u64);
                    }
                };
                let (a, b) = tokio::join!(uplink, downlink);
                let _ = a;
                let _ = b;
            });
            return crate::mux::serve(ours).await;
        }
        vmess::CMD_UDP => {
            // One datagram per chunk body, no length prefix (xray `buf.Copy`).
            let addr = format!("{}:{}", header.host, header.port);
            let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
            sock.connect(&addr).await?;
            let sock = std::sync::Arc::new(sock);
            let uplink_sock = sock.clone();
            let uplink = async {
                let mut buf = Vec::with_capacity(8192);
                loop {
                    buf.clear();
                    let more = reader.read_chunk(&mut sr, &mut buf).await?;
                    if !more {
                        return Ok::<(), io::Error>(());
                    }
                    crate::stats::add_user(&email, level, buf.len() as u64, 0);
                    uplink_sock.send(&buf).await?;
                }
            };
            let downlink = async {
                let mut buf = vec![0u8; 65536];
                loop {
                    let n = match sock.recv(&mut buf).await {
                        Ok(0) | Err(_) => return Ok::<(), io::Error>(()),
                        Ok(n) => n,
                    };
                    writer.write_chunk(&mut sw, &buf[..n]).await?;
                    sw.flush().await?;
                    crate::stats::add_user(&email, level, 0, n as u64);
                }
            };
            let (a, b) = tokio::join!(uplink, downlink);
            a?;
            b?;
            return Ok(());
        }
        _ => {}
    }

    let addr = format!("{}:{}", header.host, header.port);
    if let Ok(ip) = header.host.parse::<std::net::IpAddr>() {
        if let Some(delay) = crate::finalrule::server_gate("tcp", header.port, ip) {
            tokio::time::sleep(delay).await;
            return Ok(());
        }
    }
    let upstream = tokio::net::TcpStream::connect(&addr).await?;
    upstream.set_nodelay(true).ok();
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
            crate::stats::add_user(&email, level, buf.len() as u64, 0);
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
            crate::stats::add_user(&email, level, 0, n as u64);
        }
    };
    let (a, b) = tokio::join!(uplink, downlink);
    a?;
    b?;
    Ok(())
}
