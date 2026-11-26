//! Trojan server: `<56 hex chars>\r\n` + command + address + port + `\r\n`,
//! then the payload; replies are raw bytes (no acknowledgement header).

use std::io;
use std::sync::Arc;

use sha2::{Digest, Sha224};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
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
    if cmd[0] != 1 && cmd[0] != 3 {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "trojan: only CONNECT/UDP ASSOCIATE"));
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
    if cmd[0] == 3 {
        // 官方 `Server.handleUDPPayload`：整条 TCP 连接按包收发，每包自带目标地址；
        // 服务端按目标各开一条 UDP socket，回包再用 PacketWriter 封帧写回。
        return serve_udp(stream, peer, email, level).await;
    }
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

/// trojan 入站的 UDP 分支（命令 0x03）。`stream` 的请求头已由调用方读完，
/// 这里只处理后续的 `addr|port|len|CRLF|payload` 帧。
async fn serve_udp<S>(stream: S, peer: Option<std::net::SocketAddr>, email: String, level: u32) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    use std::collections::HashMap;
    let stream = crate::stats::meter(stream, email, level);
    let (mut rd, wr) = tokio::io::split(stream);
    let wr = Arc::new(tokio::sync::Mutex::new(wr));
    let mut sessions: HashMap<(String, u16), tokio::sync::mpsc::UnboundedSender<Vec<u8>>> =
        HashMap::new();
    loop {
        let (host, port, payload) = match crate::trojan::read_packet(&mut rd).await {
            Ok(v) => v,
            Err(_) => return Ok(()),
        };
        let key = (host.clone(), port);
        if !sessions.contains_key(&key) {
            if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                if let Some(delay) = crate::finalrule::server_gate("udp", port, ip) {
                    tokio::time::sleep(delay).await;
                    continue;
                }
            }
            let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
            sock.connect((host.as_str(), port)).await?;
            let sock = Arc::new(sock);
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
            let wr2 = wr.clone();
            let host2 = host.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    tokio::select! {
                        maybe = rx.recv() => {
                            let Some(p) = maybe else { return };
                            if sock.send(&p).await.is_err() {
                                return;
                            }
                        }
                        r = sock.recv(&mut buf) => {
                            let Ok(n) = r else { return };
                            let mut g = wr2.lock().await;
                            if crate::trojan::write_packet(&mut *g, &host2, port, &buf[..n]).await.is_err() {
                                return;
                            }
                            let _ = g.flush().await;
                        }
                    }
                }
            });
            sessions.insert(key.clone(), tx);
        }
        if let Some(tx) = sessions.get(&key) {
            if tx.send(payload).is_err() {
                sessions.remove(&key);
            }
        }
        let _ = peer; // 官方只把来源写进 access log，这里不额外使用。
    }
}
