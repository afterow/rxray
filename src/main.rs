mod config;
mod socks;
mod tls13;
mod vless;

use config::{parse_reality_pubkey, parse_uuid, StreamSettings, Config};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

enum Transport {
    Tcp(TcpStream),
    Tls(tls13::Tls13Stream),
}

impl AsyncRead for Transport {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Transport::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Transport {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Transport::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Transport::Tcp(s) => Pin::new(s).poll_flush(cx),
            Transport::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Transport::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

fn parse_args() -> Result<String, String> {
    let mut args = std::env::args().skip(1);
    let mut path: Option<String> = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "run" => continue,
            "-c" | "-config" | "--config" => path = args.next(),
            "-version" | "--version" | "version" => {
                println!("rxray 0.1.0 (rust xray-compatible core)");
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    path.ok_or_else(|| "usage: rxray run -c config.json".to_string())
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("rxray: {e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let path = parse_args()?;
    let cfg = Config::load(&path)?;

    let inbound = cfg
        .socks_inbound()
        .ok_or_else(|| "no socks inbound in config".to_string())?;
    let outbound = cfg
        .proxy_outbound()
        .ok_or_else(|| "no vless outbound in config".to_string())?;

    let listen = format!(
        "{}:{}",
        inbound.listen.clone().unwrap_or_else(|| "127.0.0.1".into()),
        inbound.port
    );
    let listener = TcpListener::bind(&listen)
        .await
        .map_err(|e| format!("bind {listen}: {e}"))?;
    println!("rxray: socks5 listening on {listen}");

    let vnext = outbound
        .settings
        .as_ref()
        .and_then(|s| s.vnext.as_ref())
        .and_then(|v| v.first())
        .ok_or_else(|| "vless: missing settings.vnext".to_string())?;
    let user = vnext
        .users
        .first()
        .ok_or_else(|| "vless: missing users".to_string())?;
    let uuid = parse_uuid(&user.id)?;
    let server = format!("{}:{}", vnext.address, vnext.port);
    let stream_settings = outbound.stream_settings.clone();

    loop {
        let (mut client, req) = match socks::accept(&listener).await {
            Ok(v) => v,
            Err(e) => {
                if e.kind() != io::ErrorKind::PermissionDenied {
                    eprintln!("rxray: socks accept error: {e}");
                }
                continue;
            }
        };
        let uuid = uuid;
        let server = server.clone();
        let ss = stream_settings.clone();
        tokio::spawn(async move {
            if let Err(e) = handle(&mut client, &server, &uuid, req, ss).await {
                eprintln!("rxray: proxy error: {e}");
                let _ = client.write_all(&[5, 1, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            }
        });
    }
}

async fn handle(
    client: &mut TcpStream,
    server: &str,
    uuid: &[u8; 16],
    req: socks::Request,
    ss: Option<StreamSettings>,
) -> io::Result<()> {
    let tcp = TcpStream::connect(server).await?;
    tcp.set_nodelay(true).ok();

    let ss = ss.unwrap_or(StreamSettings {
        network: Some("tcp".into()),
        security: None,
        reality_settings: None,
        tls_settings: None,
    });
    let network = ss.network.clone().unwrap_or_else(|| "tcp".into());
    if network != "tcp" && network != "raw" {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("transport {network} not implemented"),
        ));
    }

    let security = ss.security.clone().unwrap_or_default();
    let server_name = ss
        .reality_settings
        .as_ref()
        .and_then(|r| r.server_name.clone())
        .or_else(|| ss.tls_settings.as_ref().and_then(|t| t.server_name.clone()))
        .unwrap_or_else(|| server.split(':').next().unwrap_or("localhost").to_string());

    let mut stream: Transport = match security.as_str() {
        "reality" => {
            let rs = ss
                .reality_settings
                .as_ref()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing realitySettings"))?;
            let pubkey = parse_reality_pubkey(
                rs.public_key
                    .as_deref()
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing reality publicKey"))?,
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
            let short_id = hex::decode(rs.short_id.clone().unwrap_or_default()).unwrap_or_default();
            let tls = tls13::connect(
                tcp,
                &server_name,
                Some(tls13::RealityClient {
                    server_pub: pubkey,
                    short_id,
                }),
            )
            .await?;
            Transport::Tls(tls)
        }
        "" => Transport::Tcp(tcp),
        other => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("security {other} not implemented"),
            ))
        }
    };

    vless::write_request(&mut stream, uuid, &req.host, req.port).await?;
    vless::read_response(&mut stream).await?;

    socks::reply_ok(client).await?;

    let (mut cr, mut cw) = client.split();
    let (mut sr, mut sw) = tokio::io::split(stream);
    tokio::select! {
        r = tokio::io::copy(&mut cr, &mut sw) => { r?; }
        r = tokio::io::copy(&mut sr, &mut cw) => { r?; }
    }
    let _ = client.flush().await;
    Ok(())
}
