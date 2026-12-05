//! 进程外 DoH over HTTP/3 mock（仅用于 e2e）：
//! - QUIC server（cert/key 来自 `testenv/certs`，ALPN `h3`）
//! - 收到 POST 后把 DNS 报文转发给本机 UDP（默认 127.0.0.1:39645 的 xdns 服务端）
//! - 拿到应答后按 h3 DATA 帧回写
//!
//! 用法：`cargo build --offline --example doh_h3_mock`，然后
//! `DOH_PORT=8446 DNS_UDP=39645 TLS_CRT=... TLS_KEY=... ./doh_h3_mock`

use std::sync::Arc;

use bytes::{Buf, Bytes};
use http::{Method, Response};
use tokio::net::UdpSocket;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = std::env::var("DOH_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8446);
    let dns_udp = std::env::var("DNS_UDP").unwrap_or_else(|_| "127.0.0.1:39645".to_string());
    let crt = std::env::var("TLS_CRT")
        .unwrap_or_else(|_| "/home/user/rxray/testenv/certs/h3.crt".to_string());
    let key = std::env::var("TLS_KEY")
        .unwrap_or_else(|_| "/home/user/rxray/testenv/certs/h3.key".to_string());

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(load_cert(&crt)?, load_key(&key)?)?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let endpoint = quinn::Endpoint::server(server_cfg, ([127, 0, 0, 1], port).into())?;
    println!("[h3doh] listening udp 127.0.0.1:{port} -> {dns_udp}");
    let conn_file = std::env::var("H3_CONN_FILE").ok();
    let conns = Arc::new(std::sync::atomic::AtomicUsize::new(0));

    while let Some(connecting) = endpoint.accept().await {
        let n = conns.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        println!("[h3doh] conn {n}");
        if let Some(f) = &conn_file {
            let _ = std::fs::write(f, n.to_string());
        }
        let dns_udp = dns_udp.clone();
        tokio::spawn(async move {
            let Ok(conn) = connecting.await else { return };
            let Ok(mut h3c) = h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
            else {
                return;
            };
            loop {
                let Ok(Some(resolver)) = h3c.accept().await else {
                    return;
                };
                let dns_udp = dns_udp.clone();
                tokio::spawn(async move {
                    let Ok((req, stream)) = resolver.resolve_request().await else {
                        return;
                    };
                    if req.method() != Method::POST {
                        return;
                    }
                    let mut stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes> =
                        stream;
                    let mut body = Vec::new();
                    loop {
                        match stream.recv_data().await {
                            Ok(Some(mut buf)) => {
                                let data = buf.copy_to_bytes(buf.remaining());
                                body.extend_from_slice(&data);
                            }
                            Ok(None) => break,
                            Err(_) => return,
                        }
                    }
                    println!("[h3doh] q {}", body.len());
                    let reply = match forward(&dns_udp, &body).await {
                        Ok(v) => v,
                        Err(e) => {
                            println!("[h3doh] upstream err {e}");
                            return;
                        }
                    };
                    println!("[h3doh] resp {}", reply.len());
                    let resp = Response::builder()
                        .status(200)
                        .header("content-type", "application/dns-message")
                        .body(())
                        .unwrap();
                    if stream.send_response(resp).await.is_err() {
                        return;
                    }
                    if stream.send_data(Bytes::from(reply)).await.is_err() {
                        return;
                    }
                    let _ = stream.finish().await;
                });
            }
        });
    }
    Ok(())
}

async fn forward(
    target: &str,
    q: &[u8],
) -> Result<Vec<u8>, Box<dyn std::error::Error + Send + Sync>> {
    let s = UdpSocket::bind("127.0.0.1:0").await?;
    s.send_to(q, target).await?;
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(std::time::Duration::from_secs(3), s.recv(&mut buf)).await??;
    buf.truncate(n);
    Ok(buf)
}

fn load_cert(
    path: &str,
) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>, Box<dyn std::error::Error>> {
    let pem = std::fs::read(path)?;
    Ok(rustls_pemfile::certs(&mut std::io::Cursor::new(pem)).collect::<Result<_, _>>()?)
}

fn load_key(
    path: &str,
) -> Result<rustls::pki_types::PrivateKeyDer<'static>, Box<dyn std::error::Error>> {
    let pem = std::fs::read(path)?;
    Ok(rustls_pemfile::private_key(&mut std::io::Cursor::new(pem))?.ok_or("no private key")?)
}
