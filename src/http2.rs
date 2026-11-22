//! XHTTP over HTTP/2 (xray picks this automatically whenever the transport sits
//! on TLS/REALITY: `decideHTTPVersion` returns `2`). Framing is the same
//! `stream-one` model as `xhttp.rs`: one POST, request body = uplink, response
//! body = downlink, just carried by h2 streams instead of chunked h1.

use std::io;

use bytes::Bytes;
use http::Request;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::unbounded_channel;

use crate::xhttp::{XhttpConfig, XhttpStream};

const CHUNK_MAX: usize = 64 * 1024;

pub async fn connect<S>(stream: S, cfg: &XhttpConfig) -> io::Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let dbg = std::env::var_os("RXRAY_DBG").is_some();
    let (mut send_request, conn) = h2::client::handshake(stream)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xhttp/h2: handshake: {e}")))?;

    let host = cfg.host.clone().unwrap_or_else(|| "localhost".to_string());
    let path = cfg.normalized_path();
    let uri = format!("https://{}{}", host, path);
    let pad_len = 100 + (rand::random::<u16>() as usize % 901);
    let referer = format!("https://{}{}?x_padding={}", host, path, "X".repeat(pad_len));
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("referer", referer)
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("xhttp/h2: request: {e}")))?;
    if dbg {
        eprintln!("H2DBG request {path}");
    }

    let (resp, mut body) = send_request
        .send_request(req, false)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xhttp/h2: send: {e}")))?;

    // The connection future has to be polled for the whole stream's life, and the
    // `SendRequest` handle must stay alive or the connection is closed early.
    tokio::spawn(async move {
        let _send_request = send_request;
        let _ = conn.await;
    });

    let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(chunk) = up_rx.recv().await {
            for part in chunk.chunks(CHUNK_MAX) {
                if body.send_data(Bytes::copy_from_slice(part), false).is_err() {
                    return;
                }
            }
        }
        let _ = body.send_data(Bytes::new(), true);
    });

    let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        let resp = match resp.await {
            Ok(r) => r,
            Err(e) => {
                if dbg {
                    eprintln!("H2DBG response error {e}");
                }
                return;
            }
        };
        if dbg {
            eprintln!("H2DBG status {}", resp.status());
        }
        if resp.status() != http::StatusCode::OK {
            return;
        }
        let mut down = resp.into_body();
        loop {
            match down.data().await {
                Some(Ok(data)) => {
                    if dbg {
                        eprintln!("H2DBG down {}B", data.len());
                    }
                    let len = data.len();
                    let _ = down.flow_control().release_capacity(len);
                    if down_tx.send(data.to_vec()).is_err() {
                        break;
                    }
                }
                Some(Err(e)) => {
                    if dbg {
                        eprintln!("H2DBG down error {e}");
                    }
                    break;
                }
                None => {
                    if dbg {
                        eprintln!("H2DBG down eof");
                    }
                    break;
                }
            }
        }
        #[allow(unreachable_code)]
        while let Some(chunk) = down.data().await {
            match chunk {
                Ok(data) => {
                    let len = data.len();
                    let _ = down.flow_control().release_capacity(len);
                    if down_tx.send(data.to_vec()).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    if dbg {
                        eprintln!("H2DBG down error {e}");
                    }
                    break;
                }
            }
        }
    });

    Ok(XhttpStream::from_parts(Some(up_tx), down_rx, None))
}

pub async fn accept<S>(stream: S) -> io::Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let dbg = std::env::var_os("RXRAY_DBG").is_some();
    let mut conn = h2::server::handshake(stream)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xhttp/h2: handshake: {e}")))?;

    let (req, mut respond) = conn
        .accept()
        .await
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "xhttp/h2: no stream"))?
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xhttp/h2: accept: {e}")))?;
    if req.method() != http::Method::POST {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("xhttp/h2: unexpected method {}", req.method()),
        ));
    }
    if dbg {
        eprintln!("H2DBG server stream {}", req.uri().path());
    }

    let resp = http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xhttp/h2: response: {e}")))?;
    let mut body = respond
        .send_response(resp, false)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xhttp/h2: send response: {e}")))?;

    // Keep the connection alive while this one stream runs.
    let guard = tokio::spawn(async move {
        while let Some(res) = conn.accept().await {
            match res {
                Ok((_req, mut resp)) => {
                    let r = http::Response::builder()
                        .status(404)
                        .body(())
                        .unwrap_or_else(|_| http::Response::new(()));
                    if let Ok(mut b) = resp.send_response(r, true) {
                        let _ = b.send_data(Bytes::new(), true);
                    }
                }
                Err(_) => break,
            }
        }
    });

    let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
    let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
    let mut req_body = req.into_body();
    tokio::spawn(async move {
        while let Some(chunk) = req_body.data().await {
            match chunk {
                Ok(data) => {
                    let len = data.len();
                    let _ = req_body.flow_control().release_capacity(len);
                    if down_tx.send(data.to_vec()).is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
    });
    tokio::spawn(async move {
        while let Some(chunk) = up_rx.recv().await {
            for part in chunk.chunks(CHUNK_MAX) {
                if body.send_data(Bytes::copy_from_slice(part), false).is_err() {
                    return;
                }
            }
        }
        let _ = body.send_data(Bytes::new(), true);
    });

    Ok(XhttpStream::from_parts(Some(up_tx), down_rx, Some(guard)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn local_h2_round_trip() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut s = accept(sock).await.unwrap();
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).await.unwrap();
            let back = format!("echo:{}", String::from_utf8_lossy(&buf[..n]));
            s.write_all(back.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        });
        let cfg = XhttpConfig { path: "/x".into(), host: Some("localhost".into()), mode: String::new(), http_version: String::new() };
        let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut c = connect(sock, &cfg).await.unwrap();
        c.write_all(b"hello").await.unwrap();
        c.flush().await.unwrap();
        let mut buf = [0u8; 64];
        let n = c.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"echo:hello");
    }
}
