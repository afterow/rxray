//! gRPC transport (`network: "grpc"`/`"gun"`). Xray speaks a bidirectional
//! gRPC stream (`/<serviceName>/Tun`, `encoding.Hunk{bytes data=1}`) carried by
//! HTTP/2 (h2c when there is no TLS/REALITY). Each chunk travels as one gRPC
//! message: 1 byte flags, 4 byte big-endian length, then the protobuf Hunk.
//!
//! Xray multiplexes several connections over one h2 session; we open one
//! session per tunnel and mark it finished with `grpc-status: 0` trailers.

use std::io;

use bytes::Bytes;
use http::{Request, Response};
use http::header::{HeaderMap, HeaderValue};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::unbounded_channel;

use crate::xhttp::XhttpStream;

/// Encode one payload chunk as a gRPC `Hunk` message.
fn encode_hunk(data: &[u8]) -> Bytes {
    let mut inner = Vec::with_capacity(data.len() + 6);
    inner.push(0x0A); // field 1, wire type 2 (bytes)
    write_varint(&mut inner, data.len());
    inner.extend_from_slice(data);

    let mut out = Vec::with_capacity(5 + inner.len());
    out.push(0); // flags: not compressed
    out.extend_from_slice(&(inner.len() as u32).to_be_bytes());
    out.extend_from_slice(&inner);
    Bytes::from(out)
}

fn write_varint(out: &mut Vec<u8>, mut value: usize) {
    while value >= 0x80 {
        out.push((value & 0x7F) as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn read_varint(buf: &[u8]) -> Option<(usize, usize)> {
    let mut value = 0usize;
    let mut shift = 0;
    for (i, byte) in buf.iter().enumerate() {
        value |= ((byte & 0x7F) as usize) << shift;
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
    None
}

/// Pull complete `Hunk` payloads out of a partial gRPC frame buffer.
fn drain_frames(buf: &mut Vec<u8>) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        if buf.len() < 5 {
            break;
        }
        let msg_len = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]) as usize;
        if buf.len() < 5 + msg_len {
            break;
        }
        let msg = buf[5..5 + msg_len].to_vec();
        buf.drain(..5 + msg_len);
        // Decode the single `bytes data = 1` field of the Hunk message.
        if msg.first() != Some(&0x0A) {
            continue;
        }
        match read_varint(&msg[1..]) {
            Some((len, consumed)) => {
                let start = 1 + consumed;
                let end = start.saturating_add(len).min(msg.len());
                if end > start {
                    out.push(msg[start..end].to_vec());
                }
            }
            None => continue,
        }
    }
    out
}

fn trailers_ok() -> HeaderMap {
    let mut trailers = HeaderMap::new();
    trailers.insert("grpc-status", HeaderValue::from_static("0"));
    trailers
}

pub async fn connect<S>(stream: S, authority: &str, service: &str) -> io::Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let dbg = std::env::var_os("RXRAY_DBG").is_some();
    let (mut send_request, conn) = h2::client::handshake(stream)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("grpc: handshake: {e}")))?;

    let uri = format!("https://{}/{}/Tun", authority, service);
    let req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("grpc-accept-encoding", "identity")
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("grpc: request: {e}")))?;
    // 官方 gRPC 出站在 dial 阶段就同步读完对端 preface（`WithBlock` 等 ready），
    // 失败文案因此落在「拨号」而不是后续读写。`ready()` 需要先收到对端 SETTINGS，
    // 正好是同一个同步点：对端回 HTTP/1.1 或直接关闭时在这里报错。
    std::future::poll_fn(|cx| send_request.poll_ready(cx))
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("grpc: ready: {e}")))?;
    if dbg {
        eprintln!("GRPCDBG request /{service}/Tun");
    }

    let (resp, mut body) = send_request
        .send_request(req, false)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("grpc: send: {e}")))?;

    // 官方 gRPC dial 用 `WithBlock` 等连接就绪：对端回 HTTP/1.1 或立刻关闭都在
    // 这一步失败，文案算「拨号」而不是后续读写。h2 没暴露「已收到 SETTINGS」，
    // 这里用一个很短的观察窗替代：正常连接在该窗口内不会结束。
    let mut conn = Box::pin(conn);
    match tokio::time::timeout(std::time::Duration::from_millis(50), &mut conn).await {
        Err(_) => {}
        Ok(Ok(())) => {
            return Err(io::Error::new(io::ErrorKind::Other, "grpc: ready: connection closed"));
        }
        Ok(Err(e)) => {
            return Err(io::Error::new(io::ErrorKind::Other, format!("grpc: ready: {e}")));
        }
    }

    tokio::spawn(async move {
        let _send_request = send_request;
        let _ = conn.await;
    });

    let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(chunk) = up_rx.recv().await {
            if chunk.is_empty() {
                continue;
            }
            if body.send_data(encode_hunk(&chunk), false).is_err() {
                return;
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
                    eprintln!("GRPCDBG response error {e}");
                }
                return;
            }
        };
        if dbg {
            eprintln!("GRPCDBG status {}", resp.status());
        }
        if resp.status() != http::StatusCode::OK {
            return;
        }
        let mut pending: Vec<u8> = Vec::new();
        let mut down = resp.into_body();
        loop {
            match down.data().await {
                Some(Ok(data)) => {
                    let len = data.len();
                    let _ = down.flow_control().release_capacity(len);
                    pending.extend_from_slice(&data);
                    for payload in drain_frames(&mut pending) {
                        if dbg {
                            eprintln!("GRPCDBG down {}B", payload.len());
                        }
                        if down_tx.send(payload).is_err() {
                            return;
                        }
                    }
                }
                Some(Err(e)) => {
                    if dbg {
                        eprintln!("GRPCDBG down error {e}");
                    }
                    break;
                }
                None => {
                    if dbg {
                        eprintln!("GRPCDBG down eof");
                    }
                    break;
                }
            }
        }
    });

    Ok(XhttpStream::from_parts(Some(up_tx), down_rx, None))
}

/// One gRPC `/<service>/Tun` stream: request body hunks = uplink, response
/// body hunks = downlink.
async fn handle_stream<F, Fut>(
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    service: &str,
    handler: F,
) where
    F: Fn(XhttpStream) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let dbg = std::env::var_os("RXRAY_DBG").is_some();
    let path = req.uri().path().to_string();
    let content_type = req
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let bad = if req.method() != http::Method::POST || !content_type.starts_with("application/grpc") {
        Some(format!("grpc: unexpected request {} {content_type}", req.method()))
    } else if !path.starts_with(&format!("/{service}/")) {
        Some(format!("grpc: unexpected path {path}"))
    } else {
        None
    };
    if let Some(why) = bad {
        if dbg {
            eprintln!("{why}");
        }
        let r = Response::builder()
            .status(404)
            .header("content-type", "application/grpc")
            .body(())
            .unwrap_or_else(|_| Response::new(()));
        let _ = respond.send_response(r, true);
        return;
    }
    if dbg {
        eprintln!("GRPCDBG server stream {path}");
    }

    let resp = Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .header("grpc-accept-encoding", "identity")
        .body(())
        .unwrap_or_else(|_| Response::new(()));
    let mut body = match respond.send_response(resp, false) {
        Ok(b) => b,
        Err(_) => return,
    };

    let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
    let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
    let mut req_body = req.into_body();
    tokio::spawn(async move {
        let mut pending: Vec<u8> = Vec::new();
        while let Some(chunk) = req_body.data().await {
            match chunk {
                Ok(data) => {
                    let len = data.len();
                    let _ = req_body.flow_control().release_capacity(len);
                    pending.extend_from_slice(&data);
                    for payload in drain_frames(&mut pending) {
                        if down_tx.send(payload).is_err() {
                            return;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let _ = &down_tx;
    });
    tokio::spawn(async move {
        while let Some(chunk) = up_rx.recv().await {
            if chunk.is_empty() {
                continue;
            }
            if body.send_data(encode_hunk(&chunk), false).is_err() {
                return;
            }
        }
        let _ = body.send_trailers(trailers_ok());
    });

    handler(XhttpStream::from_parts(Some(up_tx), down_rx, None)).await;
}

/// gRPC server: every `Tun` stream on the h2 session is an independent tunnel
/// (the official client reuses one h2 connection for many tunnels).
pub async fn serve_session<S, F, Fut>(stream: S, service: String, handler: F) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(XhttpStream) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let mut conn = h2::server::handshake(stream)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("grpc: handshake: {e}")))?;
    while let Some(accepted) = conn.accept().await {
        let (req, respond) = match accepted {
            Ok(v) => v,
            Err(_) => break,
        };
        let service = service.clone();
        let handler = handler.clone();
        tokio::spawn(async move {
            handle_stream(req, respond, &service, handler).await;
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hunk_round_trip() {
        let payload = b"hello grpc".to_vec();
        let framed = encode_hunk(&payload);
        let mut buf = framed.to_vec();
        let out = drain_frames(&mut buf);
        assert_eq!(out, vec![payload]);
        assert!(buf.is_empty());
    }

    #[test]
    fn hunk_survives_split_frames() {
        let a = encode_hunk(b"aaa");
        let b = encode_hunk(b"bbbb");
        let mut buf = Vec::new();
        let mut got = Vec::new();
        for byte in a.iter().chain(b.iter()) {
            buf.push(*byte);
            got.extend(drain_frames(&mut buf));
        }
        assert_eq!(got, vec![b"aaa".to_vec(), b"bbbb".to_vec()]);
    }
}
