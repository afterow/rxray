//! gRPC 传输（`network: "grpc"`/`"gun"`）。xray 说的是 gRPC
//! 双向流（`/<serviceName>/Tun`，`encoding.Hunk{bytes data=1}`），由
//! HTTP/2 承载（没有 TLS/REALITY 时走 h2c）。每个数据块是一个 gRPC
//! 消息：1 字节标志、4 字节大端长度，然后是 protobuf 的 Hunk。
//!
//! xray 会在一条 h2 会话上复用多条连接；我们每个隧道开一条
//! 会话，并用 `grpc-status: 0` trailer 标记结束。

use std::io;

use bytes::Bytes;
use http::header::{HeaderMap, HeaderValue};
use http::{Request, Response};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc::unbounded_channel;

use crate::xhttp::XhttpStream;

/// 把一个载荷块编码成 gRPC 的 `Hunk` 消息。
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

/// 从半包缓冲里取出完整的 `Hunk` 载荷。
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
        // 解析 Hunk 消息里唯一的 `bytes data = 1` 字段。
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

pub async fn connect<S>(
    stream: S,
    authority: &str,
    service: &str,
    user_agent: Option<&str>,
) -> io::Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let dbg = std::env::var_os("RXRAY_DBG").is_some();
    let (mut send_request, conn) = h2::client::handshake(stream)
        .await
        .map_err(|e| io::Error::other(format!("grpc: handshake: {e}")))?;

    let uri = format!("https://{}/{}/Tun", authority, service);
    let mut builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/grpc");
    if let Some(ua) = user_agent {
        builder = builder.header("user-agent", ua);
    }
    let req = builder
        .header("te", "trailers")
        .header("grpc-accept-encoding", "identity")
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("grpc: request: {e}")))?;
    // 官方 gRPC 出站在 dial 阶段就同步读完对端 preface（`WithBlock` 等 ready），
    // 失败文案因此落在「拨号」而不是后续读写。`ready()` 需要先收到对端 SETTINGS，
    // 正好是同一个同步点：对端回 HTTP/1.1 或直接关闭时在这里报错。
    std::future::poll_fn(|cx| send_request.poll_ready(cx))
        .await
        .map_err(|e| io::Error::other(format!("grpc: ready: {e}")))?;
    if dbg {
        eprintln!("GRPCDBG request /{service}/Tun");
    }

    let (resp, mut body) = send_request
        .send_request(req, false)
        .map_err(|e| io::Error::other(format!("grpc: send: {e}")))?;

    // 官方 gRPC dial 用 `WithBlock` 等连接就绪：对端回 HTTP/1.1 或立刻关闭都在
    // 这一步失败，文案算「拨号」而不是后续读写。h2 没暴露「已收到 SETTINGS」，
    // 这里用一个很短的观察窗替代：正常连接在该窗口内不会结束。
    let mut conn = Box::pin(conn);
    match tokio::time::timeout(std::time::Duration::from_millis(50), &mut conn).await {
        Err(_) => {}
        Ok(Ok(())) => {
            return Err(io::Error::other("grpc: ready: connection closed"));
        }
        Ok(Err(e)) => {
            return Err(io::Error::other(format!("grpc: ready: {e}")));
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

/// 一条 gRPC `/<service>/Tun` 流：请求体中的 Hunk = 上行，
/// 响应体中的 Hunk = 下行。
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
    let bad = if req.method() != http::Method::POST || !content_type.starts_with("application/grpc")
    {
        Some(format!(
            "grpc: unexpected request {} {content_type}",
            req.method()
        ))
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

/// gRPC 服务端：h2 会话上的每条 `Tun` 流都是独立隧道
/// （官方客户端会用一条 h2 连接跑多个隧道）。
pub async fn serve_session<S, F, Fut>(stream: S, service: String, handler: F) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(XhttpStream) -> Fut + Clone + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let mut conn = h2::server::handshake(stream)
        .await
        .map_err(|e| io::Error::other(format!("grpc: handshake: {e}")))?;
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

    #[test]
    fn varint_roundtrips_boundaries() {
        for v in [0usize, 1, 127, 128, 16383, 16384, 2097151, (1 << 28) - 1] {
            let mut out = Vec::new();
            write_varint(&mut out, v);
            assert_eq!(read_varint(&out), Some((v, out.len())), "v={v}");
        }
    }

    #[test]
    fn read_varint_rejects_truncated_and_overlong() {
        // 续位字节耗尽仍没有终止字节。
        assert_eq!(read_varint(&[0x80]), None);
        assert_eq!(read_varint(&[0xFF, 0xFF]), None);
        // 5 个续位后就超过 28 位移位上限。
        assert_eq!(read_varint(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x01]), None);
        // 空输入。
        assert_eq!(read_varint(&[]), None);
        // 多余尾字节不影响 consumed 计数。
        assert_eq!(read_varint(&[0x05, 0xEE, 0xEE]), Some((5, 1)));
    }

    #[test]
    fn encode_hunk_matches_grpc_wire_layout() {
        // 空载荷：flags=0、长度大端 2、Hunk = 0x0A 0x00。
        assert_eq!(encode_hunk(b"").to_vec(), vec![0, 0, 0, 0, 2, 0x0A, 0x00]);
        // 128 字节载荷需要两字节 varint。
        let payload = vec![0x5Au8; 128];
        let framed = encode_hunk(&payload);
        let inner_len = 1 + 2 + 128;
        assert_eq!(
            &framed[..5],
            &[0, 0, 0, (inner_len >> 8) as u8, inner_len as u8]
        );
        assert_eq!(framed[5], 0x0A);
        assert_eq!(&framed[6..8], &[0x80, 0x01]);
        assert_eq!(&framed[8..], &payload[..]);
    }

    #[test]
    fn drain_frames_keeps_incomplete_data() {
        // 不足 5 字节头部：原样留在缓冲里。
        let mut buf = vec![0u8, 0, 0, 0];
        assert!(drain_frames(&mut buf).is_empty());
        assert_eq!(buf, vec![0u8, 0, 0, 0]);

        // 头部完整但 body 不足：同样留着。
        let framed = encode_hunk(b"abcdef").to_vec();
        let mut buf = framed[..8].to_vec();
        assert!(drain_frames(&mut buf).is_empty());
        assert_eq!(buf, framed[..8]);
        // 补齐后能取出。
        buf.extend_from_slice(&framed[8..]);
        assert_eq!(drain_frames(&mut buf), vec![b"abcdef".to_vec()]);
        assert!(buf.is_empty());
    }

    #[test]
    fn drain_frames_skips_malformed_messages() {
        // 消息首字节不是 0x0A：整条丢弃，但后续帧继续解析。
        let mut buf = vec![0u8, 0, 0, 0, 3, 0x08, 0x01, 0x02];
        buf.extend_from_slice(&encode_hunk(b"ok"));
        assert_eq!(drain_frames(&mut buf), vec![b"ok".to_vec()]);

        // Hunk 内部声明 5 字节但消息体只有 1 字节：截到消息末尾（不 panic）。
        let mut buf = vec![0u8, 0, 0, 0, 3, 0x0A, 0x05, b'x'];
        assert_eq!(drain_frames(&mut buf), vec![b"x".to_vec()]);

        // 帧头声明长度超过缓冲：整帧留在缓冲里等后续字节。
        let mut buf = vec![0u8, 0, 0, 0, 6, 0x0A, 0x05, b'x'];
        assert!(drain_frames(&mut buf).is_empty());
        assert_eq!(buf.len(), 8, "不完整帧不能丢");

        // 声明长度为 0：不产出条目。
        let mut buf = vec![0u8, 0, 0, 0, 2, 0x0A, 0x00];
        assert!(drain_frames(&mut buf).is_empty());
        assert!(buf.is_empty());
    }

    #[test]
    fn trailers_ok_marks_clean_end() {
        let trailers = trailers_ok();
        assert_eq!(trailers.get("grpc-status").unwrap(), "0");
        assert_eq!(trailers.len(), 1);
    }
}
