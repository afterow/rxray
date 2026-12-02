//! 批次 400：HTTP 入站转发响应头改写（对齐官方 `proxy/http/server.go` 的 `responseDone`）。
//!
//! 官方在把目标响应写回客户端之前：
//! 1. `http_proto.RemoveHopByHopHeaders`（删 `Connection` / `Keep-Alive` / `Proxy-Connection` /
//!    `Transfer-Encoding` / `Te` / `Trailer` / `Upgrade`）；
//! 2. 若 `Content-Length >= 0`，补上 `Proxy-Connection: keep-alive`、`Connection: keep-alive`、
//!    `Keep-Alive: timeout=60`，并 `response.Close = false`；
//! 3. `response.Write` 输出的顺序是 `Content-Length` 先、其余按头名排序。
//!
//! 26.11.9 实测（客户端 HTTP/1.0 或 1.1、目标 `Connection: close` 与否都一样）：
//! `HTTP/1.1 200 OK` / `Content-Length: 2` / `Connection: keep-alive` / `Keep-Alive: timeout=60` /
//! `Proxy-Connection: keep-alive` / 其余头按字母序。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// 只在响应头这一小段做改写，之后字节原样透传。
pub struct RespRewriter<S> {
    inner: S,
    /// 还没凑齐 `\r\n\r\n` 时的累积缓冲（跨 poll 保留，Pending 不丢字节）。
    acc: Vec<u8>,
    /// 改写完成、待吐出的头部字节。
    head: Option<Vec<u8>>,
    pos: usize,
    head_done: bool,
}

impl<S> RespRewriter<S> {
    pub fn new(inner: S) -> Self {
        Self { inner, acc: Vec::new(), head: None, pos: 0, head_done: false }
    }
}

fn hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "te" | "trailer" | "upgrade"
    )
}

/// 把目标响应头改写成官方形态；解析不出来就原样返回（宁可透传，不要吞字节）。
pub fn rewrite_head(raw: &[u8]) -> Vec<u8> {
    let text = match std::str::from_utf8(raw) {
        Ok(t) => t,
        Err(_) => return raw.to_vec(),
    };
    let mut lines = text.split("\r\n");
    let status = match lines.next() {
        Some(s) if !s.is_empty() => s,
        _ => return raw.to_vec(),
    };
    let mut headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let content_length = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.clone());
    let mut kept: Vec<(String, String)> = headers
        .into_iter()
        .filter(|(k, _)| !hop_by_hop(k) && !k.eq_ignore_ascii_case("content-length"))
        .collect();
    kept.sort_by(|a, b| a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase()));
    let mut out = String::with_capacity(raw.len() + 96);
    out.push_str(status);
    out.push_str("\r\n");
    if let Some(cl) = content_length {
        out.push_str(&format!("Content-Length: {cl}\r\n"));
        out.push_str("Connection: keep-alive\r\n");
        out.push_str("Keep-Alive: timeout=60\r\n");
        out.push_str("Proxy-Connection: keep-alive\r\n");
    }
    for (k, v) in kept {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    out.into_bytes()
}

impl<S: AsyncRead + Unpin> AsyncRead for RespRewriter<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if me.head_done {
            return Pin::new(&mut me.inner).poll_read(cx, buf);
        }
        // 先把头部读全（最多 64 KiB），再一次性吐出改写后的头。
        if me.head.is_none() {
            loop {
                if me.acc.windows(4).any(|w| w == b"\r\n\r\n") || me.acc.len() > 64 * 1024 {
                    break;
                }
                let mut chunk = [0u8; 4096];
                let mut rb = ReadBuf::new(&mut chunk);
                match Pin::new(&mut me.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            break;
                        }
                        me.acc.extend_from_slice(&chunk[..n]);
                    }
                }
            }
            let acc = std::mem::take(&mut me.acc);
            let end = acc
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .map(|i| i + 4)
                .unwrap_or(acc.len());
            let (head_raw, rest) = acc.split_at(end);
            let mut rewritten = rewrite_head(head_raw);
            rewritten.extend_from_slice(rest);
            me.head = Some(rewritten);
            me.pos = 0;
        }
        let head = me.head.as_ref().unwrap();
        if me.pos >= head.len() {
            me.head_done = true;
            return Pin::new(&mut me.inner).poll_read(cx, buf);
        }
        let n = std::cmp::min(buf.remaining(), head.len() - me.pos);
        let start = me.pos;
        buf.put_slice(&head[start..start + n]);
        me.pos += n;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RespRewriter<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrite_matches_official_shape() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\nX-A: 1\r\nCache-Control: max-age=60\r\n\r\n";
        let got = String::from_utf8(rewrite_head(raw)).unwrap();
        assert_eq!(
            got,
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\nKeep-Alive: timeout=60\r\nProxy-Connection: keep-alive\r\nCache-Control: max-age=60\r\nX-A: 1\r\n\r\n"
        );
    }

    #[test]
    fn rewrite_drops_target_connection_and_without_length_passes_headers_through() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\nX-A: 1\r\n\r\n";
        let got = String::from_utf8(rewrite_head(raw)).unwrap();
        // 没有 Content-Length：不加三件套（官方置 Close=true），hop-by-hop 仍然删掉。
        assert_eq!(got, "HTTP/1.1 200 OK\r\nX-A: 1\r\n\r\n");
    }
}
