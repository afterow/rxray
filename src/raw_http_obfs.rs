//! RAW `tcpSettings.header.type=http` 的线格式实现（批次 259）。
//!
//! 官方 26.11.9 实测（见 `artifacts/http-obfs-wire.md`）：
//! - 客户端**首个 payload** 时一次性写出「HTTP 请求头 + payload」，之后不再加头；
//! - 服务端读到第一个 `\r\n\r\n` 为止丢弃请求头，其余字节按 payload 交给上游；
//! - 默认两方向都不写响应头；没有 payload 时客户端一个字节都不发。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// 默认请求头（Host 在 baidu / bing 之间随机，与官方样本一致）。
pub fn default_request_head() -> Vec<u8> {
    let host = if rand_bool() { "www.baidu.com" } else { "www.bing.com" };
    let mut s = String::new();
    s.push_str("GET / HTTP/1.1\r\n");
    s.push_str(&format!("Host: {host}\r\n"));
    s.push_str("User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/152.0.0.0 Safari/537.36\r\n");
    s.push_str("Sec-CH-UA: \"Chromium\";v=\"152\", \"Not?A_Brand\";v=\"24\", \"Google Chrome\";v=\"152\"\r\n");
    s.push_str("Sec-CH-UA-Mobile: ?0\r\n");
    s.push_str("Sec-CH-UA-Platform: Windows\r\n");
    s.push_str("Sec-Fetch-Mode: same-origin\r\n");
    s.push_str("Sec-Fetch-Dest: empty\r\n");
    s.push_str("Sec-Fetch-Site: none\r\n");
    s.push_str("Sec-Fetch-User: ?1\r\n");
    s.push_str("Accept-Encoding: gzip, deflate\r\n");
    s.push_str("Connection: keep-alive\r\n");
    s.push_str("Pragma: no-cache\r\n");
    s.push_str("\r\n");
    s.into_bytes()
}

fn rand_bool() -> bool {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    n % 2 == 0
}

pub struct HttpObfsStream<S> {
    inner: S,
    client: bool,
    /// 客户端待写出的请求头（写完后置 None）。
    pending_head: Option<Vec<u8>>,
    /// 服务端：请求头是否已剥离。
    stripped: bool,
    /// 服务端剥头时读到的、属于 payload 的多余字节。
    carry: Vec<u8>,
}

impl<S: AsyncRead + Unpin> HttpObfsStream<S> {
    pub fn new(inner: S, client: bool) -> Self {
        Self {
            inner,
            client,
            pending_head: if client { Some(default_request_head()) } else { None },
            stripped: !client,
            carry: Vec::new(),
        }
    }

    pub fn inner_ref(&self) -> &S {
        &self.inner
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    /// 服务端主动剥头（在把连接交给上层之前调用一次即可）。
    pub async fn strip_head(&mut self) -> io::Result<()> {
        use tokio::io::AsyncReadExt;
        if self.stripped {
            return Ok(());
        }
        let mut buf = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            let n = self.inner.read(&mut chunk).await?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "http obfs: connection closed before request head",
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = find_head_end(&buf) {
                self.carry = buf[pos..].to_vec();
                self.stripped = true;
                return Ok(());
            }
            if buf.len() > 8 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "http obfs: request head too large",
                ));
            }
        }
    }
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

impl<S: AsyncRead + Unpin> AsyncRead for HttpObfsStream<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if !me.carry.is_empty() {
            let take = me.carry.len().min(buf.remaining());
            buf.put_slice(&me.carry[..take]);
            me.carry.drain(..take);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut me.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpObfsStream<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if let Some(head) = me.pending_head.as_mut() {
            while !head.is_empty() {
                match Pin::new(&mut me.inner).poll_write(cx, head) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "http obfs: failed to write request head",
                        )))
                    }
                    Poll::Ready(Ok(n)) => {
                        head.drain(..n);
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            me.pending_head = None;
        }
        Pin::new(&mut me.inner).poll_write(cx, data)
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
    fn head_matches_official_sample() {
        let h = default_request_head();
        let s = String::from_utf8(h.clone()).unwrap();
        assert!(s.starts_with("GET / HTTP/1.1\r\nHost: www."));
        assert!(s.contains("Sec-CH-UA-Mobile: ?0\r\n"));
        assert!(s.ends_with("\r\n\r\n"));
    }

    #[test]
    fn find_head_works() {
        let buf = b"GET / HTTP/1.1\r\nHost: a\r\n\r\nPAYLOAD";
        assert_eq!(find_head_end(buf), Some(27));
        assert_eq!(&buf[27..], b"PAYLOAD");
    }
}
