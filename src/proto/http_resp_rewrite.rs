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
    /// 本连接的 ctx id（官方 `failed to read response from` 与入站的
    /// `request to Method …`、`connection ends` 共用同一个 id，批次 419）。
    sid: u32,
    /// 官方 `failed to read response from <host>` 里的 host（请求的 Host 头）。
    host: String,
    /// 上游响应头非法：已经回过 503，剩下的字节直接丢弃（返回 EOF）。
    dropped: bool,
    /// 还没凑齐 `\r\n\r\n` 时的累积缓冲（跨 poll 保留，Pending 不丢字节）。
    acc: Vec<u8>,
    /// 改写完成、待吐出的头部字节。
    head: Option<Vec<u8>>,
    pos: usize,
    head_done: bool,
}

impl<S> RespRewriter<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            sid: 0,
            host: String::new(),
            acc: Vec::new(),
            head: None,
            pos: 0,
            head_done: false,
            dropped: false,
        }
    }

    /// 带上游 host：解析失败时日志要写 `failed to read response from <host>`。
    pub fn new_with_host(inner: S, host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            ..Self::new(inner)
        }
    }

    /// 带连接的 ctx id：日志行 id 与入站其余行一致（官方 `responseDone` 用的就是连接 ctx）。
    pub fn new_with_sid(inner: S, host: impl Into<String>, sid: u32) -> Self {
        Self {
            sid,
            ..Self::new_with_host(inner, host)
        }
    }
}

/// 官方 `proxy/http/server.go:282` 的 503 报文：`http.Response{Status:"Service Unavailable",
/// StatusCode:503, Proto:"HTTP/1.1", Header: Connection/Proxy-Connection: close, ContentLength:0}`。
pub const OFFICIAL_503: &str =
    "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n";

/// 复刻 Go `net/http.ReadResponse` 对状态行的校验与错误文本（批次 404 实测四例）：
/// 1. `ECHO:GET / HTTP/1.1` → `malformed HTTP status code "/"`
/// 2. `HTTP/1.1 abc nope`   → `malformed HTTP status code "abc"`
/// 3. `HTTP/1.1`（只有 proto）→ `malformed HTTP response "HTTP/1.1"`
/// 4. 上游直接关闭         → `unexpected EOF`
pub fn validate_status_line(raw: &[u8]) -> Result<(), String> {
    let text = match std::str::from_utf8(raw) {
        Ok(t) => t,
        Err(_) => return Err("malformed HTTP response".to_string()),
    };
    let line = text.split("\r\n").next().unwrap_or("");
    if line.is_empty() {
        return Err("unexpected EOF".to_string());
    }
    let mut parts = line.split(' ');
    let proto = parts.next().unwrap_or("");
    let rest: Vec<&str> = parts.collect();
    let pb = proto.as_bytes();
    let proto_ok = pb.len() == 8
        && pb.starts_with(b"HTTP/")
        && pb[5].is_ascii_digit()
        && pb[6] == b'.'
        && pb[7].is_ascii_digit();
    if !proto_ok {
        return match rest.first() {
            Some(code) => Err(format!("malformed HTTP status code \"{code}\"")),
            None => Err(format!("malformed HTTP response \"{line}\"")),
        };
    }
    let code = match rest.first() {
        Some(c) => *c,
        // `HTTP/1.1` 只有 proto：官方报 `malformed HTTP response "HTTP/1.1"`。
        None => return Err(format!("malformed HTTP response \"{line}\"")),
    };
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("malformed HTTP status code \"{code}\""));
    }
    Ok(())
}

fn hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-connection"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "upgrade"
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
    kept.sort_by_key(|a| a.0.to_ascii_lowercase());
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
            // 官方先 `http.ReadResponse` 解析，失败就回 503 并关连接（不再透传上游字节）。
            let verdict = if end >= acc.len() && !acc.windows(4).any(|w| w == b"\r\n\r\n") {
                // 头没读完上游就关了：官方这里是 `unexpected EOF`。
                Err("unexpected EOF".to_string())
            } else {
                validate_status_line(head_raw)
            };
            match verdict {
                Ok(()) => {
                    let mut rewritten = rewrite_head(head_raw);
                    rewritten.extend_from_slice(rest);
                    me.head = Some(rewritten);
                }
                Err(err) => {
                    crate::log_line(
                        crate::LogLevel::Warning,
                        &format!(
                            "[{}] proxy/http: failed to read response from {} > {err}",
                            me.sid, me.host
                        ),
                    );
                    me.head = Some(OFFICIAL_503.as_bytes().to_vec());
                    me.dropped = true;
                }
            }
            me.pos = 0;
        }
        let head = me.head.as_ref().unwrap();
        if me.pos >= head.len() {
            me.head_done = true;
            if me.dropped {
                // 已经回过 503：上游余量丢弃，直接 EOF 让客户端关连接。
                return Poll::Ready(Ok(()));
            }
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
    use tokio::io::AsyncReadExt;

    #[test]
    fn batch404_status_line_errors_follow_official() {
        // 四例取自官方 26.11.9 实测（artifacts/probe/p404_httpfwd_bad.py）。
        assert_eq!(
            validate_status_line(b"ECHO:GET / HTTP/1.1\r\n\r\n").unwrap_err(),
            "malformed HTTP status code \"/\""
        );
        assert_eq!(
            validate_status_line(b"HTTP/1.1 abc nope\r\nContent-Length: 0\r\n\r\n").unwrap_err(),
            "malformed HTTP status code \"abc\""
        );
        assert_eq!(
            validate_status_line(b"HTTP/1.1\r\n\r\n").unwrap_err(),
            "malformed HTTP response \"HTTP/1.1\""
        );
        assert_eq!(validate_status_line(b"").unwrap_err(), "unexpected EOF");
        assert!(validate_status_line(b"HTTP/1.1 200 OK\r\n\r\n").is_ok());
        assert!(validate_status_line(b"HTTP/1.0 304 Not Modified\r\n\r\n").is_ok());
        // 官方 503 报文逐字：Connection/Proxy-Connection: close + Content-Length: 0。
        assert_eq!(
            OFFICIAL_503,
            "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n"
        );
    }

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
        let raw =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\nX-A: 1\r\n\r\n";
        let got = String::from_utf8(rewrite_head(raw)).unwrap();
        // 没有 Content-Length：不加三件套（官方置 Close=true），hop-by-hop 仍然删掉。
        assert_eq!(got, "HTTP/1.1 200 OK\r\nX-A: 1\r\n\r\n");
    }

    #[test]
    fn batch419_rewriter_keeps_ctx_id() {
        // `new()` 没有 ctx 时 sid 为 0；`new_with_sid` 原样保留入站分配的 id，
        // 这样 `failed to read response from` 才能与 `request to Method …` 同 id。
        let a = RespRewriter::new(std::io::empty());
        assert_eq!(a.sid, 0);
        assert!(a.host.is_empty());
        let b = RespRewriter::new_with_sid(std::io::empty(), "127.0.0.1:8080", 4_000_000_001);
        assert_eq!(b.sid, 4_000_000_001);
        assert_eq!(b.host, "127.0.0.1:8080");
    }

    #[test]
    fn validate_status_line_more_malformed_branches() {
        // proto 非法但带了 code：按 code 畸形报。
        assert_eq!(
            validate_status_line(b"HTTP/1X 200 OK\r\n\r\n").unwrap_err(),
            "malformed HTTP status code \"200\""
        );
        // code 长度不对。
        assert_eq!(
            validate_status_line(b"HTTP/1.1 20 OK\r\n\r\n").unwrap_err(),
            "malformed HTTP status code \"20\""
        );
        assert_eq!(
            validate_status_line(b"HTTP/1.1 2000 OK\r\n\r\n").unwrap_err(),
            "malformed HTTP status code \"2000\""
        );
        // 有合法三位 code、无 reason 短语也接受。
        assert!(validate_status_line(b"HTTP/1.1 200\r\n\r\n").is_ok());
        // 不校验状态码取值范围。
        assert!(validate_status_line(b"HTTP/1.1 999 OK\r\n\r\n").is_ok());
        // 非 UTF-8 与空行。
        assert_eq!(
            validate_status_line(b"HTTP/1.1 200 OK\r\n\xff\r\n\r\n").unwrap_err(),
            "malformed HTTP response"
        );
        assert_eq!(
            validate_status_line(b"\r\n\r\n").unwrap_err(),
            "unexpected EOF"
        );
    }

    #[test]
    fn rewrite_removes_all_hop_by_hop_headers_case_insensitive() {
        let raw = b"HTTP/1.1 200 OK\r\n\
                    Connection: keep-alive\r\n\
                    cOnNeCtIoN: close\r\n\
                    Keep-Alive: x\r\n\
                    Proxy-Connection: y\r\n\
                    Transfer-Encoding: chunked\r\n\
                    Te: trailers\r\n\
                    Trailer: X\r\n\
                    Upgrade: h2c\r\n\
                    X-Keep: 1\r\n\r\n";
        let s = String::from_utf8(rewrite_head(raw)).unwrap();
        for removed in [
            "Connection:",
            "Keep-Alive:",
            "Proxy-Connection:",
            "Transfer-Encoding:",
            "Te:",
            "Trailer:",
            "Upgrade:",
        ] {
            assert!(!s.contains(removed), "应删除 {removed}，实际：{s}");
        }
        assert!(s.contains("X-Keep: 1"));
    }

    #[test]
    fn rewrite_sorts_headers_and_skips_colonless_lines() {
        let raw = b"HTTP/1.1 200 OK\r\nZed: 1\r\nAlpha: 2\r\nmid: 3\r\nNoColonHeader\r\n\r\n";
        let s = String::from_utf8(rewrite_head(raw)).unwrap();
        let a = s.find("Alpha: 2").unwrap();
        let m = s.find("mid: 3").unwrap();
        let z = s.find("Zed: 1").unwrap();
        assert!(a < m && m < z, "头应按小写名排序：{s}");
        assert!(!s.contains("NoColonHeader"));
    }

    #[test]
    fn rewrite_preserves_cl_value_and_matches_lowercase_name() {
        let raw = b"HTTP/1.1 200 OK\r\ncontent-length: 123\r\nX: y\r\n\r\n";
        let s = String::from_utf8(rewrite_head(raw)).unwrap();
        assert!(s.contains("Content-Length: 123\r\n"));
        assert!(!s.contains("content-length"));
        // 无 Content-Length 时不补三件套。
        let no_cl = rewrite_head(b"HTTP/1.1 204 No Content\r\nX: 1\r\n\r\n");
        let s2 = String::from_utf8(no_cl).unwrap();
        assert!(!s2.contains("Connection:"));
        assert!(!s2.contains("Keep-Alive:"));
        assert!(!s2.contains("Proxy-Connection:"));
    }

    #[test]
    fn rewrite_passthrough_on_empty_or_invalid_input() {
        assert_eq!(rewrite_head(b""), b"");
        assert_eq!(rewrite_head(b"\r\n\r\n"), b"\r\n\r\n");
        let bad = b"HTTP/1.1 200 OK\r\n\xff\r\n\r\n";
        assert_eq!(rewrite_head(bad), bad.to_vec());
    }

    #[tokio::test]
    async fn rewriter_streams_rewritten_head_then_body() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-A: 1\r\n\r\nhi";
        let mut r = RespRewriter::new(std::io::Cursor::new(raw.to_vec()));
        let mut out = Vec::new();
        r.read_to_end(&mut out).await.unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.starts_with(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\nKeep-Alive: timeout=60\r\nProxy-Connection: keep-alive\r\n"
        ));
        assert!(s.contains("X-A: 1"));
        assert!(s.ends_with("\r\n\r\nhi"));
    }

    #[tokio::test]
    async fn rewriter_bad_status_returns_503_and_drops_upstream_body() {
        let raw = b"HTTP/1.1 abc nope\r\n\r\nSECRET-BODY";
        let mut r =
            RespRewriter::new_with_sid(std::io::Cursor::new(raw.to_vec()), "host.example", 7);
        let mut out = Vec::new();
        r.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, OFFICIAL_503.as_bytes());
    }

    /// 每次 poll 最多吐 `max` 字节，强制头部跨多次内部读取拼装。
    struct ChunkedReader {
        data: Vec<u8>,
        pos: usize,
        max: usize,
    }

    impl AsyncRead for ChunkedReader {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let me = self.get_mut();
            let remaining = &me.data[me.pos..];
            let n = remaining.len().min(me.max).min(buf.remaining());
            if n == 0 {
                return Poll::Ready(Ok(()));
            }
            buf.put_slice(&remaining[..n]);
            me.pos += n;
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn rewriter_assembles_split_header_across_chunks() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nA";
        let reader = ChunkedReader {
            data: raw.to_vec(),
            pos: 0,
            max: 7,
        };
        let mut r = RespRewriter::new(reader);
        let mut out = Vec::new();
        r.read_to_end(&mut out).await.unwrap();
        let s = String::from_utf8(out).unwrap();
        assert!(s.starts_with("HTTP/1.1 200 OK\r\nContent-Length: 1\r\n"));
        assert!(s.ends_with("\r\n\r\nA"));
    }
}
