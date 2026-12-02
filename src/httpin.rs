//! HTTP proxy inbound (`"protocol": "http"`): supports `CONNECT host:port`
//! tunnels and absolute-form requests (`GET http://host/path HTTP/1.1`),
//! with optional `Basic` authentication from `settings.accounts`.

use std::io;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::socks;

pub struct Handler {
    listener: TcpListener,
    users: Vec<(String, String)>,
    /// 官方 `finalmask.filter` 在 tcp 链上包 `Listener`：入站带 filter 时先看来源地址。
    filter: Option<std::sync::Arc<crate::maskfilter::MaskFilter>>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Mode {
    /// `CONNECT`: answer `200 Connection established`, then raw tunnel.
    Tunnel,
    /// Absolute-form: forward the original request head to the origin.
    Forward,
}

impl Handler {
    /// `mixed` 入站用：listener 由调用方持有，这里只保留解析/认证逻辑。
    pub async fn detached(users: Vec<(String, String)>) -> io::Result<Handler> {
        Ok(Handler { listener: TcpListener::bind("127.0.0.1:0").await?, users, filter: None })
    }

    pub async fn bind(listen: &str, users: Vec<(String, String)>) -> io::Result<Handler> {
        Ok(Handler {
            listener: TcpListener::bind(listen).await?,
            users,
            filter: None,
        })
    }

    /// Accepts one client: returns the request target, how to answer it, and
    /// the raw bytes that must be replayed to the upstream (the head for
    /// absolute-form requests, empty for CONNECT).
    /// 挂上 `filter`（入站 tcp 链里的 `filter` 项）。
    pub fn with_filter(mut self, filter: Option<std::sync::Arc<crate::maskfilter::MaskFilter>>) -> Self {
        self.filter = filter;
        self
    }

    pub async fn accept(
        &self,
    ) -> io::Result<(TcpStream, socks::Request, Mode, Vec<u8>, Vec<(String, String)>, String)> {
        loop {
            let (s, peer) = self.listener.accept().await?;
            if self.filter.as_ref().is_some_and(|f| f.rejects(peer.ip())) {
                drop(s);
                continue;
            }
            if let Some(v) = self.handle_stream(s).await? {
                return Ok(v);
            }
        }
    }

    /// 处理一个已 accept 的流；`None` 表示这条连接被拒绝（400/407），调用方继续 accept。
    /// `mixed` 入站按首字节把非 SOCKS 的分到这条路径。
    pub async fn handle_stream(
        &self,
        mut s: TcpStream,
    ) -> io::Result<Option<(TcpStream, socks::Request, Mode, Vec<u8>, Vec<(String, String)>, String)>> {
        {
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let n = s.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                head.extend_from_slice(&buf[..n]);
                if head.windows(4).any(|w| w == b"\r\n\r\n") || head.len() > 16 * 1024 {
                    break;
                }
            }
            let parsed = match parse(&head) {
                Some(v) => v,
                None => {
                    let _ = reject(&mut s, 400, "Bad Request").await;
                    return Ok(None);
                }
            };
            if !self.users.is_empty() {
                let ok = first_headers(&head).and_then(|h| basic_user(&h)).map_or(false, |(u, p)| {
                    self.users.iter().any(|(eu, ep)| *eu == u && *ep == p)
                });
                if !ok {
                    let _ = s
                        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"rxray\"\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return Ok(None);
                }
            }
            let (host, port) = split_target(&parsed.0)?;
            let req = socks::Request { host, port, cmd: 1 };
            // 官方 `AccessMessage.To = request.URL`：CONNECT 是 authority form
            // （`//host:port`），plain-http 是客户端发来的绝对 URI。
            let access_to = if matches!(parsed.2, Mode::Tunnel) {
                format!("//{}", parsed.0)
            } else {
                parsed.0.clone()
            };
            return Ok(Some((s, req, parsed.2, parsed.1, parsed.3, access_to)));
        }
    }
}

/// Raw header block (without the request line) for credential extraction.
fn first_headers(head: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(head);
    let mut out = String::new();
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    Some(out)
}

async fn reject(s: &mut TcpStream, code: u16, why: &str) -> io::Result<()> {
    s.write_all(format!("HTTP/1.1 {code} {why}\r\nContent-Length: 0\r\n\r\n").as_bytes())
        .await
}

/// `(target, rewritten head, mode)`; target is `host:port` for CONNECT and the
/// absolute URI for the forward case. For forward requests the head is rewritten
/// into origin-form (`GET /path HTTP/1.1`) and hop-by-hop `Proxy-*` headers are
/// dropped, which is what a real proxy sends upstream.
/// 官方 `proxy/http/server.go` 往 `session.Content` 写的属性（批次 352）：
/// `:method` 大写、`:path` 取 `URL.Path`（不含 query）、其余请求头小写键。
/// `CONNECT` 走 `handleConnect`，官方那里**不写**属性，所以这里返回空表。
fn parse(head: &[u8]) -> Option<(String, Vec<u8>, Mode, Vec<(String, String)>)> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let first = lines.next()?;
    let mut parts = first.split(' ');
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    if method.eq_ignore_ascii_case("CONNECT") {
        return Some((target, Vec::new(), Mode::Tunnel, Vec::new()));
    }
    let origin = match target.split_once("://") {
        Some((_, rest)) => match rest.find('/') {
            Some(i) => rest[i..].to_string(),
            None => "/".to_string(),
        },
        None => target.clone(),
    };
    let mut rewritten = format!("{method} {origin} HTTP/1.1\r\n");
    let mut raw_headers: Vec<(String, String)> = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        let name = line.split(':').next().unwrap_or("");
        if name.eq_ignore_ascii_case("proxy-authorization")
            || name.eq_ignore_ascii_case("proxy-connection")
        {
            continue;
        }
        if let Some((n, v)) = line.split_once(':') {
            raw_headers.push((n.to_ascii_lowercase(), v.trim().to_string()));
        }
        rewritten.push_str(line);
        rewritten.push_str("\r\n");
    }
    rewritten.push_str("\r\n");
    // `RemoveHopByHopHeaders`：先删固定几个，再删 `Connection` 里点到名的。
    const HOP: [&str; 9] = [
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "connection",
        "keep-alive",
    ];
    let dropped: Vec<String> = raw_headers
        .iter()
        .filter(|(n, _)| n == "connection")
        .flat_map(|(_, v)| v.split(',').map(|t| t.trim().to_ascii_lowercase()).collect::<Vec<_>>())
        .collect();
    let mut attrs: Vec<(String, String)> = vec![
        (":method".to_string(), method.to_ascii_uppercase()),
        (":path".to_string(), path_of(&target)),
    ];
    for (n, v) in raw_headers {
        if HOP.contains(&n.as_str()) || dropped.iter().any(|d| *d == n) {
            continue;
        }
        // 官方 `request.Header.Get(key)` 取第一条同名列。
        if attrs.iter().any(|(k, _)| *k == n) {
            continue;
        }
        attrs.push((n, v));
    }
    Some((target, rewritten.into_bytes(), Mode::Forward, attrs))
}

/// 官方 `request.URL.Path`：绝对形式只留路径部分，且**不含** query。
fn path_of(target: &str) -> String {
    let after_host = match target.split_once("://") {
        Some((_, rest)) => rest,
        None => target,
    };
    let rest = match after_host.find('/') {
        Some(i) => &after_host[i..],
        None => return String::new(),
    };
    match rest.split_once('?') {
        Some((p, _)) => p.to_string(),
        None => rest.to_string(),
    }
}

fn basic_user(headers: &str) -> Option<(String, String)> {
    for line in headers.lines() {
        if let Some((name, value)) = line.split_once(':') {
            if name.eq_ignore_ascii_case("proxy-authorization") {
                let value = value.trim();
                let b64 = value.strip_prefix("Basic ").or_else(|| value.strip_prefix("basic "))?;
                let decoded = base64_decode(b64)?;
                let text = String::from_utf8(decoded).ok()?;
                let (u, p) = text.split_once(':')?;
                return Some((u.to_string(), p.to_string()));
            }
        }
    }
    None
}

fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for c in s.bytes() {
        if c == b'=' {
            break;
        }
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b' ' | b'\r' | b'\n' => continue,
            _ => return None,
        } as u32;
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            if bits == 0 { buf = 0; } else { buf &= (1 << bits) - 1; }
        }
    }
    Some(out)
}

/// `CONNECT` targets are `host:port`; forward targets are `http://host[:port]/path`
/// (or `https://`, though browsers only tunnel TLS with CONNECT).
fn split_target(target: &str) -> io::Result<(String, u16)> {
    let t = target.trim();
    if let Some(rest) = t.strip_prefix("http://").or_else(|| t.strip_prefix("https://")) {
        let authority = rest.split('/').next().unwrap_or(rest);
        return split_host_port(authority, if t.starts_with("https") { 443 } else { 80 });
    }
    split_host_port(t, 0)
}

fn split_host_port(authority: &str, default_port: u16) -> io::Result<(String, u16)> {
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()),
        None => (authority.to_string(), None),
    };
    let port = port.or(if default_port > 0 { Some(default_port) } else { None });
    match port {
        Some(p) => Ok((host, p)),
        None => Err(io::Error::new(io::ErrorKind::InvalidInput, "http: missing port")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_connect_and_forward() {
        let (t, pre, m, _) = parse(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test\r\n\r\n").unwrap();
        assert_eq!(t, "example.test:443");
        assert_eq!(m, Mode::Tunnel);
        assert!(pre.is_empty());
        let (t, pre, m, a) = parse(b"GET http://example.test/a?x=1 HTTP/1.1\r\nProxy-Connection: keep-alive\r\nConnection: X-Drop\r\nUser-Agent: ua\r\nX-Drop: 1\r\n\r\n").unwrap();
        assert!(a.iter().any(|(k, v)| k == ":method" && v == "GET"));
        assert!(a.iter().any(|(k, v)| k == ":path" && v == "/a"));
        assert!(a.iter().any(|(k, v)| k == "user-agent" && v == "ua"));
        assert!(!a.iter().any(|(k, _)| k == "proxy-connection" || k == "x-drop" || k == "connection"));
        assert_eq!(t, "http://example.test/a?x=1");
        assert_eq!(m, Mode::Forward);
        let rewritten = String::from_utf8(pre).unwrap();
        assert!(rewritten.starts_with("GET /a?x=1 HTTP/1.1\r\n"));
        assert!(!rewritten.contains("Proxy-Connection"));
        assert_eq!(split_target("http://h.test:8080/x").unwrap(), ("h.test".into(), 8080));
        assert_eq!(split_target("h.test:1080").unwrap(), ("h.test".into(), 1080));
    }

    #[test]
    fn decodes_basic_credentials() {
        assert_eq!(basic_user("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n").unwrap(), ("user".into(), "pass".into()));
    }
}
