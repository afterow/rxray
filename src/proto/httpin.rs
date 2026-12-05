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
        Ok(Handler {
            listener: TcpListener::bind("127.0.0.1:0").await?,
            users,
            filter: None,
        })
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
    pub fn with_filter(
        mut self,
        filter: Option<std::sync::Arc<crate::maskfilter::MaskFilter>>,
    ) -> Self {
        self.filter = filter;
        self
    }

    pub async fn accept(
        &self,
    ) -> io::Result<(
        TcpStream,
        socks::Request,
        Mode,
        Vec<u8>,
        Vec<(String, String)>,
        String,
        u32,
    )> {
        loop {
            let (s, peer) = self.listener.accept().await?;
            if self.filter.as_ref().is_some_and(|f| f.rejects(peer.ip())) {
                drop(s);
                continue;
            }
            if let Some(v) = self.handle_stream(s, None).await? {
                return Ok(v);
            }
        }
    }

    /// 处理一个已 accept 的流；`None` 表示这条连接被拒绝（400/407），调用方继续 accept。
    /// `mixed` 入站按首字节把非 SOCKS 的分到这条路径。
    pub async fn handle_stream(
        &self,
        mut s: TcpStream,
        // mixed 入站的 HTTP 回退路径传入 mixed 臂在 accept 后提前分配的本连接 sid
        // （`Some(conn_sid)`）：复用该 sid，且在解析与 `proxy/http: request to Method`
        // 之前打官方固定形态的 `proxy/socks: Not Socks request, try to parse as HTTP request`
        // Debug 行（D1）。纯 http 入站与 standalone socks 入站回退传 `None`：
        // 内部照旧 `new_id()` 分配，且不打该 Debug 行（本批范围只含 mixed）。
        fallback_sid: Option<u32>,
    ) -> io::Result<
        Option<(
            TcpStream,
            socks::Request,
            Mode,
            Vec<u8>,
            Vec<(String, String)>,
            String,
            u32,
        )>,
    > {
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
            // mixed 回退复用 main.rs mixed 臂提前分配的 conn_sid（D1/D9 同源）；
            // 纯 http / standalone 回退传 None，这里照旧新分配。
            let sid = fallback_sid.unwrap_or_else(crate::session::new_id);
            // D1：mixed HTTP 回退的官方首行（O-min:16 / O-min:24 / O-full:24 / O-full:33）。
            // 必须在拿到同一个 `sid` 后立刻打，下游 malformed / 407 /
            // `proxy/http: request to Method` 全部复用该 sid，禁止另开 sid。
            if fallback_sid.is_some() {
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!(
                        "[{sid}] proxy/socks: Not Socks request, try to parse as HTTP request"
                    ),
                );
            }
            let _first_line = String::from_utf8_lossy(&head)
                .split("\r\n")
                .next()
                .unwrap_or("")
                .to_string();
            let parsed = match parse(&head) {
                Some(v) => v,
                None => {
                    // 官方 `proxy/http` 解析失败**不回任何报文**，只关连接并打
                    // `connection ends > proxy/http: failed to read http request > malformed HTTP request "<line>"`。
                    malformed(sid, &head);
                    return Ok(None);
                }
            };
            if !self.users.is_empty() {
                let ok = first_headers(&head)
                    .and_then(|h| basic_user(&h))
                    .is_some_and(|(u, p)| self.users.iter().any(|(eu, ep)| *eu == u && *ep == p));
                if !ok {
                    // 官方 `proxy/http/server.go` 的 407：realm 固定 `proxy`、无 Content-Length。
                    let _ = s
                        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n")
                        .await;
                    return Ok(None);
                }
            }
            // 官方 `proxy/http` 是代理入口：origin-form（`GET /x`）时 `request.URL.Host` 为空，
            // 仍先打 `request to Method [...] Host [...] with URL [/x]`，然后回 400 四件套，
            // 不拨号、不写 access（批次 447，官方实测）。
            if parsed.2 == Mode::Forward && parsed.0.starts_with('/') {
                let (method, req_host) = method_and_host(&head, &parsed.0, parsed.2);
                crate::session::log_info(
                    sid,
                    &format!(
                        "proxy/http: request to Method [{}] Host [{}] with URL [{}]",
                        method, req_host, parsed.0
                    ),
                );
                let _ = s
                    .write_all(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n")
                    .await;
                return Ok(None);
            }
            let (host, port) = match split_target(&parsed.0) {
                Ok(v) => v,
                Err(_) => {
                    // 官方 `http.ReadRequest` 对没有端口的 CONNECT 同样报 malformed。
                    malformed(sid, &head);
                    return Ok(None);
                }
            };
            let req = socks::Request {
                host,
                port,
                cmd: 1,
                socks4: false,
            };
            // 官方 `AccessMessage.To = request.URL`：CONNECT 是 authority form
            // （`//host:port`），plain-http 是客户端发来的绝对 URI。
            let access_to = if matches!(parsed.2, Mode::Tunnel) {
                format!("//{}", parsed.0)
            } else {
                parsed.0.clone()
            };
            // 官方 `proxy/http: request to Method [...] Host [...] with URL [...]`（info，带 session id）。
            let (method, req_host) = method_and_host(&head, &parsed.0, parsed.2);
            crate::session::log_info(
                sid,
                &format!(
                    "proxy/http: request to Method [{}] Host [{}] with URL [{}]",
                    method, req_host, access_to
                ),
            );
            Ok(Some((s, req, parsed.2, parsed.1, parsed.3, access_to, sid)))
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

/// 从原始请求字节切出第一行：到第一个 `\n`（并去掉行尾 `\r`）或结尾。
/// D3：malformed 必须按原始字节做 Go `%q`，不能先 `from_utf8_lossy`，否则 `\xff` 等
/// 非法 UTF-8 字节会被替换成 U+FFFD，与官方逐字不一致。
fn first_request_line_bytes(head: &[u8]) -> &[u8] {
    let end = head.iter().position(|&b| b == b'\n').unwrap_or(head.len());
    let end = if end > 0 && head[end - 1] == b'\r' {
        end - 1
    } else {
        end
    };
    &head[..end]
}

/// 按原始字节做 Go `%q` 引号形式（官方错误是 `fmt.Errorf("malformed HTTP request %q", line)`，
/// 已用 `fmt.Sprintf("%q", string(bytes))` 实测对齐）。规则：
/// - 具名控制转义：`\a`(0x07) `\b`(0x08) `\t`(0x09) `\n`(0x0a) `\v`(0x0b) `\f`(0x0c) `\r`(0x0d)；
/// - `"`→`\"`、`\`→`\\`；
/// - 其余 <0x20 字节、0x7f、以及所有非法 UTF-8 字节（如 0xff、0x80）→ `\xNN` 两位小写十六进制；
/// - 合法 UTF-8 的可打印多字节字符（如「中文」）原样输出，不能退化成纯字节扫描。
fn go_quote_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() + 2);
    out.push('"');
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x80 {
            // ASCII 单字节：具名转义 / 引号反斜杠 / 可打印原样 / 其余 \xNN。
            match b {
                b'"' => out.push_str("\\\""),
                b'\\' => out.push_str("\\\\"),
                0x07 => out.push_str("\\a"),
                0x08 => out.push_str("\\b"),
                0x09 => out.push_str("\\t"),
                0x0a => out.push_str("\\n"),
                0x0b => out.push_str("\\v"),
                0x0c => out.push_str("\\f"),
                0x0d => out.push_str("\\r"),
                0x20..=0x7e => out.push(b as char),
                _ => out.push_str(&format!("\\x{:02x}", b)),
            }
            i += 1;
            continue;
        }
        // 非 ASCII 首字节：按首字节推断 UTF-8 序列长度，尝试解出一个合法 rune。
        let seq_len = match b {
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => 1, // 0x80..=0xbf 续字节、0xc0/0xc1 过短、0xf5..=0xff 非法首字节
        };
        let end = (i + seq_len).min(bytes.len());
        if seq_len > 1 && end - i == seq_len {
            if let Ok(s) = std::str::from_utf8(&bytes[i..end]) {
                if let Some(ch) = s.chars().next() {
                    if !ch.is_control() {
                        // 合法 UTF-8 且非控制字符：可打印多字节原样（如中文）。
                        out.push(ch);
                    } else if ch <= '\u{ffff}' {
                        out.push_str(&format!("\\u{:04x}", ch as u32));
                    } else {
                        out.push_str(&format!("\\U{:08x}", ch as u32));
                    }
                    i = end;
                    continue;
                }
            }
        }
        // 非法 UTF-8 字节：逐字节 \xNN（Go %q 对无效字节同样输出 \xNN）。
        out.push_str(&format!("\\x{:02x}", b));
        i += 1;
    }
    out.push('"');
    out
}

/// 官方 `http.ReadRequest` 失败时的收尾：不写响应，只打 info（`connection ends` 在入站层）。
/// D3：直接对 `head` 原始字节切首行并按字节转义，保证 `\xff\xfe...` 逐字输出。
fn malformed(sid: u32, head: &[u8]) {
    let line = first_request_line_bytes(head);
    crate::session::log_info(
        sid,
        &format!(
            "app/proxyman/inbound: connection ends > proxy/http: failed to read http request > malformed HTTP request {}",
            go_quote_bytes(line)
        ),
    );
}

/// 官方 info 行里的 `Method` 与 `Host`：CONNECT 取 authority 的 host 部分，
/// 其余取 `Host` 头（缺省时退回 URL 的 authority）。
fn method_and_host(head: &[u8], target: &str, mode: Mode) -> (String, String) {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or("");
    let method = first.split(' ').next().unwrap_or("").to_string();
    let mut host = match mode {
        // 官方 CONNECT 的 request.Host 是完整 authority（含端口）。
        Mode::Tunnel => target.to_string(),
        Mode::Forward => String::new(),
    };
    if mode == Mode::Forward {
        // 官方 `http.ReadRequest`：绝对 URI（`scheme://authority/path`）时 `req.Host = URL.Host`
        // （含显式端口，忽略 Host 头）；origin-form 才用 Host 头（批次 446）。
        if let Some((_, rest)) = target.split_once("://") {
            host = rest.split('/').next().unwrap_or("").to_string();
        } else {
            for line in lines {
                if line.is_empty() {
                    break;
                }
                if let Some((n, v)) = line.split_once(':') {
                    if n.eq_ignore_ascii_case("host") {
                        host = v.trim().to_string();
                    }
                }
            }
        }
    }
    (method, host)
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
        .flat_map(|(_, v)| {
            v.split(',')
                .map(|t| t.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .collect();
    let mut attrs: Vec<(String, String)> = vec![
        (":method".to_string(), method.to_ascii_uppercase()),
        (":path".to_string(), path_of(&target)),
    ];
    for (n, v) in raw_headers {
        if HOP.contains(&n.as_str()) || dropped.contains(&n) {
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
                let b64 = value
                    .strip_prefix("Basic ")
                    .or_else(|| value.strip_prefix("basic "))?;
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
            if bits == 0 {
                buf = 0;
            } else {
                buf &= (1 << bits) - 1;
            }
        }
    }
    Some(out)
}

/// `CONNECT` targets are `host:port`; forward targets are `http://host[:port]/path`
/// (or `https://`, though browsers only tunnel TLS with CONNECT).
fn split_target(target: &str) -> io::Result<(String, u16)> {
    let t = target.trim();
    if let Some(rest) = t
        .strip_prefix("http://")
        .or_else(|| t.strip_prefix("https://"))
    {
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
    let port = port.or(if default_port > 0 {
        Some(default_port)
    } else {
        None
    });
    match port {
        Some(p) => Ok((host, p)),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "http: missing port",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch388_malformed_and_request_info() {
        // 官方 `http.ReadRequest` 失败：`GARBAGE`、空请求、无端口 CONNECT 都不产生请求。
        assert!(parse(b"GARBAGE\r\n\r\n").is_none());
        assert!(parse(b"\r\n\r\n").is_none());
        assert!(parse(b"CONNECT\r\n\r\n").is_none());
        // 无端口的 CONNECT 能解析出 target，但 split_target 失败（main 侧转 malformed）。
        assert!(split_target("1.2.3.4").is_err());

        // `request to Method [...] Host [...]`：CONNECT 的 Host 是完整 authority。
        assert_eq!(
            method_and_host(
                b"CONNECT 1.2.3.4:443 HTTP/1.1\r\nHost: x\r\n\r\n",
                "1.2.3.4:443",
                Mode::Tunnel
            ),
            ("CONNECT".to_string(), "1.2.3.4:443".to_string())
        );
        assert_eq!(
            method_and_host(
                b"GET http://a.com/b HTTP/1.1\r\nHost: a.com\r\n\r\n",
                "http://a.com/b",
                Mode::Forward
            ),
            ("GET".to_string(), "a.com".to_string())
        );
        // 批次 446：绝对 URI 的端口来自 URL，Host 头不参与；origin-form 才用 Host 头。
        assert_eq!(
            method_and_host(
                b"GET http://a.com:8080/b HTTP/1.1\r\nHost: b.com\r\n\r\n",
                "http://a.com:8080/b",
                Mode::Forward
            ),
            ("GET".to_string(), "a.com:8080".to_string())
        );
        assert_eq!(
            method_and_host(
                b"GET /b HTTP/1.1\r\nHost: b.com:81\r\n\r\n",
                "/b",
                Mode::Forward
            ),
            ("GET".to_string(), "b.com:81".to_string())
        );
        // 批次 447：origin-form 的 URL 原样保留（官方 `with URL [/x]`），Host 头缺省为空。
        let p = parse(b"GET /x HTTP/1.0\r\n\r\n").expect("origin-form 可解析");
        assert_eq!(p.2, Mode::Forward);
        assert_eq!(p.0, "/x");
        assert_eq!(
            method_and_host(b"GET /x HTTP/1.0\r\n\r\n", "/x", Mode::Forward),
            ("GET".to_string(), String::new())
        );
    }

    #[test]
    fn parses_connect_and_forward() {
        let (t, pre, m, _) =
            parse(b"CONNECT example.test:443 HTTP/1.1\r\nHost: example.test\r\n\r\n").unwrap();
        assert_eq!(t, "example.test:443");
        assert_eq!(m, Mode::Tunnel);
        assert!(pre.is_empty());
        let (t, pre, m, a) = parse(b"GET http://example.test/a?x=1 HTTP/1.1\r\nProxy-Connection: keep-alive\r\nConnection: X-Drop\r\nUser-Agent: ua\r\nX-Drop: 1\r\n\r\n").unwrap();
        assert!(a.iter().any(|(k, v)| k == ":method" && v == "GET"));
        assert!(a.iter().any(|(k, v)| k == ":path" && v == "/a"));
        assert!(a.iter().any(|(k, v)| k == "user-agent" && v == "ua"));
        assert!(!a
            .iter()
            .any(|(k, _)| k == "proxy-connection" || k == "x-drop" || k == "connection"));
        assert_eq!(t, "http://example.test/a?x=1");
        assert_eq!(m, Mode::Forward);
        let rewritten = String::from_utf8(pre).unwrap();
        assert!(rewritten.starts_with("GET /a?x=1 HTTP/1.1\r\n"));
        assert!(!rewritten.contains("Proxy-Connection"));
        assert_eq!(
            split_target("http://h.test:8080/x").unwrap(),
            ("h.test".into(), 8080)
        );
        assert_eq!(
            split_target("h.test:1080").unwrap(),
            ("h.test".into(), 1080)
        );
    }

    #[test]
    fn decodes_basic_credentials() {
        assert_eq!(
            basic_user("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n").unwrap(),
            ("user".into(), "pass".into())
        );
    }

    /// b469b 门禁修复：malformed 行按原始字节做 Go `%q`。具名转义（\a\b\t\n\v\f\r）、
    /// 引号/反斜杠转义、其余控制字节与非法 UTF-8 字节走 `\xNN`，合法 UTF-8 可打印 rune 原样。
    /// 夹具由 `/opt/go/bin/go` 的 `fmt.Sprintf("%q", string(bytes))` 实测确认。
    #[test]
    fn batch469b_go_quote_bytes_matches_go_pct_q() {
        // 三个制表符：Go %q 用具名 \t，而不是 \x09。
        assert_eq!(go_quote_bytes(b"\t\t\t"), r#""\t\t\t""#);
        // NUL 等无具名转义的控制字节走 \xNN。
        assert_eq!(go_quote_bytes(b"gar\x00"), r#""gar\x00""#);
        // 非法 UTF-8 首字节逐字节 \xNN，可打印 ASCII 原样。
        assert_eq!(go_quote_bytes(b"\xff\xfea"), r#""\xff\xfea""#);
        // 合法 UTF-8 多字节可打印字符原样输出（不退化成字节扫描）。
        assert_eq!(go_quote_bytes("中文".as_bytes()), r#""中文""#);
        // 混合：0x7f/0x80 走 \xNN，0x08/0x0b/0x0c/0x07/0x0d/0x0a 走具名转义。
        assert_eq!(
            go_quote_bytes(b"\x7f\x80\x08\x0b\x0c\x07\x0d\x0a"),
            r#""\x7f\x80\b\v\f\a\r\n""#
        );
        // 双引号与反斜杠必须转义。
        assert_eq!(go_quote_bytes(b"a\"b\\c"), r#""a\"b\\c""#);
        // 0x00..0x06、0x0e..0x1f 无具名转义，统一 \xNN（b469b A5 夹具 00..05 不回归）。
        assert_eq!(
            go_quote_bytes(b"\x00\x01\x02\x03\x04\x05"),
            r#""\x00\x01\x02\x03\x04\x05""#
        );
    }
}
