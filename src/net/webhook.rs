//! 官方 `app/router/webhook.go`：命中带 `webhook` 的路由规则时，把这条连接的事件
//! POST 到指定 URL。
//!
//! 与官方一致的行为：
//! - 事件字段固定（缺的都发 `null`），`ts` 是秒级时间戳；
//! - `deduplication` 按 **email** 去重，email 为空时不去重；
//! - 5 秒超时，失败只记日志，不影响转发；
//! - URL 支持 `http(s)://…`、绝对路径（Unix socket）、`@abstract`、`@@padded`，
//!   以及 `<socket>:/path` 指定请求路径。

use std::collections::HashMap;
use std::io;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::config::WebhookRule;

const TIMEOUT: Duration = Duration::from_secs(5);
/// 官方 `syscall.RawSockaddrUnix{}.Path` 的长度。
const RAW_SOCKADDR_UNIX_PATH: usize = 107;

/// `webhook` 事件的 JSON（字段顺序与官方 `event` 结构体一致）。
#[derive(Default, Clone)]
pub struct WebhookEvent {
    pub email: Option<String>,
    pub level: Option<u32>,
    pub protocol: Option<String>,
    pub network: String,
    pub source: Option<String>,
    pub destination: Option<String>,
    pub original_target: Option<String>,
    pub route_target: Option<String>,
    pub inbound_tag: Option<String>,
    pub inbound_name: Option<String>,
    pub inbound_local: Option<String>,
    pub outbound_tag: Option<String>,
}

fn nullable(v: &Option<String>) -> serde_json::Value {
    match v {
        Some(s) => serde_json::Value::String(s.clone()),
        None => serde_json::Value::Null,
    }
}

impl WebhookEvent {
    fn to_json(&self) -> serde_json::Value {
        let mut m = serde_json::Map::new();
        m.insert("email".into(), nullable(&self.email));
        m.insert(
            "level".into(),
            match self.level {
                Some(l) => serde_json::Value::from(l),
                None => serde_json::Value::Null,
            },
        );
        m.insert("protocol".into(), nullable(&self.protocol));
        m.insert(
            "network".into(),
            serde_json::Value::String(self.network.clone()),
        );
        m.insert("source".into(), nullable(&self.source));
        m.insert("destination".into(), nullable(&self.destination));
        m.insert("originalTarget".into(), nullable(&self.original_target));
        m.insert("routeTarget".into(), nullable(&self.route_target));
        m.insert("inboundTag".into(), nullable(&self.inbound_tag));
        m.insert("inboundName".into(), nullable(&self.inbound_name));
        m.insert("inboundLocal".into(), nullable(&self.inbound_local));
        m.insert("outboundTag".into(), nullable(&self.outbound_tag));
        m.insert(
            "ts".into(),
            serde_json::Value::from(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            ),
        );
        serde_json::Value::Object(m)
    }
}

/// 一条规则上的 webhook 配置（编译期已解析好 URL）。
pub struct WebhookNotifier {
    /// 规范化后的 HTTP URL（Unix socket 情况下是 `http://localhost/<path>`）。
    url: String,
    /// `None` 表示走 TCP；`Some(path)` 表示走 Unix socket。
    socket: Option<Vec<u8>>,
    headers: Vec<(String, String)>,
    dedup: Duration,
    seen: Mutex<HashMap<String, Instant>>,
}

impl WebhookNotifier {
    pub fn from_rule(r: &WebhookRule) -> Option<std::sync::Arc<WebhookNotifier>> {
        let url = r.url.trim();
        if url.is_empty() {
            return None;
        }
        let (http_url, socket) = split_http_unix_url(url);
        Some(std::sync::Arc::new(WebhookNotifier {
            url: http_url,
            socket: socket.map(|p| resolve_socket_path(&p)),
            headers: r
                .headers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            dedup: Duration::from_secs(r.deduplication.unwrap_or(0) as u64),
            seen: Mutex::new(HashMap::new()),
        }))
    }

    /// 官方 `isDuplicate`：按 email 去重，`deduplication` 为 0 或 email 为空则不去重。
    fn is_duplicate(&self, email: &str) -> bool {
        if self.dedup.is_zero() || email.is_empty() {
            return false;
        }
        let now = Instant::now();
        let mut seen = match self.seen.lock() {
            Ok(g) => g,
            Err(_) => return false,
        };
        seen.retain(|_, at| now.duration_since(*at) < self.dedup);
        match seen.get(email) {
            Some(at) if now.duration_since(*at) < self.dedup => true,
            _ => {
                seen.insert(email.to_string(), now);
                false
            }
        }
    }

    /// 官方 `Fire`：不阻塞调用方，失败只记日志。
    pub fn fire(&self, ev: WebhookEvent) {
        let email = ev.email.clone().unwrap_or_default();
        if self.is_duplicate(&email) {
            return;
        }
        let body = match serde_json::to_vec(&ev.to_json()) {
            Ok(b) => b,
            Err(e) => {
                crate::log_line(
                    crate::LogLevel::Warning,
                    &format!("webhook: marshal failed: {e}"),
                );
                return;
            }
        };
        let url = self.url.clone();
        let socket = self.socket.clone();
        let headers = self.headers.clone();
        tokio::spawn(async move {
            post(&url, socket.as_deref(), &headers, body).await;
        });
    }
}

/// 官方 `SplitHTTPUnixURL`：普通 http(s) URL 原样返回；Unix socket 拆成
/// `(http://localhost<path>, <socket>)`。
fn split_http_unix_url(raw: &str) -> (String, Option<String>) {
    if raw.is_empty() || !(raw.starts_with('/') || raw.starts_with('@')) {
        return (raw.to_string(), None);
    }
    if let Some(idx) = raw.find(":/") {
        return (
            format!("http://localhost{}", &raw[idx + 1..]),
            Some(raw[..idx].to_string()),
        );
    }
    ("http://localhost/".to_string(), Some(raw.to_string()))
}

/// 官方 `ResolveSocketPath`：`@@` 在 Linux 上去掉一个 `@` 并补零到 107 字节
/// （HAProxy 兼容）；单个 `@` 原样（抽象名），其余是文件系统路径。
fn resolve_socket_path(path: &str) -> Vec<u8> {
    if !path.starts_with('@') {
        return path.as_bytes().to_vec();
    }
    if path.starts_with("@@") {
        let mut buf = vec![0u8; RAW_SOCKADDR_UNIX_PATH];
        let src = &path.as_bytes()[1..];
        let n = src.len().min(RAW_SOCKADDR_UNIX_PATH);
        buf[..n].copy_from_slice(&src[..n]);
        return buf;
    }
    path.as_bytes().to_vec()
}

#[cfg(unix)]
async fn connect_socket(path: &[u8]) -> io::Result<tokio::net::UnixStream> {
    if path.first() == Some(&b'@') {
        #[cfg(target_os = "linux")]
        {
            use std::os::linux::net::SocketAddrExt;
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(&path[1..])?;
            let std_stream = std::os::unix::net::UnixStream::connect_addr(&addr)?;
            std_stream.set_nonblocking(true)?;
            return tokio::net::UnixStream::from_std(std_stream);
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = path;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "abstract unix socket is only supported on Linux",
            ));
        }
    }
    let text = String::from_utf8_lossy(path).to_string();
    tokio::net::UnixStream::connect(text).await
}

/// 极简 HTTP/1.1 POST：只关心状态码，响应体直接丢弃。
async fn post(url: &str, socket: Option<&[u8]>, headers: &[(String, String)], body: Vec<u8>) {
    match tokio::time::timeout(TIMEOUT, post_inner(url, socket, headers, &body)).await {
        Ok(Ok(status)) => {
            if status >= 400 {
                crate::log_line(
                    crate::LogLevel::Warning,
                    &format!("webhook: POST returned status {status}"),
                );
            }
        }
        Ok(Err(e)) => {
            crate::log_line(crate::LogLevel::Info, &format!("webhook: POST failed: {e}"));
        }
        Err(_) => {
            crate::log_line(
                crate::LogLevel::Info,
                "webhook: POST failed: timeout after 5s",
            );
        }
    }
}

struct Target {
    host: String,
    port: u16,
    path: String,
    tls: bool,
}

fn parse_url(url: &str) -> Result<Target, String> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("unsupported webhook url: {url}"));
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, "/".to_string()),
    };
    if authority.is_empty() {
        return Err(format!("webhook url has no host: {url}"));
    }
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let end = v6
            .find(']')
            .ok_or_else(|| format!("bad IPv6 host: {authority}"))?;
        let host = v6[..end].to_string();
        let rest = &v6[end + 1..];
        let port = match rest.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| "bad port".to_string())?,
            None => {
                if tls {
                    443
                } else {
                    80
                }
            }
        };
        (host, port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if p.chars().all(|c| c.is_ascii_digit()) && !p.is_empty() => (
                h.to_string(),
                p.parse::<u16>().map_err(|_| "bad port".to_string())?,
            ),
            _ => (authority.to_string(), if tls { 443 } else { 80 }),
        }
    };
    Ok(Target {
        host,
        port,
        path,
        tls,
    })
}

fn request_bytes(target: &Target, headers: &[(String, String)], body: &[u8]) -> Vec<u8> {
    let mut head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        target.path,
        if target.port == 80 || target.port == 443 {
            target.host.clone()
        } else {
            format!("{}:{}", target.host, target.port)
        },
        body.len()
    );
    for (k, v) in headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

async fn post_inner(
    url: &str,
    socket: Option<&[u8]>,
    headers: &[(String, String)],
    body: &[u8],
) -> io::Result<u16> {
    let target = parse_url(url).map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
    let req = request_bytes(&target, headers, body);
    let mut stream: Box<dyn HttpStream> = match socket {
        Some(path) => {
            #[cfg(unix)]
            {
                let mut s = connect_socket(path).await?;
                // Unix socket 上没有 TLS 语义，官方也是裸 HTTP。
                s.write_all(&req).await?;
                Box::new(s)
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "unix socket is not supported on this platform",
                ));
            }
        }
        None => {
            let addr = (target.host.as_str(), target.port);
            let tcp = tokio::net::TcpStream::connect(addr).await?;
            tcp.set_nodelay(true).ok();
            if target.tls {
                let mut roots = rustls::RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                let cfg = rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth();
                let name = rustls::pki_types::ServerName::try_from(target.host.clone())
                    .map_err(|_| io::Error::other("bad server name"))?;
                let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg))
                    .connect(name, tcp)
                    .await?;
                let mut tls = tls;
                tls.write_all(&req).await?;
                Box::new(tls)
            } else {
                let mut s = tcp;
                s.write_all(&req).await?;
                Box::new(s)
            }
        }
    };
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await?;
    let text = String::from_utf8_lossy(&buf);
    let status = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| io::Error::other("webhook: malformed HTTP response"))?;
    Ok(status)
}

trait HttpStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> HttpStream for T {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_http_and_unix_urls() {
        assert_eq!(
            split_http_unix_url("https://api.example.com/alert"),
            ("https://api.example.com/alert".to_string(), None)
        );
        assert_eq!(
            split_http_unix_url("/var/run/webhook.sock"),
            (
                "http://localhost/".to_string(),
                Some("/var/run/webhook.sock".to_string())
            )
        );
        assert_eq!(
            split_http_unix_url("/var/run/webhook.sock:/alert"),
            (
                "http://localhost/alert".to_string(),
                Some("/var/run/webhook.sock".to_string())
            )
        );
        assert_eq!(
            split_http_unix_url("@abstract:/webhook"),
            (
                "http://localhost/webhook".to_string(),
                Some("@abstract".to_string())
            )
        );
    }

    #[test]
    fn pads_double_at_socket_path() {
        let p = resolve_socket_path("@@ha");
        assert_eq!(p.len(), RAW_SOCKADDR_UNIX_PATH);
        assert_eq!(&p[..3], b"@ha");
        assert!(p[3..].iter().all(|b| *b == 0));
        assert_eq!(resolve_socket_path("@abs").as_slice(), b"@abs");
        assert_eq!(
            resolve_socket_path("/tmp/x.sock").as_slice(),
            b"/tmp/x.sock"
        );
    }

    #[test]
    fn parses_urls() {
        let t = parse_url("http://127.0.0.1:8080/api").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.path.as_str(), t.tls),
            ("127.0.0.1", 8080, "/api", false)
        );
        let t = parse_url("https://api.example.com").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.path.as_str(), t.tls),
            ("api.example.com", 443, "/", true)
        );
        let t = parse_url("http://[::1]:9/x").unwrap();
        assert_eq!((t.host.as_str(), t.port), ("::1", 9));
    }

    #[test]
    fn builds_request_with_headers_and_length() {
        let t = parse_url("http://h:81/p").unwrap();
        let req = request_bytes(&t, &[("X-API-Key".to_string(), "k".to_string())], b"{}");
        let text = String::from_utf8_lossy(&req);
        assert!(text.starts_with("POST /p HTTP/1.1\r\nHost: h:81\r\n"));
        assert!(text.contains("Content-Type: application/json\r\n"));
        assert!(text.contains("Content-Length: 2\r\n"));
        assert!(text.contains("X-API-Key: k\r\n"));
        assert!(text.ends_with("\r\n\r\n{}"));
    }

    #[test]
    fn event_json_keeps_null_fields() {
        let ev = WebhookEvent {
            network: "tcp".into(),
            outbound_tag: Some("d".into()),
            ..Default::default()
        };
        let v = ev.to_json();
        assert_eq!(v["email"], serde_json::Value::Null);
        assert_eq!(v["network"], "tcp");
        assert_eq!(v["outboundTag"], "d");
        assert!(v["ts"].as_u64().unwrap() > 0);
    }

    #[test]
    fn split_http_unix_url_edge_cases() {
        // 空串与普通 http(s) URL 原样返回、无 socket。
        assert_eq!(split_http_unix_url(""), ("".to_string(), None));
        assert_eq!(
            split_http_unix_url("http://api.example.com/x"),
            ("http://api.example.com/x".to_string(), None)
        );
        // 裸抽象名（无 :/）走兜底：localhost 根路径 + 原 socket 名。
        assert_eq!(
            split_http_unix_url("@abstract"),
            (
                "http://localhost/".to_string(),
                Some("@abstract".to_string())
            )
        );
        // 多个冒号时只在第一个 ":/ " 处切分，请求路径保留后续冒号。
        assert_eq!(
            split_http_unix_url("/tmp/s.sock:/a:b"),
            (
                "http://localhost/a:b".to_string(),
                Some("/tmp/s.sock".to_string())
            )
        );
    }

    #[test]
    fn resolve_socket_path_truncates_and_pads() {
        // @@ 前缀去掉一个 @ 后按抽象名处理：超长截断到 107 字节。
        let long = format!("@@{}", "a".repeat(120));
        let p = resolve_socket_path(&long);
        assert_eq!(p.len(), RAW_SOCKADDR_UNIX_PATH);
        assert_eq!(p[0], b'@');
        assert!(p[1..].iter().all(|b| *b == b'a'));
        // 源恰好 107 字节时全部填满、不补零。
        let exact = format!("@@{}", "b".repeat(106));
        let pe = resolve_socket_path(&exact);
        assert_eq!(pe.len(), RAW_SOCKADDR_UNIX_PATH);
        assert_eq!(pe[0], b'@');
        assert!(pe[1..].iter().all(|b| *b == b'b'));
        // 文件系统路径不补零。
        assert_eq!(resolve_socket_path("/x.sock").as_slice(), b"/x.sock");
    }

    #[test]
    fn parse_url_error_matrix_and_defaults() {
        // 不支持的 scheme 与空 URL。
        assert!(parse_url("ftp://h/x").is_err());
        assert!(parse_url("not-a-url").is_err());
        assert!(parse_url("").is_err());
        // 有 scheme 但无 host。
        assert!(parse_url("http:///path").is_err());
        // 坏 IPv6 括号与坏端口。
        assert!(parse_url("http://[::1/p").is_err());
        assert!(parse_url("http://[::1]:abc/").is_err());
        assert!(parse_url("http://h:99999/").is_err());
        // http 默认 80、https 默认 443；IPv6 无端口同样回落。
        let t = parse_url("http://h/p").unwrap();
        assert_eq!((t.host.as_str(), t.port, t.tls), ("h", 80, false));
        let t = parse_url("https://[::1]/").unwrap();
        assert_eq!((t.host.as_str(), t.port, t.tls), ("::1", 443, true));
        // 显式 0 与 65535 端口合法；query/fragment 随 path 保留。
        let t = parse_url("http://h:0/").unwrap();
        assert_eq!(t.port, 0);
        let t = parse_url("http://h:65535/p?a=1#f").unwrap();
        assert_eq!((t.port, t.path.as_str()), (65535, "/p?a=1#f"));
    }

    #[test]
    fn request_bytes_default_ports_and_multi_headers() {
        // 80/443 默认端口在 Host 头省略；空 body 时 Content-Length 为 0。
        let t = parse_url("http://h/").unwrap();
        let raw = request_bytes(&t, &[], b"");
        let req = String::from_utf8_lossy(&raw);
        assert!(req.starts_with("POST / HTTP/1.1\r\nHost: h\r\n"));
        assert!(req.contains("Content-Length: 0\r\n"));
        assert!(req.ends_with("\r\n\r\n"));
        let t = parse_url("https://h/").unwrap();
        let raw = request_bytes(&t, &[], b"x");
        let req = String::from_utf8_lossy(&raw);
        assert!(req.contains("Host: h\r\n"));
        assert!(!req.contains("Host: h:443\r\n"));
        // 多个自定义头按传入顺序追加。
        let t = parse_url("http://h:81/p").unwrap();
        let hs = vec![
            ("X-A".to_string(), "1".to_string()),
            ("X-B".to_string(), "2".to_string()),
        ];
        let raw = request_bytes(&t, &hs, b"{}");
        let req = String::from_utf8_lossy(&raw);
        let ia = req.find("X-A: 1\r\n").unwrap();
        let ib = req.find("X-B: 2\r\n").unwrap();
        assert!(ia < ib);
    }

    #[test]
    fn event_json_maps_all_camel_case_fields() {
        let ev = WebhookEvent {
            email: Some("a@b.c".into()),
            level: Some(3),
            protocol: Some("tcp".into()),
            network: "udp".into(),
            source: Some("1.2.3.4:1".into()),
            destination: Some("5.6.7.8:2".into()),
            original_target: Some("orig".into()),
            route_target: Some("route".into()),
            inbound_tag: Some("in".into()),
            inbound_name: Some("in-name".into()),
            inbound_local: Some("127.0.0.1:1080".into()),
            outbound_tag: Some("out".into()),
        };
        let v = ev.to_json();
        assert_eq!(v["email"], "a@b.c");
        assert_eq!(v["level"].as_u64(), Some(3));
        assert_eq!(v["protocol"], "tcp");
        assert_eq!(v["network"], "udp");
        assert_eq!(v["source"], "1.2.3.4:1");
        assert_eq!(v["destination"], "5.6.7.8:2");
        assert_eq!(v["originalTarget"], "orig");
        assert_eq!(v["routeTarget"], "route");
        assert_eq!(v["inboundTag"], "in");
        assert_eq!(v["inboundName"], "in-name");
        assert_eq!(v["inboundLocal"], "127.0.0.1:1080");
        assert_eq!(v["outboundTag"], "out");
        assert!(v["ts"].as_u64().is_some());
    }

    fn test_notifier(dedup_secs: u64) -> WebhookNotifier {
        WebhookNotifier {
            url: "http://localhost/".to_string(),
            socket: None,
            headers: Vec::new(),
            dedup: std::time::Duration::from_secs(dedup_secs),
            seen: std::sync::Mutex::new(std::collections::HashMap::new()),
        }
    }

    #[test]
    fn notifier_dedup_by_email() {
        // dedup=0：任何 email 都不去重。
        let n = test_notifier(0);
        assert!(!n.is_duplicate("a@b.c"));
        assert!(!n.is_duplicate("a@b.c"));
        // email 为空：即使 dedup>0 也不去重。
        let n = test_notifier(60);
        assert!(!n.is_duplicate(""));
        assert!(!n.is_duplicate(""));
        // 同 email 首次放行、窗口内第二次拦截；不同 email 互不影响。
        assert!(!n.is_duplicate("x@y.z"));
        assert!(n.is_duplicate("x@y.z"));
        assert!(!n.is_duplicate("other@y.z"));
        assert!(n.is_duplicate("other@y.z"));
        // 再次同 email 仍在窗口内。
        assert!(n.is_duplicate("x@y.z"));
    }

    #[test]
    fn from_rule_normalizes_url_and_headers() {
        // 空 URL（含纯空白）返回 None。
        let empty = WebhookRule {
            url: "   ".into(),
            deduplication: None,
            headers: Default::default(),
        };
        assert!(WebhookNotifier::from_rule(&empty).is_none());
        // 普通 HTTP URL：trim、socket=None、dedup 映射、头拷贝。
        let r = WebhookRule {
            url: "  http://h:8080/x  ".into(),
            deduplication: Some(30),
            headers: std::collections::HashMap::from([("X-T".to_string(), "v".to_string())]),
        };
        let n = WebhookNotifier::from_rule(&r).unwrap();
        assert_eq!(n.url, "http://h:8080/x");
        assert!(n.socket.is_none());
        assert_eq!(n.dedup, std::time::Duration::from_secs(30));
        assert_eq!(n.headers.len(), 1);
        assert!(n.headers.contains(&("X-T".to_string(), "v".to_string())));
        // Unix socket URL 拆成 localhost HTTP + socket 路径；dedup 缺省为 0。
        let u = WebhookRule {
            url: "/tmp/w.sock:/hook".into(),
            deduplication: None,
            headers: Default::default(),
        };
        let n = WebhookNotifier::from_rule(&u).unwrap();
        assert_eq!(n.url, "http://localhost/hook");
        assert_eq!(n.socket.as_deref(), Some(b"/tmp/w.sock".as_slice()));
        assert_eq!(n.dedup, std::time::Duration::from_secs(0));
    }
}
