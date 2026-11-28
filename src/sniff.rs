//! 入站 sniffing：官方 `app/dispatcher` 的 sniffer + `common/protocol/{http,tls}/sniff.go`。
//!
//! 官方对每条 TCP 连接在分发前先 `Peek` 前若干字节，按 TCP 嗅探器顺序（HTTP → TLS → BitTorrent）
//! 取到目标域名，再交给路由；`destOverride` 决定哪些协议的结果会改写目标，
//! `domainsExcluded`/`ipsExcluded` 决定哪些目标跳过改写，`routeOnly` 决定改写只作用于路由
//! 还是连拨号目标一起改（`routeOnly: true` 时仍然拨客户端原始目标）。

use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// 官方 `SniffingConfig` 的运行期形态。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SniffCfg {
    pub enabled: bool,
    /// 小写后的 `destOverride`（`http` / `tls` / `https` / `ssl` / ...）。
    pub dest_override: Vec<String>,
    pub domains_excluded: Vec<String>,
    pub ips_excluded: Vec<String>,
    pub route_only: bool,
    pub metadata_only: bool,
}

impl SniffCfg {
    pub fn from_cfg(c: &crate::config::SniffingCfg) -> Self {
        Self {
            enabled: c.enabled,
            dest_override: c.dest_override.iter().map(|p| p.to_ascii_lowercase()).collect(),
            domains_excluded: c.domains_excluded.iter().map(|p| p.to_ascii_lowercase()).collect(),
            ips_excluded: c.ips_excluded.iter().map(|p| p.trim().to_string()).collect(),
            route_only: c.route_only,
            metadata_only: c.metadata_only,
        }
    }

    /// `destOverride` 里是否包含会改写目标的协议名（`fakedns` 这类本仓未实现的忽略）。
    fn allows(&self, protocol: Protocol) -> bool {
        self.dest_override.iter().any(|p| match protocol {
            Protocol::Http => p == "http",
            // 官方把 https/ssl 当成 tls 的别名（`SniffingConfig.Build` 归一化）。
            Protocol::Tls => p == "tls" || p == "https" || p == "ssl",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Http,
    Tls,
}

/// 嗅探结果：协议 + 目标域名（官方 `SniffResult`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sniffed {
    pub protocol: Protocol,
    pub domain: String,
}

/// 按官方顺序嗅探：HTTP 先、TLS 后；只返回 `destOverride` 允许的协议结果。
pub fn detect(buf: &[u8], cfg: &SniffCfg) -> Option<Sniffed> {
    if !cfg.enabled || cfg.metadata_only {
        return None;
    }
    for protocol in [Protocol::Http, Protocol::Tls] {
        if !cfg.allows(protocol) {
            continue;
        }
        let domain = match protocol {
            Protocol::Http => parse_http_host(buf)?,
            Protocol::Tls => parse_tls_sni(buf)?,
        };
        return Some(Sniffed { protocol, domain });
    }
    None
}

/// `domainsExcluded` / `ipsExcluded`：命中就不改写目标（官方 `shouldOverride` 的语义）。
pub fn excluded(d: &Sniffed, original_host: &str, cfg: &SniffCfg) -> bool {
    let domain = d.domain.to_ascii_lowercase();
    // 官方 `strmatcher.Domain`：相等或作为子域命中。
    for pat in &cfg.domains_excluded {
        let pat = pat.trim_start_matches("domain:").trim_start_matches("full:");
        if domain == pat || domain.ends_with(&format!(".{pat}")) {
            return true;
        }
    }
    if let Ok(ip) = original_host.parse::<std::net::IpAddr>() {
        let ip = ip.to_string();
        if cfg.ips_excluded.iter().any(|p| p == &ip) {
            return true;
        }
    }
    false
}

// ------------------------------------------------------------------ HTTP

const HTTP_METHODS: [&str; 9] = [
    "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "CONNECT", "TRACE", "PATCH",
];

/// 官方 `http.SniffHTTP`：请求行必须是已知方法，再取 `Host` 头（小写、去端口）。
pub fn parse_http_host(buf: &[u8]) -> Option<String> {
    let first = HTTP_METHODS.iter().find(|m| {
        buf.len() > m.len() && buf.starts_with(m.as_bytes()) && buf[m.len()] == b' '
    })?;
    debug_assert!(!first.is_empty());
    let mut host: Option<String> = None;
    for line in buf.split(|b| *b == b'\n').skip(1) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|b| *b == b':') else { continue };
        let key = String::from_utf8_lossy(&line[..colon]).to_ascii_lowercase();
        if key != "host" {
            continue;
        }
        let value = String::from_utf8_lossy(&line[colon + 1..]).trim().to_ascii_lowercase();
        if value.is_empty() {
            continue;
        }
        host = Some(strip_port(&value));
    }
    host
}

/// `Host: example.com:8443` → `example.com`；IPv6 字面量 `[::1]:443` → `[::1]`。
fn strip_port(value: &str) -> String {
    if let Some(rest) = value.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
        return value.to_string();
    }
    match value.rsplit_once(':') {
        Some((host, port)) if port.chars().all(|c| c.is_ascii_digit()) => host.to_string(),
        _ => value.to_string(),
    }
}

// ------------------------------------------------------------------ TLS

fn is_valid_tls_version(b: &[u8]) -> bool {
    b.len() >= 2 && b[0] == 0x03 && (0x01..=0x04).contains(&b[1])
}

/// 官方 `tls.SniffTLS`：校验 record 头，再解 ClientHello 的 `server_name` 扩展。
pub fn parse_tls_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 5 || buf[0] != 0x16 || !is_valid_tls_version(&buf[1..3]) {
        return None;
    }
    let header_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if 5 + header_len > buf.len() {
        return None;
    }
    parse_client_hello(&buf[5..5 + header_len])
}

fn parse_client_hello(hs: &[u8]) -> Option<String> {
    // handshake type 1 = ClientHello
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let body_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
    let body = hs.get(4..4 + body_len)?;
    // version(2) + random(32)
    let mut pos = 34usize;
    // session_id
    let sid_len = *body.get(pos)? as usize;
    pos += 1 + sid_len;
    // cipher_suites
    let cs_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2 + cs_len;
    // compression_methods
    let cm_len = *body.get(pos)? as usize;
    pos += 1 + cm_len;
    // extensions
    if body.len() <= pos {
        return None;
    }
    let ext_total = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2;
    let end = (pos + ext_total).min(body.len());
    while pos + 4 <= end {
        let kind = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        let data_start = pos + 4;
        let data_end = data_start + len;
        if data_end > end {
            return None;
        }
        // 0 = server_name
        if kind == 0 {
            let data = &body[data_start..data_end];
            let list_len = u16::from_be_bytes([*data.first()?, *data.get(1)?]) as usize;
            let mut p = 2usize;
            let list_end = (2 + list_len).min(data.len());
            while p + 3 <= list_end {
                let name_type = data[p];
                let name_len = u16::from_be_bytes([data[p + 1], data[p + 2]]) as usize;
                let start = p + 3;
                let stop = start + name_len;
                if stop > list_end {
                    return None;
                }
                // name_type 0 = host_name
                if name_type == 0 {
                    let name = String::from_utf8_lossy(&data[start..stop]).to_ascii_lowercase();
                    if !name.is_empty() {
                        return Some(name);
                    }
                }
                p = stop;
            }
            return None;
        }
        pos = data_end;
    }
    None
}

// ------------------------------------------------------------------ 缓冲包装

/// 已经 `Peek` 过的字节要先吐出去，之后的读写一律透传。
pub struct Prefixed<C> {
    inner: C,
    pre: Vec<u8>,
    pos: usize,
}

impl<C> Prefixed<C> {
    pub fn new(inner: C, pre: Vec<u8>) -> Self {
        Self { inner, pre, pos: 0 }
    }
}

impl<C: AsyncRead + Unpin> AsyncRead for Prefixed<C> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.pre.len() {
            let room = buf.remaining().min(this.pre.len() - this.pos);
            let chunk = this.pre[this.pos..this.pos + room].to_vec();
            buf.put_slice(&chunk);
            this.pos += room;
            if this.pos >= this.pre.len() {
                this.pre.clear();
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<C: AsyncWrite + Unpin> AsyncWrite for Prefixed<C> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// 嗅探用的 `Peek`：最多读 `limit` 字节，读到能识别或超时就停（官方对首包做带超时的 Peek）。
pub async fn peek<C: AsyncRead + Unpin>(client: &mut C, limit: usize, wait: std::time::Duration) -> Vec<u8> {
    use tokio::io::AsyncReadExt as _;
    let mut buf = Vec::with_capacity(limit.min(1024));
    while buf.len() < limit {
        let mut chunk = vec![0u8; limit - buf.len()];
        match tokio::time::timeout(wait, client.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                chunk.truncate(n);
                buf.extend_from_slice(&chunk);
            }
            // 超时 / 读错误：客户端还没发够字节，就用手上的数据去嗅探。
            _ => break,
        }
    }
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tls_client_hello(sni: &str) -> Vec<u8> {
        // 只构造嗅探器需要的最小结构：record 头 + ClientHello + server_name 扩展。
        let mut sni_ext = Vec::new();
        let name_len = sni.len();
        let list_len = 3 + name_len;
        sni_ext.extend_from_slice(&(list_len as u16).to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend_from_slice(&(name_len as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni.as_bytes());

        let mut exts = Vec::new();
        exts.extend_from_slice(&0u16.to_be_bytes()); // type server_name
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x01]); // version
        body.extend_from_slice(&[0u8; 32]); // random
        body.push(0); // session id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(1); // compression len
        body.push(0);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = vec![0x01u8];
        let blen = body.len();
        hs.extend_from_slice(&[(blen >> 16) as u8, (blen >> 8) as u8, blen as u8]);
        hs.extend_from_slice(&body);

        let mut rec = vec![0x16u8, 0x03, 0x01];
        let rlen = hs.len();
        rec.extend_from_slice(&(rlen as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn tls_sni_parsed_from_client_hello() {
        let b = tls_client_hello("Sniff.Example.COM");
        assert_eq!(parse_tls_sni(&b).as_deref(), Some("sniff.example.com"));
        // 截断的 record 不能报错也不能猜
        assert!(parse_tls_sni(&b[..b.len() - 3]).is_none());
        // 非 TLS
        assert!(parse_tls_sni(b"GET / HTTP/1.1\r\n").is_none());
    }

    #[test]
    fn http_host_parsed_and_port_stripped() {
        let req = b"GET /x HTTP/1.1\r\nUser-Agent: t\r\nHost: Example.com:8080\r\n\r\n";
        assert_eq!(parse_http_host(req).as_deref(), Some("example.com"));
        let req6 = b"CONNECT a:1 HTTP/1.1\r\nhost: [::1]:443\r\n\r\n";
        // 官方 `ParseHost` 把 `[::1]:443` 解成 Address("::1")
        assert_eq!(parse_http_host(req6).as_deref(), Some("::1"));
        // 未知方法不认（官方 beginWithHTTPMethod 只认固定集合）
        assert!(parse_http_host(b"BREW / HTTP/1.1\r\nHost: a.com\r\n\r\n").is_none());
    }

    fn cfg(overrides: &[&str]) -> SniffCfg {
        SniffCfg {
            enabled: true,
            dest_override: overrides.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn detect_respects_dest_override() {
        let tls = tls_client_hello("a.example.com");
        let hit = detect(&tls, &cfg(&["tls"]));
        assert_eq!(hit.map(|d| d.domain).as_deref(), Some("a.example.com"));
        assert!(detect(&tls, &cfg(&["http"])).is_none());
        // 空 destOverride 不改写（官方 sniffer 结果不会覆盖目标）
        assert!(detect(&tls, &cfg(&[])).is_none());
        assert_eq!(detect(&tls, &cfg(&["https"])).map(|d| d.protocol), Some(Protocol::Tls));
        let mut off = cfg(&["tls"]);
        off.enabled = false;
        assert!(detect(&tls, &off).is_none());
    }

    #[test]
    fn exclusions_skip_override() {
        let d = Sniffed { protocol: Protocol::Tls, domain: "a.example.com".into() };
        let mut c = cfg(&["tls"]);
        c.domains_excluded = vec!["example.com".into()];
        assert!(excluded(&d, "1.2.3.4", &c));
        c.domains_excluded = vec!["a.example.com".into()];
        assert!(excluded(&d, "1.2.3.4", &c));
        c.domains_excluded = vec!["other.com".into()];
        assert!(!excluded(&d, "1.2.3.4", &c));
        c.ips_excluded = vec!["1.2.3.4".into()];
        assert!(excluded(&d, "1.2.3.4", &c));
        assert!(!excluded(&d, "5.6.7.8", &c));
    }

    #[tokio::test]
    async fn prefixed_replays_bytes_then_delegates() {
        use tokio::io::AsyncReadExt as _;
        let (a, b) = tokio::io::duplex(16);
        drop(a);
        let mut p = Prefixed::new(b, b"hello ".to_vec());
        let mut out = Vec::new();
        p.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello ");
    }
}
