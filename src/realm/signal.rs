//! `realm` 的 HTTP/1.1 信令客户端（官方 `http.go`）。
//!
//! 官方用 `net/http` + 默认 Transport（keep-alive）。这里用最简的「一请求一连接」
//! （`Connection: close`），语义等价，且不必维护连接池；SSE 走流式读取不关连接。
//! `realm+http` 明文直连；`realm`（https）走仓库自研 tls13 客户端，按 `tlsConfig` 的
//! `pinnedPeerCertSha256` / `verifyPeerCertByName` 校验 relay 证书（rxray 不做系统根校验，
//! 无 pin 时显式拒绝，见 KNOWN-DIFF #40）。

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

/// 官方 `maxErrorBodySize`。
const MAX_ERROR_BODY: usize = 64 * 1024;
const TIMEOUT: Duration = Duration::from_secs(15);

/// 明文 TCP 或 TLS 之上的双向流（两种 scheme 共用同一套 HTTP/1.1 实现）。
pub trait Duplex: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Duplex for T {}
pub type Conn = Box<dyn Duplex>;

#[derive(Clone, Debug)]
pub struct SignalClient {
    pub scheme: String,
    pub host: String,
    pub port: String,
    pub token: String,
    /// 官方 `Config.tlsConfig`：`-test` 期只校验 PEM，运行期用于 https 的证书策略。
    pub tls: Option<crate::config::TlsSettings>,
}

/// 官方 `StatusError`：`realm server returned <code>: <error>: <message>`，
/// 两个字段都空时退化成 `realm server returned <code>`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusError {
    pub status: u16,
    pub error: String,
    pub message: String,
}

impl std::fmt::Display for StatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if !self.error.is_empty() || !self.message.is_empty() {
            write!(f, "realm server returned {}: {}: {}", self.status, self.error, self.message)
        } else {
            write!(f, "realm server returned {}", self.status)
        }
    }
}

impl SignalClient {
    pub fn new(cfg: &crate::realm::config::RealmCfg) -> Self {
        // 配置期 `validate_tls_config` 已确认字段类型；这里按 `TlsSettings` 反序列化，
        // 失败（类型不对）退化为「无 tlsConfig」，由 https 分支给出明确错误。
        let tls = cfg
            .tls_config
            .as_ref()
            .and_then(|v| serde_json::from_value::<crate::config::TlsSettings>(v.clone()).ok());
        Self {
            scheme: cfg.scheme.clone(),
            host: cfg.host.clone(),
            port: cfg.port.clone(),
            token: cfg.token.clone(),
            tls,
        }
    }

    /// https 用的证书策略；官方用 `tlsConfig.GetTLSConfig()`（系统根 + pcs/vcn），
    /// rxray 只实现 pcs/vcn 两条（见 KNOWN-DIFF #40）。
    /// https 的策略前置检查（`new_client`/`new_server` 入口调用，让配置错误在打洞前暴露）。
    pub fn check_tls_policy(&self) -> io::Result<()> {
        self.policy().map(|_| ())
    }

    fn policy(&self) -> io::Result<crate::peer_verify::TlsClientPolicy> {
        let ts = self.tls.as_ref().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "realm: https 需要 tlsConfig 提供 pinnedPeerCertSha256 或 verifyPeerCertByName（rxray 未实现系统根校验，见 KNOWN-DIFF #40）",
            )
        })?;
        let pol = crate::peer_verify::TlsClientPolicy::from_settings(ts, Some(&self.host))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        if pol.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "realm: https 需要 tlsConfig 提供 pinnedPeerCertSha256 或 verifyPeerCertByName（rxray 未实现系统根校验，见 KNOWN-DIFF #40）",
            ));
        }
        Ok(pol)
    }

    fn hostport(&self) -> String {
        // 官方 `net.JoinHostPort(host, port)`：v6 会加括号。
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    async fn addr(&self) -> io::Result<SocketAddr> {
        let hp = self.hostport();
        let mut list = tokio::net::lookup_host(hp.clone()).await?;
        list.next().ok_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, format!("no address for {hp}"))
        })
    }

    async fn open(&self) -> io::Result<Conn> {
        if self.scheme != "http" && self.scheme != "https" {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("realm 信令不支持 scheme {}", self.scheme),
            ));
        }
        let addr = self.addr().await?;
        let conn = tokio::time::timeout(TIMEOUT, TcpStream::connect(addr))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "realm signal connect timeout"))??;
        let _ = conn.set_nodelay(true);
        if self.scheme == "https" {
            let policy = self.policy()?;
            let tls = crate::tls13::connect_policy(conn, &self.host, None, &policy, Vec::new())
                .await?;
            return Ok(Box::new(tls));
        }
        Ok(Box::new(conn))
    }

    /// 官方 `joinURLPath("v1", PathEscape(realmID), subPath)`：空片段跳过，结果以 `/` 开头。
    fn path(&self, realm_id: &str, sub_path: &str) -> String {
        let mut parts: Vec<String> = Vec::new();
        for part in [path_escape(realm_id).as_str(), sub_path] {
            let trimmed = part.trim_matches('/');
            if !trimmed.is_empty() {
                parts.push(trimmed.to_string());
            }
        }
        format!("/v1/{}", parts.join("/"))
    }

    pub async fn register(&self, realm_id: &str, addresses: &[String]) -> io::Result<Value> {
        // 官方 `addressRequest{Addresses: addrPortStrings(locals)}` → `{"addresses":[…]}`。
        self.do_json(
            "POST",
            realm_id,
            "",
            &self.token,
            Some(address_body(addresses)),
            200,
        )
        .await
    }

    pub async fn deregister(&self, realm_id: &str, session_id: &str) -> io::Result<()> {
        self.do_json("DELETE", realm_id, "", session_id, None, 204).await.map(|_| ())
    }

    pub async fn heartbeat(
        &self,
        realm_id: &str,
        session_id: &str,
        addresses: Option<&[String]>,
    ) -> io::Result<Value> {
        let body = match addresses {
            Some(a) => address_body(a),
            None => b"{}".to_vec(),
        };
        self.do_json("POST", realm_id, "heartbeat", session_id, Some(body), 200)
            .await
    }

    pub async fn connect(
        &self,
        realm_id: &str,
        addresses: &[String],
        meta: &crate::realm::punch::PunchMetadata,
    ) -> io::Result<Value> {
        let body = format!(
            "{{\"addresses\":{},\"nonce\":\"{}\",\"obfs\":\"{}\"}}",
            serde_json::to_string(addresses).unwrap_or_else(|_| "[]".to_string()),
            meta.nonce_hex(),
            meta.obfs_hex()
        );
        self.do_json("POST", realm_id, "connect", &self.token, Some(body.into_bytes()), 200)
            .await
    }

    pub async fn connect_response(
        &self,
        realm_id: &str,
        session_id: &str,
        nonce: &str,
        addresses: &[String],
    ) -> io::Result<()> {
        let sub = format!("connects/{}", path_escape(nonce));
        let body = address_body(addresses);
        self.do_json("POST", realm_id, &sub, session_id, Some(body), 204)
            .await
            .map(|_| ())
    }

    /// 官方 `Events`：200 时返回 SSE 流，否则按 `StatusError` 报错。
    pub async fn events(&self, realm_id: &str, session_id: &str) -> io::Result<EventStream> {
        let mut conn = self.open().await?;
        let path = self.path(realm_id, "events");
        conn.write_all(
            format!(
                "GET {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {session_id}\r\nAccept: text/event-stream\r\n\r\n",
                self.hostport()
            )
            .as_bytes(),
        )
        .await?;
        conn.flush().await?;
        let (status, _headers, reader) = read_head(conn).await?;
        if status != 200 {
            let mut reader = reader;
            let mut buf = Vec::new();
            let _ = read_body_limited(&mut reader, &mut buf, MAX_ERROR_BODY, false).await;
            return Err(status_error(status, &buf));
        }
        Ok(EventStream { lines: reader.lines() })
    }

    async fn do_json(
        &self,
        method: &str,
        realm_id: &str,
        sub_path: &str,
        token: &str,
        body: Option<Vec<u8>>,
        expect: u16,
    ) -> io::Result<Value> {
        let mut conn = self.open().await?;
        let path = self.path(realm_id, sub_path);
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            self.hostport()
        );
        if !token.is_empty() {
            head.push_str(&format!("Authorization: Bearer {token}\r\n"));
        }
        if let Some(b) = body.as_ref() {
            head.push_str("Content-Type: application/json\r\n");
            head.push_str(&format!("Content-Length: {}\r\n", b.len()));
        }
        head.push_str("\r\n");
        conn.write_all(head.as_bytes()).await?;
        if let Some(b) = body.as_ref() {
            conn.write_all(b).await?;
        }
        conn.flush().await?;

        let (status, headers, mut reader) = read_head(conn).await?;
        let chunked = headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked"));
        let mut buf = Vec::new();
        if status != expect {
            let _ = read_body_limited(&mut reader, &mut buf, MAX_ERROR_BODY, chunked).await;
            return Err(status_error(status, &buf));
        }
        if expect == 204 {
            return Ok(Value::Null);
        }
        read_body_limited(&mut reader, &mut buf, 16 * 1024 * 1024, chunked).await?;
        if buf.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }
}

/// 官方 `addressRequest{Addresses}` / `ConnectResponseRequest{Addresses}` 的 JSON：
/// 是对象 `{"addresses":[…]}`，不是裸数组。
fn address_body(addresses: &[String]) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({ "addresses": addresses }))
        .unwrap_or_else(|_| b"{\"addresses\":[]}".to_vec())
}

fn status_error(status: u16, body: &[u8]) -> io::Error {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let err = StatusError {
        status,
        error: v.get("error").and_then(|x| x.as_str()).unwrap_or("").to_string(),
        message: v.get("message").and_then(|x| x.as_str()).unwrap_or("").to_string(),
    };
    io::Error::new(io::ErrorKind::Other, err.to_string())
}

/// 读状态行与头部，返回 (status, headers, body reader)。
async fn read_head(
    conn: Conn,
) -> io::Result<(u16, Vec<(String, String)>, BufReader<Conn>)> {
    let mut reader = BufReader::new(conn);
    let mut line = String::new();
    tokio::time::timeout(TIMEOUT, reader.read_line(&mut line))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "realm signal read timeout"))??;
    let mut parts = line.trim_end().splitn(3, ' ');
    let _ver = parts.next().unwrap_or("");
    let code: u16 = parts
        .next()
        .unwrap_or("0")
        .parse()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad status line"))?;
    let mut headers = Vec::new();
    loop {
        let mut h = String::new();
        reader.read_line(&mut h).await?;
        let t = h.trim_end();
        if t.is_empty() {
            break;
        }
        if let Some((k, v)) = t.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok((code, headers, reader))
}

async fn read_body_limited(
    reader: &mut BufReader<Conn>,
    out: &mut Vec<u8>,
    limit: usize,
    chunked: bool,
) -> io::Result<()> {
    if chunked {
        loop {
            let mut size_line = String::new();
            reader.read_line(&mut size_line).await?;
            let hex = size_line.trim().split(';').next().unwrap_or("").trim();
            let n = usize::from_str_radix(hex, 16).unwrap_or(0);
            if n == 0 {
                break;
            }
            let mut chunk = vec![0u8; n];
            reader.read_exact(&mut chunk).await?;
            if out.len() < limit {
                out.extend_from_slice(&chunk[..chunk.len().min(limit - out.len())]);
            }
            // 跳过 CRLF
            let mut crlf = String::new();
            reader.read_line(&mut crlf).await?;
        }
        return Ok(());
    }
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        if out.len() < limit {
            out.extend_from_slice(&buf[..n.min(limit - out.len())]);
        }
        if out.len() >= limit {
            break;
        }
    }
    Ok(())
}

/// SSE 行流（官方 `EventStream`）。
pub struct EventStream {
    lines: tokio::io::Lines<BufReader<Conn>>,
}

impl EventStream {
    /// 官方 `Next`：空行作为事件边界，只认 `event: punch`；`:` 开头的注释行跳过，
    /// 多行 `data:` 用 `\n` 连接。
    pub async fn next(&mut self) -> io::Result<Option<Value>> {
        let mut event_name = String::new();
        let mut data = String::new();
        loop {
            let Some(line) = self.lines.next_line().await? else {
                return Ok(None);
            };
            if line.is_empty() {
                if event_name.is_empty() && data.is_empty() {
                    continue;
                }
                if event_name != "punch" {
                    event_name.clear();
                    data.clear();
                    continue;
                }
                return serde_json::from_str(&data)
                    .map(Some)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()));
            }
            if line.starts_with(':') {
                continue;
            }
            let Some((field, value)) = line.split_once(':') else {
                continue;
            };
            let value = value.strip_prefix(' ').unwrap_or(value);
            match field {
                "event" => event_name = value.to_string(),
                "data" => {
                    if !data.is_empty() {
                        data.push('\n');
                    }
                    data.push_str(value);
                }
                _ => {}
            }
        }
    }
}

/// Go `url.PathEscape`：除 unreserved（`A-Z a-z 0-9 - _ . ~`）与子分隔符
/// `$&+,:=@` 之外全部百分号编码。
pub fn path_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.chars() {
        let c = b as u32;
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, '-' | '_' | '.' | '~' | '$' | '&' | '+' | ',' | ':' | '=' | '@');
        if keep && c < 128 {
            out.push(b);
        } else if c < 128 {
            out.push_str(&format!("%{:02X}", c));
        } else {
            // 非 ASCII 逐字节编码
            let mut buf = [0u8; 4];
            for byte in b.encode_utf8(&mut buf).as_bytes() {
                out.push_str(&format!("%{:02X}", byte));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_join_and_escape() {
        let c = SignalClient {
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port: "9000".into(),
            token: "tok".into(),
            tls: None,
        };
        assert_eq!(c.path("myid", ""), "/v1/myid");
        assert_eq!(c.path("myid", "connect"), "/v1/myid/connect");
        // subPath 由调用方自带转义（官方 `connects/` + `url.PathEscape(nonce)`），这里不再转
        assert_eq!(c.path("a/b", "connects/n%201"), "/v1/a%2Fb/connects/n%201");
        assert_eq!(c.hostport(), "127.0.0.1:9000");
        let v6 = SignalClient { host: "::1".into(), ..c.clone() };
        assert_eq!(v6.hostport(), "[::1]:9000");
    }

    #[test]
    fn status_error_display() {
        assert_eq!(
            StatusError { status: 404, error: "not_found".into(), message: "no session".into() }
                .to_string(),
            "realm server returned 404: not_found: no session"
        );
        assert_eq!(
            StatusError { status: 401, error: String::new(), message: String::new() }.to_string(),
            "realm server returned 401"
        );
        assert_eq!(
            StatusError { status: 500, error: "x".into(), message: String::new() }.to_string(),
            "realm server returned 500: x: "
        );
    }
}
