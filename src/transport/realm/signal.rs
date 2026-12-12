//! `realm` 的 HTTP/1.1 信令客户端（官方 `http.go`）。
//!
//! 官方用 `net/http` + 默认 Transport（keep-alive）。这里用最简的「一请求一连接」
//! （`Connection: close`），语义等价，且不必维护连接池；SSE 走流式读取不关连接。
//! `realm+http` 明文直连；`realm`（https）走仓库自研 tls13 客户端，按 `tlsConfig` 的
//! `pinnedPeerCertSha256` / `verifyPeerCertByName` 校验 relay 证书（都没配时按官方用系统根，
//! 无 pin 时显式拒绝。

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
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

/// 信令通道：HTTP/1.1 的裸连接，或已握完 h2 preface 的请求发送端。
enum Transport {
    H1(Conn),
    H2(h2::client::SendRequest<Bytes>),
}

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
            write!(
                f,
                "realm server returned {}: {}: {}",
                self.status, self.error, self.message
            )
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

    /// https 用的证书策略：官方 `tlsConfig.GetTLSConfig()`（pcs/vcn，都没配时系统根）；
    /// `tlsConfig` 整个省略时官方退回 `http.DefaultClient`，同样按系统根 + SNI 验链。
    /// https 的策略前置检查（`new_client`/`new_server` 入口调用，让配置错误在打洞前暴露）。
    pub fn check_tls_policy(&self) -> io::Result<()> {
        self.policy().map(|_| ())
    }

    fn policy(&self) -> io::Result<crate::peer_verify::TlsClientPolicy> {
        let Some(ts) = self.tls.as_ref() else {
            // 官方 `NewClient`：`tlsConfig == nil` 时直接用 `http.DefaultClient`，
            // 即系统根 + SNI（IP 目标按 IP SAN 校验）。所以不配 tlsConfig 的
            // https 是合法的，不该在这里拒绝。
            return Ok(crate::peer_verify::TlsClientPolicy::with_system_roots(
                &self.host,
            ));
        };
        let mut pol = crate::peer_verify::TlsClientPolicy::from_settings(ts, Some(&self.host))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        // 官方 `GetTLSConfig()`：pcs/vcn 都不配时用系统根 + SNI 验链。
        if pol.is_empty() {
            pol = crate::peer_verify::TlsClientPolicy::with_system_roots(&self.host);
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

    /// 解析出的全部地址：官方 Go dialer 会依次尝试，只取第一个在
    /// `localhost -> [::1, 127.0.0.1]` 这类双栈解析上会连到没有监听的地址族。
    async fn addrs(&self) -> io::Result<Vec<SocketAddr>> {
        let hp = self.hostport();
        let list: Vec<SocketAddr> = tokio::net::lookup_host(hp.clone()).await?.collect();
        if list.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no address for {hp}"),
            ));
        }
        Ok(list)
    }

    /// 打开一条信令通道。https 按官方 `ForceAttemptHTTP2` 的语义先协商 ALPN：
    /// 服务端选 `h2` 就走 HTTP/2，否则回落到 HTTP/1.1（两个分支在同一个 TLS 会话里选）。
    async fn open(&self) -> io::Result<Transport> {
        if self.scheme != "http" && self.scheme != "https" {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("realm 信令不支持 scheme {}", self.scheme),
            ));
        }
        let mut conn = None;
        let mut last_err = None;
        for addr in self.addrs().await? {
            match tokio::time::timeout(TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(c)) => {
                    conn = Some(c);
                    break;
                }
                Ok(Err(e)) => last_err = Some(e),
                Err(_) => {
                    last_err = Some(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "realm signal connect timeout",
                    ))
                }
            }
        }
        let conn = conn.ok_or_else(|| {
            last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::AddrNotAvailable, "realm signal: no address")
            })
        })?;
        let _ = conn.set_nodelay(true);
        if self.scheme == "https" {
            let policy = self.policy()?;
            let tls = crate::tls13::connect_policy(
                conn,
                &self.host,
                None,
                &policy,
                vec!["h2".to_string(), "http/1.1".to_string()],
            )
            .await?;
            if tls.alpn() == Some("h2") {
                let (send, h2_conn) = h2::client::handshake(tls)
                    .await
                    .map_err(|e| io::Error::other(format!("realm/h2: handshake: {e}")))?;
                tokio::spawn(async move {
                    let _ = h2_conn.await;
                });
                return Ok(Transport::H2(send));
            }
            return Ok(Transport::H1(Box::new(tls)));
        }
        Ok(Transport::H1(Box::new(conn)))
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
        self.do_json("DELETE", realm_id, "", session_id, None, 204)
            .await
            .map(|_| ())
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
        self.do_json(
            "POST",
            realm_id,
            "connect",
            &self.token,
            Some(body.into_bytes()),
            200,
        )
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
        let path = self.path(realm_id, "events");
        let mut conn = match self.open().await? {
            Transport::H1(c) => c,
            Transport::H2(mut send) => {
                let uri = self.uri(&path);
                let mut rb = http::Request::builder()
                    .method("GET")
                    .uri(uri.clone())
                    .header("authorization", format!("Bearer {session_id}"))
                    .header("accept", "text/event-stream");
                if let Some(host) = uri_authority(&uri) {
                    rb = rb.header("host", host);
                }
                let req = rb.body(()).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("realm/h2: events: {e}"),
                    )
                })?;
                let (resp, _) = send.send_request(req, true).map_err(h2_send_err)?;
                let resp = tokio::time::timeout(TIMEOUT, resp)
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "realm/h2: events timeout")
                    })?
                    .map_err(|e| io::Error::other(format!("realm/h2: events: {e}")))?;
                let status = resp.status().as_u16();
                if status != 200 {
                    let body = read_h2_body(resp.into_body(), MAX_ERROR_BODY).await;
                    return Err(status_error(status, &body));
                }
                return Ok(EventStream {
                    src: SseSource::H2 {
                        body: resp.into_body(),
                        buf: Vec::new(),
                    },
                });
            }
        };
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
            let _ = read_body_limited(&mut reader, &mut buf, MAX_ERROR_BODY, false, None).await;
            return Err(status_error(status, &buf));
        }
        Ok(EventStream {
            src: SseSource::H1(reader.lines()),
        })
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
        let path = self.path(realm_id, sub_path);
        let mut conn = match self.open().await? {
            Transport::H1(c) => c,
            Transport::H2(send) => {
                return self
                    .do_json_h2(send, method, &path, token, body, expect)
                    .await
            }
        };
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
        let chunked = headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        });
        // 官方 `net/http` 默认 keep-alive：有 `Content-Length` 就按它精确读，
        // 不能等到 EOF（对端不关连接时永远等不到）。
        let content_len: Option<usize> = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .and_then(|(_, v)| v.trim().parse().ok());
        let mut buf = Vec::new();
        if status != expect {
            let _ = read_body_limited(&mut reader, &mut buf, MAX_ERROR_BODY, chunked, content_len)
                .await;
            return Err(status_error(status, &buf));
        }
        if expect == 204 {
            return Ok(Value::Null);
        }
        read_body_limited(
            &mut reader,
            &mut buf,
            16 * 1024 * 1024,
            chunked,
            content_len,
        )
        .await?;
        if buf.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }

    fn uri(&self, path: &str) -> String {
        format!("{}://{}{}", self.scheme, self.hostport(), path)
    }

    /// HTTP/2 版本的 `do_json`：一次请求一条 stream（官方 net/http 在 h2 上默认单 stream 请求）。
    async fn do_json_h2(
        &self,
        mut send: h2::client::SendRequest<Bytes>,
        method: &str,
        path: &str,
        token: &str,
        body: Option<Vec<u8>>,
        expect: u16,
    ) -> io::Result<Value> {
        let uri = self.uri(path);
        let mut rb = http::Request::builder().method(method).uri(uri.clone());
        if let Some(auth) = uri_authority(&uri) {
            rb = rb.header("host", auth);
        }
        if !token.is_empty() {
            rb = rb.header("authorization", format!("Bearer {token}"));
        }
        if let Some(b) = body.as_ref() {
            rb = rb
                .header("content-type", "application/json")
                .header("content-length", b.len());
        }
        let (end_of_stream, payload) = match body.as_ref() {
            None => (true, Bytes::new()),
            Some(b) => (false, Bytes::from(b.clone())),
        };
        let req = rb.body(()).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("realm/h2: {method} {path}: {e}"),
            )
        })?;
        let (resp, mut body_send) = send.send_request(req, end_of_stream).map_err(h2_send_err)?;
        if !end_of_stream {
            body_send.send_data(payload, true).map_err(h2_send_err)?;
        }
        let resp = tokio::time::timeout(TIMEOUT, resp)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "realm/h2: response timeout"))?
            .map_err(|e| io::Error::other(format!("realm/h2: {method} {path}: {e}")))?;
        let status = resp.status().as_u16();
        if status != expect {
            let body = read_h2_body(resp.into_body(), MAX_ERROR_BODY).await;
            return Err(status_error(status, &body));
        }
        if expect == 204 {
            return Ok(Value::Null);
        }
        let buf = read_h2_body(resp.into_body(), 16 * 1024 * 1024).await;
        if buf.is_empty() {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    }
}

fn h2_send_err(e: h2::Error) -> io::Error {
    io::Error::other(format!("realm/h2: {e}"))
}

/// h2 请求的 `:authority`（`scheme://host:port/path` 里的 host:port）。
fn uri_authority(uri: &str) -> Option<String> {
    let rest = uri.split_once("://")?.1;
    let auth = rest.split('/').next()?.to_string();
    (!auth.is_empty()).then_some(auth)
}

/// 读完一条 h2 响应体的全部 DATA 帧（超过 `limit` 的部分丢弃，与 h1 的限额语义一致）。
async fn read_h2_body(mut body: h2::RecvStream, limit: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(chunk) = body.data().await {
        let Ok(d) = chunk else { break };
        let n = d.len().min(limit.saturating_sub(out.len()));
        out.extend_from_slice(&d[..n]);
        if out.len() >= limit {
            break;
        }
    }
    out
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
        error: v
            .get("error")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
        message: v
            .get("message")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string(),
    };
    io::Error::other(err.to_string())
}

/// 读状态行与头部，返回 (status, headers, body reader)。
async fn read_head(conn: Conn) -> io::Result<(u16, Vec<(String, String)>, BufReader<Conn>)> {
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
    content_len: Option<usize>,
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
    if let Some(total) = content_len {
        let mut rest = total.min(limit);
        let mut buf = [0u8; 8192];
        while rest > 0 {
            let n = reader.read(&mut buf[..rest.min(8192)]).await?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n]);
            rest -= n;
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

/// SSE 行流（官方 `EventStream`）：h1 直接按行读，h2 从 DATA 帧里切行。
pub struct EventStream {
    src: SseSource,
}

enum SseSource {
    H1(tokio::io::Lines<BufReader<Conn>>),
    H2 { body: h2::RecvStream, buf: Vec<u8> },
}

impl SseSource {
    async fn next_line(&mut self) -> io::Result<Option<String>> {
        match self {
            SseSource::H1(lines) => lines.next_line().await,
            SseSource::H2 { body, buf } => loop {
                if let Some(pos) = buf.iter().position(|b| *b == b'\n') {
                    let mut line: Vec<u8> = buf.drain(..=pos).collect();
                    line.pop();
                    if line.last() == Some(&b'\r') {
                        line.pop();
                    }
                    return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
                }
                match body.data().await {
                    Some(Ok(d)) => buf.extend_from_slice(&d),
                    Some(Err(e)) => return Err(io::Error::other(format!("realm/h2 sse: {e}"))),
                    None => {
                        if buf.is_empty() {
                            return Ok(None);
                        }
                        let line = std::mem::take(buf);
                        return Ok(Some(String::from_utf8_lossy(&line).into_owned()));
                    }
                }
            },
        }
    }
}

impl EventStream {
    /// 官方 `Next`：空行作为事件边界，只认 `event: punch`；`:` 开头的注释行跳过，
    /// 多行 `data:` 用 `\n` 连接。
    pub async fn next(&mut self) -> io::Result<Option<Value>> {
        let mut event_name = String::new();
        let mut data = String::new();
        loop {
            let Some(line) = self.src.next_line().await? else {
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
            || matches!(
                b,
                '-' | '_' | '.' | '~' | '$' | '&' | '+' | ',' | ':' | '=' | '@'
            );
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
    fn https_without_tls_config_uses_system_roots() {
        // 官方 `realm/http.go` 的 `NewClient`：tlsConfig 为 nil 就用 `http.DefaultClient`，
        // 不报错。所以 `check_tls_policy` 对没有 tlsConfig 的 https 必须 Ok。
        let c = SignalClient {
            scheme: "https".into(),
            host: "realm.example.com".into(),
            port: "443".into(),
            token: "tok".into(),
            tls: None,
        };
        assert!(c.check_tls_policy().is_ok());
        let pol = c.policy().unwrap();
        assert!(pol.pcs.is_empty() && pol.vcn.is_empty(), "没有 pin/vcn");
        assert!(pol.system_roots.is_some(), "退回系统根验链");
    }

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
        let v6 = SignalClient {
            host: "::1".into(),
            ..c.clone()
        };
        assert_eq!(v6.hostport(), "[::1]:9000");
    }

    #[test]
    fn status_error_display() {
        assert_eq!(
            StatusError {
                status: 404,
                error: "not_found".into(),
                message: "no session".into()
            }
            .to_string(),
            "realm server returned 404: not_found: no session"
        );
        assert_eq!(
            StatusError {
                status: 401,
                error: String::new(),
                message: String::new()
            }
            .to_string(),
            "realm server returned 401"
        );
        assert_eq!(
            StatusError {
                status: 500,
                error: "x".into(),
                message: String::new()
            }
            .to_string(),
            "realm server returned 500: x: "
        );
    }

    /// https + h2：自签证书 + `pinnedPeerCertSha256`，服务端只开 h2（`allowHTTP1=false` 等价），
    /// 覆盖注册 / `connects/<nonce>` 204 / SSE 事件三条路径。
    #[tokio::test]
    async fn https_h2_negotiates_and_serves_sse() {
        use crate::tls_cert::ServerCert;
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "localhost");
        let cert = params.self_signed(&key).unwrap();
        let der = cert.der().to_vec();
        let pin = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(&der))
        };
        let dir = std::env::temp_dir().join(format!("rxray-realm-h2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let crt = dir.join("t.crt");
        let keyf = dir.join("t.key");
        std::fs::write(&crt, cert.pem()).unwrap();
        std::fs::write(&keyf, key.serialize_pem()).unwrap();
        let server_cert = ServerCert::load(crt.to_str().unwrap(), keyf.to_str().unwrap()).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let auth = crate::tls13_server::RealityServerParams {
            http_obfs: false,
            private_key: x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng),
            short_ids: vec![],
            server_names: vec![],
            dest: "127.0.0.1:1".into(),
            max_time_diff_secs: 60,
            cert: std::sync::Arc::new(crate::cert::RealityCert::generate().unwrap()),
            tls_cert: Some(server_cert),
            ws: None,
            plain: false,
            httpupgrade: None,
            xhttp: false,
            xhttp_h2: false,
            grpc: None,
            alpn: vec!["h2".into()],
            curve_groups: Vec::new(),
            trusted_xff: Vec::new(),
            tcp_masks: Vec::new(),
        };
        let auth = std::sync::Arc::new(auth);
        tokio::spawn(async move {
            loop {
                let Ok((sock, _)) = listener.accept().await else {
                    return;
                };
                let auth = auth.clone();
                tokio::spawn(async move {
                    let crate::tls13_server::Accepted::Proxy(tls) =
                        crate::tls13_server::accept(sock, auth.as_ref())
                            .await
                            .unwrap()
                    else {
                        panic!("realm/h2 test: TLS handshake failed");
                    };
                    let mut conn = h2::server::handshake(tls).await.unwrap();
                    // SSE 流要一直挂着：把 SendStream 存起来，别在循环末尾 drop（drop 会 RST_STREAM）。
                    let mut sse_keepalive: Vec<h2::SendStream<Bytes>> = Vec::new();
                    while let Some(Ok((req, mut respond))) = conn.accept().await {
                        let method = req.method().as_str().to_string();
                        let path = req.uri().path().to_string();
                        if path.ends_with("/events") {
                            assert_eq!(path, "/v1/r1/events");
                            let mut send = respond
                                .send_response(
                                    http::Response::builder()
                                        .status(200)
                                        .header("content-type", "text/event-stream")
                                        .body(())
                                        .unwrap(),
                                    false,
                                )
                                .unwrap();
                            let frame = b"event: punch\ndata: {\"nonce\":\"aa\",\"address\":\"1.2.3.4:5\",\"obfs\":\"bb\"}\n\n";
                            send.send_data(Bytes::from_static(&frame[..]) as Bytes, false)
                                .unwrap();
                            sse_keepalive.push(send);
                            continue;
                        }
                        let (status, body) = if method == "POST" && path == "/v1/r1" {
                            (200, "{\"sessionId\":\"s1\"}".to_string())
                        } else if method == "POST" && path.starts_with("/v1/r1/connects/") {
                            (204, String::new())
                        } else {
                            (404, "{\"error\":\"not_found\"}".to_string())
                        };
                        let mut send = respond
                            .send_response(
                                http::Response::builder()
                                    .status(status)
                                    .header("content-type", "application/json")
                                    .body(())
                                    .unwrap(),
                                false,
                            )
                            .unwrap();
                        send.send_data(Bytes::from(body), true).unwrap();
                    }
                });
            }
        });

        let ts: crate::config::TlsSettings = serde_json::from_value(serde_json::json!({
            "pinnedPeerCertSha256": pin,
        }))
        .unwrap();
        let c = SignalClient {
            scheme: "https".into(),
            host: "localhost".into(),
            port: port.to_string(),
            token: "tok".into(),
            tls: Some(ts),
        };
        let reg = c.register("r1", &[]).await.expect("h2 register");
        assert_eq!(reg.get("sessionId").and_then(|v| v.as_str()), Some("s1"));
        c.connect_response("r1", "s1", "abc", &[])
            .await
            .expect("h2 204");
        let mut events = c.events("r1", "s1").await.expect("h2 sse");
        let ev = events.next().await.expect("sse read").expect("one event");
        assert_eq!(ev.get("nonce").and_then(|v| v.as_str()), Some("aa"));
    }

    /// https 但 relay 只支持 HTTP/1.1 时必须回落（官方 `AttemptHTTP2` 允许 h1 服务端）。
    #[tokio::test]
    async fn https_falls_back_to_h1_when_alpn_has_no_h2() {
        use crate::tls_cert::ServerCert;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let pin = {
            use sha2::Digest;
            hex::encode(sha2::Sha256::digest(cert.der()))
        };
        let dir = std::env::temp_dir().join(format!("rxray-realm-h1-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let crt = dir.join("t.crt");
        let keyf = dir.join("t.key");
        std::fs::write(&crt, cert.pem()).unwrap();
        std::fs::write(&keyf, key.serialize_pem()).unwrap();
        let server_cert = ServerCert::load(crt.to_str().unwrap(), keyf.to_str().unwrap()).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let auth = std::sync::Arc::new(crate::tls13_server::RealityServerParams {
            http_obfs: false,
            private_key: x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng),
            short_ids: vec![],
            server_names: vec![],
            dest: "127.0.0.1:1".into(),
            max_time_diff_secs: 60,
            cert: std::sync::Arc::new(crate::cert::RealityCert::generate().unwrap()),
            tls_cert: Some(server_cert),
            ws: None,
            plain: false,
            httpupgrade: None,
            xhttp: false,
            xhttp_h2: false,
            grpc: None,
            alpn: vec!["http/1.1".into()],
            curve_groups: Vec::new(),
            trusted_xff: Vec::new(),
            tcp_masks: Vec::new(),
        });
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let crate::tls13_server::Accepted::Proxy(mut tls) =
                crate::tls13_server::accept(sock, auth.as_ref())
                    .await
                    .unwrap()
            else {
                panic!("realm/h1 test: TLS handshake failed");
            };
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                tls.read_exact(&mut b).await.unwrap();
                head.push(b[0]);
            }
            let text = String::from_utf8_lossy(&head).to_string();
            assert!(text.starts_with("POST /v1/r1 HTTP/1.1"), "{text}");
            let body = b"{\"ok\":true}";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            tls.write_all(resp.as_bytes()).await.unwrap();
            tls.write_all(body).await.unwrap();
            tls.flush().await.unwrap();
        });

        let ts: crate::config::TlsSettings =
            serde_json::from_value(serde_json::json!({ "pinnedPeerCertSha256": pin })).unwrap();
        let c = SignalClient {
            scheme: "https".into(),
            host: "localhost".into(),
            port: port.to_string(),
            token: "tok".into(),
            tls: Some(ts),
        };
        let v = c.register("r1", &[]).await.expect("h1 fallback register");
        assert_eq!(v.get("ok").and_then(|x| x.as_bool()), Some(true));
    }

    /// 官方 `GetTLSConfig()`：realm 的 https 在没配 pcs/vcn 时用**系统根**验链。
    /// 这里直接验 TLS 层：CA 一致握手成功、换一条无关 CA 必须失败。
    #[tokio::test]
    async fn https_uses_system_roots_when_no_pin() {
        use crate::tls_cert::ServerCert;
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa};
        fn make_ca(cn: &str) -> (rcgen::KeyPair, rcgen::Certificate) {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut p = CertificateParams::new(vec![]).unwrap();
            p.distinguished_name.push(DnType::CommonName, cn);
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let cert = p.self_signed(&key).unwrap();
            (key, cert)
        }
        let (ca_key, ca) = make_ca("rxray-realm-ca");
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["localhost".to_string()])
            .unwrap()
            .signed_by(&leaf_key, &ca, &ca_key)
            .unwrap();

        let dir = std::env::temp_dir().join(format!("rxray-realm-ca-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let crt = dir.join("leaf.crt");
        let keyf = dir.join("leaf.key");
        std::fs::write(&crt, leaf.pem()).unwrap();
        std::fs::write(&keyf, leaf_key.serialize_pem()).unwrap();
        let server_cert = ServerCert::load(crt.to_str().unwrap(), keyf.to_str().unwrap()).unwrap();

        for (idx, trust_own_ca) in [true, false].into_iter().enumerate() {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let auth = std::sync::Arc::new(crate::tls13_server::RealityServerParams {
                http_obfs: false,
                private_key: x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng),
                short_ids: vec![],
                server_names: vec![],
                dest: "127.0.0.1:1".into(),
                max_time_diff_secs: 60,
                cert: std::sync::Arc::new(crate::cert::RealityCert::generate().unwrap()),
                tls_cert: Some(server_cert.clone()),
                ws: None,
                plain: false,
                httpupgrade: None,
                xhttp: false,
                xhttp_h2: false,
                grpc: None,
                alpn: vec![],
                curve_groups: Vec::new(),
                trusted_xff: Vec::new(),
                tcp_masks: Vec::new(),
            });
            tokio::spawn(async move {
                let (sock, _) = listener.accept().await.unwrap();
                let _ = crate::tls13_server::accept(sock, auth.as_ref()).await;
            });

            let mut roots = rustls::RootCertStore::empty();
            let trust = if trust_own_ca {
                ca.der().clone()
            } else {
                let (_, other) = make_ca(&format!("rxray-other-{idx}"));
                other.der().clone()
            };
            roots.add(trust).unwrap();
            let pol =
                crate::peer_verify::TlsClientPolicy::with_system_roots_from("localhost", roots);
            let sock = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .unwrap();
            let res = crate::tls13::connect_policy(sock, "localhost", None, &pol, vec![]).await;
            if trust_own_ca {
                res.expect("CA-signed leaf must pass system-root verification");
            } else {
                let err = res.err().expect("unknown CA must be rejected").to_string();
                assert!(
                    err.contains("x509: certificate signed by unknown authority"),
                    "{err}"
                );
            }
        }
    }

    #[test]
    fn uri_authority_extracts_host_port() {
        assert_eq!(
            uri_authority("https://api.example.com:8443/v1/x"),
            Some("api.example.com:8443".to_string())
        );
        assert_eq!(
            uri_authority("http://127.0.0.1:9000"),
            Some("127.0.0.1:9000".to_string())
        );
        assert_eq!(
            uri_authority("http://[::1]:9000/path"),
            Some("[::1]:9000".to_string())
        );
        assert_eq!(uri_authority("not-a-url"), None);
        // 空 authority（scheme 后直接是路径）→ None
        assert_eq!(uri_authority("http:///onlypath"), None);
    }

    #[test]
    fn address_body_is_object_array() {
        let body = address_body(&["1.2.3.4:443".into(), "[::1]:80".into()]);
        let v: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["addresses"][0], "1.2.3.4:443");
        assert_eq!(v["addresses"][1], "[::1]:80");

        let empty = address_body(&[]);
        assert_eq!(String::from_utf8(empty).unwrap(), r#"{"addresses":[]}"#);

        // 引号/反斜杠等特殊字符必须正确转义
        let special = address_body(&[r#"a"b\c"#.to_string()]);
        let v2: Value = serde_json::from_slice(&special).unwrap();
        assert_eq!(v2["addresses"][0], r#"a"b\c"#);
    }

    #[test]
    fn uri_joins_scheme_host_port_path() {
        let c = SignalClient {
            scheme: "https".into(),
            host: "api.example.com".into(),
            port: "8443".into(),
            token: "t".into(),
            tls: None,
        };
        assert_eq!(c.uri("/v1/x"), "https://api.example.com:8443/v1/x");
        let v6 = SignalClient {
            host: "::1".into(),
            ..c.clone()
        };
        assert_eq!(v6.uri("/v1"), "https://[::1]:8443/v1");
    }

    #[test]
    fn status_error_parses_json_body() {
        let e = status_error(404, br#"{"error":"not_found","message":"no session"}"#);
        let msg = e.to_string();
        assert!(msg.contains("404"));
        assert!(msg.contains("not_found"));
        assert!(msg.contains("no session"));

        // 非 JSON body 兜底为空字段，不 panic
        let e2 = status_error(500, b"not json");
        assert!(e2.to_string().contains("500"));

        // 缺 error/message 字段
        let e3 = status_error(401, b"{}");
        assert!(e3.to_string().contains("401"));
    }

    #[test]
    fn path_escape_official_semantics() {
        assert_eq!(path_escape("abc-_.~123"), "abc-_.~123");
        assert_eq!(path_escape("a/b c?%"), "a%2Fb%20c%3F%25");
        assert_eq!(path_escape(""), "");
        // 非 ASCII 逐 UTF-8 字节编码（“中” = E4 B8 AD）
        assert_eq!(path_escape("中"), "%E4%B8%AD");
        // 保留的子分隔符不转义
        assert_eq!(path_escape("a$&+,:=@"), "a$&+,:=@");
    }
}
