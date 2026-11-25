//! `xdns` 的 DoH resolver（对应官方 `resolver_doh.go`）。
//!
//! 官方用 `http.Client`：`ForceAttemptHTTP2`（协商不到 h2 时回落到 HTTP/1.1），
//! 或当 `tlsConfig.nextProtocol == ["h3"]` 时改用 `http3.Transport`；每个 `worker` 一条
//! 协程从 `sendCh` 取查询做 POST。本仓 h2 / HTTP/1.1 / h3 三条路径都实现（h3 用仓内
//! quinn + h3 栈，`http://` 仍显式拒绝，见 KNOWN-DIFF #44）。与官方一致的细节：
//! `worker < 1` 报 `invalid worker`、缺 `tlsConfig` 报 `empty tls config`、
//! `429` 按 `Retry-After` 冷却期间丢包、非 200 视为失败、应答体最多读 4096 字节。

use std::{
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use bytes::{Buf as _, Bytes};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use crate::peer_verify::TlsClientPolicy;

/// 官方 `pool4K`：单条应答体上限 4096。
const MAX_BODY: usize = 4096;

/// 一个 DoH resolver：把业务包 POST 到 `url`，把应答体交回客户端。
/// 官方是「一条 `sendCh` + N 个 worker 抢」，这里等价地给每个 worker 一条队列并轮询投递。
pub struct DohResolver {
    addr: SocketAddr,
    senders: Vec<mpsc::UnboundedSender<Vec<u8>>>,
    next: AtomicUsize,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
}

impl std::fmt::Debug for DohResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DohResolver")
            .field("addr", &self.addr)
            .field("workers", &self.senders.len())
            .finish()
    }
}

impl DohResolver {
    /// 官方 `NewDOHResolver`：先校验 `worker` 与 `tlsConfig`，再按 `nextProtocol` 选 h3/h2。
    /// 本仓只实现 h2 路径（DoH 服务端基本都支持 h2）。
    pub async fn connect(
        url: &str,
        tls: Option<&serde_json::Value>,
        worker: i32,
    ) -> io::Result<Self> {
        if worker < 1 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid worker"));
        }
        let Some(tls) = tls else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty tls config (xdns DoH 需要 tlsConfig，见 KNOWN-DIFF #44)",
            ));
        };
        let uri: http::Uri = url.parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("xdns: bad DoH url {url}: {e}"),
            )
        })?;
        if uri.scheme_str() != Some("https") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "xdns: DoH url must be https:// (rxray 不支持 http://，见 KNOWN-DIFF #44)",
            ));
        }
        let host = uri
            .host()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "xdns: DoH url missing host"))?
            .to_string();
        let port = uri.port_u16().unwrap_or(443);
        // 官方只在 `nextProtocol == ["h3"]` 时才走 http3.Transport，其余走 h2 / h1.1。
        let h3 = tls
            .get("nextProtocol")
            .and_then(|v| v.as_array())
            .map(|np| {
                let list: Vec<&str> = np.iter().filter_map(|v| v.as_str()).collect();
                list.len() == 1 && list[0] == "h3"
            })
            .unwrap_or(false);
        let settings: crate::config::TlsSettings = serde_json::from_value(tls.clone())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("xdns: tlsConfig: {e}")))?;
        let policy = TlsClientPolicy::from_settings(&settings, Some(&host))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let addr = tokio::net::lookup_host((host.as_str(), port))
            .await?
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "xdns: no DoH address"))?;

        let (resp_tx, resp_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let retry_at = Arc::new(Mutex::new(Instant::now()));
        let mut senders = Vec::with_capacity(worker as usize);
        for _ in 0..worker {
            let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
            senders.push(tx);
            let uri = uri.clone();
            let host = host.clone();
            let policy = policy.clone();
            let resp_tx = resp_tx.clone();
            let retry_at = retry_at.clone();
            tokio::spawn(async move {
                if h3 {
                    worker_loop_h3(uri, host, addr, policy, retry_at, resp_tx, rx).await;
                } else {
                    worker_loop(uri, host, addr, policy, retry_at, resp_tx, rx).await;
                }
            });
        }
        Ok(Self { addr, senders, next: AtomicUsize::new(0), rx: tokio::sync::Mutex::new(resp_rx) })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// 官方 `Send`：关闭后静默丢包；这里队列关闭同样静默丢弃。
    pub fn send(&self, wire: &[u8]) {
        if self.senders.is_empty() {
            return;
        }
        let idx = self.next.fetch_add(1, Ordering::Relaxed) % self.senders.len();
        let _ = self.senders[idx].send(wire.to_vec());
    }

    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut guard = self.rx.lock().await;
        let v = guard
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "resolver closed"))?;
        let n = v.len().min(buf.len());
        buf[..n].copy_from_slice(&v[..n]);
        Ok(n)
    }
}

async fn worker_loop(
    uri: http::Uri,
    host: String,
    addr: SocketAddr,
    policy: TlsClientPolicy,
    retry_at: Arc<Mutex<Instant>>,
    resp: mpsc::UnboundedSender<Vec<u8>>,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
) {
    // 官方 `http.Client` 会复用连接（keep-alive）。这里 h2 在 worker 内保持一条会话，
    // 出错就丢弃重连；协商不到 h2 时回落到 HTTP/1.1（一次查询一条连接，
    // 与官方的连接池语义等价但更简单，见 KNOWN-DIFF #44）。
    let mut session: Option<h2::client::SendRequest<Bytes>> = None;
    let mut h1 = false;
    while let Some(p) = rx.recv().await {
        if cooling(&retry_at) {
            // 官方 `cooldown` 期间直接 `continue`（查询被丢掉）。
            continue;
        }
        let body = if h1 {
            post_h1(&addr, &host, &policy, &uri, &p, &retry_at).await
        } else if session.is_none() {
            match dial(&addr, &host, &policy).await {
                Ok(Dial::H2(s)) => {
                    session = Some(s);
                    let send = session.as_ref().expect("session").clone();
                    post(send, &uri, &p, &retry_at).await
                }
                Ok(Dial::H1) => {
                    h1 = true;
                    post_h1(&addr, &host, &policy, &uri, &p, &retry_at).await
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            }
        } else {
            let send = session.as_ref().expect("session").clone();
            post(send, &uri, &p, &retry_at).await
        };
        match body {
            Ok(body) => {
                if !body.is_empty() && resp.send(body).is_err() {
                    return;
                }
            }
            Err(_) => {
                // h2 会话出错就丢弃重连；h1.1 本来就是一次一连接，无需处理。
                session = None;
            }
        }
    }
}

fn cooling(retry_at: &Arc<Mutex<Instant>>) -> bool {
    retry_at
        .lock()
        .map(|g| Instant::now() < *g)
        .unwrap_or(false)
}

enum Dial {
    H2(h2::client::SendRequest<Bytes>),
    H1,
}

/// 官方 `http.Transport{ForceAttemptHTTP2: true}`：先按 h2 协商，协商不到就回落 HTTP/1.1。
/// rxray 把 `h2` 与 `http/1.1` 一起放进 ALPN，再按服务端回的那一个决定走哪条路径。
async fn dial(
    addr: &SocketAddr,
    host: &str,
    policy: &TlsClientPolicy,
) -> io::Result<Dial> {
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    let tls = crate::tls13::connect_policy(
        tcp,
        host,
        None,
        policy,
        vec!["h2".to_string(), "http/1.1".to_string()],
    )
    .await?;
    if tls.alpn() != Some("h2") {
        return Ok(Dial::H1);
    }
    let (send, conn) = h2::client::handshake(tls)
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xdns: DoH h2 handshake: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(Dial::H2(send))
}

/// HTTP/1.1 回落路径：一请求一连接（`Connection: close`），支持 `content-length` /
/// `transfer-encoding: chunked` 两种应答体，最多读 4096 字节。
async fn post_h1(
    addr: &SocketAddr,
    host: &str,
    policy: &TlsClientPolicy,
    uri: &http::Uri,
    p: &[u8],
    retry_at: &Arc<Mutex<Instant>>,
) -> io::Result<Vec<u8>> {
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    let stream = crate::tls13::connect_policy(tcp, host, None, policy, vec!["http/1.1".to_string()])
        .await?;
    h1_request(stream, host, uri, p, retry_at).await
}

/// HTTP/1.1 请求本体（与传输层解耦，便于单测用明文 TCP 驱动）。
async fn h1_request<S>(
    stream: S,
    host: &str,
    uri: &http::Uri,
    p: &[u8],
    retry_at: &Arc<Mutex<Instant>>,
) -> io::Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut io = BufReader::new(stream);
    let target = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let authority = match uri.port() {
        Some(port) => format!("{}:{}", uri.host().unwrap_or(host), port),
        None => uri.host().unwrap_or(host).to_string(),
    };
    let head = format!(
        "POST {target} HTTP/1.1\r\nhost: {authority}\r\naccept: application/dns-message\r\ncontent-type: application/dns-message\r\nuser-agent: \r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        p.len()
    );
    AsyncWriteExt::write_all(&mut io, head.as_bytes()).await?;
    AsyncWriteExt::write_all(&mut io, p).await?;
    AsyncWriteExt::flush(&mut io).await?;

    let mut line = String::new();
    AsyncBufReadExt::read_line(&mut io, &mut line).await?;
    let status: u16 = line
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| io_status("xdns: DoH bad status line"))?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut retry_after: Option<u64> = None;
    loop {
        line.clear();
        AsyncBufReadExt::read_line(&mut io, &mut line).await?;
        let l = line.trim_end_matches(['\r', '\n']);
        if l.is_empty() {
            break;
        }
        let Some((k, v)) = l.split_once(':') else { continue };
        let k = k.to_ascii_lowercase();
        let v = v.trim();
        match k.as_str() {
            "content-length" => content_length = v.parse().ok(),
            "transfer-encoding" if v.to_ascii_lowercase().contains("chunked") => chunked = true,
            "retry-after" => retry_after = v.parse().ok(),
            _ => {}
        }
    }
    if status == 429 {
        if let Some(secs) = retry_after {
            if let Ok(mut g) = retry_at.lock() {
                *g = Instant::now() + Duration::from_secs(secs);
            }
        }
        return Err(io_status(&format!("xdns: DoH code {status}")));
    }
    if status != 200 {
        return Err(io_status(&format!("xdns: DoH code {status}")));
    }
    let mut out = Vec::with_capacity(MAX_BODY);
    if chunked {
        loop {
            line.clear();
            AsyncBufReadExt::read_line(&mut io, &mut line).await?;
            let size = usize::from_str_radix(line.trim(), 16).unwrap_or(0);
            if size == 0 {
                break;
            }
            let mut chunk = vec![0u8; size];
            AsyncReadExt::read_exact(&mut io, &mut chunk).await?;
            let room = MAX_BODY.saturating_sub(out.len());
            out.extend_from_slice(&chunk[..chunk.len().min(room)]);
            if out.len() >= MAX_BODY {
                break;
            }
            line.clear();
            AsyncBufReadExt::read_line(&mut io, &mut line).await?;
        }
    } else if let Some(n) = content_length {
        let mut rest = n;
        while rest > 0 && out.len() < MAX_BODY {
            let take = rest.min(MAX_BODY - out.len());
            let mut chunk = vec![0u8; take];
            AsyncReadExt::read_exact(&mut io, &mut chunk).await?;
            out.extend_from_slice(&chunk);
            rest -= take;
        }
    } else {
        loop {
            let room = MAX_BODY.saturating_sub(out.len());
            if room == 0 {
                break;
            }
            let mut chunk = vec![0u8; room.min(1024)];
            let n = AsyncReadExt::read(&mut io, &mut chunk).await?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
    }
    Ok(out)
}

/// h3 的 `SendRequest` 不可 Clone 且需要串行化发送，用互斥包一层。
type H3Send = Arc<tokio::sync::Mutex<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>>;

/// `nextProtocol == ["h3"]` 时的 worker：与官方 `http3.Transport` 一样在 worker 内
/// 常驻一条 QUIC 连接（0-RTT 不做），失败丢弃重连。
async fn worker_loop_h3(
    uri: http::Uri,
    host: String,
    addr: SocketAddr,
    policy: TlsClientPolicy,
    retry_at: Arc<Mutex<Instant>>,
    resp: mpsc::UnboundedSender<Vec<u8>>,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
) {
    let mut session: Option<(H3Send, quinn::Connection, quinn::Endpoint)> = None;
    while let Some(p) = rx.recv().await {
        if cooling(&retry_at) {
            continue;
        }
        if session.is_none() {
            match dial_h3(&addr, &host, &policy).await {
                Ok(s) => session = Some(s),
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            }
        }
        let (send, _conn, _endpoint) = session.as_ref().expect("h3 session");
        match post_h3(send.clone(), &uri, &p, &retry_at).await {
            Ok(body) => {
                if !body.is_empty() && resp.send(body).is_err() {
                    return;
                }
            }
            Err(_) => session = None,
        }
    }
}

/// QUIC + h3 建连：证书策略仍走 `TlsClientPolicy`（pcs / vcn，官方 `tlsConfig` 同源）。
async fn dial_h3(
    addr: &SocketAddr,
    host: &str,
    policy: &TlsClientPolicy,
) -> io::Result<(H3Send, quinn::Connection, quinn::Endpoint)> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xdns: DoH h3 tls: {e}")))?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    tls.dangerous()
        .set_certificate_verifier(policy.verifier(provider.clone()));
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("xdns: DoH h3 tls: {e}")))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    cfg.transport_config(Arc::new(quinn::TransportConfig::default()));

    let bind: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().expect("v6 bind")
    } else {
        "0.0.0.0:0".parse().expect("v4 bind")
    };
    let mut endpoint = quinn::Endpoint::client(bind)?;
    endpoint.set_default_client_config(cfg);
    let conn = endpoint
        .connect(*addr, host)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xdns: DoH h3 connect: {e}")))?
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xdns: DoH h3 handshake: {e}")))?;
    let (h3_conn, send) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xdns: DoH h3 client: {e}")))?;
    // h3 连接对象必须一直活着（它自带驱动，drop 会拆掉控制流）；endpoint 由调用方持有，
    // 连接重建时会一起丢弃（否则 UDP socket 泄漏）。
    std::mem::forget(h3_conn);
    Ok((Arc::new(tokio::sync::Mutex::new(send)), conn, endpoint))
}

/// 一次 h3 DoH 查询：POST + 请求体 + 读应答体（同样截断到 4096）。
async fn post_h3(
    send: H3Send,
    uri: &http::Uri,
    p: &[u8],
    retry_at: &Arc<Mutex<Instant>>,
) -> io::Result<Vec<u8>> {
    let req = http::Request::builder()
        .method("POST")
        .uri(uri.clone())
        .header("accept", "application/dns-message")
        .header("content-type", "application/dns-message")
        .header("user-agent", "")
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("xdns: DoH h3 request: {e}")))?;
    let stream = {
        let mut guard = send.lock().await;
        guard
            .send_request(req)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xdns: DoH h3 send: {e}")))?
    };
    let (mut tx, mut recv) = stream.split();
    tx.send_data(Bytes::from(p.to_vec()))
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xdns: DoH h3 body: {e}")))?;
    tx.finish()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xdns: DoH h3 finish: {e}")))?;
    let resp = recv
        .recv_response()
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xdns: DoH h3 response: {e}")))?;
    match resp.status() {
        http::StatusCode::OK => {}
        other => {
            if other == http::StatusCode::TOO_MANY_REQUESTS {
                if let Some(secs) = resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.trim().parse::<u64>().ok())
                {
                    if let Ok(mut g) = retry_at.lock() {
                        *g = Instant::now() + Duration::from_secs(secs);
                    }
                }
            }
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("xdns: DoH code {other}"),
            ));
        }
    }
    let mut out = Vec::with_capacity(MAX_BODY);
    loop {
        match recv.recv_data().await {
            Ok(Some(buf)) => {
                let mut buf = buf;
                let data = buf.copy_to_bytes(buf.remaining());
                let room = MAX_BODY.saturating_sub(out.len());
                out.extend_from_slice(&data[..data.len().min(room)]);
                if out.len() >= MAX_BODY {
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                return Err(io::Error::new(io::ErrorKind::Other, format!("xdns: DoH h3 read: {e}")))
            }
        }
    }
    Ok(out)
}

fn io_status(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Other, msg.to_string())
}

/// 一次 DoH 查询：`POST <url>`，`content-type/accept: application/dns-message`。
async fn post(
    mut send: h2::client::SendRequest<Bytes>,
    uri: &http::Uri,
    p: &[u8],
    retry_at: &Arc<Mutex<Instant>>,
) -> io::Result<Vec<u8>> {
    let req = http::Request::builder()
        .method("POST")
        .uri(uri.clone())
        .header("accept", "application/dns-message")
        .header("content-type", "application/dns-message")
        .header("user-agent", "")
        .body(())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("xdns: DoH request: {e}")))?;
    let (resp_fut, mut up) = send
        .send_request(req, false)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xdns: DoH send: {e}")))?;
    up.send_data(Bytes::from(p.to_vec()), true)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xdns: DoH body: {e}")))?;
    let resp = resp_fut
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("xdns: DoH response: {e}")))?;
    match resp.status() {
        http::StatusCode::OK => {}
        http::StatusCode::TOO_MANY_REQUESTS => {
            if let Some(secs) = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok())
            {
                if let Ok(mut g) = retry_at.lock() {
                    *g = Instant::now() + Duration::from_secs(secs);
                }
            }
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("xdns: DoH code {}", resp.status()),
            ));
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("xdns: DoH code {other}"),
            ))
        }
    }
    let mut body = resp.into_body();
    let mut out = Vec::with_capacity(MAX_BODY);
    loop {
        match body.data().await {
            Some(Ok(chunk)) => {
                let len = chunk.len();
                let _ = body.flow_control().release_capacity(len);
                let room = MAX_BODY.saturating_sub(out.len());
                out.extend_from_slice(&chunk[..chunk.len().min(room)]);
                if out.len() >= MAX_BODY {
                    break;
                }
            }
            Some(Err(e)) => {
                return Err(io::Error::new(io::ErrorKind::Other, format!("xdns: DoH read: {e}")))
            }
            None => break,
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 起一个明文 h2 服务端（不走 TLS，只验证 HTTP 语义），把请求体原样回显。
    async fn echo_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let ls = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ls.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let Ok((sock, _)) = ls.accept().await else { return };
            let mut conn = h2::server::handshake(sock).await.unwrap();
            // h2 服务端靠持续轮询 `accept()` 驱动连接，响应体在 handler 里发。
            while let Some(res) = conn.accept().await {
                let Ok((req, mut respond)) = res else { break };
                tokio::spawn(async move {
                    assert_eq!(req.method(), http::Method::POST);
                    assert_eq!(
                        req.headers().get("content-type").unwrap(),
                        "application/dns-message"
                    );
                    let mut body = req.into_body();
                    let mut got = Vec::new();
                    while let Some(Ok(chunk)) = body.data().await {
                        let len = chunk.len();
                        let _ = body.flow_control().release_capacity(len);
                        got.extend_from_slice(&chunk);
                    }
                    let resp = http::Response::builder()
                        .status(200)
                        .header("content-type", "application/dns-message")
                        .body(())
                        .unwrap();
                    if let Ok(mut send) = respond.send_response(resp, false) {
                        let _ = send.send_data(Bytes::from(got), true);
                    }
                });
            }
        });
        (addr, task)
    }

    #[tokio::test]
    async fn post_round_trips_dns_message() {
        let (addr, _task) = echo_server().await;
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (send, conn) = h2::client::handshake(tcp).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let uri: http::Uri = "https://127.0.0.1/dns-query".parse().unwrap();
        let retry_at = Arc::new(Mutex::new(Instant::now()));
        let query = vec![0u8, 1, 2, 3, 4, 5, 6, 7];
        let body = post(send, &uri, &query, &retry_at).await.unwrap();
        assert_eq!(body, query);
    }

    /// 明文 TCP 的 HTTP/1.1 回环：验证请求行长什么样、chunked / content-length 两种应答体。
    async fn h1_pairs(response: &'static [u8]) -> (Vec<u8>, Vec<u8>) {
        let ls = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ls.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut sock, _) = ls.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            // 读到请求头结束（够覆盖本用例的小请求）。
            let mut got = Vec::new();
            loop {
                let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
                if got.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            tokio::io::AsyncWriteExt::write_all(&mut sock, response).await.unwrap();
            got
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let uri: http::Uri = "https://127.0.0.1:443/dns-query".parse().unwrap();
        let retry_at = Arc::new(Mutex::new(Instant::now()));
        let body = h1_request(tcp, "127.0.0.1", &uri, b"abc", &retry_at)
            .await
            .unwrap();
        let req = task.await.unwrap();
        (req, body)
    }

    const H3_CERT: &str = "/home/user/rxray/testenv/certs/h3.crt";
    const H3_KEY: &str = "/home/user/rxray/testenv/certs/h3.key";
    const H3_PIN: &str = "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be";

    /// 进程内 HTTP/3 DoH 服务端：收请求体、原样回写（等价真实 DoH 的 h3 端点）。
    async fn h3_echo_server() -> SocketAddr {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                crate::http3::load_cert(H3_CERT).unwrap(),
                crate::http3::load_key(H3_KEY).unwrap(),
            )
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
        let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        cfg.transport_config(Arc::new(quinn::TransportConfig::default()));
        let endpoint = quinn::Endpoint::server(cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = endpoint.local_addr().unwrap();
        tokio::spawn(async move {
            while let Some(connecting) = endpoint.accept().await {
                tokio::spawn(async move {
                    let Ok(conn) = connecting.await else { return };
                    let Ok(mut h3) = h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                    else {
                        return;
                    };
                    while let Ok(Some(resolver)) = h3.accept().await {
                        tokio::spawn(async move {
                            let Ok((req, mut stream)) = resolver.resolve_request().await else { return };
                            assert_eq!(req.method(), http::Method::POST);
                            assert_eq!(
                                req.headers().get("content-type").unwrap(),
                                "application/dns-message"
                            );
                            let mut body = Vec::new();
                            while let Ok(Some(chunk)) = stream.recv_data().await {
                                let mut chunk = chunk;
                                body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
                            }
                            let resp = http::Response::builder()
                                .status(200)
                                .header("content-type", "application/dns-message")
                                .body(())
                                .unwrap();
                            if stream.send_response(resp).await.is_ok() {
                                let _ = stream.send_data(Bytes::from(body)).await;
                                let _ = stream.finish().await;
                            }
                        });
                    }
                });
            }
        });
        addr
    }

    #[tokio::test]
    async fn h3_post_round_trips_dns_message() {
        let addr = h3_echo_server().await;
        let tls = serde_json::json!({
            "serverName": "localhost",
            "pinnedPeerCertSha256": H3_PIN,
        });
        let settings: crate::config::TlsSettings = serde_json::from_value(tls).unwrap();
        let policy = TlsClientPolicy::from_settings(&settings, Some("localhost")).unwrap();
        let (send, _conn, _endpoint) = dial_h3(&addr, "localhost", &policy).await.unwrap();
        let uri: http::Uri = "https://localhost/dns-query".parse().unwrap();
        let retry_at = Arc::new(Mutex::new(Instant::now()));
        let query = vec![0u8, 1, 2, 3, 4, 5, 6, 7];
        let body = post_h3(send, &uri, &query, &retry_at).await.unwrap();
        assert_eq!(body, query);
    }

    #[tokio::test]
    async fn h1_chunked_body_is_decoded() {
        let (req, body) = h1_pairs(
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        )
        .await;
        let head = String::from_utf8_lossy(&req);
        assert!(head.starts_with("POST /dns-query HTTP/1.1\r\n"), "{head}");
        assert!(head.contains("content-type: application/dns-message"), "{head}");
        assert!(head.contains("content-length: 3"), "{head}");
        assert_eq!(body, b"hello");
    }

    #[tokio::test]
    async fn h1_content_length_body_is_decoded() {
        let (_, body) = h1_pairs(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nping").await;
        assert_eq!(body, b"ping");
    }

    #[tokio::test]
    async fn h1_non_200_is_error() {
        let ls = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = ls.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut sock, _) = ls.accept().await.unwrap();
            let mut buf = vec![0u8; 1024];
            let mut got = Vec::new();
            loop {
                let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
                if got.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            // 429 带 Retry-After：官方按它冷却，冷却期内的查询直接丢。
            tokio::io::AsyncWriteExt::write_all(
                &mut sock,
                b"HTTP/1.1 429 Too Many Requests\r\nretry-after: 2\r\ncontent-length: 0\r\n\r\n",
            )
            .await
            .unwrap();
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let uri: http::Uri = "https://127.0.0.1:443/dns-query".parse().unwrap();
        let retry_at = Arc::new(Mutex::new(Instant::now()));
        let err = h1_request(tcp, "127.0.0.1", &uri, b"abc", &retry_at)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("429"), "{err}");
        assert!(cooling(&retry_at), "429 之后应进入冷却");
    }

    #[tokio::test]
    async fn connect_validates_official_preconditions() {
        // 官方 NewDOHResolver：`Worker < 1`、`TlsConfig == nil` 都是先报错。
        let err = DohResolver::connect("https://127.0.0.1/dns-query", None, 0)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "invalid worker");
        let err = DohResolver::connect("https://127.0.0.1/dns-query", None, 4)
            .await
            .unwrap_err();
        assert!(err.to_string().starts_with("empty tls config"));
        // `http://` 仍显式拒绝（官方只有 https 才有 TLS/h2/h3）。
        let tls = serde_json::json!({"pinnedPeerCertSha256": H3_PIN});
        let err = DohResolver::connect("http://127.0.0.1/dns-query", Some(&tls), 4)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("https://"));
        // `nextProtocol == ["h3"]` 现在走 h3（连接懒建，这里只校验不再拒绝）。
        let tls = serde_json::json!({"nextProtocol": ["h3"], "pinnedPeerCertSha256": H3_PIN});
        assert!(DohResolver::connect("https://127.0.0.1/dns-query", Some(&tls), 4)
            .await
            .is_ok());
    }
}
