//! `xdns` 的 DoH resolver（对应官方 `resolver_doh.go`）。
//!
//! 官方用 `http.Client`：`ForceAttemptHTTP2`（协商不到 h2 时回落到 HTTP/1.1），
//! 或当 `tlsConfig.nextProtocol == ["h3"]` 时改用 `http3.Transport`；每个 `worker` 一条
//! 协程从 `sendCh` 取查询做 POST。本仓 h2 / HTTP/1.1 / h3 三条路径都实现（h3 用仓内
//! quinn + h3 栈；官方允许明文 `http://`（走 HTTP/1.1，不做 TLS，批次 57 对齐）。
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

/// 官方 `http.Transport` 默认 `IdleConnTimeout`（90s）。
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);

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
    /// 本仓 h2 / HTTP/1.1 / h3 三条路径均已实现：h3 走 `worker_loop_h3` / `dial_h3` /
    /// `post_h3`（`nextProtocol == ["h3"]` 时启用）；运行期实际 h3 协商尚无真链路 e2e。
    pub async fn connect(
        url: &str,
        tls: Option<&serde_json::Value>,
        quic: Option<&serde_json::Value>,
        worker: i32,
    ) -> io::Result<Self> {
        Self::connect_inner(url, tls, quic, worker, IDLE_TIMEOUT).await
    }

    /// 带拨号回调的版本：`dial` 非空时（DNS 的 `https://`，不带 `+local`）每次建连都
    /// 先经 dispatcher 取一条流，再在流上做 TLS——官方 `http.Transport` 的
    /// `DialTLSContext` 里就是 `internet.Dial`。
    pub async fn connect_with_dial(
        url: &str,
        tls: Option<&serde_json::Value>,
        quic: Option<&serde_json::Value>,
        worker: i32,
        dial: Option<crate::net::dns::DispatchDial>,
    ) -> io::Result<Self> {
        Self::connect_inner_dial(url, tls, quic, worker, IDLE_TIMEOUT, dial).await
    }

    /// `idle` 可注入版本（单测用短值，见 b60 的 h3 空闲回收）。
    pub(crate) async fn connect_inner(
        url: &str,
        tls: Option<&serde_json::Value>,
        quic: Option<&serde_json::Value>,
        worker: i32,
        idle: Duration,
    ) -> io::Result<Self> {
        Self::connect_inner_dial(url, tls, quic, worker, idle, None).await
    }

    pub(crate) async fn connect_inner_dial(
        url: &str,
        tls: Option<&serde_json::Value>,
        quic: Option<&serde_json::Value>,
        worker: i32,
        idle: Duration,
        dial: Option<crate::net::dns::DispatchDial>,
    ) -> io::Result<Self> {
        if worker < 1 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid worker",
            ));
        }
        let Some(tls) = tls else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty tls config (xdns DoH 需要 tlsConfig)",
            ));
        };
        let uri: http::Uri = url.parse().map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("xdns: bad DoH url {url}: {e}"),
            )
        })?;
        // 官方 `http.Client` 对 `http://` 的 DoH 地址会直接明文发送（Transport 走
        // HTTP/1.1，`TLSClientConfig` 用不上），批次 57 起同样接受。
        let plain = match uri.scheme_str() {
            Some("https") => false,
            Some("http") => true,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "xdns: DoH url must be http:// or https://",
                ));
            }
        };
        let host = uri
            .host()
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "xdns: DoH url missing host")
            })?
            .to_string();
        let port = uri.port_u16().unwrap_or(if plain { 80 } else { 443 });
        // 官方只在 `nextProtocol == ["h3"]` 时才走 http3.Transport，其余走 h2 / h1.1。
        // 配置层的官方字段名是 `tlsConfig.alpn`（`infra/conf` 把 `alpn` 直接写进
        // `tls.Config.NextProtocol`，见 `transport_security.go`），proto 层才叫
        // `nextProtocol`；两个都认，否则官方写法配 h3 会被当成 TCP DoH。
        let h3 = !plain
            && tls
                .get("nextProtocol")
                .or_else(|| tls.get("alpn"))
                .and_then(|v| v.as_array())
                .map(|np| {
                    let list: Vec<&str> = np.iter().filter_map(|v| v.as_str()).collect();
                    list.len() == 1 && list[0] == "h3"
                })
                .unwrap_or(false);
        let settings: crate::config::TlsSettings =
            serde_json::from_value(tls.clone()).map_err(|e| {
                io::Error::new(io::ErrorKind::InvalidInput, format!("xdns: tlsConfig: {e}"))
            })?;
        let policy = TlsClientPolicy::from_settings(&settings, Some(&host))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        // 官方只在 h3 分支读 `quicConfig`；这里的解析失败在配置期已由 QuicParamsConfig.Build
        // 拦下，运行期退化为默认参数即可。
        let quic_params: crate::config::QuicParams = quic
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        // 官方 `http.Transport` 的拨号器会依次尝试解析出的全部地址；只取第一个在
        // `localhost -> [::1, 127.0.0.1]` 这类双栈解析上会连到没有监听的地址族。
        // 这里把完整列表交给 worker，由重拨路径按顺序回落。
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await?
            .collect();
        let addr = *addrs.first().ok_or_else(|| {
            io::Error::new(io::ErrorKind::AddrNotAvailable, "xdns: no DoH address")
        })?;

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
            let quic_params = quic_params.clone();
            let addrs = addrs.clone();
            let dialer = dial.clone();
            tokio::spawn(async move {
                if h3 {
                    worker_loop_h3(
                        uri,
                        host,
                        addrs,
                        policy,
                        quic_params,
                        idle,
                        retry_at,
                        resp_tx,
                        rx,
                    )
                    .await;
                } else {
                    worker_loop(
                        uri, host, addrs, policy, plain, idle, retry_at, resp_tx, rx, dialer,
                    )
                    .await;
                }
            });
        }
        Ok(Self {
            addr,
            senders,
            next: AtomicUsize::new(0),
            rx: tokio::sync::Mutex::new(resp_rx),
        })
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
            .ok_or_else(|| io::Error::other("resolver closed"))?;
        let n = v.len().min(buf.len());
        buf[..n].copy_from_slice(&v[..n]);
        Ok(n)
    }
}

async fn worker_loop(
    uri: http::Uri,
    host: String,
    addrs: Vec<SocketAddr>,
    policy: TlsClientPolicy,
    plain: bool,
    idle: Duration,
    retry_at: Arc<Mutex<Instant>>,
    resp: mpsc::UnboundedSender<Vec<u8>>,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    dialer: Option<crate::net::dns::DispatchDial>,
) {
    // 官方 `http.Client` 会复用连接（keep-alive）。这里 h2 在 worker 内保持一条会话，
    // 出错就丢弃重连；协商不到 h2 时回落到 HTTP/1.1（一次查询一条连接，
    // 与官方的连接池语义等价但更简单）。
    let mut session: Option<h2::client::SendRequest<Bytes>> = None;
    // 官方 `http.Transport` 对 h2/h1.1 都复用连接；这里 h1.1 也按 worker 保一条
    // keep-alive 连接，`Connection: close` 或应答被截断时丢弃重连。
    let mut h1: Option<H1Conn> = None;
    // `http://` 官方只走 HTTP/1.1（明文没有 h2c 升级），直接进 h1 分支。
    let mut h1_mode = plain;
    loop {
        // 官方 `http.Transport` 的连接池有 `IdleConnTimeout`（默认 90s）：空闲到点就关连接，
        // 下一次查询重拨。这里在每个 worker 上等价实现。
        let has_conn = h1.is_some() || session.is_some();
        let p = tokio::select! {
            p = rx.recv() => match p {
                Some(p) => p,
                None => return,
            },
            _ = tokio::time::sleep(idle), if has_conn => {
                h1 = None;
                session = None;
                continue;
            }
        };
        if cooling(&retry_at) {
            // 官方 `cooldown` 期间直接 `continue`（查询被丢掉）。
            continue;
        }
        let body = if h1_mode {
            if h1.is_none() {
                match dial_h1(&addrs, &host, &policy, plain, dialer.as_ref()).await {
                    Ok(conn) => h1 = Some(conn),
                    Err(_) => {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                }
            }
            let io = h1.as_mut().expect("h1 conn");
            match h1_exchange(io, &host, &uri, &p, &retry_at).await {
                Ok((body, keep)) => {
                    if !keep {
                        h1 = None;
                    }
                    Ok(body)
                }
                Err(e) => {
                    h1 = None;
                    Err(e)
                }
            }
        } else if session.is_none() {
            match dial(&addrs, &host, &policy, dialer.as_ref()).await {
                Ok(Dial::H2(s)) => {
                    session = Some(s);
                    let send = session.as_ref().expect("session").clone();
                    post(send, &uri, &p, &retry_at).await
                }
                Ok(Dial::H1(conn)) => {
                    h1_mode = true;
                    h1 = Some(conn);
                    let io = h1.as_mut().expect("h1 conn");
                    match h1_exchange(io, &host, &uri, &p, &retry_at).await {
                        Ok((body, keep)) => {
                            if !keep {
                                h1 = None;
                            }
                            Ok(body)
                        }
                        Err(e) => {
                            h1 = None;
                            Err(e)
                        }
                    }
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
                // h2 会话出错丢弃重连；h1.1 的丢弃已在上面各自分支处理。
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

/// h1.1 的连接：可以是 TLS（https）或明文 TCP（http），套一层缓冲读取后跨请求保留。
pub(crate) trait H1Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> H1Io for T {}
type H1Conn = BufReader<Box<dyn H1Io>>;

enum Dial {
    H2(h2::client::SendRequest<Bytes>),
    H1(H1Conn),
}

/// 官方 `http.Transport{ForceAttemptHTTP2: true}`：先按 h2 协商，协商不到就回落 HTTP/1.1。
/// rxray 把 `h2` 与 `http/1.1` 一起放进 ALPN，再按服务端回的那一个决定走哪条路径。
async fn dial(
    addrs: &[SocketAddr],
    host: &str,
    policy: &TlsClientPolicy,
    dialer: Option<&crate::net::dns::DispatchDial>,
) -> io::Result<Dial> {
    let mut last: Option<io::Error> = None;
    for addr in addrs {
        match dial_one(addr, host, policy, dialer).await {
            Ok(d) => return Ok(d),
            Err(e) => last = Some(e),
        }
    }
    Err(last
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "xdns: no DoH address")))
}

async fn dial_one(
    addr: &SocketAddr,
    host: &str,
    policy: &TlsClientPolicy,
    dialer: Option<&crate::net::dns::DispatchDial>,
) -> io::Result<Dial> {
    let tls = match dialer {
        Some(f) => {
            let stream = f(host.to_string(), addr.port(), true).await?;
            crate::tls13::connect_policy_chrome(
                stream,
                host,
                None,
                policy,
                vec!["h2".to_string(), "http/1.1".to_string()],
            )
            .await?
        }
        None => {
            let tcp = tokio::net::TcpStream::connect(addr).await?;
            let _ = tcp.set_nodelay(true);
            crate::tls13::connect_policy_chrome(
                tcp,
                host,
                None,
                policy,
                vec!["h2".to_string(), "http/1.1".to_string()],
            )
            .await?
        }
    };
    if tls.alpn() != Some("h2") {
        return Ok(Dial::H1(BufReader::new(Box::new(tls))));
    }
    let (send, conn) = h2::client::handshake(tls)
        .await
        .map_err(|e| io::Error::other(format!("xdns: DoH h2 handshake: {e}")))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    Ok(Dial::H2(send))
}

/// HTTP/1.1 回落路径的建连（TLS + ALPN `http/1.1`），连接由 worker 保留复用。
async fn dial_h1(
    addrs: &[SocketAddr],
    host: &str,
    policy: &TlsClientPolicy,
    plain: bool,
    dialer: Option<&crate::net::dns::DispatchDial>,
) -> io::Result<H1Conn> {
    let mut last: Option<io::Error> = None;
    for addr in addrs {
        match dial_h1_one(addr, host, policy, plain, dialer).await {
            Ok(c) => return Ok(c),
            Err(e) => last = Some(e),
        }
    }
    Err(last
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "xdns: no DoH address")))
}

async fn dial_h1_one(
    addr: &SocketAddr,
    host: &str,
    policy: &TlsClientPolicy,
    plain: bool,
    dialer: Option<&crate::net::dns::DispatchDial>,
) -> io::Result<H1Conn> {
    if let Some(f) = dialer {
        let stream = f(host.to_string(), addr.port(), true).await?;
        if plain {
            return Ok(BufReader::new(Box::new(stream) as Box<dyn H1Io>));
        }
        let tls = crate::tls13::connect_policy_chrome(
            stream,
            host,
            None,
            policy,
            vec!["http/1.1".to_string()],
        )
        .await?;
        return Ok(BufReader::new(Box::new(tls)));
    }
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    if plain {
        return Ok(BufReader::new(Box::new(tcp)));
    }
    let stream =
        crate::tls13::connect_policy_chrome(tcp, host, None, policy, vec!["http/1.1".to_string()])
            .await?;
    Ok(BufReader::new(Box::new(stream)))
}

/// 一次性 h1.1 请求（单测/兜底用）：建一条连接、发一次、按应答决定是否可复用。
#[allow(dead_code)]
async fn post_h1(
    addr: &SocketAddr,
    host: &str,
    policy: &TlsClientPolicy,
    uri: &http::Uri,
    p: &[u8],
    retry_at: &Arc<Mutex<Instant>>,
) -> io::Result<Vec<u8>> {
    let mut conn = dial_h1(std::slice::from_ref(addr), host, policy, false, None).await?;
    let (body, _keep) = h1_exchange(&mut conn, host, uri, p, retry_at).await?;
    Ok(body)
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
    let (body, _keep) = h1_exchange(&mut io, host, uri, p, retry_at).await?;
    Ok(body)
}

/// 发一个 DoH POST 并读应答；第二个返回值表示「这条连接能否继续复用」。
/// 官方 Go 客户端默认 keep-alive：HTTP/1.1 且应答没有 `connection: close`、
/// 应答体完整读完（未被 4096 截断）时复用；其它情况（EOF 结束的应答、非 200、
/// 截断）一律丢弃连接。
async fn h1_exchange<S>(
    io: &mut BufReader<S>,
    host: &str,
    uri: &http::Uri,
    p: &[u8],
    retry_at: &Arc<Mutex<Instant>>,
) -> io::Result<(Vec<u8>, bool)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let target = uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let authority = match uri.port() {
        Some(port) => format!("{}:{}", uri.host().unwrap_or(host), port),
        None => uri.host().unwrap_or(host).to_string(),
    };
    let head = format!(
        "POST {target} HTTP/1.1\r\nhost: {authority}\r\naccept: application/dns-message\r\ncontent-type: application/dns-message\r\nuser-agent: \r\ncontent-length: {}\r\n\r\n",
        p.len()
    );
    AsyncWriteExt::write_all(io, head.as_bytes()).await?;
    AsyncWriteExt::write_all(io, p).await?;
    AsyncWriteExt::flush(io).await?;

    let mut line = String::new();
    AsyncBufReadExt::read_line(io, &mut line).await?;
    let mut parts = line.split_whitespace();
    let version = parts.next().unwrap_or("").to_string();
    let status: u16 = parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| io_status("xdns: DoH bad status line"))?;
    let http11 = version.eq_ignore_ascii_case("HTTP/1.1");
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut conn_close = false;
    let mut retry_after: Option<String> = None;
    loop {
        line.clear();
        AsyncBufReadExt::read_line(io, &mut line).await?;
        let l = line.trim_end_matches(['\r', '\n']);
        if l.is_empty() {
            break;
        }
        let Some((k, v)) = l.split_once(':') else {
            continue;
        };
        let k = k.to_ascii_lowercase();
        let v = v.trim();
        match k.as_str() {
            "content-length" => content_length = v.parse().ok(),
            "transfer-encoding" if v.to_ascii_lowercase().contains("chunked") => chunked = true,
            "connection" if v.to_ascii_lowercase().contains("close") => conn_close = true,
            "retry-after" => retry_after = Some(v.to_string()),
            _ => {}
        }
    }
    let keep = http11 && !conn_close;
    if status == 429 {
        if let Some(at) = retry_after.as_deref().and_then(retry_after_instant) {
            if let Ok(mut g) = retry_at.lock() {
                *g = at;
            }
        }
        return Err(io_status(&format!("xdns: DoH code {status}")));
    }
    if status != 200 {
        return Err(io_status(&format!("xdns: DoH code {status}")));
    }
    let mut out = Vec::with_capacity(MAX_BODY);
    let mut complete = false;
    if chunked {
        loop {
            line.clear();
            AsyncBufReadExt::read_line(io, &mut line).await?;
            let size = usize::from_str_radix(line.trim(), 16).unwrap_or(0);
            if size == 0 {
                // 末尾空行（trailer 结束标志），读完才能复用连接。
                line.clear();
                AsyncBufReadExt::read_line(io, &mut line).await?;
                complete = true;
                break;
            }
            let mut chunk = vec![0u8; size];
            AsyncReadExt::read_exact(io, &mut chunk).await?;
            let room = MAX_BODY.saturating_sub(out.len());
            out.extend_from_slice(&chunk[..chunk.len().min(room)]);
            if out.len() >= MAX_BODY {
                break;
            }
            line.clear();
            AsyncBufReadExt::read_line(io, &mut line).await?;
        }
    } else if let Some(n) = content_length {
        let mut rest = n;
        while rest > 0 && out.len() < MAX_BODY {
            let take = rest.min(MAX_BODY - out.len());
            let mut chunk = vec![0u8; take];
            AsyncReadExt::read_exact(io, &mut chunk).await?;
            out.extend_from_slice(&chunk);
            rest -= take;
        }
        complete = rest == 0;
    } else {
        // 没有长度信息：读到 EOF（官方同样靠连接关闭界定应答体），这种连接不能复用。
        loop {
            let room = MAX_BODY.saturating_sub(out.len());
            if room == 0 {
                break;
            }
            let mut chunk = vec![0u8; room.min(1024)];
            let n = AsyncReadExt::read(io, &mut chunk).await?;
            if n == 0 {
                break;
            }
            out.extend_from_slice(&chunk[..n]);
        }
        return Ok((out, false));
    }
    Ok((out, keep && complete))
}

/// h3 的 `SendRequest` 不可 Clone 且需要串行化发送，用互斥包一层。
type H3Send = Arc<tokio::sync::Mutex<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>>;

/// `nextProtocol == ["h3"]` 时的 worker：与官方 `http3.Transport` 一样在 worker 内
/// 常驻一条 QUIC 连接（0-RTT 不做），失败丢弃重连。
async fn worker_loop_h3(
    uri: http::Uri,
    host: String,
    addrs: Vec<SocketAddr>,
    policy: TlsClientPolicy,
    quic: crate::config::QuicParams,
    idle: Duration,
    retry_at: Arc<Mutex<Instant>>,
    resp: mpsc::UnboundedSender<Vec<u8>>,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
) {
    let mut session: Option<(H3Send, quinn::Connection, quinn::Endpoint)> = None;
    loop {
        let p = tokio::select! {
            p = rx.recv() => match p {
                Some(p) => p,
                None => return,
            },
            _ = tokio::time::sleep(idle), if session.is_some() => {
                // 官方 h3 传输同样受空闲回收约束：到点拆掉这条 QUIC 连接与 endpoint。
                session = None;
                continue;
            }
        };
        if cooling(&retry_at) {
            continue;
        }
        if session.is_none() {
            match dial_h3(&addrs, &host, &policy, &quic).await {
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
    addrs: &[SocketAddr],
    host: &str,
    policy: &TlsClientPolicy,
    quic: &crate::config::QuicParams,
) -> io::Result<(H3Send, quinn::Connection, quinn::Endpoint)> {
    let mut last: Option<io::Error> = None;
    for addr in addrs {
        match dial_h3_one(addr, host, policy, quic).await {
            Ok(v) => return Ok(v),
            Err(e) => last = Some(e),
        }
    }
    Err(last
        .unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "xdns: no DoH address")))
}

async fn dial_h3_one(
    addr: &SocketAddr,
    host: &str,
    policy: &TlsClientPolicy,
    quic: &crate::config::QuicParams,
) -> io::Result<(H3Send, quinn::Connection, quinn::Endpoint)> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| io::Error::other(format!("xdns: DoH h3 tls: {e}")))?
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    tls.dangerous()
        .set_certificate_verifier(policy.verifier(provider.clone()));
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("xdns: DoH h3 tls: {e}"),
        )
    })?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    cfg.transport_config(Arc::new(h3_transport_config(quic)));

    let bind: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().expect("v6 bind")
    } else {
        "0.0.0.0:0".parse().expect("v4 bind")
    };
    // 官方 `resolver_doh.go` 也按 `!DisableChromeParrot` 挂零长度源 CID；quinn 的
    // `Endpoint::client` 不给 EndpointConfig，这里改走 `Endpoint::new`。
    let mut ep_config = quinn::EndpointConfig::default();
    crate::quic_params::apply_chrome_parrot(Some(quic), &mut ep_config);
    let sock = std::net::UdpSocket::bind(bind)?;
    crate::sockopt::apply_global_interface_socket(&sock)?;
    let mut endpoint = quinn::Endpoint::new(
        ep_config,
        None,
        sock,
        std::sync::Arc::new(quinn::TokioRuntime),
    )?;
    endpoint.set_default_client_config(cfg);
    let conn = endpoint
        .connect(*addr, host)
        .map_err(|e| io::Error::other(format!("xdns: DoH h3 connect: {e}")))?
        .await
        .map_err(|e| io::Error::other(format!("xdns: DoH h3 handshake: {e}")))?;
    let (h3_conn, send) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
        .await
        .map_err(|e| io::Error::other(format!("xdns: DoH h3 client: {e}")))?;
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
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("xdns: DoH h3 request: {e}"),
            )
        })?;
    let stream = {
        let mut guard = send.lock().await;
        guard
            .send_request(req)
            .await
            .map_err(|e| io::Error::other(format!("xdns: DoH h3 send: {e}")))?
    };
    let (mut tx, mut recv) = stream.split();
    tx.send_data(Bytes::from(p.to_vec()))
        .await
        .map_err(|e| io::Error::other(format!("xdns: DoH h3 body: {e}")))?;
    tx.finish()
        .await
        .map_err(|e| io::Error::other(format!("xdns: DoH h3 finish: {e}")))?;
    let resp = recv
        .recv_response()
        .await
        .map_err(|e| io::Error::other(format!("xdns: DoH h3 response: {e}")))?;
    match resp.status() {
        http::StatusCode::OK => {}
        other => {
            if other == http::StatusCode::TOO_MANY_REQUESTS {
                if let Some(at) = resp
                    .headers()
                    .get("retry-after")
                    .and_then(|v| v.to_str().ok())
                    .and_then(retry_after_instant)
                {
                    if let Ok(mut g) = retry_at.lock() {
                        *g = at;
                    }
                }
            }
            return Err(io::Error::other(format!("xdns: DoH code {other}")));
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
            Err(e) => return Err(io::Error::other(format!("xdns: DoH h3 read: {e}"))),
        }
    }
    Ok(out)
}

/// 官方 `resolver_doh.go` 的 h3 分支：把 `QuicParams` 映射到 quic-go 的 `quic.Config`。
/// 这里映射到 quinn 的 `TransportConfig`；`ChromeParrot`/`GSO` 之外的拥塞控制在别处处理。
/// 官方 DoH h3 的拥塞控制来自同一份 `quicConfig`（`congestion`/`bbrProfile`/
/// `brutalUp`/`brutalDown`），配置期已由 `quic_cc::plan` 校验过，这里只落到
/// quinn 的 `congestion_controller_factory`。
fn h3_cc_plan(quic: &crate::config::QuicParams) -> crate::quic_cc::CcPlan {
    crate::quic_cc::plan(Some(quic)).unwrap_or_default()
}

fn h3_transport_config(quic: &crate::config::QuicParams) -> quinn::TransportConfig {
    use quinn::VarInt;
    let mut tc = quinn::TransportConfig::default();
    let cc = h3_cc_plan(quic);
    tc.congestion_controller_factory(cc.factory());
    // 窗口/空闲超时/keep-alive 与 hysteria 共用同一套 `quicParams` 归一（官方
    // DoH h3 也是把 `quicParams` 直接塞进 `quic.Config`）。quinn 的窗口是固定值，
    // 取官方 `Max*` 作为上限近似。
    crate::quic_params::apply(Some(quic), &mut tc);
    if quic.disable_path_mtu_discovery.unwrap_or(false) {
        tc.mtu_discovery_config(None);
    }
    if quic.disable_gso.unwrap_or(false) {
        tc.enable_segmentation_offload(false);
    }
    if let Some(n) = quic.max_incoming_streams.filter(|v| *v >= 8) {
        if let Ok(v) = VarInt::from_u64(n as u64) {
            tc.max_concurrent_bidi_streams(v);
        }
    }
    tc
}

/// 官方 `Retry-After` 解析：先按 `http.ParseTime`（HTTP-date），再退回纯数字秒。
/// 支持 RFC1123 / RFC850 / ANSIC 三种格式（Go 的 `http.ParseTime` 就是这三种）。
fn retry_after_instant(value: &str) -> Option<Instant> {
    let v = value.trim();
    if let Ok(secs) = v.parse::<u64>() {
        return Some(Instant::now() + Duration::from_secs(secs));
    }
    let secs = parse_http_date_secs(v)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    let delta = secs - now;
    if delta <= 0 {
        return Some(Instant::now());
    }
    Some(Instant::now() + Duration::from_secs(delta as u64))
}

/// 只解析 HTTP-date 到「自 1970 起的秒」，覆盖 `http.ParseTime` 的三种格式：
/// RFC1123（`Mon, 02 Jan 2006 15:04:05 GMT`）、RFC850（`Monday, 02-Jan-06 15:04:05 GMT`）、
/// ANSIC（`Mon Jan  2 15:04:05 2006`）。
fn parse_http_date_secs(v: &str) -> Option<i64> {
    let body = match v.split_once(',') {
        Some((_, rest)) => rest.trim().to_string(),
        None => v.trim().to_string(),
    };
    let toks: Vec<&str> = body
        .split_whitespace()
        .filter(|t| !t.eq_ignore_ascii_case("gmt"))
        .collect();
    match toks.len() {
        // RFC1123：day month year hh:mm:ss
        4 => build_secs(toks[0], toks[1], toks[2], toks[3]),
        // ANSIC：weekday month day hh:mm:ss year
        5 => build_secs(toks[2], toks[1], toks[4], toks[3]),
        // RFC850：dd-Mon-yy hh:mm:ss
        2 => {
            let mut it = toks[0].split('-');
            let d = it.next()?;
            let m = it.next()?;
            let y = it.next()?;
            build_secs(d, m, y, toks[1])
        }
        _ => None,
    }
}

fn build_secs(day: &str, month: &str, year: &str, time: &str) -> Option<i64> {
    let day: i64 = day
        .trim()
        .trim_start_matches('0')
        .parse()
        .ok()
        .or_else(|| if day.trim().is_empty() { Some(1) } else { None })?;
    let month = match month.to_ascii_lowercase().as_str() {
        "jan" => 1,
        "feb" => 2,
        "mar" => 3,
        "apr" => 4,
        "may" => 5,
        "jun" => 6,
        "jul" => 7,
        "aug" => 8,
        "sep" => 9,
        "oct" => 10,
        "nov" => 11,
        "dec" => 12,
        _ => return None,
    };
    let mut year: i64 = year.trim().parse().ok()?;
    if year < 100 {
        // RFC850 两位年份：Go 按 1970+ 规则映射（>=69 为 19xx，否则 20xx）。
        year += if year >= 69 { 1900 } else { 2000 };
    }
    let time = time.trim().trim_end_matches("GMT").trim();
    let mut parts = time.split(':');
    let h: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let s: i64 = parts.next().unwrap_or("0").parse().ok()?;
    Some(days_from_civil(year, month, day) * 86400 + h * 3600 + m * 60 + s)
}

/// 公历日期 → 自 1970-01-01 起的天数（Howard Hinnant 的 days_from_civil）。
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn io_status(msg: &str) -> io::Error {
    io::Error::other(msg.to_string())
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
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("xdns: DoH request: {e}"),
            )
        })?;
    let (resp_fut, mut up) = send
        .send_request(req, false)
        .map_err(|e| io::Error::other(format!("xdns: DoH send: {e}")))?;
    up.send_data(Bytes::from(p.to_vec()), true)
        .map_err(|e| io::Error::other(format!("xdns: DoH body: {e}")))?;
    let resp = resp_fut
        .await
        .map_err(|e| io::Error::other(format!("xdns: DoH response: {e}")))?;
    match resp.status() {
        http::StatusCode::OK => {}
        http::StatusCode::TOO_MANY_REQUESTS => {
            if let Some(at) = resp
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok())
                .and_then(retry_after_instant)
            {
                if let Ok(mut g) = retry_at.lock() {
                    *g = at;
                }
            }
            return Err(io::Error::other(format!(
                "xdns: DoH code {}",
                resp.status()
            )));
        }
        other => return Err(io::Error::other(format!("xdns: DoH code {other}"))),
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
            Some(Err(e)) => return Err(io::Error::other(format!("xdns: DoH read: {e}"))),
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
            let Ok((sock, _)) = ls.accept().await else {
                return;
            };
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
                let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                    .await
                    .unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
                if got.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            tokio::io::AsyncWriteExt::write_all(&mut sock, response)
                .await
                .unwrap();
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

    // CARGO_MANIFEST_DIR 指向仓库根（Cargo.toml 所在目录）。
    // 用相对路径避免作者本机 /home/user/rxray 硬编码路径（见 b476/b479 修复记录）。
    const H3_CERT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testenv/certs/h3.crt");
    const H3_KEY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/testenv/certs/h3.key");
    const H3_PIN: &str = "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be";

    /// 进程内 HTTP/3 DoH 服务端：收请求体、原样回写（等价真实 DoH 的 h3 端点）。
    async fn h3_echo_server() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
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
        let conns = Arc::new(AtomicUsize::new(0));
        let c2 = conns.clone();
        tokio::spawn(async move {
            while let Some(connecting) = endpoint.accept().await {
                c2.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let Ok(conn) = connecting.await else { return };
                    let Ok(mut h3) =
                        h3::server::Connection::new(h3_quinn::Connection::new(conn)).await
                    else {
                        return;
                    };
                    while let Ok(Some(resolver)) = h3.accept().await {
                        tokio::spawn(async move {
                            let Ok((req, mut stream)) = resolver.resolve_request().await else {
                                return;
                            };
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
        (addr, conns)
    }

    #[test]
    fn retry_after_supports_seconds_and_http_date() {
        let now = Instant::now();
        // 纯秒数（官方 strconv.ParseUint 兜底分支）。
        let at = retry_after_instant("2").unwrap();
        assert!(at >= now + Duration::from_secs(1));
        // RFC1123（http.TimeFormat）：未来 60 秒。
        let future = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
            + 60;
        let (y, m, d) = civil_from_secs(future);
        let tod = future % 86400;
        let wday = WEEKDAYS[((future / 86400 + 4) % 7) as usize];
        let stamp = format!(
            "{wday}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
            d,
            MONTHS[(m - 1) as usize],
            y,
            tod / 3600,
            (tod % 3600) / 60,
            tod % 60
        );
        let at = retry_after_instant(&stamp).unwrap();
        assert!(at >= now + Duration::from_secs(55), "{stamp} -> {at:?}");
        // 过期时间 → 立即冷却（不 panic、不返回 None）。
        assert!(retry_after_instant("Wed, 21 Oct 2015 07:28:00 GMT").is_some());
        // 非法值 → None（官方也一样忽略）。
        assert!(retry_after_instant("not a date").is_none());
        // RFC850 / ANSIC 两种格式也要能解析。
        assert!(retry_after_instant("Wednesday, 21-Oct-15 07:28:00 GMT").is_some());
        assert!(retry_after_instant("Wed Oct 21 07:28:00 2015").is_some());
    }

    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];

    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];

    /// 自 1970 起的秒 → (年, 月, 日)（与 days_from_civil 互逆，够测试造日期）。
    fn civil_from_secs(secs: i64) -> (i64, i64, i64) {
        let z = secs / 86400 + 719468;
        let era = if z >= 0 { z } else { z - 146096 } / 146097;
        let doe = z - era * 146097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        (if m <= 2 { y + 1 } else { y }, m, d)
    }

    /// 空闲超时（官方 `IdleConnTimeout` 的等价）：空闲到点关连接，下一次查询必须重拨。
    #[tokio::test]
    async fn h1_idle_timeout_drops_and_redials() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let l = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = l.local_addr().unwrap();
        let conns = Arc::new(AtomicUsize::new(0));
        let c2 = conns.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = l.accept().await else {
                    return;
                };
                c2.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    loop {
                        {
                            let mut r = BufReader::new(&mut s);
                            let mut line = String::new();
                            loop {
                                line.clear();
                                if AsyncBufReadExt::read_line(&mut r, &mut line).await.is_err() {
                                    return;
                                }
                                if line.trim().is_empty() {
                                    break;
                                }
                            }
                            if AsyncReadExt::read_exact(&mut r, &mut [0u8; 1])
                                .await
                                .is_err()
                            {
                                return;
                            }
                        }
                        let resp = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
                        if AsyncWriteExt::write_all(&mut s, resp).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });

        let settings: crate::config::TlsSettings =
            serde_json::from_value(serde_json::json!({})).unwrap();
        let policy = TlsClientPolicy::from_settings(&settings, Some("localhost")).unwrap();
        let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (resp_tx, mut resp_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let uri: http::Uri = "http://localhost/dns-query".parse().unwrap();
        let rt = Arc::new(Mutex::new(Instant::now()));
        let h = tokio::spawn(worker_loop(
            uri,
            "localhost".to_string(),
            vec![addr],
            policy,
            true,
            Duration::from_millis(120),
            rt,
            resp_tx,
            rx,
            None,
        ));
        tx.send(b"x".to_vec()).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), resp_rx.recv())
                .await
                .unwrap()
                .unwrap(),
            b"ok"
        );
        // 空闲超过 120ms → 连接被关。
        tokio::time::sleep(Duration::from_millis(300)).await;
        tx.send(b"x".to_vec()).unwrap();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), resp_rx.recv())
                .await
                .unwrap()
                .unwrap(),
            b"ok"
        );
        assert_eq!(conns.load(Ordering::SeqCst), 2, "idle 后应重拨一次");
        h.abort();
    }

    /// h1.1 的 keep-alive：同一条连接上连发两个 DoH POST，服务端按 content-length 应答，
    /// 两次都应标「可复用」，第二个请求必须还走这条连接（第二条不会再 accept）。
    #[tokio::test]
    async fn h1_keep_alive_reuses_one_connection() {
        use tokio::io::AsyncBufReadExt as _;
        let l = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            for i in 0..2 {
                {
                    let mut r = BufReader::new(&mut s);
                    let mut line = String::new();
                    // 请求行 + 头。
                    loop {
                        line.clear();
                        r.read_line(&mut line).await.unwrap();
                        if line.trim().is_empty() {
                            break;
                        }
                    }
                    // 请求体固定 1 字节（下面发的 p 都是 b"x"）。
                    AsyncReadExt::read_exact(&mut r, &mut [0u8; 1])
                        .await
                        .unwrap();
                }
                let body = format!("r{i}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/dns-message\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                );
                AsyncWriteExt::write_all(&mut s, resp.as_bytes())
                    .await
                    .unwrap();
            }
            // 保持连接不关，让客户端有复用的机会。
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut io = BufReader::new(tcp);
        let uri: http::Uri = "https://localhost/dns-query".parse().unwrap();
        let ra = Arc::new(Mutex::new(Instant::now()));
        let (b0, k0) = h1_exchange(&mut io, "localhost", &uri, b"x", &ra)
            .await
            .unwrap();
        let (b1, k1) = h1_exchange(&mut io, "localhost", &uri, b"x", &ra)
            .await
            .unwrap();
        assert_eq!(b0, b"r0");
        assert_eq!(b1, b"r1");
        assert!(k0 && k1, "keep={k0},{k1}");
        srv.abort();
    }

    /// 应答带 `connection: close` 时必须丢弃连接，不能把它塞回池里。
    #[tokio::test]
    async fn h1_connection_close_is_not_reused() {
        use tokio::io::AsyncBufReadExt as _;
        let l = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            {
                let mut r = BufReader::new(&mut s);
                let mut line = String::new();
                loop {
                    line.clear();
                    r.read_line(&mut line).await.unwrap();
                    if line.trim().is_empty() {
                        break;
                    }
                }
                AsyncReadExt::read_exact(&mut r, &mut [0u8; 1])
                    .await
                    .unwrap();
            }
            AsyncWriteExt::write_all(
                &mut s,
                b"HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: 2\r\n\r\nok",
            )
            .await
            .unwrap();
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut io = BufReader::new(tcp);
        let uri: http::Uri = "https://localhost/dns-query".parse().unwrap();
        let ra = Arc::new(Mutex::new(Instant::now()));
        let (body, keep) = h1_exchange(&mut io, "localhost", &uri, b"x", &ra)
            .await
            .unwrap();
        assert_eq!(body, b"ok");
        assert!(!keep);
        srv.abort();
    }

    #[tokio::test]
    async fn h3_uses_quic_params() {
        // 官方 h3 分支把 quicConfig 直接塞进 quic.Config；这里验证窗口/超时都能落地且不影响回环。
        let (addr, _conns) = h3_echo_server().await;
        let tls = serde_json::json!({"serverName": "localhost", "pinnedPeerCertSha256": H3_PIN});
        let settings: crate::config::TlsSettings = serde_json::from_value(tls).unwrap();
        let policy = TlsClientPolicy::from_settings(&settings, Some("localhost")).unwrap();
        let quic: crate::config::QuicParams = serde_json::from_value(serde_json::json!({
            "initStreamReceiveWindow": 65536,
            "maxStreamReceiveWindow": 131072,
            "initConnectionReceiveWindow": 131072,
            "maxConnectionReceiveWindow": 262144,
            "maxIdleTimeout": 10,
            "keepAlivePeriod": 5,
            "disablePathMTUDiscovery": true,
            "maxIncomingStreams": 16,
        }))
        .unwrap();
        let tc = h3_transport_config(&quic);
        let dbg = format!("{tc:?}");
        // quinn 只有固定窗口：取官方 `Max*`（131072 / 262144）作为上限近似，
        // 见 `quic_params` 模块注释。
        assert!(dbg.contains("stream_receive_window: 131072"), "{dbg}");
        assert!(dbg.contains("receive_window: 262144"), "{dbg}");
        assert!(dbg.contains("keep_alive_interval: Some(5s)"), "{dbg}");
        assert!(
            dbg.contains("max_idle_timeout: Some(10000)"),
            "maxIdleTimeout 未落盘: {dbg}"
        );
        assert!(dbg.contains("mtu_discovery_config: None"), "{dbg}");
        let (send, _conn, _endpoint) =
            dial_h3(std::slice::from_ref(&addr), "localhost", &policy, &quic)
                .await
                .unwrap();
        let uri: http::Uri = "https://localhost/dns-query".parse().unwrap();
        let retry_at = Arc::new(Mutex::new(Instant::now()));
        let body = post_h3(send, &uri, b"abc", &retry_at).await.unwrap();
        assert_eq!(body, b"abc");
    }

    #[test]
    fn h3_congestion_plan_follows_quic_params() {
        // 官方 h3 与 hysteria 共用同一份 quicConfig，拥塞档位必须一致落到 quinn 工厂。
        let mk = |v: serde_json::Value| -> crate::config::QuicParams {
            serde_json::from_value(v).unwrap()
        };
        assert_eq!(
            h3_cc_plan(&mk(serde_json::json!({}))).describe(),
            "bbr(standard)"
        );
        assert_eq!(
            h3_cc_plan(&mk(serde_json::json!({"congestion": "reno"}))).describe(),
            "reno"
        );
        assert_eq!(
            h3_cc_plan(&mk(
                serde_json::json!({"congestion": "bbr", "bbrProfile": "conservative"})
            ))
            .describe(),
            "bbr(conservative)"
        );
        assert_eq!(
            h3_cc_plan(&mk(
                serde_json::json!({"brutalUp": "50 mbps", "brutalDown": "20 mbps"})
            ))
            .describe(),
            "brutal(2621440 B/s)"
        );
        // 非法档位在配置期已拒（`quic_cc::plan` 返回 Err），这里退默认档而不是 panic。
        assert_eq!(
            h3_cc_plan(&mk(serde_json::json!({"congestion": "nope"}))).describe(),
            "bbr(standard)"
        );
    }

    #[tokio::test]
    async fn h3_post_round_trips_dns_message() {
        let (addr, _conns) = h3_echo_server().await;
        let tls = serde_json::json!({
            "serverName": "localhost",
            "pinnedPeerCertSha256": H3_PIN,
        });
        let settings: crate::config::TlsSettings = serde_json::from_value(tls).unwrap();
        let policy = TlsClientPolicy::from_settings(&settings, Some("localhost")).unwrap();
        let quic = crate::config::QuicParams::default();
        let (send, _conn, _endpoint) =
            dial_h3(std::slice::from_ref(&addr), "localhost", &policy, &quic)
                .await
                .unwrap();
        let uri: http::Uri = "https://localhost/dns-query".parse().unwrap();
        let retry_at = Arc::new(Mutex::new(Instant::now()));
        let query = vec![0u8, 1, 2, 3, 4, 5, 6, 7];
        let body = post_h3(send, &uri, &query, &retry_at).await.unwrap();
        assert_eq!(body, query);
    }

    /// h3 的空闲回收：空闲到点要把 QUIC 连接连同 endpoint 丢掉，下一次查询必须重拨。
    #[tokio::test]
    async fn h3_idle_timeout_drops_and_redials() {
        use std::sync::atomic::Ordering;
        let (addr, conns) = h3_echo_server().await;
        let tls = serde_json::json!({
            "serverName": "localhost",
            "pinnedPeerCertSha256": H3_PIN,
            "nextProtocol": ["h3"],
        });
        // 直接连服务端绑定的地址：`localhost` 在双栈主机上可能先解析到 `::1`，
        // 而测试服务端只绑 127.0.0.1，首个地址不可达会把首包拖过 2s 超时。
        // TLS 的 serverName / pin 仍由 tlsConfig 指定。
        let url = format!("https://{}:{}/dns-query", addr.ip(), addr.port());
        let r = DohResolver::connect_inner(&url, Some(&tls), None, 1, Duration::from_millis(200))
            .await
            .unwrap();
        r.send(&[1, 2, 3]);
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), r.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], &[1, 2, 3]);
        assert_eq!(conns.load(Ordering::SeqCst), 1);
        // 空闲超过 200ms → QUIC 连接被丢。
        tokio::time::sleep(Duration::from_millis(450)).await;
        r.send(&[4, 5]);
        let n = tokio::time::timeout(Duration::from_secs(2), r.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], &[4, 5]);
        assert_eq!(conns.load(Ordering::SeqCst), 2, "h3 空闲后应重拨一次");
    }

    #[tokio::test]
    async fn h1_chunked_body_is_decoded() {
        let (req, body) = h1_pairs(
            b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        )
        .await;
        let head = String::from_utf8_lossy(&req);
        assert!(head.starts_with("POST /dns-query HTTP/1.1\r\n"), "{head}");
        assert!(
            head.contains("content-type: application/dns-message"),
            "{head}"
        );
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
                let n = tokio::io::AsyncReadExt::read(&mut sock, &mut buf)
                    .await
                    .unwrap();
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
        let err = DohResolver::connect("https://127.0.0.1/dns-query", None, None, 0)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "invalid worker");
        let err = DohResolver::connect("https://127.0.0.1/dns-query", None, None, 4)
            .await
            .unwrap_err();
        assert!(err.to_string().starts_with("empty tls config"));
        // `http://` 现在按官方语义接受（明文 HTTP/1.1，跳过 TLS/h2/h3）。
        let tls = serde_json::json!({"pinnedPeerCertSha256": H3_PIN});
        assert!(
            DohResolver::connect("http://127.0.0.1/dns-query", Some(&tls), None, 4)
                .await
                .is_ok()
        );
        // 其它 scheme 仍拒绝。
        let err = DohResolver::connect("ftp://127.0.0.1/dns-query", Some(&tls), None, 4)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("http:// or https://"));
        // `nextProtocol == ["h3"]` 现在走 h3（连接懒建，这里只校验不再拒绝）。
        let tls = serde_json::json!({"nextProtocol": ["h3"], "pinnedPeerCertSha256": H3_PIN});
        assert!(
            DohResolver::connect("https://127.0.0.1/dns-query", Some(&tls), None, 4)
                .await
                .is_ok()
        );
    }
}

#[cfg(test)]
mod date_secs_tests {
    use super::*;

    #[test]
    fn parse_http_date_secs_matches_three_official_formats() {
        // RFC1123（HTTP 经典示例）。
        assert_eq!(
            parse_http_date_secs("Wed, 21 Oct 2015 07:28:00 GMT"),
            Some(1445412480)
        );
        // Go time 参考时间。
        assert_eq!(
            parse_http_date_secs("Mon, 02 Jan 2006 15:04:05 GMT"),
            Some(1136214245)
        );
        // RFC850（两位年 15 → 2015）。
        assert_eq!(
            parse_http_date_secs("Wednesday, 21-Oct-15 07:28:00 GMT"),
            Some(1445412480)
        );
        // ANSIC。
        assert_eq!(
            parse_http_date_secs("Wed Oct 21 07:28:00 2015"),
            Some(1445412480)
        );
        // 缺 GMT 后缀也能解析。
        assert_eq!(
            parse_http_date_secs("Wed, 21 Oct 2015 07:28:00"),
            Some(1445412480)
        );
        // epoch 起点。
        assert_eq!(
            parse_http_date_secs("Thu, 01 Jan 1970 00:00:00 GMT"),
            Some(0)
        );
        // 闰年 2 月 29 日。
        assert_eq!(
            parse_http_date_secs("Thu, 29 Feb 2024 12:00:00 GMT"),
            Some(1709208000)
        );
    }

    #[test]
    fn parse_http_date_secs_two_digit_year_maps_like_go() {
        // RFC850 两位年：>=69 映射 19xx，<69 映射 20xx，与完整四位年同秒。
        assert_eq!(
            parse_http_date_secs("Wednesday, 21-Oct-69 07:28:00 GMT"),
            parse_http_date_secs("Tue, 21 Oct 1969 07:28:00 GMT")
        );
        assert_eq!(
            parse_http_date_secs("Wednesday, 21-Oct-68 07:28:00 GMT"),
            parse_http_date_secs("Mon, 21 Oct 2068 07:28:00 GMT")
        );
    }

    #[test]
    fn parse_http_date_secs_rejects_malformed() {
        assert_eq!(parse_http_date_secs(""), None);
        assert_eq!(parse_http_date_secs("not a date"), None);
        // RFC1123 缺时间字段（仅 3 个 token）。
        assert_eq!(parse_http_date_secs("Mon, 02 Jan 2006"), None);
        // 非法月份。
        assert_eq!(build_secs("21", "Xyz", "2015", "07:28:00"), None);
    }

    #[test]
    fn days_from_civil_known_anchors() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(1969, 12, 31), -1);
        assert_eq!(days_from_civil(2000, 1, 1), 10957);
        assert_eq!(days_from_civil(2015, 10, 21), 16729);
        // 2024 闰年：2/29 与 3/1 连续。
        assert_eq!(days_from_civil(2024, 2, 29), 19782);
        assert_eq!(days_from_civil(2024, 3, 1), 19783);
    }
}
