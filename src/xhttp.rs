//! XHTTP transport (`network: "xhttp"`, xray-core `transport/internet/splithttp`).
//!
//! Step 1 of the port: `stream-up` mode over HTTP/1.1. One `POST {path}{session}`
//! whose chunked request body carries the uplink; the chunked response body
//! carries the downlink. xray validates `x_padding` on every request (default
//! range 100..1000, `repeat-x`), so the client appends it to the query string.
//! The value is deliberately *not* sent through `Referer`: when a Referer is
//! present the server also streams `X` keep-alive padding into the response
//! body, which would corrupt the downlink.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

#[derive(Debug, Clone, Default)]
pub struct XhttpConfig {
    pub path: String,
    pub host: Option<String>,
    /// `mode` from `xhttpSettings`; `stream-one` keeps the session out of the path
    /// and uses the single POST response body as the downlink.
    pub mode: String,
    /// `httpVersion` from `xhttpSettings` ("2" / "3"); empty means HTTP/1.1.
    pub http_version: String,
}

impl XhttpConfig {
    pub fn stream_one(&self) -> bool {
        self.mode.is_empty() || self.mode == "auto" || self.mode == "stream-one"
    }

    /// xray normalises the path to start and end with `/`.
    pub fn normalized_path(&self) -> String {
        let mut p = if self.path.is_empty() {
            "/".to_string()
        } else {
            self.path.split('?').next().unwrap_or("/").to_string()
        };
        if !p.starts_with('/') {
            p.insert(0, '/');
        }
        if !p.ends_with('/') {
            p.push('/');
        }
        p
    }
}

pub fn random_session() -> String {
    use rand::RngCore;
    let mut b = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut b);
    let mut s = String::with_capacity(36);
    for (i, x) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        s.push_str(&format!("{:02x}", x));
    }
    s
}

pub(crate) fn padding_query() -> String {
    let pad_len = 100 + (rand::random::<u16>() as usize % 901);
    format!("x_padding={}", "X".repeat(pad_len))
}

async fn write_chunk<W: AsyncWrite + Unpin>(w: &mut W, data: &[u8]) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    w.write_all(format!("{:x}\r\n", data.len()).as_bytes()).await?;
    w.write_all(data).await?;
    w.write_all(b"\r\n").await?;
    w.flush().await
}

async fn finish_body<W: AsyncWrite + Unpin>(w: &mut W) -> io::Result<()> {
    w.write_all(b"0\r\n\r\n").await?;
    w.flush().await
}

async fn read_line<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<String> {
    let mut line = Vec::new();
    loop {
        let mut b = [0u8; 1];
        r.read_exact(&mut b).await?;
        if b[0] == b'\n' {
            break;
        }
        if b[0] != b'\r' {
            line.push(b[0]);
        }
        if line.len() > 8192 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "xhttp: header line too long"));
        }
    }
    String::from_utf8(line).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "xhttp: bad utf8"))
}

/// Reads one chunk of a chunked body. Returns `None` on the terminating zero chunk.
async fn read_chunk<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<Vec<u8>>> {
    let line = read_line(r).await?;
    let size_str = line.split(';').next().unwrap_or("").trim();
    let size = usize::from_str_radix(size_str, 16).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidData, format!("xhttp: bad chunk size {size_str:?}"))
    })?;
    if size == 0 {
        let _ = read_line(r).await;
        return Ok(None);
    }
    let mut buf = vec![0u8; size];
    r.read_exact(&mut buf).await?;
    let mut crlf = [0u8; 2];
    r.read_exact(&mut crlf).await?;
    Ok(Some(buf))
}

/// Duplex over one xhttp request: `tx` feeds the request body, `rx` yields response body.
pub struct XhttpStream {
    tx: Option<UnboundedSender<Vec<u8>>>,
    rx: UnboundedReceiver<Vec<u8>>,
    pending: Option<Vec<u8>>,
    /// Server side: keeps the writer task alive while the stream runs.
    _guard: Option<tokio::task::JoinHandle<()>>,
}

impl XhttpStream {
    pub(crate) fn from_parts(
        tx: Option<UnboundedSender<Vec<u8>>>,
        rx: UnboundedReceiver<Vec<u8>>,
        guard: Option<tokio::task::JoinHandle<()>>,
    ) -> Self {
        XhttpStream { tx, rx, pending: None, _guard: guard }
    }
}

impl Drop for XhttpStream {
    fn drop(&mut self) {
        self.tx = None;
    }
}

impl AsyncRead for XhttpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if let Some(p) = self.pending.take() {
                let take = p.len().min(buf.remaining());
                buf.put_slice(&p[..take]);
                if take < p.len() {
                    self.pending = Some(p[take..].to_vec());
                }
                return Poll::Ready(Ok(()));
            }
            match self.rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    let take = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..take]);
                    if take < chunk.len() {
                        self.pending = Some(chunk[take..].to_vec());
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for XhttpStream {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        match self.tx.as_ref() {
            Some(tx) => match tx.send(buf.to_vec()) {
                Ok(()) => Poll::Ready(Ok(buf.len())),
                Err(_) => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "xhttp: uplink closed"))),
            },
            None => Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, "xhttp: closed"))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.tx = None;
        Poll::Ready(Ok(()))
    }
}

pub async fn connect<S>(stream: S, cfg: &XhttpConfig, session: &str) -> io::Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let path = if cfg.stream_one() {
        cfg.normalized_path()
    } else {
        format!("{}{}", cfg.normalized_path(), session)
    };
    let host = cfg.host.clone().unwrap_or_else(|| "localhost".to_string());
    // Mimic xray's own client: padding rides in `Referer`, the path stays clean.
    // (In `stream-one` mode the server does not inject `X` keep-alive padding.)
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: rxray\r\nAccept: */*\r\nContent-Type: application/grpc\r\nTransfer-Encoding: chunked\r\nConnection: close\r\nReferer: http://{}{}?{}\r\n\r\n",
        path,
        host,
        host,
        path,
        padding_query()
    );
    let dbg = std::env::var_os("RXRAY_DBG").is_some();
    if dbg {
        eprintln!("XDBG sending head: {}", head.lines().next().unwrap_or(""));
    }
    wr.write_all(head.as_bytes()).await?;
    wr.flush().await?;
    if dbg {
        eprintln!("XDBG head written");
    }

    // The server only flushes its 200 (and any downlink) once the uplink body
    // starts flowing, so the request body writer must run before we wait for
    // the response head.
    let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(chunk) = up_rx.recv().await {
            if std::env::var_os("RXRAY_DBG").is_some() {
                eprintln!("XDBG up chunk {}", chunk.len());
            }
            if write_chunk(&mut wr, &chunk).await.is_err() {
                break;
            }
        }
        let _ = finish_body(&mut wr).await;
    });

    // The response head only arrives once uplink data starts flowing (the server
    // flushes its 200 together with the first downlink bytes), so it is parsed
    // lazily in the reader task instead of blocking here.
    let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        let status = match read_line(&mut rd).await {
            Ok(s) => s,
            Err(e) => {
                if dbg {
                    eprintln!("XDBG status error: {e}");
                }
                return;
            }
        };
        if dbg {
            eprintln!("XDBG status: {status}");
        }
        let code: u16 = match status.split_whitespace().nth(1).and_then(|c| c.parse().ok()) {
            Some(c) => c,
            None => return,
        };
        loop {
            match read_line(&mut rd).await {
                Ok(l) if l.is_empty() => break,
                Ok(_) => {}
                Err(_) => return,
            }
        }
        if code != 200 {
            if dbg {
                eprintln!("XDBG unexpected status {code}");
            }
            return;
        }
        loop {
            match read_chunk(&mut rd).await {
                Ok(Some(data)) => {
                    if down_tx.send(data).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    if dbg {
                        eprintln!("XDBG down error: {e}");
                    }
                    break;
                }
            }
        }
    });

    Ok(XhttpStream { tx: Some(up_tx), rx: down_rx, pending: None, _guard: None })
}

pub async fn accept<S>(stream: S) -> io::Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let request_line = read_line(&mut rd).await?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    if method != "POST" {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("xhttp: unexpected method {method}")));
    }
    let mut chunked = false;
    loop {
        let line = read_line(&mut rd).await?;
        if line.is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("transfer-encoding:") && lower.contains("chunked") {
            chunked = true;
        }
    }
    if !chunked {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "xhttp: request body must be chunked"));
    }
    if std::env::var_os("RXRAY_DBG").is_some() {
        eprintln!("XDBG server stream {target}");
    }

    wr.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\nTransfer-Encoding: chunked\r\n\r\n",
    )
    .await?;
    wr.flush().await?;

    let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
    let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
    let reader = tokio::spawn(async move {
        loop {
            match read_chunk(&mut rd).await {
                Ok(Some(data)) => {
                    if down_tx.send(data).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    });
    let writer = tokio::spawn(async move {
        while let Some(chunk) = up_rx.recv().await {
            if std::env::var_os("RXRAY_DBG").is_some() {
                eprintln!("XDBG up chunk {}", chunk.len());
            }
            if write_chunk(&mut wr, &chunk).await.is_err() {
                break;
            }
        }
        let _ = finish_body(&mut wr).await;
        let _ = reader.await;
    });

    Ok(XhttpStream { tx: Some(up_tx), rx: down_rx, pending: None, _guard: Some(writer) })
}


async fn spawn_get_reader<R>(mut rd: R, down_tx: UnboundedSender<Vec<u8>>) -> tokio::task::JoinHandle<()>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let dbg = std::env::var_os("RXRAY_DBG").is_some();
    tokio::spawn(async move {
        let status = match read_line(&mut rd).await {
            Ok(s) => s,
            Err(e) => {
                if dbg {
                    eprintln!("XDBG get status error: {e}");
                }
                return;
            }
        };
        if dbg {
            eprintln!("XDBG get status: {status}");
        }
        loop {
            match read_line(&mut rd).await {
                Ok(l) if l.is_empty() => break,
                Ok(_) => {}
                Err(_) => return,
            }
        }
        loop {
            match read_chunk(&mut rd).await {
                Ok(Some(data)) => {
                    if down_tx.send(data).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    })
}

/// `packet-up`: uplink is one POST per chunk (fresh connection each time),
/// downlink is a single long-lived GET.
pub async fn connect_packet_up<S>(
    stream: S,
    cfg: &XhttpConfig,
    session: &str,
    server: &str,
) -> io::Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let path = format!("{}{}", cfg.normalized_path(), session);
    let host = cfg.host.clone().unwrap_or_else(|| "localhost".to_string());
    let (rd, mut wr) = tokio::io::split(stream);
    let head = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: rxray\r\nAccept: */*\r\nConnection: close\r\nReferer: http://{}{}?{}\r\n\r\n",
        path,
        host,
        host,
        path,
        padding_query()
    );
    wr.write_all(head.as_bytes()).await?;
    wr.flush().await?;

    let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
    let reader = spawn_get_reader(rd, down_tx).await;

    let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
    let host_for_task = host.clone();
    let path_for_task = path.clone();
    let server = server.to_string();
    tokio::spawn(async move {
        let mut seq = 0u64;
        while let Some(chunk) = up_rx.recv().await {
            if post_packet(&server, &host_for_task, &path_for_task, seq, &chunk).await.is_err() {
                break;
            }
            seq += 1;
        }
    });

    Ok(XhttpStream {
        tx: Some(up_tx),
        rx: down_rx,
        pending: None,
        _guard: Some(reader),
    })
}

async fn post_packet(server: &str, host: &str, path: &str, seq: u64, body: &[u8]) -> io::Result<()> {
    use tokio::net::TcpStream;
    let mut tcp = TcpStream::connect(server).await?;
    tcp.set_nodelay(true).ok();
    tcp.write_all(packet_request(host, path, seq, body).as_bytes()).await?;
    tcp.write_all(body).await?;
    tcp.flush().await?;
    let mut rd = tcp;
    let status = read_line(&mut rd).await?;
    if !status.contains(" 200 ") {
        return Err(io::Error::new(io::ErrorKind::Other, format!("xhttp: packet status {status}")));
    }
    loop {
        match read_line(&mut rd).await {
            Ok(l) if l.is_empty() => break,
            Ok(_) => {}
            Err(_) => break,
        }
    }
    Ok(())
}

/// `stream-up`: uplink is one POST with a chunked body, downlink is one GET,
/// both keyed by the session id in the path.
pub async fn connect_stream_up<S>(
    stream: S,
    cfg: &XhttpConfig,
    session: &str,
    server: &str,
) -> io::Result<XhttpStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let path = format!("{}{}", cfg.normalized_path(), session);
    let host = cfg.host.clone().unwrap_or_else(|| "localhost".to_string());
    let (_rd, mut wr) = tokio::io::split(stream);
    let head = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: rxray\r\nAccept: */*\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\nReferer: http://{}{}?{}\r\n\r\n",
        path,
        host,
        host,
        path,
        padding_query()
    );
    wr.write_all(head.as_bytes()).await?;
    wr.flush().await?;

    // Response head is only flushed once the first body chunk arrives.
    let (up_tx, mut up_rx) = unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        while let Some(chunk) = up_rx.recv().await {
            if write_chunk(&mut wr, &chunk).await.is_err() {
                return;
            }
        }
        let _ = finish_body(&mut wr).await;
    });

    // Downlink goes on a second connection.
    let mut down_stream = tokio::net::TcpStream::connect(server).await?;
    down_stream.set_nodelay(true).ok();
    let get_head = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: rxray\r\nAccept: */*\r\nConnection: close\r\nReferer: http://{}{}?{}\r\n\r\n",
        path,
        host,
        host,
        path,
        padding_query()
    );
    down_stream.write_all(get_head.as_bytes()).await?;
    down_stream.flush().await?;
    let (down_tx, down_rx) = unbounded_channel::<Vec<u8>>();
    let reader = spawn_get_reader(down_stream, down_tx).await;

    Ok(XhttpStream {
        tx: Some(up_tx),
        rx: down_rx,
        pending: None,
        _guard: Some(reader),
    })
}


use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex as AsyncMutex;

struct Session {
    up_tx: UnboundedSender<Vec<u8>>,
    up_rx: AsyncMutex<Option<UnboundedReceiver<Vec<u8>>>>,
}

impl Session {
    fn new() -> Self {
        let (up_tx, up_rx) = unbounded_channel::<Vec<u8>>();
        Session { up_tx, up_rx: AsyncMutex::new(Some(up_rx)) }
    }

    async fn take_rx(&self) -> Option<UnboundedReceiver<Vec<u8>>> {
        self.up_rx.lock().await.take()
    }
}

/// Server-side hub for XHTTP `packet-up` / `stream-up` over HTTP/1.1.
/// Each request arrives on its own TCP connection, so the session id in the
/// path is what glues the uplink POST(s) and the downlink GET together.
pub struct XhttpHub {
    path: String,
    sessions: AsyncMutex<HashMap<String, Arc<Session>>>,
}

impl XhttpHub {
    pub fn new(path: String) -> Self {
        XhttpHub { path, sessions: AsyncMutex::new(HashMap::new()) }
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    async fn session(&self, id: &str) -> Arc<Session> {
        let mut map = self.sessions.lock().await;
        map.entry(id.to_string()).or_insert_with(|| Arc::new(Session::new())).clone()
    }

    /// Push one uplink chunk into a session (packet-up / stream-up / h2 / h3).
    pub async fn push(&self, id: &str, data: Vec<u8>) -> bool {
        self.session(id).await.up_tx.send(data).is_ok()
    }

    /// Take the uplink receiver for a session when its downlink opens.
    pub async fn open_down(&self, id: &str) -> Option<UnboundedReceiver<Vec<u8>>> {
        self.session(id).await.take_rx().await
    }

    /// Handle one HTTP/1.1 request. Returns the duplex stream when the request
    /// was the downlink GET; uplink posts are fully handled in place.
    pub async fn handle<S>(&self, stream: S) -> io::Result<Option<XhttpStream>>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut rd, mut wr) = tokio::io::split(stream);
        let request_line = read_line(&mut rd).await?;
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("").to_string();

        let mut headers: HashMap<String, String> = HashMap::new();
        loop {
            let line = read_line(&mut rd).await?;
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        // xray validates `x_padding` (defaults: range 100..1000, method repeat-x).
        if !padding_valid(&headers, &target) {
            wr.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n").await?;
            wr.flush().await?;
            return Ok(None);
        }

        let path_only = target.split('?').next().unwrap_or("/");
        if !path_only.starts_with(&self.path) {
            wr.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await?;
            wr.flush().await?;
            return Ok(None);
        }
        let rest = &path_only[self.path.len()..];
        let mut segs = rest.split('/').filter(|s| !s.is_empty());
        let session_id = match segs.next() {
            Some(v) => v.to_string(),
            None => {
                wr.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n").await?;
                wr.flush().await?;
                return Ok(None);
            }
        };
        let seq = segs.next().map(|v| v.to_string());

        let dbg = std::env::var_os("RXRAY_DBG").is_some();
        if dbg {
            eprintln!("XDBG server {method} {path_only} seq={seq:?}");
        }
        let sess = self.session(&session_id).await;

        if method == "POST" {
            if seq.is_some() {
                // packet-up: one self-contained body per request.
                let mut body = Vec::new();
                if let Some(len) = headers.get("content-length").and_then(|v| v.parse::<usize>().ok()) {
                    body.resize(len, 0);
                    if len > 0 {
                        rd.read_exact(&mut body).await?;
                    }
                } else {
                    while let Some(chunk) = read_chunk(&mut rd).await? {
                        body.extend_from_slice(&chunk);
                    }
                }
                if sess.up_tx.send(body).is_err() {
                    wr.write_all(b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n").await?;
                    wr.flush().await?;
                    return Ok(None);
                }
                wr.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nCache-Control: no-store\r\n\r\n").await?;
                wr.flush().await?;
                return Ok(None);
            }

            // stream-up: the request body itself is the uplink.
            wr.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nCache-Control: no-store\r\nTransfer-Encoding: chunked\r\n\r\n").await?;
            wr.flush().await?;
            let up_tx = sess.up_tx.clone();
            tokio::spawn(async move {
                loop {
                    match read_chunk(&mut rd).await {
                        Ok(Some(data)) => {
                            if up_tx.send(data).is_err() {
                                break;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => break,
                    }
                }
            });
            return Ok(None);
        }

        if method == "GET" {
            let up_rx = match sess.take_rx().await {
                Some(rx) => rx,
                None => {
                    wr.write_all(b"HTTP/1.1 409 Conflict\r\nContent-Length: 0\r\n\r\n").await?;
                    wr.flush().await?;
                    return Ok(None);
                }
            };
            wr.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nX-Accel-Buffering: no\r\nTransfer-Encoding: chunked\r\n\r\n").await?;
            wr.flush().await?;
            let (down_tx, mut down_rx) = unbounded_channel::<Vec<u8>>();
            let writer = tokio::spawn(async move {
                while let Some(chunk) = down_rx.recv().await {
                    if write_chunk(&mut wr, &chunk).await.is_err() {
                        break;
                    }
                }
                let _ = finish_body(&mut wr).await;
            });
            return Ok(Some(XhttpStream {
                tx: Some(down_tx),
                rx: up_rx,
                pending: None,
                _guard: Some(writer),
            }));
        }

        wr.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n").await?;
        wr.flush().await?;
        Ok(None)
    }
}

pub(crate) fn padding_value_from(headers: &HashMap<String, String>, target: &str) -> Option<String> {
    let from_query = |q: &str| -> Option<String> {
        q.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=')?;
            if k == "x_padding" {
                Some(v.to_string())
            } else {
                None
            }
        })
    };
    headers
        .get("referer")
        .and_then(|r| r.split_once('?').map(|(_, q)| q.to_string()))
        .and_then(|q| from_query(&q))
        .or_else(|| target.split_once('?').and_then(|(_, q)| from_query(q)))
}

pub(crate) fn padding_ok(value: &str) -> bool {
    (100..=1000).contains(&value.len()) && value.chars().all(|c| c == 'X')
}

pub(crate) fn split_session(path: &str, base: &str) -> Option<(String, Option<String>)> {
    let path_only = path.split('?').next().unwrap_or("/");
    if !path_only.starts_with(base) {
        return None;
    }
    let mut segs = path_only[base.len()..].split('/').filter(|s| !s.is_empty());
    let session = segs.next()?.to_string();
    Some((session, segs.next().map(|v| v.to_string())))
}

fn padding_valid(headers: &HashMap<String, String>, target: &str) -> bool {
    match padding_value_from(headers, target) {
        Some(value) => padding_ok(&value),
        None => false,
    }
}

fn packet_request(host: &str, path: &str, seq: u64, body: &[u8]) -> String {
    format!(
        "POST {}/{seq} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: rxray\r\nAccept: */*\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\nReferer: http://{host}{path}?{}\r\n\r\n",
        path,
        body.len(),
        padding_query()
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn path_normalisation_matches_xray() {
        let c = XhttpConfig { path: String::new(), host: None, mode: String::new(), http_version: String::new() };
        assert_eq!(c.normalized_path(), "/");
        let c = XhttpConfig { path: "x/".into(), host: None, mode: String::new(), http_version: String::new() };
        assert_eq!(c.normalized_path(), "/x/");
        let c = XhttpConfig { path: "/x?ed=2048".into(), host: None, mode: String::new(), http_version: String::new() };
        assert_eq!(c.normalized_path(), "/x/");
    }

    #[test]
    fn session_adds_a_path_segment() {
        let c = XhttpConfig { path: "/x".into(), host: None, mode: String::new(), http_version: String::new() };
        assert_eq!(format!("{}{}", c.normalized_path(), "abc"), "/x/abc");
    }

    #[tokio::test]
    async fn local_round_trip() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut s = accept(sock).await.unwrap();
            let mut buf = [0u8; 32];
            let n = s.read(&mut buf).await.unwrap();
            let back = format!("echo:{}", String::from_utf8_lossy(&buf[..n]));
            s.write_all(back.as_bytes()).await.unwrap();
            s.flush().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        });
        let cfg = XhttpConfig { path: "/x".into(), host: Some("localhost".into()), mode: String::new(), http_version: String::new() };
        let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut c = connect(sock, &cfg, "abc").await.unwrap();
        c.write_all(b"hello").await.unwrap();
        c.flush().await.unwrap();
        let mut buf = [0u8; 64];
        let n = c.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"echo:hello");
    }
}
