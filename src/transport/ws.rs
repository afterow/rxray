//! WebSocket 传输（RFC 6455），对应 `network: "ws"`，参照 xray-core 的
//! `transport/internet/websocket`：先做一次 HTTP/1.1 Upgrade，之后由帧承载
//! VLESS 载荷。客户端帧带掩码、服务端帧不带；收到 ping 回 pong，
//! 这样 xray 的心跳（`wsSettings.heartbeatPeriod`）能正常保持。

use std::collections::VecDeque;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// 握手顺带读进来的业务字节（官方 #7511）。
///
/// `read_http_head` 一次读 4 KiB，对端在 101 之后紧接着发的数据会跟着落到
/// `leftover` 里。官方 26.11.9 用 `bufio` 读头也是同样的问题：`#7511` 之前
/// 那截残留被直接丢掉，表现为「握手成功后头几个字节没了」。这里把残留挂在
/// 流的读侧最前面，先吐出来再走内层。
pub struct Prefixed<S> {
    prefix: Vec<u8>,
    inner: S,
}

impl<S> Prefixed<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self { prefix, inner }
    }

    pub fn prefix(&self) -> &[u8] {
        &self.prefix
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        if !me.prefix.is_empty() {
            let n = me.prefix.len().min(buf.remaining());
            buf.put_slice(&me.prefix[..n]);
            me.prefix.drain(..n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut me.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[derive(Debug, Clone, Default)]
pub struct WsConfig {
    pub path: String,
    pub host: Option<String>,
    pub headers: Vec<(String, String)>,
    /// `path` 里 `?ed=N` 剥离出来的值（官方 `websocket.Config.Ed`）。服务端不用它，
    /// 客户端用它界定「首包可当早期数据」的长度上限。
    pub ed: u64,
}

impl WsConfig {
    pub fn path_or_default(&self) -> String {
        if self.path.is_empty() {
            "/".to_string()
        } else {
            self.path.clone()
        }
    }
}

/// 精简版 SHA-1（仅用于 `Sec-WebSocket-Accept` 握手值）。
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.chunks(64) {
        let mut w = [0u32; 80];
        for (i, c) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([c[0], c[1], c[2], c[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

fn base64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 3) / 3 * 4);
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if c.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if c.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn accept_key(key: &str) -> String {
    let mut data = key.as_bytes().to_vec();
    data.extend_from_slice(GUID.as_bytes());
    base64(&sha1(&data))
}

fn rand_key() -> String {
    use rand::RngCore;
    let mut buf = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    base64(&buf)
}

/// 读取 Upgrade 握手的 HTTP 头。
///
/// 连同 `\r\n\r\n` 之后到达的字节一起返回：101 响应和
/// 首批 WebSocket 帧可能落在同一个 TCP 段里，
/// 丢掉尾部会丢帧并把隧道挂死。
async fn read_http_head<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "ws: eof in handshake",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let end = pos + 4;
            let leftover = buf[end..].to_vec();
            buf.truncate(end);
            return Ok((String::from_utf8_lossy(&buf).to_string(), leftover));
        }
        if buf.len() > 16 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ws: handshake too large",
            ));
        }
    }
}

fn request_path(head: &str) -> Option<&str> {
    let mut it = head.lines().next()?.split(' ');
    let _method = it.next()?;
    it.next()
}

fn header_value(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.trim().eq_ignore_ascii_case(name) {
            Some(v.trim().to_string())
        } else {
            None
        }
    })
}

/// 官方 `common/protocol/http.ApplyTrustedXForwardedFor`：只有配置了
/// `sockopt.trustedXForwardedFor` 且这些头**真的出现**时，才采信 `X-Forwarded-For` 的
/// 第一段 IP（端口填 0）；否则保持真实 peer，并打与官方同款的 warning / error 文案。
pub fn trusted_xff_addr(
    head: &str,
    trusted: &[String],
    remote: std::net::SocketAddr,
) -> std::net::SocketAddr {
    let Some(value) = header_value(head, "X-Forwarded-For") else {
        return remote;
    };
    if value.is_empty() {
        return remote;
    }
    for t in trusted {
        if header_value(head, t).is_some() {
            let first = match value.find(',') {
                Some(idx) => &value[..idx],
                None => value.as_str(),
            };
            if let Ok(ip) = first.parse::<std::net::IpAddr>() {
                return std::net::SocketAddr::new(ip, 0);
            }
            return remote;
        }
    }
    if trusted.is_empty() {
        eprintln!(
            "received \"X-Forwarded-For\" from {remote} but \"sockopt.trustedXForwardedFor\" is not configured; ignoring it and using the real remote address"
        );
    } else {
        eprintln!("ignored potentially forged \"X-Forwarded-For\" from {remote}: {value}");
    }
    remote
}

/// `accept` + `sockopt.trustedXForwardedFor`：握手时读到的来源被 CDN 上报覆盖时一并返回。
pub async fn accept_with_xff<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    cfg: &WsConfig,
    trusted: &[String],
    remote: std::net::SocketAddr,
) -> io::Result<(WsStream<S>, std::net::SocketAddr)> {
    let (head, leftover) = read_http_head(&mut stream).await?;
    let peer = trusted_xff_addr(&head, trusted, remote);
    // 官方 `transport/internet/websocket` 的顺序：先 gorilla 的 `Upgrade()`（检查 Connection/Upgrade/Key），
    // 再做 path 校验（`failed to validate path, request:<path>, config:<cfg>`）。
    let upgrade = header_value(&head, "upgrade").unwrap_or_default();
    let connection = header_value(&head, "connection").unwrap_or_default();
    if !connection.to_ascii_lowercase().contains("upgrade")
        || !upgrade.eq_ignore_ascii_case("websocket")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ws: not an upgrade request",
        ));
    }
    let key = header_value(&head, "sec-websocket-key")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ws: request without key"))?;
    let want = cfg.path_or_default();
    // 官方拿 `request.URL.Path` 比（不含 query/fragment），配置侧的 `ed` 已在
    // `WsConfig` 里剥离，两边都不该出现 query。
    let got = url_path_of(request_path(&head).unwrap_or_default());
    if got != want {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("ws: path mismatch, request:{got}, config:{want}"),
        ));
    }
    let early = early_data_of(&head);
    let mut resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n",
        accept_key(&key)
    );
    if let Some((raw, _)) = &early {
        resp.push_str(&format!("Sec-WebSocket-Protocol: {raw}\r\n"));
    }
    resp.push_str("\r\n");
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    let early_bytes = early.map(|(_, bytes)| bytes).unwrap_or_default();
    Ok((
        WsStream::new_with_early(stream, false, leftover, early_bytes),
        peer,
    ))
}

/// `accept_httpupgrade` + `sockopt.trustedXForwardedFor`。
pub async fn accept_httpupgrade_with_xff<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    path: &str,
    trusted: &[String],
    remote: std::net::SocketAddr,
) -> io::Result<(Prefixed<S>, std::net::SocketAddr)> {
    // 官方 `transport/internet/httpupgrade`：读头失败原样上抛（外层是 `failed to handle request > EOF`），
    // 头不合法是 `unrecognized request`，path 不对是 `bad path: <path>`。
    let (head, leftover) = read_http_head(&mut stream).await.map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            io::Error::new(io::ErrorKind::UnexpectedEof, "EOF")
        } else {
            e
        }
    })?;
    let peer = trusted_xff_addr(&head, trusted, remote);
    let upgrade = header_value(&head, "upgrade").unwrap_or_default();
    let connection = header_value(&head, "connection").unwrap_or_default();
    if !connection.to_ascii_lowercase().contains("upgrade")
        || !upgrade.eq_ignore_ascii_case("websocket")
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unrecognized request",
        ));
    }
    // 官方比的是 `req.URL.Path`（不含 query），错误文案里也打这个值。
    let got = url_path_of(request_path(&head).unwrap_or_default());
    if got != path {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("bad path: {got}"),
        ));
    }
    stream
        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        .await?;
    stream.flush().await?;
    // 官方 #7511：握手读头时可能已经把对端的第一批业务字节读进缓冲，不能丢。
    Ok((Prefixed::new(stream, leftover), peer))
}

/// 按 Go `textproto.CanonicalMIMEHeaderKey` 规范化头名：首字母与每个 `-` 后的字母大写、
/// 其余小写。Go 的 `http.Header.Add/Set/Get` 都走这层，所以配置里写 `user-agent` 与
/// `User-Agent` 在官方是同一个键；我们不规范化就会出现两条 UA。
pub fn canonical_header_key(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut upper = true;
    for c in raw.chars() {
        if c == '-' {
            out.push('-');
            upper = true;
        } else if upper {
            out.extend(c.to_uppercase());
            upper = false;
        } else {
            out.extend(c.to_lowercase());
        }
    }
    out
}

/// 客户端握手用的浏览器指纹头：走官方 `common/utils.TryDefaultHeadersWith`，
/// 也就是「配置没写 UA 就像 Chrome 一样铺全套指纹；写了 `chrome`/`firefox`/`safari`/
/// `edge`/`curl`/`golang` 这类特殊值就按对应浏览器铺；写了具体 UA 串则一个字都不加」。
///
/// `variant` 只取官方那两个值：`ws`（websocket / httpupgrade）与 `fetch`（xhttp）。
/// 版本号、CH 品牌顺序都来自 `util::browser` 的运行时指纹，**不要**在这里写死版本——
/// 官方是 `ChromeUA`/`ChromeUACH` 常量，会随 CPU 指纹与日期变。
pub fn browser_fingerprint_headers(variant: &str, key: &str) -> Vec<(String, String)> {
    let mut map = std::collections::BTreeMap::new();
    crate::util::browser::try_default_headers_with(&mut map, variant);
    if !key.is_empty() {
        map.insert("Sec-WebSocket-Key".to_string(), key.to_string());
    }
    map.insert("Sec-WebSocket-Version".to_string(), "13".to_string());
    map.into_iter().collect()
}

/// 按 Go `http.Header` 的字典序写下这些头（Host 单独一行，不参与排序）。
pub fn write_sorted_headers(
    buf: &mut String,
    headers: &[(String, String)],
    overrides: &std::collections::BTreeMap<String, String>,
) {
    let mut map: std::collections::BTreeMap<String, String> = headers.iter().cloned().collect();
    for (k, v) in overrides {
        map.insert(k.clone(), v.clone());
    }
    for (k, v) in map {
        buf.push_str(&format!("{k}: {v}\r\n"));
    }
}

/// 在已建立（可能已过 TLS）的流上完成客户端侧 Upgrade。
pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    cfg: &WsConfig,
) -> io::Result<WsStream<S>> {
    connect_with_early(stream, cfg, None).await
}

/// `early_data` 非空时把首包塞进 `Sec-WebSocket-Protocol`（官方
/// `dialer.go` 的 `header.Set(...)`），握手完成即视为该段已写过。
pub async fn connect_with_early<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    cfg: &WsConfig,
    early_data: Option<&[u8]>,
) -> io::Result<WsStream<S>> {
    let key = rand_key();
    // 官方 httpupgrade/websocket 拨号的顺序：先铺配置里的头 → `TryDefaultHeadersWith("ws")`
    // → Connection/Upgrade → 缺 Sec-WebSocket-Key/Version 才补。顺序不能换，否则配置里
    // 写的 `User-Agent: chrome` 之类特殊值不会被展开成指纹。
    let mut headers: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for (k, v) in &cfg.headers {
        headers.insert(canonical_header_key(k), v.clone());
    }
    let host = headers
        .remove("Host")
        .or_else(|| cfg.host.clone())
        .unwrap_or_else(|| "localhost".to_string());
    crate::util::browser::try_default_headers_with(&mut headers, "ws");
    headers.insert("Connection".into(), "Upgrade".into());
    headers.insert("Upgrade".into(), "websocket".into());
    headers
        .entry("Sec-WebSocket-Key".to_string())
        .or_insert_with(|| key.clone());
    headers
        .entry("Sec-WebSocket-Version".to_string())
        .or_insert_with(|| "13".to_string());
    if let Some(ed) = early_data.filter(|d| !d.is_empty()) {
        // 官方 `dialWebSocket`：`header.Set` 语义是覆盖，配置里写的同名头会被顶掉。
        headers.insert("Sec-WebSocket-Protocol".into(), base64url(ed));
    }
    // Go `Request.Write` 的固定顺序：请求行、Host、User-Agent，其余按字典序。
    let ua = headers.remove("User-Agent");
    let mut req = String::new();
    req.push_str(&format!("GET {} HTTP/1.1\r\n", cfg.path_or_default()));
    req.push_str(&format!("Host: {host}\r\n"));
    if let Some(ua) = ua {
        req.push_str(&format!("User-Agent: {ua}\r\n"));
    }
    write_sorted_headers(
        &mut req,
        &headers.into_iter().collect::<Vec<_>>(),
        &Default::default(),
    );
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    // 服务端的 101 响应可能与首个数据帧合并在同一 TCP 段送达（TCP 合并 / Nagle /
    // 服务端握手后立即回帧），leftover 必须回灌到读缓冲，否则首帧永久丢失、隧道
    // 卡在等一个已丢掉的帧上——与服务端 accept 路径对称。
    let (head, leftover) = read_http_head(&mut stream).await?;
    let status = head.lines().next().unwrap_or("");
    if !status.contains("101") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("ws: upgrade rejected ({status})"),
        ));
    }
    match header_value(&head, "sec-websocket-accept") {
        Some(v) if v == accept_key(&key) => {}
        Some(v) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("ws: bad accept key {v}"),
            ))
        }
        None => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ws: missing accept key",
            ))
        }
    }
    Ok(WsStream::new_with_leftover(stream, true, leftover))
}

/// 应答到来的 Upgrade 请求。
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    _cfg: &WsConfig,
) -> io::Result<WsStream<S>> {
    let (head, leftover) = read_http_head(&mut stream).await?;
    let key = header_value(&head, "sec-websocket-key")
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ws: request without key"))?;
    let upgrade = header_value(&head, "upgrade").unwrap_or_default();
    if !upgrade.eq_ignore_ascii_case("websocket") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "ws: not an upgrade request",
        ));
    }
    let early = early_data_of(&head);
    let mut resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n",
        accept_key(&key)
    );
    if let Some((raw, _)) = &early {
        resp.push_str(&format!("Sec-WebSocket-Protocol: {raw}\r\n"));
    }
    resp.push_str("\r\n");
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    let early_bytes = early.map(|(_, bytes)| bytes).unwrap_or_default();
    Ok(WsStream::new_with_early(
        stream,
        false,
        leftover,
        early_bytes,
    ))
}

/// `network: "httpupgrade"`：Upgrade 握手与 ws 相同，但之后是
/// 纯字节流（无帧），因此只在 101 之后返回。
/// 16 字节随机原串再 base64，用作 `Sec-Websocket-Key`（官方 `rand.Read` + StdEncoding）。
fn rand_key_bytes() -> Vec<u8> {
    let mut buf = [0u8; 16];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read as _;
        if f.read_exact(&mut buf).is_ok() {
            return buf.to_vec();
        }
    }
    // 拿不到 /dev/urandom 时退化：时间 + 计数器撑出 16 字节。
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    for (i, b) in buf.iter_mut().enumerate() {
        *b = ((nanos >> ((i % 8) * 8)) & 0xff) as u8 ^ (i as u8).wrapping_mul(31);
    }
    buf.to_vec()
}

pub async fn connect_httpupgrade<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    cfg: &WsConfig,
    early_data: Option<&[u8]>,
) -> io::Result<Prefixed<S>> {
    let host = cfg.host.clone().unwrap_or_else(|| "localhost".to_string());
    // 官方 `httpupgrade/dialer.go` 走的是 net/http 的 `Request.Write`，所以：
    // 1. 头名是 `textproto` 规范化后的形态（`Sec-Websocket-Key`，不是 gorilla 那种写法）；
    // 2. 同样先铺配置头、再 `TryDefaultHeadersWith("ws")`，浏览器指纹一个都不能少
    //    （旧实现只发了 Host/Upgrade/Connection，与服务端抓包长期不一致）；
    // 3. `Sec-Websocket-Key` / `-Version` 缺失才补。
    let mut headers: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for (k, v) in &cfg.headers {
        headers.insert(canonical_header_key(k), v.clone());
    }
    crate::util::browser::try_default_headers_with(&mut headers, "ws");
    headers.insert("Connection".into(), "Upgrade".into());
    headers.insert("Upgrade".into(), "websocket".into());
    if early_data.is_some() && !headers.contains_key("Sec-Websocket-Protocol") {
        // 早期数据由下面单独写，这里只保证不重复。
    }
    headers
        .entry("Sec-Websocket-Key".to_string())
        .or_insert_with(|| base64(&rand_key_bytes()));
    headers
        .entry("Sec-Websocket-Version".to_string())
        .or_insert_with(|| "13".to_string());
    if let Some(ed) = early_data {
        // xray 把早期数据以 base64url 编进 Sec-WebSocket-Protocol。
        headers.insert("Sec-Websocket-Protocol".into(), base64url(ed));
    }
    let ua = headers.remove("User-Agent");
    let mut req = String::new();
    req.push_str(&format!("GET {} HTTP/1.1\r\n", cfg.path_or_default()));
    req.push_str(&format!("Host: {host}\r\n"));
    if let Some(ua) = ua {
        req.push_str(&format!("User-Agent: {ua}\r\n"));
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;
    let (head, leftover) = read_http_head(&mut stream).await?;
    let status = head.lines().next().unwrap_or("");
    if !status.contains("101") {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("httpupgrade: rejected ({status})"),
        ));
    }
    // 官方 #7511：101 之后服务端可能紧跟着就发数据，读响应时带进来的残留要保留。
    Ok(Prefixed::new(stream, leftover))
}

pub async fn accept_httpupgrade<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
) -> io::Result<Prefixed<S>> {
    let (head, leftover) = read_http_head(&mut stream).await?;
    let upgrade = header_value(&head, "upgrade").unwrap_or_default();
    if !upgrade.eq_ignore_ascii_case("websocket") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "httpupgrade: not an upgrade request",
        ));
    }
    stream
        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
        .await?;
    stream.flush().await?;
    Ok(Prefixed::new(stream, leftover))
}

fn base64url(data: &[u8]) -> String {
    base64(data)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}

/// base64url 解码（无填充宽容：官方解码前先把 `+`→`-`、`/`→`_`、删掉 `=`，
/// 再走 `RawURLEncoding`，所以标准字母表和标准填充也都能解出来）。
fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let bytes: Vec<u8> = text
        .bytes()
        .filter(|b| *b != b'=')
        .map(|b| match b {
            b'+' => b'-',
            b'/' => b'_',
            other => other,
        })
        .collect();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for b in bytes {
        let v = ALPHA.iter().position(|a| *a == b)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// 请求行里的 target → `url.URL.Path`（去掉 `?query` 与 `#fragment`）。
fn url_path_of(target: &str) -> &str {
    let end = target.find(['?', '#']).unwrap_or(target.len());
    &target[..end]
}

/// 官方 `hub.go`：`Sec-WebSocket-Protocol` 是 base64url 的早期数据；解码失败或
/// 解出空串就当作没带（不回显、不回放），解码成功才回显原值并挂到读侧最前面。
fn early_data_of(head: &str) -> Option<(String, Vec<u8>)> {
    let raw = header_value(head, "sec-websocket-protocol")?;
    if raw.is_empty() {
        return None;
    }
    match base64url_decode(&raw) {
        Some(bytes) if !bytes.is_empty() => Some((raw, bytes)),
        _ => None,
    }
}

struct FrameState {
    opcode: u8,
    masked: bool,
    need: usize,
    mask: Option<[u8; 4]>,
    payload: Vec<u8>,
}

pub struct WsStream<S> {
    inner: S,
    mask_writes: bool,
    inbuf: Vec<u8>,
    frame: Option<FrameState>,
    pending: VecDeque<u8>,
    /// 跨续帧累积的已分片数据。
    partial: Vec<u8>,
    pong: Option<Vec<u8>>,
    /// 已接收但还没全部写到 `inner` 的字节（帧或 pong）。
    outbuf: Vec<u8>,
    /// `outbuf` 中已经写出去的前缀长度。
    out_off: usize,
    /// 收到 close 帧：先把已解析出的数据交付完，再对外报 EOF。
    eof: bool,
}

impl<S> WsStream<S> {
    fn new(inner: S, mask_writes: bool) -> Self {
        Self::new_with_leftover(inner, mask_writes, Vec::new())
    }

    /// 握手阶段多读出来的字节（101 响应后紧跟的首个帧）必须回灌到读缓冲，
    /// 否则隧道会卡在等一个已经被丢掉的帧上。
    fn new_with_leftover(inner: S, mask_writes: bool, leftover: Vec<u8>) -> Self {
        Self::new_with_early(inner, mask_writes, leftover, Vec::new())
    }

    /// `early` 是官方握手头 `Sec-WebSocket-Protocol` 回放出来的**已解帧**字节，
    /// 语义是「对端在握手阶段就已经说完的前缀」，必须先于任何帧数据交付。
    fn new_with_early(inner: S, mask_writes: bool, leftover: Vec<u8>, early: Vec<u8>) -> Self {
        Self {
            inner,
            mask_writes,
            inbuf: leftover,
            frame: None,
            pending: early.into(),
            partial: Vec::new(),
            pong: None,
            outbuf: Vec::new(),
            out_off: 0,
            eof: false,
        }
    }

    /// 把 `outbuf` 里剩下的字节尽量写出去；未写完时返回 `Pending`。
    fn drive_outbuf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        while self.out_off < self.outbuf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.outbuf[self.out_off..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ws: write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => self.out_off += n,
            }
        }
        self.outbuf.clear();
        self.out_off = 0;
        Poll::Ready(Ok(()))
    }

    /// 追加待发送字节；已被写出去的前缀先回收，避免 `outbuf` 无限增长。
    fn queue(&mut self, bytes: &[u8]) {
        if self.out_off > 0 {
            self.outbuf.drain(..self.out_off);
            self.out_off = 0;
        }
        self.outbuf.extend_from_slice(bytes);
    }

    #[allow(dead_code)]
    pub fn into_inner(self) -> S {
        self.inner
    }
}

fn frame_bytes(mask: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | opcode);
    if payload.len() < 126 {
        out.push((if mask { 0x80 } else { 0 }) | payload.len() as u8);
    } else if payload.len() <= 0xffff {
        out.push((if mask { 0x80 } else { 0 }) | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push((if mask { 0x80 } else { 0 }) | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if mask {
        let key = [0x12u8, 0x34, 0x56, 0x78];
        out.extend_from_slice(&key);
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
    } else {
        out.extend_from_slice(payload);
    }
    out
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if !self.pending.is_empty() {
                let take = self.pending.len().min(buf.remaining());
                for _ in 0..take {
                    if let Some(b) = self.pending.pop_front() {
                        buf.put_slice(&[b]);
                    }
                }
                return Poll::Ready(Ok(()));
            }
            if self.eof {
                if let Some(f) = self.frame.take() {
                    if !f.payload.is_empty() {
                        self.pending.extend(f.payload);
                        continue;
                    }
                }
                return Poll::Ready(Ok(()));
            }
            // 尝试用已有缓冲区拼完一个帧。
            let mut progressed = false;
            loop {
                if self.frame.is_none() {
                    if self.inbuf.len() < 2 {
                        break;
                    }
                    let b0 = self.inbuf[0];
                    let b1 = self.inbuf[1];
                    let masked = b1 & 0x80 != 0;
                    let len7 = (b1 & 0x7f) as usize;
                    let (len, hdr, extra) = if len7 < 126 {
                        (len7, 2usize, 0usize)
                    } else if len7 == 126 {
                        if self.inbuf.len() < 4 {
                            break;
                        }
                        (
                            u16::from_be_bytes([self.inbuf[2], self.inbuf[3]]) as usize,
                            4,
                            0,
                        )
                    } else {
                        if self.inbuf.len() < 10 {
                            break;
                        }
                        let mut l = [0u8; 8];
                        l.copy_from_slice(&self.inbuf[2..10]);
                        (u64::from_be_bytes(l) as usize, 10, 0)
                    };
                    let mask_len = if masked { 4 } else { 0 };
                    if self.inbuf.len() < hdr + extra + mask_len {
                        break;
                    }
                    let mut off = hdr + extra;
                    let mask = if masked {
                        let m = [
                            self.inbuf[off],
                            self.inbuf[off + 1],
                            self.inbuf[off + 2],
                            self.inbuf[off + 3],
                        ];
                        off += 4;
                        Some(m)
                    } else {
                        None
                    };
                    let opcode = b0 & 0x0f;
                    self.inbuf.drain(..off);
                    self.frame = Some(FrameState {
                        opcode,
                        masked,
                        need: len,
                        mask,
                        payload: Vec::with_capacity(len.min(1 << 20)),
                    });
                    progressed = true;
                }
                let need = match self.frame.as_ref() {
                    Some(f) => f.need,
                    None => break,
                };
                let avail = self.inbuf.len().min(need);
                if avail > 0 {
                    let chunk: Vec<u8> = self.inbuf.drain(..avail).collect();
                    let f = self.frame.as_mut().unwrap();
                    let mask = f.mask;
                    if f.masked {
                        let key = mask.unwrap_or([0; 4]);
                        let base = f.payload.len();
                        f.payload.extend(
                            chunk
                                .iter()
                                .enumerate()
                                .map(|(i, b)| b ^ key[(base + i) % 4]),
                        );
                    } else {
                        f.payload.extend_from_slice(&chunk);
                    }
                    f.need -= avail;
                    progressed = true;
                }
                let done = matches!(self.frame.as_ref(), Some(f) if f.need == 0);
                if !done {
                    break;
                }
                let f = self.frame.take().unwrap();
                match f.opcode {
                    0x0..=0x2 => {
                        self.partial.extend_from_slice(&f.payload);
                        // 单帧载荷是常见情形；不做 FIN 记账，
                        // 有多少就刷多少，与 xray 写 VLESS 数据的方式一致。
                        let data: Vec<u8> = std::mem::take(&mut self.partial);
                        self.pending.extend(data);
                    }
                    // 官方对 close 帧也只是收尾：这里先记下 EOF，等 `pending`
                    // 里已经解析好的数据交出去后再返回，否则最后一帧的数据会被吞掉。
                    0x8 => self.eof = true,
                    0x9 => {
                        self.pong = Some(frame_bytes(self.mask_writes, 0xA, &f.payload));
                    }
                    _ => {}
                }
                progressed = true;
            }

            if !self.pending.is_empty() {
                continue;
            }
            if !progressed && self.inbuf.len() < 2 {
                // 落到下面继续读更多数据
            }
            let mut chunk = [0u8; 16 * 1024];
            let mut rb = ReadBuf::new(&mut chunk);
            match Pin::new(&mut self.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if rb.filled().is_empty() {
                        return Poll::Ready(Ok(())); // EOF
                    }
                    self.inbuf.extend_from_slice(rb.filled());
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // 上一帧还有尾巴没发完时先发完，宁可让调用方重试本次写入，也不能把
        // 已构造好的帧丢掉（`poll_write` 部分写后遇 Pending 曾直接 break 并
        // 上报「全部写入」，字节就永久丢了，隧道会卡在少几个字节上）。
        if !this.outbuf.is_empty() {
            match this.drive_outbuf(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        if let Some(p) = this.pong.take() {
            this.queue(&p);
        }
        let frame = frame_bytes(this.mask_writes, 0x2, buf);
        this.queue(&frame);
        match this.drive_outbuf(cx) {
            // 数据已经收下（进了 outbuf），剩余部分由后续 write/flush 推进。
            Poll::Pending => Poll::Ready(Ok(buf.len())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                let _ = Pin::new(&mut this.inner).poll_flush(cx);
                Poll::Ready(Ok(buf.len()))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.drive_outbuf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let close = frame_bytes(this.mask_writes, 0x8, &[]);
        this.queue(&close);
        match this.drive_outbuf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trusted_xff_honors_configured_header() {
        let remote: std::net::SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let head = "GET /ws HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.7, 10.0.0.1\r\n\r\n";
        let got = trusted_xff_addr(head, &["X-Forwarded-For".to_string()], remote);
        assert_eq!(got.ip().to_string(), "203.0.113.7");
        assert_eq!(got.port(), 0);
        // 没配信任头 / 配了别的头：官方都不采信，保持真实来源。
        assert_eq!(trusted_xff_addr(head, &[], remote), remote);
        assert_eq!(
            trusted_xff_addr(head, &["X-Real-IP".to_string()], remote),
            remote
        );
        // 头不存在时也保持真实来源。
        assert_eq!(
            trusted_xff_addr(
                "GET /ws HTTP/1.1\r\nHost: x\r\n\r\n",
                &["X-Forwarded-For".to_string()],
                remote
            ),
            remote
        );
    }

    #[test]
    fn accept_key_matches_rfc_example() {
        // RFC 6455 §1.3 的示例 key/accept 对。
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn base64_roundtrip_known_values() {
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
    }

    #[test]
    fn frame_has_mask_when_asked() {
        let f = frame_bytes(true, 0x2, b"abc");
        assert_eq!(f[1] & 0x80, 0x80);
        assert_eq!(f.len(), 2 + 4 + 3);
        let un = frame_bytes(false, 0x2, b"abc");
        assert_eq!(un[1] & 0x80, 0);
        assert_eq!(un.len(), 5);
    }

    #[tokio::test]
    async fn connect_reinjects_handshake_leftover_frame() {
        // 服务端把 101 响应与首个数据帧合并进同一次写入（模拟 TCP 段合并 / Nagle /
        // 服务端握手后立即回帧）。connect 必须把首帧回灌到读缓冲，否则首帧永久丢失、
        // 隧道卡在等一个已丢掉的帧上（这正是 803f8db 要修却漏修客户端侧的症状）。
        let (client, mut server) = tokio::io::duplex(4096);
        let server_task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut req = vec![0u8; 1024];
            let n = server.read(&mut req).await.unwrap();
            let req = String::from_utf8_lossy(&req[..n]);
            let key = req
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("Sec-WebSocket-Key") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .expect("客户端握手应带 Sec-WebSocket-Key");
            let accept = accept_key(&key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            let frame = frame_bytes(false, 0x2, b"leftover-data");
            let mut combined = resp.into_bytes();
            combined.extend_from_slice(&frame);
            server.write_all(&combined).await.unwrap();
            server.flush().await.unwrap();
        });

        let cfg = WsConfig {
            path: "/ws".into(),
            ..Default::default()
        };
        let mut stream = connect(client, &cfg).await.expect("connect 应成功");
        server_task.await.unwrap();

        let mut buf = [0u8; 64];
        let n = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
            .await
            .expect("应能读出合并进来的首帧");
        assert_eq!(&buf[..n], b"leftover-data");
    }

    #[tokio::test]
    async fn httpupgrade_server_keeps_bytes_read_after_head() {
        // 官方 #7511：客户端把请求头和第一批业务字节放在同一次写里，服务端读头时
        // 会把业务字节一起读进缓冲；修好之前这截直接丢，表现为「握手成功后首批数据没了」。
        let (mut cli, srv) = tokio::io::duplex(64 * 1024);
        let srv_task = tokio::spawn(async move {
            let mut s = accept_httpupgrade(srv).await.expect("accept");
            let mut got = vec![0u8; 10];
            s.read_exact(&mut got).await.expect("read body");
            got
        });
        let req =
            "GET /up HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        let mut buf = req.as_bytes().to_vec();
        buf.extend_from_slice(b"EARLYBYTES");
        cli.write_all(&buf).await.unwrap();
        let mut resp = vec![0u8; 96];
        let n = cli.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("101"));
        let got = srv_task.await.unwrap();
        assert_eq!(got, b"EARLYBYTES");
    }

    #[tokio::test]
    async fn httpupgrade_client_keeps_bytes_read_after_101() {
        // 客户端侧同理：服务端 101 与第一批数据一起回来（官方 `ConnRF.Read` 的修法）。
        let (cli, mut srv) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut head = vec![0u8; 256];
            let _ = srv.read(&mut head).await;
            srv.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nFIRSTCHUNK")
                .await
                .unwrap();
        });
        let cfg = WsConfig {
            path: "/up".to_string(),
            ..Default::default()
        };
        let mut c = connect_httpupgrade(cli, &cfg, None).await.expect("connect");
        let mut got = vec![0u8; 10];
        c.read_exact(&mut got).await.expect("read first chunk");
        assert_eq!(got, b"FIRSTCHUNK");
    }

    #[test]
    fn ws_config_path_or_default() {
        assert_eq!(WsConfig::default().path_or_default(), "/");
        let cfg = WsConfig {
            path: "/ws".to_string(),
            ..Default::default()
        };
        assert_eq!(cfg.path_or_default(), "/ws");
        let root = WsConfig {
            path: "/".to_string(),
            ..Default::default()
        };
        assert_eq!(root.path_or_default(), "/");
    }

    #[test]
    fn sha1_known_vectors() {
        // 标准 SHA-1 空串与 "abc" 向量，锁定精简实现的填充与压缩。
        assert_eq!(
            sha1(b""),
            [
                0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55, 0xbf, 0xef, 0x95, 0x60,
                0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09
            ]
        );
        assert_eq!(
            sha1(b"abc"),
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
                0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
            ]
        );
    }

    #[test]
    fn request_path_parses_request_line() {
        let head = "GET /ws?x=1 HTTP/1.1\r\nHost: x\r\n\r\n";
        assert_eq!(request_path(head), Some("/ws?x=1"));
        let head2 = "POST /a/b HTTP/1.1\r\n\r\n";
        assert_eq!(request_path(head2), Some("/a/b"));
        // 空串、无请求行、只有方法都返回 None。
        assert_eq!(request_path(""), None);
        assert_eq!(request_path("garbage\r\n"), None);
        assert_eq!(request_path("GET\r\n"), None);
    }

    #[test]
    fn header_value_case_insensitive_and_trimmed() {
        let head =
            "GET / HTTP/1.1\r\nHost: example.com\r\nX-Custom:  hello  \r\nx-custom: second\r\n\r\n";
        assert_eq!(header_value(head, "host"), Some("example.com".into()));
        assert_eq!(header_value(head, "HOST"), Some("example.com".into()));
        // 同名取第一个匹配，值做 trim。
        assert_eq!(header_value(head, "X-Custom"), Some("hello".into()));
        // 无冒号行被跳过。
        let head2 = "GET / HTTP/1.1\r\nBadLineNoColon\r\nX-Y: v\r\n\r\n";
        assert_eq!(header_value(head2, "x-y"), Some("v".into()));
        // 不存在返回 None；冒号后空白归一为空串。
        assert_eq!(header_value(head, "missing"), None);
        let head3 = "X-Empty:   \r\n\r\n";
        assert_eq!(header_value(head3, "x-empty"), Some("".into()));
    }

    #[test]
    fn browser_fingerprint_headers_inject_mode_and_key() {
        let h = browser_fingerprint_headers("ws", "KEY123");
        let map: std::collections::BTreeMap<&str, &str> =
            h.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(map.get("Sec-Fetch-Mode"), Some(&"websocket"));
        assert_eq!(map.get("Sec-WebSocket-Key"), Some(&"KEY123"));
        assert_eq!(map.get("Sec-WebSocket-Version"), Some(&"13"));
        assert_eq!(map.get("Sec-Fetch-Dest"), Some(&"empty"));
        assert_eq!(map.get("Accept"), Some(&"*/*"));
        // 原来这里少发 UA：官方 ws 拨号一定带 `utils.ChromeUA`。
        assert_eq!(
            map.get("User-Agent"),
            Some(&crate::util::browser::default_chrome_ua())
        );
        assert_eq!(
            map.get("Sec-CH-UA"),
            Some(&crate::util::browser::default_chrome_uach())
        );
        assert_eq!(h.len(), 14);
        // xhttp 用 fetch 变体：mode 是 cors，且带 `Priority: u=1, i`。
        let h2 = browser_fingerprint_headers("fetch", "");
        let get = |k: &str| h2.iter().find(|(kk, _)| kk == k).map(|(_, v)| v.as_str());
        assert_eq!(get("Sec-Fetch-Mode"), Some("cors"));
        assert_eq!(get("Sec-Fetch-Dest"), Some("empty"));
        assert_eq!(get("Priority"), Some("u=1, i"));
        assert_eq!(get("Sec-WebSocket-Key"), None);
    }

    #[test]
    fn canonical_header_key_matches_go_textproto() {
        assert_eq!(canonical_header_key("user-agent"), "User-Agent");
        assert_eq!(canonical_header_key("SEC-CH-UA"), "Sec-Ch-Ua");
        assert_eq!(canonical_header_key("x_padding"), "X_padding");
        assert_eq!(canonical_header_key(""), "");
    }

    #[test]
    fn write_sorted_headers_lexicographic_and_override() {
        let base: Vec<(String, String)> = vec![
            ("Zeta".into(), "z".to_string()),
            ("Alpha".into(), "a".to_string()),
            ("Mid".into(), "m".to_string()),
        ];
        let mut overrides = std::collections::BTreeMap::new();
        overrides.insert("Alpha".to_string(), "overridden".to_string());
        overrides.insert("Beta".to_string(), "b".to_string());
        let mut buf = String::new();
        write_sorted_headers(&mut buf, &base, &overrides);
        // BTreeMap 按 key 字典序：Alpha(覆盖)、Beta、Mid、Zeta。
        assert_eq!(buf, "Alpha: overridden\r\nBeta: b\r\nMid: m\r\nZeta: z\r\n");
        // 空 base 与空 override 输出空串。
        let mut empty = String::new();
        write_sorted_headers(&mut empty, &[], &std::collections::BTreeMap::new());
        assert_eq!(empty, "");
    }

    #[test]
    fn base64url_strips_padding_and_uses_url_alphabet() {
        // 经典向量：去填充、无 +/ 字符。
        assert_eq!(base64url(b"hello"), "aGVsbG8");
        assert_eq!(base64url(b"f"), "Zg");
        assert_eq!(base64url(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64url(b""), "");
        // 含 +/ 的输入：与标准 base64 对照，确认替换 +→-、/→_ 并去填充。
        let data = [0xfbu8, 0xff, 0xbf, 0x00, 0x01, 0x02];
        let std = base64(&data);
        let url = base64url(&data);
        let expected = std
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_string();
        assert_eq!(url, expected);
        assert!(!url.contains('='));
    }

    #[test]
    fn prefixed_exposes_prefix_and_inner() {
        let p = Prefixed::new(7u8, vec![1u8, 2, 3]);
        assert_eq!(p.prefix(), &[1u8, 2, 3]);
        assert_eq!(p.into_inner(), 7u8);
    }

    #[test]
    fn base64url_decode_roundtrips_and_tolerates_std_alphabet() {
        for data in [
            b"hello".as_slice(),
            b"\x00\x01\x02",
            b"GET / HTTP/1.1\r\n\r\n",
            &[0xfb, 0xff, 0xbf, 0x00],
        ] {
            assert_eq!(base64url_decode(&base64url(data)).as_deref(), Some(data));
            // 官方解码前先 `replacer.Replace`（+→-、/→_、删 =），标准字母表也能解。
            let std = base64(data);
            assert_eq!(base64url_decode(&std).as_deref(), Some(data));
        }
        // 长度模 4 余 1 不可能是合法 base64。
        assert_eq!(base64url_decode("A"), None);
        assert_eq!(base64url_decode("!!!!"), None);
        assert_eq!(base64url_decode(""), Some(Vec::new()));
    }

    #[test]
    fn url_path_of_drops_query_and_fragment() {
        assert_eq!(url_path_of("/ws"), "/ws");
        assert_eq!(url_path_of("/ws?ed=2048"), "/ws");
        assert_eq!(url_path_of("/ws?a=1#frag"), "/ws");
        assert_eq!(url_path_of("/ws#frag"), "/ws");
        assert_eq!(url_path_of("/"), "/");
    }

    #[test]
    fn early_data_of_parses_only_valid_non_empty_payloads() {
        let head = |v: &str| format!("GET /ws HTTP/1.1\r\nSec-WebSocket-Protocol: {v}\r\n\r\n");
        // 官方只认「解码成功且非空」，其余一律当没带（不回显、不回放）。
        assert!(early_data_of(&head("")).is_none());
        assert!(early_data_of(&head("!!!")).is_none());
        assert!(early_data_of(&head("AA")).is_some()); // 解出 1 个 0 字节
        assert!(early_data_of(&head("")).is_none());
        // 解出空串的头（例如只填了填充符）也要忽略。
        assert!(early_data_of(&head("====")).is_none());
        let (raw, bytes) = early_data_of(&head(&base64url(b"EARLY"))).unwrap();
        assert_eq!(raw, base64url(b"EARLY"));
        assert_eq!(bytes, b"EARLY");
    }

    #[tokio::test]
    async fn ws_server_replays_early_data_from_protocol_header() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut cli, srv) = tokio::io::duplex(64 * 1024);
        let srv_task = tokio::spawn(async move {
            let cfg = WsConfig {
                path: "/ws".into(),
                ..Default::default()
            };
            let remote: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
            let (mut s, _peer) = accept_with_xff(srv, &cfg, &[], remote)
                .await
                .expect("accept");
            let mut got = vec![0u8; 5];
            s.read_exact(&mut got).await.expect("read early data");
            got
        });
        let ed = base64url(b"EARLY");
        let req = format!(
            "GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Protocol: {ed}\r\n\r\n"
        );
        cli.write_all(req.as_bytes()).await.unwrap();
        let mut resp = vec![0u8; 512];
        let n = cli.read(&mut resp).await.unwrap();
        let resp = String::from_utf8_lossy(&resp[..n]).to_string();
        // 官方 `hub.go`：解码成功才回显同名头。
        assert!(resp.contains(&format!("Sec-WebSocket-Protocol: {ed}")));
        assert_eq!(srv_task.await.unwrap(), b"EARLY");
    }

    #[tokio::test]
    async fn ws_server_ignores_bad_early_data_without_echo() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut cli, srv) = tokio::io::duplex(64 * 1024);
        let srv_task = tokio::spawn(async move {
            let cfg = WsConfig {
                path: "/ws".into(),
                ..Default::default()
            };
            let remote: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
            let (mut s, _peer) = accept_with_xff(srv, &cfg, &[], remote)
                .await
                .expect("accept");
            let mut got = vec![0u8; 3];
            s.read_exact(&mut got).await.expect("read frame body");
            got
        });
        let req = "GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                   Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Protocol: !!!\r\n\r\n";
        cli.write_all(req.as_bytes()).await.unwrap();
        let mut resp = vec![0u8; 512];
        let n = cli.read(&mut resp).await.unwrap();
        let resp = String::from_utf8_lossy(&resp[..n]).to_string();
        assert!(!resp.to_ascii_lowercase().contains("sec-websocket-protocol"));
        // 头部无效时读侧只从真正的帧里取数据。
        cli.write_all(&frame_bytes(true, 0x2, b"abc"))
            .await
            .unwrap();
        assert_eq!(srv_task.await.unwrap(), b"abc");
    }

    #[tokio::test]
    async fn ws_server_path_comparison_ignores_query() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut cli, srv) = tokio::io::duplex(64 * 1024);
        let srv_task = tokio::spawn(async move {
            let cfg = WsConfig {
                path: "/ws".into(),
                ..Default::default()
            };
            let remote: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
            accept_with_xff(srv, &cfg, &[], remote).await.is_ok()
        });
        // 官方比较 `request.URL.Path`，query 不参与匹配。
        let req =
            "GET /ws?a=1 HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                   Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
        cli.write_all(req.as_bytes()).await.unwrap();
        let mut resp = vec![0u8; 512];
        let n = cli.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("101"));
        assert!(srv_task.await.unwrap());
    }

    #[tokio::test]
    async fn ws_client_puts_early_data_in_protocol_header() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (cli, mut srv) = tokio::io::duplex(64 * 1024);
        let head_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            let n = srv.read(&mut buf).await.unwrap();
            let head = String::from_utf8_lossy(&buf[..n]).to_string();
            // 客户端会校验 `Sec-WebSocket-Accept`（RFC 6455），假服务端必须按请求里的
            // key 回出正确的值，否则握手直接报 `ws: missing accept key`。
            let key = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.trim().eq_ignore_ascii_case("Sec-WebSocket-Key") {
                        Some(v.trim().to_string())
                    } else {
                        None
                    }
                })
                .expect("客户端握手应带 Sec-WebSocket-Key");
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {}\r\n\r\n",
                accept_key(&key)
            );
            srv.write_all(resp.as_bytes()).await.unwrap();
            head
        });
        let cfg = WsConfig {
            path: "/ws".into(),
            ..Default::default()
        };
        let _stream = connect_with_early(cli, &cfg, Some(b"EARLY"))
            .await
            .expect("connect");
        let head = head_task.await.unwrap();
        assert!(head.contains(&format!("Sec-WebSocket-Protocol: {}", base64url(b"EARLY"))));
    }
}
