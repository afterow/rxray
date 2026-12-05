//! xray mux ("MuxCool") protocol, ported from `common/mux`.
//!
//! Frame layout (all big-endian):
//! `[meta_len u16][session_id u16][status u8][option u8]`
//! `New` frames append `[network u8][port u16][addr_type u8 + addr]`
//! (xray's address parser is `PortThenAddress`), and frames carrying payload
//! append `[data_len u16][data]` where `option & 0x01` is set.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

pub const STATUS_NEW: u8 = 0x01;
pub const STATUS_KEEP: u8 = 0x02;
pub const STATUS_END: u8 = 0x03;
pub const STATUS_KEEPALIVE: u8 = 0x04;
pub const OPTION_DATA: u8 = 0x01;
pub const OPTION_ERROR: u8 = 0x02;

pub const NETWORK_TCP: u8 = 0x01;
pub const NETWORK_UDP: u8 = 0x02;

/// The destination xray reserves for the mux dispatcher.
pub const MUX_COOL_HOST: &str = "v1.mux.cool";
pub const MUX_COOL_PORT: u16 = 9527;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Target {
    pub fn new(host: &str, port: u16) -> Self {
        Target {
            host: host.to_string(),
            port,
        }
    }
}

fn put_port_addr(out: &mut Vec<u8>, target: &Target) {
    out.extend_from_slice(&target.port.to_be_bytes());
    match target.host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        Ok(std::net::IpAddr::V6(v6)) => {
            out.push(0x03);
            out.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            out.push(0x02);
            out.push(target.host.len() as u8);
            out.extend_from_slice(target.host.as_bytes());
        }
    }
}

fn read_port_addr(meta: &[u8]) -> Option<(Target, usize)> {
    if meta.len() < 3 {
        return None;
    }
    let port = u16::from_be_bytes([meta[0], meta[1]]);
    let mut off = 2usize;
    let kind = meta[off];
    off += 1;
    let host = match kind {
        0x01 => {
            if meta.len() < off + 4 {
                return None;
            }
            let ip =
                std::net::Ipv4Addr::new(meta[off], meta[off + 1], meta[off + 2], meta[off + 3]);
            off += 4;
            ip.to_string()
        }
        0x03 => {
            if meta.len() < off + 16 {
                return None;
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&meta[off..off + 16]);
            off += 16;
            std::net::Ipv6Addr::from(oct).to_string()
        }
        0x02 => {
            if meta.len() < off + 1 {
                return None;
            }
            let len = meta[off] as usize;
            off += 1;
            if meta.len() < off + len {
                return None;
            }
            let host = String::from_utf8_lossy(&meta[off..off + len]).to_string();
            off += len;
            host
        }
        _ => return None,
    };
    Some((Target { host, port }, off))
}

/// One parsed downlink/uplink frame.
#[derive(Debug, Clone)]
pub struct Frame {
    pub session: u16,
    pub status: u8,
    pub option: u8,
    pub network: u8,
    pub target: Option<Target>,
    pub data: Option<Vec<u8>>,
}

/// Build a frame; `data` adds `[len][payload]` and the data option bit.
pub fn encode_frame(
    session: u16,
    status: u8,
    option: u8,
    target: Option<&Target>,
    data: Option<&[u8]>,
) -> Vec<u8> {
    let mut meta = Vec::new();
    meta.extend_from_slice(&session.to_be_bytes());
    meta.push(status);
    let opt = if data.is_some() {
        option | OPTION_DATA
    } else {
        option
    };
    meta.push(opt);
    if status == STATUS_NEW {
        meta.push(NETWORK_TCP);
        if let Some(t) = target {
            put_port_addr(&mut meta, t);
        }
    }
    let mut out = Vec::with_capacity(2 + meta.len() + 2 + data.map(|d| d.len()).unwrap_or(0));
    out.extend_from_slice(&(meta.len() as u16).to_be_bytes());
    out.extend_from_slice(&meta);
    if let Some(d) = data {
        out.extend_from_slice(&(d.len() as u16).to_be_bytes());
        out.extend_from_slice(d);
    }
    out
}

/// Incremental frame parser: feed bytes, pop complete frames.
#[derive(Default)]
pub struct FrameParser {
    buf: Vec<u8>,
}

impl FrameParser {
    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Try to parse one frame out of the buffer.
    pub fn next(&mut self) -> Option<Frame> {
        if self.buf.len() < 2 {
            return None;
        }
        let meta_len = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
        if self.buf.len() < 2 + meta_len {
            return None;
        }
        let meta = &self.buf[2..2 + meta_len];
        if meta.len() < 4 {
            self.buf.drain(..2 + meta_len);
            return None;
        }
        let session = u16::from_be_bytes([meta[0], meta[1]]);
        let status = meta[2];
        let option = meta[3];
        let mut target = None;
        let mut network = NETWORK_TCP;
        if status == STATUS_NEW && meta.len() > 4 {
            network = meta[4];
            if network == NETWORK_TCP || network == NETWORK_UDP {
                if let Some((t, _)) = read_port_addr(&meta[5..]) {
                    target = Some(t);
                }
            }
        }
        let has_data = option & OPTION_DATA != 0;
        let mut consumed = 2 + meta_len;
        let mut data = None;
        if has_data {
            if self.buf.len() < consumed + 2 {
                return None;
            }
            let dlen = u16::from_be_bytes([self.buf[consumed], self.buf[consumed + 1]]) as usize;
            if self.buf.len() < consumed + 2 + dlen {
                return None;
            }
            data = Some(self.buf[consumed + 2..consumed + 2 + dlen].to_vec());
            consumed += 2 + dlen;
        }
        self.buf.drain(..consumed);
        Some(Frame {
            session,
            status,
            option,
            network,
            target,
            data,
        })
    }
}

// ---------------------------------------------------------------------------
// Client: one mux worker connection carrying a single local session
// ---------------------------------------------------------------------------

/// Wraps the VLESS stream: the first write opens the mux session for `target`,
/// later writes become `Keep` data frames, reads strip the frame metadata.
pub struct MuxClient<S> {
    inner: S,
    session: u16,
    target: Target,
    started: bool,
    read_target: Option<Target>,
    parser: FrameParser,
    pending: Vec<u8>,
    pos: usize,
    eof: bool,
    // The VLESS response header (version 0, no addons) precedes mux frames.
    hdr_left: usize,
}

impl<S> MuxClient<S> {
    pub fn new(inner: S, target: Target) -> Self {
        MuxClient {
            inner,
            session: 1,
            target,
            started: false,
            read_target: None,
            parser: FrameParser::default(),
            pending: Vec::new(),
            pos: 0,
            eof: false,
            hdr_left: 2,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for MuxClient<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        let status = if me.started { STATUS_KEEP } else { STATUS_NEW };
        let target = if me.started {
            None
        } else {
            Some(me.target.clone())
        };
        // xray splits stream payload into 8 KiB mux chunks.
        let chunk_len = buf.len().min(8 * 1024);
        let frame = encode_frame(
            me.session,
            status,
            0,
            target.as_ref(),
            Some(&buf[..chunk_len]),
        );
        match Pin::new(&mut me.inner).poll_write(cx, &frame) {
            Poll::Ready(Ok(_)) => {
                me.started = true;
                Poll::Ready(Ok(chunk_len))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        let frame = encode_frame(me.session, STATUS_END, 0, None, None);
        let _ = Pin::new(&mut me.inner).poll_write(cx, &frame);
        Pin::new(&mut me.inner).poll_shutdown(cx)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for MuxClient<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            if me.pos < me.pending.len() {
                let n = (me.pending.len() - me.pos).min(buf.remaining());
                buf.put_slice(&me.pending[me.pos..me.pos + n]);
                me.pos += n;
                return Poll::Ready(Ok(()));
            }
            if me.eof {
                return Poll::Ready(Ok(()));
            }
            if let Some(frame) = me.parser.next() {
                match frame.status {
                    STATUS_END => {
                        me.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    STATUS_KEEPALIVE => continue,
                    _ => {
                        if let Some(data) = frame.data {
                            me.pending = data;
                            me.pos = 0;
                            continue;
                        }
                    }
                }
            }
            let mut chunk = [0u8; 4096];
            let mut rb = ReadBuf::new(&mut chunk);
            match Pin::new(&mut me.inner).poll_read(cx, &mut rb) {
                Poll::Ready(Ok(())) => {
                    let filled = rb.filled().len();
                    if filled == 0 {
                        me.eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    let mut body = &chunk[..filled];
                    if me.hdr_left > 0 {
                        let skip = me.hdr_left.min(body.len());
                        me.hdr_left -= skip;
                        body = &body[skip..];
                    }
                    if !body.is_empty() {
                        me.parser.push(body);
                    }
                    continue;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Server: parse frames and dispatch each session to a TCP relay
// ---------------------------------------------------------------------------

struct Session {
    up: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
}

async fn resolve(target: &Target) -> Option<std::net::SocketAddr> {
    if let Ok(ip) = target.host.parse::<std::net::IpAddr>() {
        return Some(std::net::SocketAddr::new(ip, target.port));
    }
    tokio::net::lookup_host((target.host.as_str(), target.port))
        .await
        .ok()
        .and_then(|mut it| it.next())
}

/// Serve one mux connection over any duplex stream.
///
/// `udp` 是入站侧的 `routing` 上下文：官方的 xudp 子流与普通 TCP 子流一样都过
/// `dispatcher`，block / direct / 交给某个出站三种判定都要生效。
/// 官方 `common/mux/server.go::handleStatusNew` 的 `AccessMessage` 素材：
/// `From = inbound.Source`（带 `tcp:` 前缀）、`To = meta.Target`、`Email` 为入站用户邮箱。
pub struct MuxAccess {
    pub from: String,
    pub in_tag: String,
    /// 默认出站 tag（官方 dispatcher 的 `GetDefaultHandler().Tag()`）：access 的
    /// Detour 段用它，不再是写死的 `direct`。
    pub out_tag: String,
    pub email: Option<String>,
    /// 会话级 session id：官方 mux 子流的所有日志（`received request` / 出站失败 / `session N ends.`）
    /// 都复用同一个 ctx id（批次 405 实测）。
    pub sid: u32,
}

pub async fn serve<S>(
    stream: S,
    udp: Option<crate::trojan_server::UdpRouteCtx>,
    access: Option<MuxAccess>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, wr) = tokio::io::split(stream);
    let writer: Arc<Mutex<tokio::io::WriteHalf<S>>> = Arc::new(Mutex::new(wr));
    let mut sessions: std::collections::HashMap<u16, Session> = std::collections::HashMap::new();
    let sid = access.as_ref().map(|a| a.sid).unwrap_or(0);
    let mut parser = FrameParser::default();
    let mut buf = [0u8; 4096];
    loop {
        let n = match rd.read(&mut buf).await {
            Ok(n) if n > 0 => n,
            _ => break,
        };
        if std::env::var_os("RXRAY_DBG").is_some() {
            eprintln!("MDBG srv read {n} bytes: {:02x?}", &buf[..n.min(32)]);
        }
        parser.push(&buf[..n]);
        while let Some(frame) = parser.next() {
            match frame.status {
                STATUS_NEW if frame.network == NETWORK_UDP => {
                    // Cone/UDP mux session (xray's xudp): one UDP socket per session.
                    let target = match frame.target.clone() {
                        Some(t) => t,
                        None => continue,
                    };
                    // 官方 mux server 的每个 New（含 UDP）都过 dispatcher，先落一行
                    // `common/mux: received request for <network>:<host>:<port>`，与入站同 id。
                    crate::session::log_info(
                        sid,
                        &format!(
                            "common/mux: received request for udp:{}:{}",
                            target.host, target.port
                        ),
                    );
                    // 官方 xudp 子流也走 `routing`（`app/dispatcher` 的 UDP 分支）：
                    // block 直接 END，判给 proxy 出站则按出站转发，其余仍直连。
                    let verdict = match udp.as_ref() {
                        Some((router, tag)) => crate::trojan_server::udp_route(
                            Some(router.as_ref()),
                            &target.host,
                            target.port,
                            tag,
                        ),
                        None => crate::trojan_server::UdpVerdict::Direct,
                    };
                    // access 的 Detour 用 dispatcher 实际选中的出站 tag；block 时官方
                    // 找不到 handler，不写 access 行。
                    if !matches!(verdict, crate::trojan_server::UdpVerdict::Drop(_)) {
                        if let Some(a) = access.as_ref() {
                            let out = match &verdict {
                                crate::trojan_server::UdpVerdict::Forward(p) => p.tag.clone(),
                                _ => a.out_tag.clone(),
                            };
                            crate::logsink::write_access_full(
                                &crate::log_timestamp(),
                                &a.from,
                                &format!("udp:{}:{}", target.host, target.port),
                                Some((a.in_tag.as_str(), out.as_str())),
                                a.email.as_deref(),
                            );
                        }
                    }
                    match &verdict {
                        crate::trojan_server::UdpVerdict::Drop(out) => {
                            if out != "block" {
                                crate::log_line(
                                    crate::LogLevel::Warning,
                                    &format!(
                                        "rxray: mux udp {}:{} -> outbound {out} not supported in server path, dropped",
                                        target.host, target.port
                                    ),
                                );
                            }
                            let f = encode_frame(frame.session, STATUS_END, 0, None, None);
                            let _ = writer.lock().await.write_all(&f).await;
                            continue;
                        }
                        crate::trojan_server::UdpVerdict::Forward(p) => {
                            let opened = tokio::time::timeout(
                                std::time::Duration::from_secs(10),
                                crate::open_udp_outbound(
                                    p,
                                    &target.host,
                                    target.port,
                                    udp.as_ref().map(|(_, t)| t.as_str()).unwrap_or(""),
                                    None,
                                ),
                            )
                            .await;
                            let mut conn = match opened {
                                Ok(Ok(c)) => c,
                                Ok(Err(e)) => {
                                    crate::log_line(
                                        crate::LogLevel::Warning,
                                        &format!(
                                            "rxray: mux udp forward {}:{}: {e}",
                                            target.host, target.port
                                        ),
                                    );
                                    let f = encode_frame(frame.session, STATUS_END, 0, None, None);
                                    let _ = writer.lock().await.write_all(&f).await;
                                    continue;
                                }
                                Err(_) => {
                                    let f = encode_frame(frame.session, STATUS_END, 0, None, None);
                                    let _ = writer.lock().await.write_all(&f).await;
                                    continue;
                                }
                            };
                            crate::log_line(
                                crate::LogLevel::Info,
                                &format!(
                                    "rxray: mux udp {}:{} via outbound {}",
                                    target.host, target.port, p.tag
                                ),
                            );
                            let (up_tx, mut up_rx) =
                                tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                            let w_down = writer.clone();
                            let sess = frame.session;
                            let guard = p.inflight_guard();
                            tokio::spawn(async move {
                                let _guard = guard;
                                loop {
                                    tokio::select! {
                                        d = up_rx.recv() => match d {
                                            Some(bytes) => conn.send(bytes),
                                            None => break,
                                        },
                                        r = conn.recv() => match r {
                                            Some(bytes) => {
                                                let f = encode_frame(sess, STATUS_KEEP, 0, None, Some(&bytes));
                                                if w_down.lock().await.write_all(&f).await.is_err() {
                                                    break;
                                                }
                                            }
                                            None => break,
                                        },
                                    }
                                }
                            });
                            sessions.insert(frame.session, Session { up: up_tx.clone() });
                            if let Some(data) = frame.data {
                                let _ = up_tx.send(data);
                            }
                            continue;
                        }
                        crate::trojan_server::UdpVerdict::Direct => {}
                    }
                    let sock = match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    let addr = match resolve(&target).await {
                        Some(a) => a,
                        None => continue,
                    };
                    // Server-side parity with vless/vmess/trojan: mux sub-streams
                    // must respect the freedom finalRules policy too.
                    if crate::finalrule::server_gate("udp", addr.port(), addr.ip()).is_some() {
                        continue;
                    }
                    if sock.connect(addr).await.is_err() {
                        continue;
                    }
                    let sock = Arc::new(sock);
                    let (up_tx, mut up_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                    let up_sock = Arc::clone(&sock);
                    tokio::spawn(async move {
                        while let Some(d) = up_rx.recv().await {
                            if up_sock.send(&d).await.is_err() {
                                break;
                            }
                        }
                    });
                    let down_sock = Arc::clone(&sock);
                    let w_down = writer.clone();
                    let sess = frame.session;
                    tokio::spawn(async move {
                        let mut b = [0u8; 65536];
                        loop {
                            let n = match down_sock.recv(&mut b).await {
                                Ok(n) if n > 0 => n,
                                _ => break,
                            };
                            let f = encode_frame(sess, STATUS_KEEP, 0, None, Some(&b[..n]));
                            if w_down.lock().await.write_all(&f).await.is_err() {
                                break;
                            }
                        }
                    });
                    sessions.insert(frame.session, Session { up: up_tx.clone() });
                    if let Some(data) = frame.data {
                        let _ = up_tx.send(data);
                    }
                }
                STATUS_NEW => {
                    let target = match frame.target.clone() {
                        Some(t) => t,
                        None => continue,
                    };
                    let peer = match resolve(&target).await {
                        Some(a) => a,
                        None => continue,
                    };
                    // 官方 mux server 的每个 New 都过 dispatcher，先落一行 `received request`
                    // （`common/mux: received request for tcp:<host>:<port>`，与入站同 id）。
                    crate::session::log_info(
                        sid,
                        &format!(
                            "common/mux: received request for tcp:{}:{}",
                            target.host, target.port
                        ),
                    );
                    // 批次 473 C1：官方顺序为 received request 在前、access 在后
                    // （common/mux/server.go:175 → app/dispatcher/default.go:492-505）。
                    // 原实现先写 access 再写 received，行序相反；此处仅移动该段，字段与取值不变。
                    if let Some(a) = access.as_ref() {
                        crate::logsink::write_access_full(
                            &crate::log_timestamp(),
                            &a.from,
                            &format!("tcp:{}:{}", target.host, target.port),
                            Some((a.in_tag.as_str(), a.out_tag.as_str())),
                            a.email.as_deref(),
                        );
                    }
                    // Server-side parity with vless/vmess/trojan: blackhole the
                    // sub-stream when freedom finalRules refuse the target, then
                    // report END after blockDelay instead of dialling.
                    let gate = crate::finalrule::server_gate("tcp", peer.port(), peer.ip());
                    if std::env::var_os("RXRAY_DBG").is_some() {
                        eprintln!("MDBG gate tcp {peer} -> {gate:?}");
                    }
                    if let Some(delay) = gate {
                        let w = writer.clone();
                        let sess = frame.session;
                        tokio::spawn(async move {
                            tokio::time::sleep(delay).await;
                            let f = encode_frame(sess, STATUS_END, OPTION_ERROR, None, None);
                            let _ = w.lock().await.write_all(&f).await;
                        });
                        continue;
                    }
                    // 官方这条子流的拨号走 freedom 出站：`retry.ExponentialBackoff(5, 100)`
                    // 五次、每次 `transport/internet/tcp: failed to dial to dest > dial tcp ...`；
                    // 全失败后 dispatcher 落 `app/proxyman/outbound: failed to process outbound traffic`
                    // 行（批次 405 实测），随后子流回 END。
                    let dest = format!("{}:{}", target.host, target.port);
                    let upstream = match crate::send_through::retry(|| {
                        let dest = dest.clone();
                        async move {
                            TcpStream::connect(peer).await.map_err(|e| {
                                io::Error::new(
                                    e.kind(),
                                    crate::send_through::go_dial_err_wrapped(&dest, &e),
                                )
                            })
                        }
                    })
                    .await
                    {
                        Ok(s) => s,
                        Err(e) => {
                            let wrapped = io::Error::new(
                                e.kind(),
                                format!("failed to open connection to tcp:{dest} > {e}"),
                            );
                            crate::session::log_info(
                                sid,
                                &crate::outbound_failure_line("proxy/freedom", &wrapped),
                            );
                            // 官方紧接着打 `common/mux: session <n> ends. > io: read/write on closed pipe`。
                            crate::session::log_info(
                                sid,
                                &format!(
                                    "common/mux: session {} ends. > io: read/write on closed pipe",
                                    frame.session
                                ),
                            );
                            let w = writer.clone();
                            let sess = frame.session;
                            tokio::spawn(async move {
                                let f = encode_frame(sess, STATUS_END, OPTION_ERROR, None, None);
                                let _ = w.lock().await.write_all(&f).await;
                            });
                            continue;
                        }
                    };
                    // 官方 mux 子流同样走 freedom 出站，成功拨号也打 `connection opened to`。
                    {
                        let (local, remote) = (upstream.local_addr(), upstream.peer_addr());
                        if let (Ok(local), Ok(remote)) = (local, remote) {
                            crate::session::log_info(
                                sid,
                                &format!(
                                    "proxy/freedom: connection opened to tcp:{dest}, local endpoint {local}, remote endpoint {remote}"
                                ),
                            );
                        }
                    }
                    let (up_tx, mut up_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                    let (mut up_rd, mut up_wr) = upstream.into_split();
                    let sess = frame.session;
                    tokio::spawn(async move {
                        while let Some(data) = up_rx.recv().await {
                            if up_wr.write_all(&data).await.is_err() {
                                break;
                            }
                        }
                    });
                    let w_down = writer.clone();
                    tokio::spawn(async move {
                        let mut b = [0u8; 8192];
                        loop {
                            match up_rd.read(&mut b).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    let f = encode_frame(sess, STATUS_KEEP, 0, None, Some(&b[..n]));
                                    let mut w = w_down.lock().await;
                                    if w.write_all(&f).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        let f = encode_frame(sess, STATUS_END, 0, None, None);
                        let _ = w_down.lock().await.write_all(&f).await;
                    });
                    sessions.insert(frame.session, Session { up: up_tx.clone() });
                    if let Some(data) = frame.data {
                        let _ = up_tx.send(data);
                    }
                }
                STATUS_KEEP => {
                    if let Some(data) = frame.data {
                        if let Some(s) = sessions.get(&frame.session) {
                            let _ = s.up.send(data);
                        }
                    }
                }
                STATUS_END => {
                    // 正常结束（客户端关子流）官方是静默的：`session N ends.` 只在子流
                    // 读写管道出错时出现（批次 405 实测，见下方拨号失败分支）。
                    sessions.remove(&frame.session);
                }
                STATUS_KEEPALIVE => {}
                _ => {}
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Client worker pool: one VLESS mux stream carrying many sessions
// (xray `mux.concurrency` — up to N sessions per worker connection).
// ---------------------------------------------------------------------------

use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use tokio::sync::mpsc::UnboundedSender;

pub type MuxTransport = crate::Transport;

pub struct Worker {
    out: UnboundedSender<Vec<u8>>,
    sessions: Arc<std::sync::Mutex<HashMap<u16, UnboundedSender<Vec<u8>>>>>,
    next_session: AtomicU16,
    active: AtomicUsize,
    /// Flips to false as soon as the read loop ends, so a worker whose
    /// connection died is never picked from the pool again (otherwise a
    /// pooled-but-dead worker swallows new sessions forever).
    alive: Arc<std::sync::atomic::AtomicBool>,
}

impl Worker {
    /// Takes the stream after the mux request was already written.
    ///
    /// `skip` bytes are dropped before frame parsing starts: the VLESS mux
    /// request leaves a 2-byte trailer on the wire, while a VMess mux body
    /// starts directly with the first frame.
    pub async fn new(stream: MuxTransport, skip: usize) -> io::Result<Arc<Worker>> {
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                if wr.write_all(&frame).await.is_err() {
                    break;
                }
            }
        });

        let sessions: Arc<std::sync::Mutex<HashMap<u16, UnboundedSender<Vec<u8>>>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let sessions_task = Arc::clone(&sessions);
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let alive_task = Arc::clone(&alive);
        tokio::spawn(async move {
            let mut parser = FrameParser::default();
            let mut buf = [0u8; 8192];
            let mut hdr_left = skip;
            loop {
                let n = match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let mut body = &buf[..n];
                if hdr_left > 0 {
                    let skip = hdr_left.min(body.len());
                    hdr_left -= skip;
                    body = &body[skip..];
                }
                if body.is_empty() {
                    continue;
                }
                parser.push(body);
                while let Some(frame) = parser.next() {
                    match frame.status {
                        STATUS_END => {
                            sessions_task.lock().unwrap().remove(&frame.session);
                        }
                        STATUS_KEEPALIVE => {}
                        _ => {
                            if let Some(data) = frame.data {
                                let tx = sessions_task.lock().unwrap().get(&frame.session).cloned();
                                if let Some(tx) = tx {
                                    let _ = tx.send(data);
                                }
                            }
                        }
                    }
                }
            }
            sessions_task.lock().unwrap().clear();
            alive_task.store(false, Ordering::SeqCst);
        });

        Ok(Arc::new(Worker {
            out: out_tx,
            sessions,
            next_session: AtomicU16::new(1),
            active: AtomicUsize::new(0),
            alive,
        }))
    }

    pub fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst) && !self.out.is_closed()
    }

    pub fn open_session(self: &Arc<Self>, target: Target) -> io::Result<MuxSession> {
        let id = self.next_session.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        self.sessions.lock().unwrap().insert(id, tx.clone());
        self.active.fetch_add(1, Ordering::SeqCst);
        Ok(MuxSession {
            id,
            target,
            started: false,
            rx,
            pending: None,
            worker: Arc::clone(self),
        })
    }
}

pub struct MuxSession {
    id: u16,
    target: Target,
    started: bool,
    rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    pending: Option<Vec<u8>>,
    worker: Arc<Worker>,
}

impl Drop for MuxSession {
    fn drop(&mut self) {
        self.worker.sessions.lock().unwrap().remove(&self.id);
        self.worker.active.fetch_sub(1, Ordering::SeqCst);
        let frame = encode_frame(self.id, STATUS_END, 0, None, None);
        let _ = self.worker.out.send(frame);
    }
}

impl AsyncWrite for MuxSession {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        let chunk_len = buf.len().min(8 * 1024);
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let status = if me.started { STATUS_KEEP } else { STATUS_NEW };
        let target = if me.started {
            None
        } else {
            Some(me.target.clone())
        };
        let frame = encode_frame(me.id, status, 0, target.as_ref(), Some(&buf[..chunk_len]));
        match me.worker.out.send(frame) {
            Ok(()) => {
                me.started = true;
                Poll::Ready(Ok(chunk_len))
            }
            Err(_) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "mux: worker closed",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for MuxSession {
    // poll_read 的循环体当前每个分支都直接 return，clippy 判定「不会循环」；
    // 保留 loop 形态与官方 Read 实现一致，后续补分支时才是真正的循环。
    #[allow(clippy::never_loop)]
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            if let Some(p) = me.pending.take() {
                let take = p.len().min(buf.remaining());
                buf.put_slice(&p[..take]);
                if take < p.len() {
                    me.pending = Some(p[take..].to_vec());
                }
                return Poll::Ready(Ok(()));
            }
            match me.rx.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => {
                    let take = chunk.len().min(buf.remaining());
                    buf.put_slice(&chunk[..take]);
                    if take < chunk.len() {
                        me.pending = Some(chunk[take..].to_vec());
                    }
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_frame_round_trip() {
        let t = Target::new("example.com", 443);
        let f = encode_frame(7, STATUS_NEW, OPTION_DATA, Some(&t), Some(b"hello"));
        let mut p = FrameParser::default();
        p.push(&f);
        let got = p.next().expect("frame");
        assert_eq!(got.session, 7);
        assert_eq!(got.status, STATUS_NEW);
        assert_eq!(got.option, OPTION_DATA);
        let target = got.target.expect("target");
        assert_eq!(target.host, "example.com");
        assert_eq!(target.port, 443);
        assert_eq!(got.data.expect("data"), b"hello");
    }

    /// 批次 377：`New` 帧在 target 之后可能跟 source/local（官方 reverse-mux 才读，
    /// `common/mux/server.go:338` 传 `IsReverseMuxFromContext` 为 false）。rxray 按 meta_len
    /// 定界，必须正确跳过后面的 source/local 并照常解析 payload。
    #[test]
    fn batch377_new_frame_with_source_and_local() {
        let t = Target::new("127.0.0.1", 8080);
        let mut meta = Vec::new();
        meta.extend_from_slice(&1u16.to_be_bytes());
        meta.push(STATUS_NEW);
        meta.push(OPTION_DATA);
        meta.push(NETWORK_TCP);
        put_port_addr(&mut meta, &t);
        // source: tcp 10.1.2.3:55555，local: tcp 10.9.9.9:443
        meta.push(NETWORK_TCP);
        put_port_addr(&mut meta, &Target::new("10.1.2.3", 55555));
        meta.push(NETWORK_TCP);
        put_port_addr(&mut meta, &Target::new("10.9.9.9", 443));
        let mut f = Vec::new();
        f.extend_from_slice(&(meta.len() as u16).to_be_bytes());
        f.extend_from_slice(&meta);
        f.extend_from_slice(&2u16.to_be_bytes());
        f.extend_from_slice(b"hi");
        let mut p = FrameParser::default();
        p.push(&f);
        let got = p.next().expect("frame");
        let target = got.target.expect("target");
        assert_eq!((target.host.as_str(), target.port), ("127.0.0.1", 8080));
        assert_eq!(got.data.expect("data"), b"hi");
        assert!(p.next().is_none());
    }

    #[test]
    fn mux_command_carries_no_address() {
        // xray sends `command = 3` and no port/address for mux.cool.
        let mut p = FrameParser::default();
        let f = encode_frame(1, STATUS_END, 0, None, None);
        p.push(&f);
        let got = p.next().expect("frame");
        assert_eq!(got.status, STATUS_END);
        assert!(got.target.is_none());
    }
}
