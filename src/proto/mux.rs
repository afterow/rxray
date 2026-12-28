//! xray 的 mux（"MuxCool"）协议，移植自 `common/mux`。
//!
//! 帧格式（全部大端）：
//! `[meta_len u16][session_id u16][status u8][option u8]`
//! `New` 帧追加 `[network u8][port u16][addr_type u8 + addr]`
//! （xray 的地址解析器是 `PortThenAddress`）；带载荷的帧
//! 追加 `[data_len u16][data]`，此时 `option & 0x01` 置位。

use crate::util::lockok::LockOk;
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

/// xray 为 mux 分发器保留的目标地址。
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

/// 一个解析完成的上行/下行帧。
#[derive(Debug, Clone)]
pub struct Frame {
    pub session: u16,
    pub status: u8,
    pub option: u8,
    pub network: u8,
    pub target: Option<Target>,
    /// `xray.xudp` 的 full-cone 标识：只有客户端发出的 UDP `New` 帧在地址后
    /// 追加 8 字节（官方 `FrameMetadata.WriteTo` 里 `b.UDP != nil` 的分支）。
    pub global_id: Option<[u8; 8]>,
    pub data: Option<Vec<u8>>,
}

/// 构造帧；传入 `data` 时追加 `[len][payload]` 并置上数据选项位。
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

/// 构造 UDP 会话帧。官方 `FrameMetadata.WriteTo` 的口径：
/// `New` 帧是 `[network][port][addr_type+addr]` 之后追加 8 字节 GlobalID
/// （`b.UDP != nil` 才写，即用户侧的 UDP 代理请求）；`Keep` 帧则是客户端每个
/// UDP 包都带 `network=UDP` + 目标地址（buffer 上的 endpoint override）。
/// TCP 会话用 [`encode_frame`]，UDP 会话一律走这里。
pub fn encode_udp_frame(
    session: u16,
    status: u8,
    option: u8,
    target: Option<&Target>,
    global_id: &[u8; 8],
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
    meta.push(NETWORK_UDP);
    if let Some(t) = target {
        put_port_addr(&mut meta, t);
    }
    if status == STATUS_NEW {
        meta.extend_from_slice(global_id);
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

/// 增量帧解析器：喂入字节，弹出完整帧。
#[derive(Default)]
pub struct FrameParser {
    buf: Vec<u8>,
}

impl FrameParser {
    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// 尝试从缓冲区里解析出一个帧。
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
        let mut global_id = None;
        if status == STATUS_NEW && meta.len() > 4 {
            network = meta[4];
            if network == NETWORK_TCP || network == NETWORK_UDP {
                if let Some((t, used)) = read_port_addr(&meta[5..]) {
                    target = Some(t);
                    // 官方 UDP `New`：地址之后紧跟 8 字节 GlobalID（可能全 0）。
                    let tail = &meta[5 + used..];
                    if network == NETWORK_UDP && tail.len() >= 8 {
                        let mut g = [0u8; 8];
                        g.copy_from_slice(&tail[..8]);
                        global_id = Some(g);
                    }
                }
            }
        } else if status == STATUS_KEEP && meta.len() > 5 && meta[4] == NETWORK_UDP {
            // 官方 xudp 的 Keep 帧也会带一次目标地址（`b.UDP != nil` 分支）。
            if let Some((t, _)) = read_port_addr(&meta[5..]) {
                target = Some(t);
                network = NETWORK_UDP;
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
            global_id,
            data,
        })
    }
}

// ---------------------------------------------------------------------------
// 客户端：一条 mux 工作连接承载单个本地会话
// ---------------------------------------------------------------------------

/// 包在 VLESS 流外面：第一次写入会为 `target` 打开 mux 会话，
/// 之后的写入变成 `Keep` 数据帧，读取时剥掉帧元数据。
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
    // VLESS 响应头（版本 0，无附加数据）排在 mux 帧之前。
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
        // xray 把流载荷切成 8 KiB 的 mux 块。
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
// 服务端：解析帧并把每个会话分发到 TCP 中继
// ---------------------------------------------------------------------------

struct Session {
    up: Option<tokio::sync::mpsc::UnboundedSender<Vec<u8>>>,
    /// full-cone（xudp）会话：共用的 UDP 套接字 + 本会话的目标。
    cone: Option<(Arc<Cone>, std::net::SocketAddr)>,
    /// 报文（UDP）子流。官方这类会话的输入是 `PacketReader`，正常收尾时
    /// `buf.Copy` 返回 nil，不打 `session N ends.`；只有流式（TCP）子流才打。
    packet: bool,
}

/// 一个 GlobalID 对应一个「不 connect」的 UDP 套接字（官方 `common/mux` 的
/// `XUDP` 复用语义）：同一客户端源地址发往不同目标的报文共用一个本地端口，
/// 回包按对端地址找回对应 mux 会话。
struct Cone {
    sock: Arc<tokio::net::UdpSocket>,
    peers: std::sync::Mutex<HashMap<std::net::SocketAddr, u16>>,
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

/// 在任意双工流上服务一条 mux 连接。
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

/// bridge 侧的反向通道：子流不直连，而是按 `inboundTag` 重新进一次路由与分发
/// （官方 `app/reverse/bridge.go` 的 `handler.Process`，也就是 dispatcher.Dispatch）。
#[derive(Clone)]
pub struct BridgeRoute {
    pub ctx: std::sync::Arc<crate::Ctx>,
    pub in_tag: String,
    /// 反向连接的对端地址：官方 access 行的 `from tcp:<反向连接源地址>`
    /// 就是这一条（bridge 侧是它 dial 出去的 portal 地址）。
    pub peer: Option<std::net::SocketAddr>,
}

pub async fn serve<S>(
    stream: S,
    udp: Option<crate::trojan_server::UdpRouteCtx>,
    access: Option<MuxAccess>,
    bridge: Option<BridgeRoute>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, wr) = tokio::io::split(stream);
    let writer: Arc<Mutex<tokio::io::WriteHalf<S>>> = Arc::new(Mutex::new(wr));
    let mut sessions: std::collections::HashMap<u16, Session> = std::collections::HashMap::new();
    let mut cones: std::collections::HashMap<[u8; 8], Arc<Cone>> = std::collections::HashMap::new();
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
                    // Cone/UDP mux 会话（xray 的 xudp）：每个会话一个 UDP 套接字。
                    let target = match frame.target.clone() {
                        Some(t) => t,
                        None => continue,
                    };
                    // 官方 mux server 的每个 New（含 UDP）都过 dispatcher，先落一行
                    // `proxy/vless/multiplex: received request for <network>:<host>:<port>`，与入站同 id。
                    crate::session::log_info(
                        sid,
                        &format!(
                            "proxy/vless/multiplex: received request for udp:{}",
                            crate::logsink::fmt_host(&target.host, target.port)
                        ),
                    );
                    // 官方 `common/mux/server.go:200-260`：GlobalID 非零才进 XUDP 分支，
                    // 复用已存在的 full-cone 会话打 `XUDP hit`，新会话打 `XUDP new`，
                    // 两者都带 8 字节 ID（`[a b c …]`，空格分隔）。
                    if let Some(gid) = frame.global_id.filter(|g| *g != [0u8; 8]) {
                        let hit = cones.contains_key(&gid);
                        crate::session::log_info(
                            sid,
                            &format!(
                                "proxy/vless/multiplex: XUDP {} [{}]",
                                if hit { "hit" } else { "new" },
                                gid.iter()
                                    .map(|b| b.to_string())
                                    .collect::<Vec<_>>()
                                    .join(" ")
                            ),
                        );
                    }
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
                                &format!(
                                    "udp:{}",
                                    crate::logsink::fmt_host(&target.host, target.port)
                                ),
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
                            sessions.insert(
                                frame.session,
                                Session {
                                    up: Some(up_tx.clone()),
                                    cone: None,
                                    packet: true,
                                },
                            );
                            if let Some(data) = frame.data {
                                let _ = up_tx.send(data);
                            }
                            continue;
                        }
                        crate::trojan_server::UdpVerdict::Direct => {
                            // 官方 xudp 子流走 dispatcher，落到默认路由（freedom）时先打
                            // `app/dispatcher: default route for udp:<dest>`。
                            crate::session::log_info(
                                sid,
                                &format!(
                                    "app/dispatcher: default route for udp:{}",
                                    crate::logsink::fmt_host(&target.host, target.port)
                                ),
                            );
                        }
                    }
                    // full-cone（官方 `common/mux` 的 XUDP 复用）：同一 GlobalID 的
                    // 所有目标共用一个不 connect 的 UDP 套接字，本地源端口因此稳定。
                    if let Some(gid) = frame.global_id.filter(|g| *g != [0u8; 8]) {
                        let addr = match resolve(&target).await {
                            Some(a) => a,
                            None => continue,
                        };
                        if crate::finalrule::server_gate("udp", addr.port(), addr.ip()).is_some() {
                            continue;
                        }
                        let cone = match cones.get(&gid) {
                            Some(c) => c.clone(),
                            None => {
                                let sock = match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
                                    Ok(s) => s,
                                    Err(_) => continue,
                                };
                                // 官方 freedom UDP 拨号成功：`connection opened to udp:<dest>,
                                // local endpoint <l>, remote endpoint <dest>`；cone 套接字绑的
                                // 是 wildcard，本地端点按官方口径打 `[::]:<port>`。
                                let local_ep = sock
                                    .local_addr()
                                    .map(|a| format!("[::]:{}", a.port()))
                                    .unwrap_or_else(|_| "[::]:0".to_string());
                                crate::session::log_info(
                                    sid,
                                    &format!(
                                        "proxy/freedom: connection opened to udp:{}, local endpoint {local_ep}, remote endpoint {addr}",
                                        crate::logsink::fmt_host(&target.host, target.port)
                                    ),
                                );
                                let cone = Arc::new(Cone {
                                    sock: Arc::new(sock),
                                    peers: std::sync::Mutex::new(std::collections::HashMap::new()),
                                });
                                let c2 = cone.clone();
                                let w_down = writer.clone();
                                tokio::spawn(async move {
                                    let mut b = [0u8; 65536];
                                    loop {
                                        let recv = tokio::time::timeout(
                                            std::time::Duration::from_secs(300),
                                            c2.sock.recv_from(&mut b),
                                        )
                                        .await;
                                        let (n, peer) = match recv {
                                            Ok(Ok(v)) if v.0 > 0 => v,
                                            _ => break,
                                        };
                                        let sess = c2
                                            .peers
                                            .lock()
                                            .ok()
                                            .and_then(|m| m.get(&peer).copied());
                                        let Some(sess) = sess else { continue };
                                        let f =
                                            encode_frame(sess, STATUS_KEEP, 0, None, Some(&b[..n]));
                                        if w_down.lock().await.write_all(&f).await.is_err() {
                                            break;
                                        }
                                    }
                                });
                                cones.insert(gid, cone.clone());
                                cone
                            }
                        };
                        if let Ok(mut m) = cone.peers.lock() {
                            m.insert(addr, frame.session);
                        }
                        if let Some(data) = frame.data {
                            let _ = cone.sock.send_to(&data, addr).await;
                        }
                        sessions.insert(
                            frame.session,
                            Session {
                                up: None,
                                cone: Some((cone, addr)),
                                packet: true,
                            },
                        );
                        continue;
                    }
                    let sock = match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    let addr = match resolve(&target).await {
                        Some(a) => a,
                        None => continue,
                    };
                    // 与服务端 vless/vmess/trojan 保持一致：mux 子流
                    // 也必须遵守 freedom finalRules 策略。
                    if crate::finalrule::server_gate("udp", addr.port(), addr.ip()).is_some() {
                        continue;
                    }
                    if sock.connect(addr).await.is_err() {
                        continue;
                    }
                    let local_ep = sock
                        .local_addr()
                        .map(|a| {
                            if a.ip().is_unspecified() {
                                format!("[::]:{}", a.port())
                            } else {
                                a.to_string()
                            }
                        })
                        .unwrap_or_else(|_| "[::]:0".to_string());
                    crate::session::log_info(
                        sid,
                        &format!(
                            "proxy/freedom: connection opened to udp:{}, local endpoint {local_ep}, remote endpoint {addr}",
                            crate::logsink::fmt_host(&target.host, target.port)
                        ),
                    );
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
                    sessions.insert(
                        frame.session,
                        Session {
                            up: Some(up_tx.clone()),
                            cone: None,
                            packet: true,
                        },
                    );
                    if let Some(data) = frame.data {
                        let _ = up_tx.send(data);
                    }
                }
                STATUS_NEW => {
                    let target = match frame.target.clone() {
                        Some(t) => t,
                        None => continue,
                    };
                    // 官方 `app/reverse/bridge.go` 的 `isInternalDomain`：目标是内部域
                    // `reverse`（端口 0）的子流是 portal 发来的 Control 心跳，
                    // 只解析不转发，也不进 routing。
                    if target.host == crate::app::reverse::INTERNAL_DOMAIN {
                        let (up_tx, mut up_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                        let tag = bridge
                            .as_ref()
                            .map(|b| b.in_tag.clone())
                            .unwrap_or_default();
                        tokio::spawn(async move {
                            let mut buf: Vec<u8> = Vec::new();
                            while let Some(d) = up_rx.recv().await {
                                buf.extend_from_slice(&d);
                                while let Some((state, used)) =
                                    crate::app::reverse::parse_control(&buf)
                                {
                                    buf.drain(..used);
                                    crate::log_line(
                                        crate::LogLevel::Info,
                                        &format!(
                                            "app/reverse: bridge {tag} control state {}",
                                            if state == 1 { "DRAIN" } else { "ACTIVE" }
                                        ),
                                    );
                                }
                            }
                        });
                        sessions.insert(
                            frame.session,
                            Session {
                                up: Some(up_tx.clone()),
                                cone: None,
                                packet: false,
                            },
                        );
                        if let Some(data) = frame.data {
                            let _ = up_tx.send(data);
                        }
                        continue;
                    }
                    // 反向代理 bridge：这条连接是内网侧主动拨出去的反向通道，
                    // 子流代表「portal 收到的一次请求」，要按本机 routing 分发
                    // （文档里 `inboundTag: ["reverse-in"] → freedom redirect` 就靠这一步）。
                    if let Some(br) = bridge.clone() {
                        crate::session::log_info(
                            sid,
                            &format!(
                                "proxy/vless/multiplex: received request for tcp:{}",
                                crate::logsink::fmt_host(&target.host, target.port)
                            ),
                        );
                        // 子流同样过 dispatcher，管道容量按官方 `pipe.WithSizeLimit` 口径
                        // 取 policy 的 bufferSize（mux 子流无 level，用 level 0 的取值）。
                        let (a, b) = tokio::io::duplex(crate::app::policy::pipe_capacity(0));
                        let (mut ar, mut aw) = tokio::io::split(a);
                        let (up_tx, mut up_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                        tokio::spawn(async move {
                            use tokio::io::AsyncWriteExt;
                            while let Some(d) = up_rx.recv().await {
                                if aw.write_all(&d).await.is_err() {
                                    break;
                                }
                            }
                            let _ = aw.shutdown().await;
                        });
                        let sess = frame.session;
                        let ctx = std::sync::Arc::clone(&br.ctx);
                        let in_tag = br.in_tag.clone();
                        let br_peer = br.peer;
                        let w_end = writer.clone();
                        tokio::spawn(async move {
                            let mut req = crate::socks::Request {
                                host: target.host.clone(),
                                port: target.port,
                                cmd: 1,
                                socks4: false,
                                user: None,
                            };
                            let meta = crate::route::RouteMeta::default();
                            let (tg, summary) = ctx
                                .resolve_meta_summary(&mut req, &in_tag, "tcp", &meta)
                                .await;
                            // 官方 bridge 子流同样过 dispatcher，access 行的
                            // `from` 是反向连接对端、`[in >> out]` 是 bridge tag 与出站 tag。
                            let access = Some(crate::app::dispatch::AccessCtx {
                                from: match br_peer {
                                    Some(p) => format!("tcp:{p}"),
                                    None => "tcp:".to_string(),
                                },
                                to: format!(
                                    "tcp:{}",
                                    crate::logsink::fmt_host(&req.host, req.port)
                                ),
                                detour: true,
                                email: None,
                                sid,
                            });
                            crate::app::dispatch::dispatch_stream_resolved(
                                ctx,
                                b,
                                req,
                                tg,
                                summary,
                                in_tag,
                                (None, None),
                                access,
                                &[],
                                false,
                                None,
                            )
                            .await;
                            let f = encode_frame(sess, STATUS_END, 0, None, None);
                            let _ = w_end.lock().await.write_all(&f).await;
                        });
                        let sess = frame.session;
                        let w_down = writer.clone();
                        tokio::spawn(async move {
                            let mut b = [0u8; 8192];
                            loop {
                                match ar.read(&mut b).await {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        let f =
                                            encode_frame(sess, STATUS_KEEP, 0, None, Some(&b[..n]));
                                        if w_down.lock().await.write_all(&f).await.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        });
                        sessions.insert(
                            frame.session,
                            Session {
                                up: Some(up_tx.clone()),
                                cone: None,
                                packet: false,
                            },
                        );
                        if let Some(data) = frame.data {
                            let _ = up_tx.send(data);
                        }
                        continue;
                    }
                    let peer = match resolve(&target).await {
                        Some(a) => a,
                        None => continue,
                    };
                    // 官方 mux server 的每个 New 都过 dispatcher，先落一行 `received request`
                    // （`proxy/vless/multiplex: received request for tcp:<host>:<port>`，与入站同 id）。
                    crate::session::log_info(
                        sid,
                        &format!(
                            "proxy/vless/multiplex: received request for tcp:{}",
                            crate::logsink::fmt_host(&target.host, target.port)
                        ),
                    );
                    // 批次 473 C1：官方顺序为 received request 在前、access 在后
                    // （common/mux/server.go:175 → app/dispatcher/default.go:492-505）。
                    // 原实现先写 access 再写 received，行序相反；此处仅移动该段，字段与取值不变。
                    if let Some(a) = access.as_ref() {
                        crate::logsink::write_access_full(
                            &crate::log_timestamp(),
                            &a.from,
                            &format!(
                                "tcp:{}",
                                crate::logsink::fmt_host(&target.host, target.port)
                            ),
                            Some((a.in_tag.as_str(), a.out_tag.as_str())),
                            a.email.as_deref(),
                        );
                    }
                    // 与服务端 vless/vmess/trojan 保持一致：freedom finalRules
                    // 拒绝目标时把子流黑洞掉，然后在
                    // blockDelay 之后上报 END，而不是发起拨号。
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
                    // 五次、每次 `transport/internet/raw: failed to dial to dest > dial tcp ...`；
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
                                    "proxy/freedom: connection opened to tcp:{}, local endpoint {local}, remote endpoint {remote}",
                                    crate::logsink::fmt_hp(&dest)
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
                    sessions.insert(
                        frame.session,
                        Session {
                            up: Some(up_tx.clone()),
                            cone: None,
                            packet: false,
                        },
                    );
                    if let Some(data) = frame.data {
                        let _ = up_tx.send(data);
                    }
                }
                STATUS_KEEP => {
                    if let Some(data) = frame.data {
                        if let Some(s) = sessions.get_mut(&frame.session) {
                            if let Some(up) = &s.up {
                                let _ = up.send(data);
                            } else if let Some((cone, addr)) = &mut s.cone {
                                // xudp 的 Keep 帧若带新目标（官方写地址），先换目标再发。
                                if let Some(t) = frame.target.as_ref() {
                                    if let Some(new_addr) = resolve(t).await {
                                        if new_addr != *addr {
                                            if let Ok(mut m) = cone.peers.lock() {
                                                m.remove(addr);
                                                m.insert(new_addr, frame.session);
                                            }
                                            *addr = new_addr;
                                        }
                                    }
                                }
                                let _ = cone.sock.send_to(&data, *addr).await;
                            }
                        }
                    }
                }
                STATUS_END => {
                    // 客户端关子流（END 帧）：官方 26.12.22 重写后这条路径**不打任何日志**
                    // （旧 mux 客户端的 `session N ends. > io: read/write on closed pipe` 日志点已删掉），
                    // 只要把会话从表里摘掉、丢掉写端即可。
                    sessions.remove(&frame.session);
                }
                STATUS_KEEPALIVE => {}
                _ => {}
            }
        }
    }
    // 载波先断、仍有会话存活时：官方 26.12.22 不打会话级日志，随载波关闭静默收尾。
    Ok(())
}

// ---------------------------------------------------------------------------
// 客户端工作池：一条 VLESS mux 流承载多个会话
// （xray `mux.concurrency` —— 每个工作连接最多 N 个会话）。
// ---------------------------------------------------------------------------

use std::collections::HashMap;
use std::sync::atomic::{AtomicU16, AtomicU32, AtomicUsize, Ordering};
use tokio::sync::mpsc::UnboundedSender;

pub type MuxTransport = crate::Transport;

/// 载波写失败时要补的收尾日志所需的地址信息。
///
/// 官方这行在 `common/mux` 的 worker 里打，pkg 名与嵌套层级跟协议有关：
/// vless 是 `<pkg>: connection ends > <pkg>: failed to transfer request payload > write tcp ...`，
/// shadowsocks 只有 `<pkg>: connection ends > write tcp ...`（2026-12-28 各抓一条实测）。
#[derive(Clone)]
pub struct CarrierFail {
    pub pkg: String,
    pub local: String,
    pub peer: String,
    pub nested: bool,
}

/// 客户端载波的空闲关闭周期：官方 `NewClientWorker` 里 `newCarrier(ctx, stream,
/// 16*time.Second, true)`。每次到期检查一次，`active == 0` 且 `count` 与上次检查
/// 相同就关掉载波（服务端侧官方用 60 秒）。
const CARRIER_IDLE: std::time::Duration = std::time::Duration::from_secs(16);

pub struct Worker {
    out: UnboundedSender<Vec<u8>>,
    sessions: Arc<std::sync::Mutex<HashMap<u16, UnboundedSender<Vec<u8>>>>>,
    next_session: AtomicU16,
    active: Arc<AtomicUsize>,
    /// 这条载波累计承载过的会话数（官方 `carrier.count`）：`maxReuseTimes` 用它判上限。
    count: Arc<AtomicU32>,
    /// 读循环一结束就翻成 false，这样连接已死的 worker
    /// 不会再被池子选中（否则一个还在池里但已死掉的 worker
    /// 会永远吞掉新会话）。
    alive: Arc<std::sync::atomic::AtomicBool>,
}

impl Worker {
    /// 在 mux 请求已写出之后接管流。
    ///
    /// 帧解析前先丢弃 `skip` 个字节：VLESS mux
    /// 请求会在线上留下 2 字节尾部，而 VMess mux body
    /// 直接从第一帧开始。
    pub async fn new<S>(stream: S, skip: usize) -> io::Result<Arc<Worker>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
    {
        Self::new_with_carrier(stream, skip, None).await
    }

    /// 与 [`Worker::new`] 相同，额外带上载波的 (包名, 本端, 对端) 三元组。
    ///
    /// 官方 `common/mux/client.go` 的载波写失败时打
    /// `failed to handler mux client connection > <pkg>: connection ends > <pkg>:
    /// failed to transfer request payload > write tcp <local>-><peer>: write: broken pipe`；
    /// 这行需要载波 socket 的本端地址，所以由拨号方在能拿到时传进来（裸 TCP 才有，
    /// TLS / ws 等被封装的传输拿不到，传 `None` 时不打）。
    pub async fn new_with_carrier<S>(
        stream: S,
        skip: usize,
        carrier: Option<CarrierFail>,
    ) -> io::Result<Arc<Worker>>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
    {
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (out_tx, mut out_rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        // 空闲关闭：官方 `newCarrier(ctx, stream, 16*time.Second, true)`——每 16 秒查一次，
        // `active == 0` 且 `count` 与上次检查相同就 `cancel(nil)`（无日志）关掉载波。
        // 这里用两条一格的信号通道把关闭意图传给读 / 写任务，读端被唤醒后退出并 drop
        // 半连接，写端同样退出，物理连接随之彻底关闭。
        let (close_rd_tx, mut close_rd_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (close_wr_tx, mut close_wr_rx) = tokio::sync::mpsc::channel::<()>(1);
        let active = Arc::new(AtomicUsize::new(0));
        let count = Arc::new(AtomicU32::new(0));
        let idle_active = Arc::clone(&active);
        let idle_count = Arc::clone(&count);
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let idle_alive = Arc::clone(&alive);
        tokio::spawn(async move {
            let mut check_size = 0usize;
            let mut check_count = 0u32;
            loop {
                tokio::time::sleep(CARRIER_IDLE).await;
                if !idle_alive.load(Ordering::SeqCst) {
                    break;
                }
                let size = idle_active.load(Ordering::SeqCst);
                let n = idle_count.load(Ordering::SeqCst);
                if size == 0 && check_size == 0 && n == check_count {
                    let _ = close_rd_tx.try_send(());
                    let _ = close_wr_tx.try_send(());
                    break;
                }
                check_size = size;
                check_count = n;
            }
        });
        let carrier_task = carrier.clone();
        tokio::spawn(async move {
            loop {
                let frame = tokio::select! {
                    f = out_rx.recv() => f,
                    _ = close_wr_rx.recv() => None,
                };
                let Some(frame) = frame else { break };
                if wr.write_all(&frame).await.is_err() {
                    if let Some(c) = carrier_task.as_ref() {
                        // 文案分两种，按协议实测：vless 多一段
                        // `<pkg>: failed to transfer request payload >`，ss 没有这一段。
                        let tail = if c.nested {
                            format!(
                                "{}: connection ends > {}: failed to transfer request payload",
                                c.pkg, c.pkg
                            )
                        } else {
                            format!("{}: connection ends", c.pkg)
                        };
                        crate::log_line(
                            crate::LogLevel::Info,
                            &format!(
                                "proxy/vless/multiplex: failed to handler mux client connection > {tail} > \
write tcp {}->{}: write: broken pipe",
                                c.local, c.peer
                            ),
                        );
                    }
                    break;
                }
            }
        });

        let sessions: Arc<std::sync::Mutex<HashMap<u16, UnboundedSender<Vec<u8>>>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let sessions_task = Arc::clone(&sessions);
        let alive_task = Arc::clone(&alive);
        let idle_fail = carrier.clone();
        tokio::spawn(async move {
            let mut parser = FrameParser::default();
            let mut buf = [0u8; 8192];
            let mut hdr_left = skip;
            let mut closed = false;
            loop {
                let n = tokio::select! {
                    r = rd.read(&mut buf) => match r {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    },
                    // 发送端消失（空闲任务已退出）时永久禁用该分支，避免空转。
                    sig = close_rd_rx.recv(), if !closed => match sig {
                        Some(()) => {
                            // 官方 idle 关闭走 `cancel(nil)`，同时 `common.Interrupt(link.Reader)`
                            // 让阻塞中的读返回 `use of closed network connection`，于是读循环
                            // 落到 `failed to process multiplex frame`，内层是各出站自己的
                            // 响应头解码链。裸 TCP 载波才有 socket 地址，其余传输拿不到
                            // 地址（跟官方一样，`net.OpError` 里没有地址时也不打这一段）。
                            if let Some(c) = idle_fail.as_ref() {
                                let inner = if c.pkg == "proxy/vless/outbound" {
                                    format!(
                                        "{}: failed to decode response header > \
                proxy/vless/encoding: failed to read response version",
                                        c.pkg
                                    )
                                } else {
                                    format!("{}: failed to decode response header", c.pkg)
                                };
                                crate::log_line(
                                    crate::LogLevel::Info,
                                    &format!(
                                        "proxy/vless/multiplex: failed to process multiplex frame > \
                {inner} > read tcp {}->{}: use of closed network connection",
                                        c.local, c.peer
                                    ),
                                );
                            }
                            break;
                        }
                        None => {
                            closed = true;
                            continue;
                        }
                    },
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
                            sessions_task.lock_ok().remove(&frame.session);
                        }
                        STATUS_KEEPALIVE => {}
                        _ => {
                            if let Some(data) = frame.data {
                                let tx = sessions_task.lock_ok().get(&frame.session).cloned();
                                if let Some(tx) = tx {
                                    let _ = tx.send(data);
                                }
                            }
                        }
                    }
                }
            }
            sessions_task.lock_ok().clear();
            alive_task.store(false, Ordering::SeqCst);
        });

        Ok(Arc::new(Worker {
            out: out_tx,
            sessions,
            next_session: AtomicU16::new(1),
            active,
            count,
            alive,
        }))
    }

    pub fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    /// 累计承载过的会话数（官方 `carrier.count`，只增不减）。
    pub fn count(&self) -> u32 {
        self.count.load(Ordering::SeqCst)
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst) && !self.out.is_closed()
    }

    /// 开一条 UDP 子流（xudp）。`global_id` 非零时官方服务端按 full-cone 会话复用
    /// （`common/mux/server.go` 的 `XUDPManager`），零值则是一条普通 UDP 子流。
    pub fn open_udp_session(
        self: &Arc<Self>,
        target: Target,
        global_id: [u8; 8],
        // 子流日志的 session id：官方这层用关联自己的 logger（`dispatching request`
        // 与收尾的 `failed to fetch all input` 同 id）。
        sid: u32,
    ) -> io::Result<MuxUdpSession> {
        let id = self.next_session.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        self.sessions.lock_ok().insert(id, tx);
        self.active.fetch_add(1, Ordering::SeqCst);
        self.count.fetch_add(1, Ordering::SeqCst);
        Ok(MuxUdpSession {
            core: Arc::new(UdpSessionCore {
                id,
                target,
                global_id,
                started: std::sync::atomic::AtomicBool::new(false),
                closed: std::sync::atomic::AtomicBool::new(false),
                sid,
                worker: Arc::clone(self),
            }),
            rx,
        })
    }

    pub fn open_session(self: &Arc<Self>, target: Target) -> io::Result<MuxSession> {
        let id = self.next_session.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        self.sessions.lock_ok().insert(id, tx.clone());
        self.active.fetch_add(1, Ordering::SeqCst);
        self.count.fetch_add(1, Ordering::SeqCst);
        Ok(MuxSession {
            id,
            target,
            started: false,
            ended: false,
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
    /// 已经发过 END 帧（半关写侧或 Drop）。官方子流的 END 只发一次。
    ended: bool,
    rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
    pending: Option<Vec<u8>>,
    worker: Arc<Worker>,
}

/// 客户端 UDP 会话（mux 载波上的 xudp 子流）：一条会话承载一个目标的多个数据报。
///
/// 官方 `common/mux/client.go` 的 `fetchInput` 对 UDP 目标用
/// `TransferTypePacket`：每个 UDP 包单独一帧，帧里带目标地址；回程同样按包投递，
/// 所以这里不能用 [`MuxSession`] 的字节流语义。
pub struct UdpSessionCore {
    id: u16,
    target: Target,
    global_id: [u8; 8],
    started: std::sync::atomic::AtomicBool,
    /// 收尾只做一次：`close()` 与 `Drop` 都可能走到收尾路径。
    closed: std::sync::atomic::AtomicBool,
    /// 子流日志的 session id（关联级）。
    sid: u32,
    worker: Arc<Worker>,
}

impl UdpSessionCore {
    /// 发一个数据报：首包是 `New`（带目标与 GlobalID），之后都是 `Keep`。
    pub fn send_packet(&self, data: &[u8]) -> io::Result<()> {
        let started = self.started.swap(true, Ordering::SeqCst);
        let status = if started { STATUS_KEEP } else { STATUS_NEW };
        let frame = encode_udp_frame(
            self.id,
            status,
            0,
            Some(&self.target),
            &self.global_id,
            Some(data),
        );
        self.worker
            .out
            .send(frame)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "mux: worker closed"))
    }
}

impl UdpSessionCore {
    /// 结束这条子流：从 worker 的会话表里摘掉（顺带关闭下行通道，收包任务
    /// 读到 `None` 自行退出）、减活跃计数并补发 `END` 帧。
    ///
    /// 官方 `common/mux/client.go` 的载波里，socks UDP 关联结束时对应 xudp 会话
    /// 立刻消失、并发名额随之归还，所以后续关联能复用同一条载波。rxray 原来只在
    /// `Drop` 时收尾，而下行泵任务持有会话句柄、没有新包就永久挂着 → 计数不归还
    /// 名额，每换一个 UDP 目标就多拨一条载波（实测 `xudpConcurrency: 1` + 3 个
    /// 目标 = 4 条载波，官方 2 条）。接收方（`handle_udp_mux`）显式调用它即可。
    pub fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.worker.sessions.lock_ok().remove(&self.id);
        self.worker.active.fetch_sub(1, Ordering::SeqCst);
        // 官方 `common/mux/client.go` 的 `fetchInput` 在 link 关闭后 `buf.Copy` 报
        // closed pipe，落这一行；每条子流一次，用关联自己的 logger。
        crate::session::log_info(
            self.sid,
            "proxy/vless/multiplex: failed to fetch all input > io: read/write on closed pipe",
        );
        let frame = encode_frame(self.id, STATUS_END, 0, None, None);
        let _ = self.worker.out.send(frame);
    }
}

impl Drop for UdpSessionCore {
    fn drop(&mut self) {
        self.close();
    }
}

pub struct MuxUdpSession {
    core: Arc<UdpSessionCore>,
    rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
}

impl MuxUdpSession {
    /// 发送侧的句柄（可以单独克隆给写任务，Drop 由最后一个句柄负责）。
    pub fn handle(&self) -> Arc<UdpSessionCore> {
        Arc::clone(&self.core)
    }

    /// 收一个下行数据报；载波断开时返回 `None`。
    pub async fn recv_packet(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }
}

impl Drop for MuxSession {
    fn drop(&mut self) {
        self.worker.sessions.lock_ok().remove(&self.id);
        if self.ended {
            return;
        }
        self.ended = true;
        // 官方 `Session.closeLocked`：客户端把 `outputOpen` 翻成 `outputDone` 的同时
        // `c.active--`——**上行一半结束就归还池名额**，与下行是否还开着无关。
        // 本仓原来只在 `Drop` 归名额，半关后上行结束、下行仍在等的子流会继续占着
        // `maxInnerConns` 的一位（实测载波 `active` 恒为 1，16 秒空闲关闭永远不触发）。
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
            // 官方 `writeFirstPayload` 的超时分支是 `s.WriteMultiBuffer(nil)`：
            // 一帧**不带数据**的 NEW（`buf.MultiBuffer` 为空时 `writePayload` 仍写帧头）。
            // 本仓用「空写」表达这一步，只有还没 `started` 时才发，避免重复开流。
            if !me.started {
                let frame = encode_frame(me.id, STATUS_NEW, 0, Some(&me.target), None);
                match me.worker.out.send(frame) {
                    Ok(()) => {
                        me.started = true;
                        return Poll::Ready(Ok(0));
                    }
                    Err(_) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "mux: worker closed",
                        )));
                    }
                }
            }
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
        // 官方 `common/mux/client.go` 的子流读到 EOF 后调 `Close()`，给对端发一帧
        // END（不带数据）；服务端据此关掉整条子流并打 `session N ends.`。
        // 本仓原先 shutdown 是空实现，上行半关时对端收不到 END，服务端就少了这一行
        // （2026-12-28 逐行对拍：仅本仓缺 `proxy/vless/multiplex: session 1 ends. > io: read/write
        // on closed pipe`，数据面双方一致都不回包）。
        let me = self.get_mut();
        if !me.ended {
            me.ended = true;
            // 同 `Drop`：客户端上行结束即归还池名额（官方 `outputDone` 时 `active--`）。
            me.worker.active.fetch_sub(1, Ordering::SeqCst);
            let frame = encode_frame(me.id, STATUS_END, 0, None, None);
            let _ = me.worker.out.send(frame);
        }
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

    /// 半关写侧时客户端子流要发一帧 END（官方 `common/mux/client.go` 读到 EOF 后
    /// `Close()`），并且 Drop 不能重复发第二帧。
    #[test]
    fn session_shutdown_emits_single_end_frame() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let (ours, mut theirs) = tokio::io::duplex(1 << 16);
            let w = Worker::new(ours, 0).await.expect("worker");
            let mut s = w
                .open_session(Target::new("127.0.0.1", 80))
                .expect("session");
            s.shutdown().await.expect("shutdown");
            drop(s);
            let mut p = FrameParser::default();
            let mut buf = [0u8; 512];
            let mut got = None;
            while got.is_none() {
                let n =
                    tokio::time::timeout(std::time::Duration::from_secs(2), theirs.read(&mut buf))
                        .await
                        .expect("timeout waiting END")
                        .expect("read");
                assert!(n > 0);
                p.push(&buf[..n]);
                got = p.next();
            }
            let f = got.expect("frame");
            assert_eq!(f.session, 1);
            assert_eq!(f.status, STATUS_END);
            assert!(f.data.is_none(), "END 帧不带数据");
            // Drop 后不应再有第二帧。
            let extra =
                tokio::time::timeout(std::time::Duration::from_millis(300), theirs.read(&mut buf))
                    .await;
            assert!(extra.is_err(), "Drop 不应重复发 END");
        });
    }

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
        // mux.cool 下 xray 会发 `command = 3`，且不带端口/地址。
        let mut p = FrameParser::default();
        let f = encode_frame(1, STATUS_END, 0, None, None);
        p.push(&f);
        let got = p.next().expect("frame");
        assert_eq!(got.status, STATUS_END);
        assert!(got.target.is_none());
    }

    #[test]
    fn port_addr_v4_wire_layout_and_roundtrip() {
        let t = Target::new("192.168.1.1", 443);
        let mut out = Vec::new();
        put_port_addr(&mut out, &t);
        // 端口大端 0x01bb，kind=0x01，4 字节 IPv4
        assert_eq!(&out[..2], &[0x01, 0xbb]);
        assert_eq!(out[2], 0x01);
        assert_eq!(&out[3..7], &[192, 168, 1, 1]);
        assert_eq!(out.len(), 7);
        let (got, consumed) = read_port_addr(&out).expect("parse");
        assert_eq!(got.host, "192.168.1.1");
        assert_eq!(got.port, 443);
        assert_eq!(consumed, out.len());
    }

    #[test]
    fn port_addr_v6_wire_layout_and_roundtrip() {
        let t = Target::new("2001:db8::1", 443);
        let mut out = Vec::new();
        put_port_addr(&mut out, &t);
        assert_eq!(&out[..2], &[0x01, 0xbb]);
        assert_eq!(out[2], 0x03);
        assert_eq!(out.len(), 2 + 1 + 16);
        let (got, consumed) = read_port_addr(&out).expect("parse");
        assert_eq!(got.host, "2001:db8::1");
        assert_eq!(got.port, 443);
        assert_eq!(consumed, out.len());
    }

    #[test]
    fn port_addr_domain_wire_layout_and_roundtrip() {
        let t = Target::new("example.com", 80);
        let mut out = Vec::new();
        put_port_addr(&mut out, &t);
        // 端口 0x0050，kind=0x02，长度前缀 11，随后域名
        assert_eq!(&out[..2], &[0x00, 0x50]);
        assert_eq!(out[2], 0x02);
        assert_eq!(out[3], 11);
        assert_eq!(&out[4..], b"example.com");
        let (got, consumed) = read_port_addr(&out).expect("parse");
        assert_eq!(got.host, "example.com");
        assert_eq!(got.port, 80);
        assert_eq!(consumed, out.len());
    }

    #[test]
    fn read_port_addr_rejects_malformed() {
        // 不足 3 字节（连端口+kind 都不完整）
        assert!(read_port_addr(&[0x00, 0x50]).is_none());
        // 未知 kind
        assert!(read_port_addr(&[0x00, 0x50, 0x09]).is_none());
        // v4 kind=0x01 但地址不足 4 字节
        assert!(read_port_addr(&[0x00, 0x50, 0x01, 1, 2]).is_none());
        // v6 kind=0x03 但地址不足 16 字节
        assert!(read_port_addr(&[0x00, 0x50, 0x03, 0, 0]).is_none());
        // domain 长度前缀声明 10 但实际字节不足
        assert!(read_port_addr(&[0x00, 0x50, 0x02, 10, b'a', b'b']).is_none());
        // domain kind=0x02 后缺长度字节
        assert!(read_port_addr(&[0x00, 0x50, 0x02]).is_none());
    }
}

#[cfg(test)]
mod mux_parser_tests {
    use super::*;

    /// 手工拼一个 UDP `New` 帧：地址后紧跟 8 字节 GlobalID（官方 full-cone 分支）。
    fn udp_new_frame(session: u16, target: &Target, gid: [u8; 8]) -> Vec<u8> {
        let mut meta = Vec::new();
        meta.extend_from_slice(&session.to_be_bytes());
        meta.push(STATUS_NEW);
        meta.push(0);
        meta.push(NETWORK_UDP);
        put_port_addr(&mut meta, target);
        meta.extend_from_slice(&gid);
        let mut out = Vec::new();
        out.extend_from_slice(&(meta.len() as u16).to_be_bytes());
        out.extend_from_slice(&meta);
        out
    }

    #[test]
    fn parser_waits_for_complete_meta_and_data() {
        let frame = encode_frame(7, STATUS_KEEP, 0, None, Some(b"payload"));
        let mut p = FrameParser::default();
        // 逐字节喂入：除最后一字节外都应返回 None。
        for (i, b) in frame.iter().enumerate() {
            p.push(&[*b]);
            let got = p.next();
            if i + 1 == frame.len() {
                let f = got.expect("完整帧应当解析出来");
                assert_eq!(f.session, 7);
                assert_eq!(f.status, STATUS_KEEP);
                assert_eq!(f.data.as_deref(), Some(&b"payload"[..]));
            } else {
                assert!(got.is_none(), "第 {} 字节就解析出了帧", i + 1);
            }
        }
    }

    #[test]
    fn parser_handles_back_to_back_frames() {
        let mut buf = encode_frame(1, STATUS_NEW, 0, Some(&Target::new("a.com", 80)), None);
        buf.extend_from_slice(&encode_frame(1, STATUS_END, 0, None, None));
        let mut p = FrameParser::default();
        p.push(&buf);
        let first = p.next().expect("第一帧");
        assert_eq!(first.status, STATUS_NEW);
        assert_eq!(
            first.target.as_ref().map(|t| t.host.as_str()),
            Some("a.com")
        );
        let second = p.next().expect("第二帧");
        assert_eq!(second.status, STATUS_END);
        assert!(p.next().is_none(), "缓冲区应当已清空");
    }

    #[test]
    fn parser_reads_udp_global_id() {
        let target = Target::new("1.2.3.4", 53);
        let gid = [1u8, 2, 3, 4, 5, 6, 7, 8];
        let frame = udp_new_frame(9, &target, gid);
        let mut p = FrameParser::default();
        p.push(&frame);
        let f = p.next().expect("UDP New 帧");
        assert_eq!(f.network, NETWORK_UDP);
        assert_eq!(f.global_id, Some(gid));
        let got = f.target.expect("目标地址");
        assert_eq!(got.host, "1.2.3.4");
        assert_eq!(got.port, 53);
    }

    #[test]
    fn parser_reads_keep_frame_target_for_udp() {
        // 官方 xudp：Keep 帧在 network=UDP 时仍带一次目标地址。
        let mut meta = Vec::new();
        meta.extend_from_slice(&5u16.to_be_bytes());
        meta.push(STATUS_KEEP);
        meta.push(OPTION_DATA);
        meta.push(NETWORK_UDP);
        put_port_addr(&mut meta, &Target::new("example.com", 443));
        let mut buf = Vec::new();
        buf.extend_from_slice(&(meta.len() as u16).to_be_bytes());
        buf.extend_from_slice(&meta);
        buf.extend_from_slice(&3u16.to_be_bytes());
        buf.extend_from_slice(b"abc");
        let mut p = FrameParser::default();
        p.push(&buf);
        let f = p.next().expect("Keep 帧");
        assert_eq!(f.network, NETWORK_UDP);
        let t = f.target.expect("Keep 帧应带目标");
        assert_eq!(t.host, "example.com");
        assert_eq!(t.port, 443);
        assert_eq!(f.data.as_deref(), Some(&b"abc"[..]));
    }

    #[test]
    fn parser_drops_short_meta_but_keeps_stream_aligned() {
        // 元数据不足 4 字节：该帧被丢弃（drain），下一个完整帧仍能解析。
        let mut buf = vec![0x00, 0x03, 1, 2, 3];
        buf.extend_from_slice(&encode_frame(2, STATUS_KEEPALIVE, 0, None, None));
        let mut p = FrameParser::default();
        p.push(&buf);
        assert!(p.next().is_none(), "短元数据帧被丢弃，本次调用不出帧");
        let f = p.next().expect("短元数据之后的帧");
        assert_eq!(f.session, 2);
        assert_eq!(f.status, STATUS_KEEPALIVE);
    }

    #[test]
    fn parser_keeps_buffer_when_data_truncated() {
        let frame = encode_frame(3, STATUS_KEEP, 0, None, Some(b"hello"));
        let (head, tail) = frame.split_at(frame.len() - 2);
        let mut p = FrameParser::default();
        p.push(head);
        assert!(p.next().is_none(), "数据段没到齐不能出帧");
        p.push(tail);
        let f = p.next().expect("补齐后应当出帧");
        assert_eq!(f.data.as_deref(), Some(&b"hello"[..]));
    }
}
