//! hysteria 协议层（官方 `proxy/hysteria`）：TCP 请求/响应帧与 UDP 消息的编解码，
//! 以及服务端把 QUIC 流/datagram 接到目标地址的逻辑。
//!
//! 与 `transport/internet/hysteria` 的分工：transport 层负责 QUIC 连接、HTTP/3 伪装
//! 与「首帧 0x401 的 TCP 中继流 / `Hysteria-UDP` datagram 会话」的搬运；本模块负责
//! 协议语义——流里读目标地址、回 OK 帧、按 datagram 里的地址收发真实 UDP 包。

use std::io;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::hysteria::{varint_len, varint_put, varint_read, Defragger};

/// 官方 `MaxAddressLength` / `MaxMessageLength` / `MaxPaddingLength`。
const MAX_ADDRESS_LENGTH: u64 = 2048;
const MAX_MESSAGE_LENGTH: u64 = 2048;
const MAX_PADDING_LENGTH: u64 = 4096;

/// 官方 `hysteria.MaxDatagramFrameSize`。
const MAX_DATAGRAM_FRAME_SIZE: usize = 1200;

/// 读一个 QUIC varint；`io::ErrorKind::InvalidData` 表示格式错误。
async fn read_varint<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<u64> {
    let mut first = [0u8; 1];
    r.read_exact(&mut first).await?;
    let len = 1usize << (first[0] >> 6);
    if len == 1 {
        return Ok((first[0] & 0x3f) as u64);
    }
    let mut rest = vec![0u8; len - 1];
    r.read_exact(&mut rest).await?;
    let mut buf = Vec::with_capacity(len);
    buf.push(first[0]);
    buf.extend_from_slice(&rest);
    varint_read(&buf)
        .map(|(v, _)| v)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "hysteria: bad varint"))
}

/// 官方 `ReadTCPRequest`：地址长度 + 地址 + padding 长度 + padding。
pub async fn read_tcp_request<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<String> {
    let addr_len = read_varint(r).await?;
    if addr_len == 0 || addr_len > MAX_ADDRESS_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid address length",
        ));
    }
    let mut addr = vec![0u8; addr_len as usize];
    r.read_exact(&mut addr).await?;
    let padding_len = read_varint(r).await?;
    if padding_len > MAX_PADDING_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid padding length",
        ));
    }
    if padding_len > 0 {
        let mut pad = vec![0u8; padding_len as usize];
        r.read_exact(&mut pad).await?;
    }
    Ok(String::from_utf8_lossy(&addr).into_owned())
}

/// 官方 `WriteTCPRequest`：padding 取 `quicParams.TcpRequestPadding`，rxray 留空。
pub async fn write_tcp_request<W: AsyncWrite + Unpin>(w: &mut W, addr: &str) -> io::Result<()> {
    let mut buf = Vec::with_capacity(addr.len() + 8);
    varint_put(&mut buf, addr.len() as u64);
    buf.extend_from_slice(addr.as_bytes());
    varint_put(&mut buf, 0);
    w.write_all(&buf).await
}

/// 官方 `ReadTCPResponse`：状态字节 + 消息 + padding。
pub async fn read_tcp_response<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<(bool, String)> {
    let mut status = [0u8; 1];
    r.read_exact(&mut status).await?;
    let msg_len = read_varint(r).await?;
    if msg_len > MAX_MESSAGE_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid message length",
        ));
    }
    let mut msg = vec![0u8; msg_len as usize];
    if msg_len > 0 {
        r.read_exact(&mut msg).await?;
    }
    let padding_len = read_varint(r).await?;
    if padding_len > MAX_PADDING_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid padding length",
        ));
    }
    if padding_len > 0 {
        let mut pad = vec![0u8; padding_len as usize];
        r.read_exact(&mut pad).await?;
    }
    Ok((status[0] == 0, String::from_utf8_lossy(&msg).into_owned()))
}

/// 官方 `WriteTCPResponse`。
pub async fn write_tcp_response<W: AsyncWrite + Unpin>(
    w: &mut W,
    ok: bool,
    msg: &str,
) -> io::Result<()> {
    let mut buf = Vec::with_capacity(msg.len() + 8);
    buf.push(if ok { 0 } else { 1 });
    varint_put(&mut buf, msg.len() as u64);
    buf.extend_from_slice(msg.as_bytes());
    varint_put(&mut buf, 0);
    w.write_all(&buf).await
}

/// 官方 `UDPMessage`。
#[derive(Debug, Clone, Default)]
pub struct UdpMessage {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: String,
    pub data: Vec<u8>,
}

impl UdpMessage {
    pub fn header_size(&self) -> usize {
        8 + varint_len(self.addr.len() as u64) + self.addr.len()
    }

    pub fn serialize(&self, buf: &mut Vec<u8>) -> usize {
        buf.clear();
        buf.reserve(self.header_size() + self.data.len());
        buf.extend_from_slice(&self.session_id.to_be_bytes());
        buf.extend_from_slice(&self.packet_id.to_be_bytes());
        buf.push(self.frag_id);
        buf.push(self.frag_count);
        varint_put(buf, self.addr.len() as u64);
        buf.extend_from_slice(self.addr.as_bytes());
        buf.extend_from_slice(&self.data);
        buf.len()
    }
}

/// 官方 `ParseUDPMessage`：解析失败返回 `None`（调用方丢弃该 datagram）。
pub fn parse_udp_message(buf: &[u8]) -> Option<UdpMessage> {
    if buf.len() < 8 {
        return None;
    }
    let session_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let packet_id = u16::from_be_bytes([buf[4], buf[5]]);
    let frag_id = buf[6];
    let frag_count = buf[7];
    let (addr_len, used) = varint_read(&buf[8..])?;
    if addr_len == 0 || addr_len > MAX_MESSAGE_LENGTH {
        return None;
    }
    let start = 8 + used;
    let end = start + addr_len as usize;
    // 官方用 `<=`：地址后至少要有 1 字节数据。
    if buf.len() <= end {
        return None;
    }
    Some(UdpMessage {
        session_id,
        packet_id,
        frag_id,
        frag_count,
        addr: String::from_utf8_lossy(&buf[start..end]).into_owned(),
        data: buf[end..].to_vec(),
    })
}

/// 官方 `FragUDPMessage`：超过 `max_size` 时按 `FragCount` 切片。
pub fn frag_udp_message(msg: &UdpMessage, max_size: usize) -> Vec<UdpMessage> {
    if msg.header_size() + msg.data.len() <= max_size {
        return vec![msg.clone()];
    }
    let max_payload = max_size.saturating_sub(msg.header_size());
    if max_payload == 0 {
        return vec![];
    }
    let frag_count = msg.data.len().div_ceil(max_payload);
    if frag_count > u8::MAX as usize {
        return vec![];
    }
    let mut out = Vec::with_capacity(frag_count);
    for (i, chunk) in msg.data.chunks(max_payload).enumerate() {
        let mut frag = msg.clone();
        frag.frag_id = i as u8;
        frag.frag_count = frag_count as u8;
        frag.data = chunk.to_vec();
        out.push(frag);
    }
    out
}

/// 把一条 UDP 消息（必要时分片）写进 QUIC datagram。
pub fn send_udp_message(conn: &quinn::Connection, msg: &UdpMessage) -> io::Result<()> {
    let mut buf = Vec::with_capacity(msg.header_size() + msg.data.len());
    for frag in frag_udp_message(msg, MAX_DATAGRAM_FRAME_SIZE) {
        frag.serialize(&mut buf);
        conn.send_datagram(bytes::Bytes::copy_from_slice(&buf))
            .map_err(|e| io::Error::other(format!("hysteria datagram: {e}")))?;
    }
    Ok(())
}

/// UDP 目标的路由判定结果（由调用方注入，避免本模块反向依赖 routing 类型）。
///
/// 官方 `proxy/hysteria/server.go` 的 UDP 分支同样走 `dispatcher.DispatchLink`，
/// 所以 routing 的 block / blockDelay 必须在这里生效（不能像早期实现那样直连）。
#[derive(Clone, Debug, PartialEq)]
pub enum UdpVerdict {
    /// 直连目标（freedom / direct 出站）。
    Allow,
    /// 目标交给 proxy 出站转发（官方 `DispatchLink` 交给 outbound 的 UDP 处理）。
    Forward,
    /// blackhole：不建会话、不回任何包。
    Deny,
    /// 官方 `BlockDelay`：先挂起指定时长再丢弃。
    DenyDelay(std::time::Duration),
}

/// `(host, port) -> UdpVerdict` 的异步回调。
pub type UdpRouter = Arc<
    dyn Fn(String, u16) -> std::pin::Pin<Box<dyn std::future::Future<Output = UdpVerdict> + Send>>
        + Send
        + Sync,
>;

/// proxy 出站的裸 payload 往返：`(目标, 上行 payload) -> 回包`。
pub type UdpForwarder = Arc<
    dyn Fn(
            String,
            u16,
            Vec<u8>,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Vec<u8>>> + Send>>
        + Send
        + Sync,
>;

#[derive(Clone, Copy, PartialEq, Debug)]
enum UdpRoute {
    Direct,
    Forward,
    Drop,
}

/// 把 routing 判定应用到 UDP 目标。
///
/// `BlockDelay` 在这里就把延迟吃掉（官方 hint 语义是「挂起到超时后丢弃」），
/// 之后不再建 socket / 不再转发，因此不会回任何包。
async fn udp_route_of(router: Option<&UdpRouter>, target: &str) -> UdpRoute {
    let Some(router) = router else {
        return UdpRoute::Direct;
    };
    let Some((host, port)) = split_host_port(target) else {
        return UdpRoute::Direct;
    };
    match router(host, port).await {
        UdpVerdict::Allow => UdpRoute::Direct,
        UdpVerdict::Forward => UdpRoute::Forward,
        UdpVerdict::Deny => UdpRoute::Drop,
        UdpVerdict::DenyDelay(d) => {
            tokio::time::sleep(d).await;
            UdpRoute::Drop
        }
    }
}

/// 服务端 UDP 会话：从 `rx` 收客户端消息（已按 session id 分发），转发到目标；
/// 回包打成 `UDPMessage` 发回同一个 session id。
///
/// 目标地址取会话的第一条消息（官方 `UDPReader` 读首包拿地址后固定），
/// 与官方一致：一个 session 对应一个目标。
pub async fn serve_udp_session(
    conn: quinn::Connection,
    session_id: u32,
    mut rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    idle: std::time::Duration,
    router: Option<UdpRouter>,
    forwarder: Option<UdpForwarder>,
) -> io::Result<()> {
    let mut df = Defragger::default();
    // 首包：等一条能拼装完整、且地址合法的消息。
    let first = loop {
        let raw = tokio::time::timeout(idle, rx.recv())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "hysteria udp idle"))?
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "hysteria udp closed"))?;
        let Some(msg) = parse_udp_message(&raw) else {
            continue;
        };
        if let Some((addr, data)) = df.feed(
            msg.packet_id,
            msg.frag_id,
            msg.frag_count,
            msg.addr,
            msg.data,
        ) {
            break (addr, data);
        }
    };
    let target = first.0;
    // 与官方一致：先按 `network: udp` 的 routing 规则判定目标，被拒就整条会话丢弃。
    match udp_route_of(router.as_ref(), &target).await {
        UdpRoute::Drop => {
            crate::log_line(
                crate::LogLevel::Info,
                &format!("hysteria: udp to {target} dropped by routing"),
            );
            return Ok(());
        }
        // proxy 出站：官方把每个 datagram 交给 outbound 的 UDP 处理（无连接语义），
        // 这里同样逐包转发，回包再打回同一个 session id。
        UdpRoute::Forward => {
            let Some(fwd) = forwarder else {
                crate::log_line(
                    crate::LogLevel::Info,
                    &format!("hysteria: udp to {target} has no udp forwarder, dropped"),
                );
                return Ok(());
            };
            let Some((host, port)) = split_host_port(&target) else {
                return Ok(());
            };
            if let Some(resp) = fwd(host.clone(), port, first.1).await {
                let msg = UdpMessage {
                    session_id,
                    packet_id: 0,
                    frag_id: 0,
                    frag_count: 1,
                    addr: target.clone(),
                    data: resp,
                };
                let _ = send_udp_message(&conn, &msg);
            }
            let mut df = Defragger::default();
            loop {
                let raw = match tokio::time::timeout(idle, rx.recv()).await {
                    Err(_) => break,
                    Ok(None) => break,
                    Ok(Some(raw)) => raw,
                };
                let Some(msg) = parse_udp_message(&raw) else {
                    continue;
                };
                let Some((_, data)) = df.feed(
                    msg.packet_id,
                    msg.frag_id,
                    msg.frag_count,
                    msg.addr,
                    msg.data,
                ) else {
                    continue;
                };
                if let Some(resp) = fwd(host.clone(), port, data).await {
                    let msg = UdpMessage {
                        session_id,
                        packet_id: 0,
                        frag_id: 0,
                        frag_count: 1,
                        addr: target.clone(),
                        data: resp,
                    };
                    if send_udp_message(&conn, &msg).is_err() {
                        break;
                    }
                }
            }
            return Ok(());
        }
        UdpRoute::Direct => {}
    }
    let sock = tokio::net::UdpSocket::bind(bind_addr_for(&target)).await?;
    sock.connect(&target).await?;
    let sock = Arc::new(sock);
    sock.send(&first.1).await?;

    // 两个方向各自独立推进：入站 datagram → 目标 socket；目标回包 → QUIC datagram。
    let up = {
        let sock = Arc::clone(&sock);
        async move {
            let mut df = Defragger::default();
            loop {
                let raw = match tokio::time::timeout(idle, rx.recv()).await {
                    Err(_) => break,
                    Ok(None) => break,
                    Ok(Some(raw)) => raw,
                };
                let Some(msg) = parse_udp_message(&raw) else {
                    continue;
                };
                if let Some((_, data)) = df.feed(
                    msg.packet_id,
                    msg.frag_id,
                    msg.frag_count,
                    msg.addr,
                    msg.data,
                ) {
                    if sock.send(&data).await.is_err() {
                        break;
                    }
                }
            }
        }
    };
    let down = {
        let conn = conn.clone();
        let target = target.clone();
        let sock = Arc::clone(&sock);
        async move {
            let mut buf = vec![0u8; 65535];
            loop {
                let n = match sock.recv(&mut buf).await {
                    Ok(n) => n,
                    Err(_) => break,
                };
                let msg = UdpMessage {
                    session_id,
                    packet_id: 0,
                    frag_id: 0,
                    frag_count: 1,
                    addr: target.clone(),
                    data: buf[..n].to_vec(),
                };
                if send_udp_message(&conn, &msg).is_err() {
                    break;
                }
            }
        }
    };
    let down_handle = tokio::spawn(down);
    up.await;
    down_handle.abort();
    Ok(())
}

/// 目标地址族决定本地 bind：IPv6 目标用 `[::]`，其余用 `0.0.0.0`。
fn bind_addr_for(target: &str) -> &'static str {
    let host = target
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(target)
        .trim_start_matches('[');
    if host.contains(':') {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    }
}

/// `host:port` / `[v6]:port` 拆解（官方 `net.ParseDestination("tcp:"+addr)` 的等价）。
fn split_host_port(addr: &str) -> Option<(String, u16)> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':')?.parse().ok()?;
        return Some((host.to_string(), port));
    }
    let (host, port) = addr.rsplit_once(':')?;
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port.parse().ok()?))
}

/// 服务端 TCP 会话：读目标地址 → 回成功响应 → 把整条流交给 routing 派发。
///
/// 对齐官方 `proxy/hysteria/server.go`：`ReadTCPRequest` → `WriteTCPResponse(ok)` →
/// `dispatcher.DispatchLink(ctx, dest, link)`。也就是说 routing 规则、出站选择、
/// freedom `finalRules`（私网 blackhole 等）都必须在这一层生效；早期实现是直接
/// `TcpStream::connect` 绕过了 routing，属于行为差异，本批改为回调派发。
pub async fn serve_tcp_session<S, F, Fut>(
    mut stream: S,
    _peer: Option<std::net::SocketAddr>,
    // 本次会话的日志 id；官方 `tunnelling request` 与后续 dispatcher 行同 ctx 同 id。
    sid: u32,
    dispatch: F,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnOnce(S, String, u16) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let addr = read_tcp_request(&mut stream).await?;
    // 官方先 `net.ParseDestination` 再写响应：解析失败直接断连，不回失败帧。
    let Some((host, port)) = split_host_port(&addr) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid hysteria tcp target: {addr}"),
        ));
    };
    write_tcp_response(&mut stream, true, "").await?;
    stream.flush().await?;
    // 官方 `proxy/hysteria/server.go:156`：`errors.LogInfo(ctx, "tunnelling request to ", dest)`
    // （注意是 "tunnelling"，比其它入站的 "tunneling" 多一个 l，批次 436 逐字取证）。
    crate::session::log_info(
        sid,
        &format!("proxy/hysteria: tunnelling request to tcp:{host}:{port}"),
    );
    dispatch(stream, host, port).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tcp_request_roundtrip() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        write_tcp_request(&mut a, "example.com:443").await.unwrap();
        assert_eq!(read_tcp_request(&mut b).await.unwrap(), "example.com:443");
    }

    #[tokio::test]
    async fn tcp_response_roundtrip() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        write_tcp_response(&mut a, true, "").await.unwrap();
        assert_eq!(
            read_tcp_response(&mut b).await.unwrap(),
            (true, String::new())
        );
        write_tcp_response(&mut a, false, "boom").await.unwrap();
        assert_eq!(
            read_tcp_response(&mut b).await.unwrap(),
            (false, "boom".to_string())
        );
    }

    #[test]
    fn tcp_target_split() {
        assert_eq!(
            split_host_port("example.com:443"),
            Some(("example.com".into(), 443))
        );
        assert_eq!(split_host_port("[::1]:8080"), Some(("::1".into(), 8080)));
        assert_eq!(split_host_port("1.2.3.4:80"), Some(("1.2.3.4".into(), 80)));
        assert_eq!(split_host_port("no-port"), None);
        assert_eq!(split_host_port(":443"), None);
        assert_eq!(split_host_port("[::1]"), None);
    }

    #[tokio::test]
    async fn udp_router_gate() {
        let deny: UdpRouter = Arc::new(|_h, _p| Box::pin(async { UdpVerdict::Deny }));
        assert_eq!(
            udp_route_of(Some(&deny), "1.2.3.4:53").await,
            UdpRoute::Drop
        );

        let allow: UdpRouter = Arc::new(|_h, _p| Box::pin(async { UdpVerdict::Allow }));
        assert_eq!(
            udp_route_of(Some(&allow), "1.2.3.4:53").await,
            UdpRoute::Direct
        );

        // proxy 出站：交给转发回调，而不是直连目标。
        let forward: UdpRouter = Arc::new(|_h, _p| Box::pin(async { UdpVerdict::Forward }));
        assert_eq!(
            udp_route_of(Some(&forward), "1.2.3.4:53").await,
            UdpRoute::Forward
        );

        let delay: UdpRouter = Arc::new(|_h, _p| {
            Box::pin(async { UdpVerdict::DenyDelay(std::time::Duration::from_millis(5)) })
        });
        let t0 = std::time::Instant::now();
        assert_eq!(
            udp_route_of(Some(&delay), "1.2.3.4:53").await,
            UdpRoute::Drop
        );
        assert!(t0.elapsed() >= std::time::Duration::from_millis(5));

        assert_eq!(udp_route_of(None, "1.2.3.4:53").await, UdpRoute::Direct);
        // 目标地址不合法时不阻断（与官方「读不到合法地址」走的是另一条错误路径）。
        assert_eq!(udp_route_of(Some(&deny), "no-port").await, UdpRoute::Direct);
    }

    #[test]
    fn udp_message_roundtrip() {
        let msg = UdpMessage {
            session_id: 7,
            packet_id: 0,
            frag_id: 0,
            frag_count: 1,
            addr: "127.0.0.1:53".into(),
            data: b"payload".to_vec(),
        };
        let mut buf = Vec::new();
        msg.serialize(&mut buf);
        let parsed = parse_udp_message(&buf).unwrap();
        assert_eq!(parsed.session_id, 7);
        assert_eq!(parsed.addr, "127.0.0.1:53");
        assert_eq!(parsed.data, b"payload");
        // 地址后必须至少 1 字节数据（官方用 `<=` 判定）。
        let mut only_addr = Vec::new();
        varint_put(&mut only_addr, 4);
        only_addr.extend_from_slice(b"addr");
        let mut framed = vec![0u8; 8];
        framed.extend_from_slice(&only_addr);
        assert!(parse_udp_message(&framed).is_none());
    }

    #[test]
    fn frag_and_defrag_roundtrip() {
        let data = vec![b'x'; 5000];
        let msg = UdpMessage {
            session_id: 1,
            packet_id: 9,
            frag_id: 0,
            frag_count: 1,
            addr: "10.0.0.1:9".into(),
            data: data.clone(),
        };
        let frags = frag_udp_message(&msg, MAX_DATAGRAM_FRAME_SIZE);
        assert!(frags.len() > 1);
        let mut df = Defragger::default();
        let mut out = None;
        for f in &frags {
            if let Some((addr, assembled)) = df.feed(
                f.packet_id,
                f.frag_id,
                f.frag_count,
                f.addr.clone(),
                f.data.clone(),
            ) {
                out = Some((addr, assembled));
            }
        }
        let (addr, assembled) = out.expect("所有分片到齐后应拼装完成");
        assert_eq!(addr, "10.0.0.1:9");
        assert_eq!(assembled, data);
    }

    #[test]
    fn bind_addr_follows_target_family() {
        assert_eq!(bind_addr_for("127.0.0.1:53"), "0.0.0.0:0");
        assert_eq!(bind_addr_for("[::1]:53"), "[::]:0");
    }
}
