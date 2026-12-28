//! VLESS UDP relay: each datagram is framed as `[len u16][payload]` on the wire.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

/// Maximum payload we accept from a peer frame (xray drops `len + 2 > buf.Size`).
pub const MAX_DATAGRAM: usize = 8190;

fn take_frame(pend: &mut Vec<u8>) -> Option<Vec<u8>> {
    if pend.len() < 2 {
        return None;
    }
    let len = u16::from_be_bytes([pend[0], pend[1]]) as usize;
    if pend.len() < 2 + len {
        return None;
    }
    let data = pend[2..2 + len].to_vec();
    pend.drain(..2 + len);
    Some(data)
}

pub fn frame(data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(2 + data.len());
    v.push((data.len() >> 8) as u8);
    v.push(data.len() as u8);
    v.extend_from_slice(data);
    v
}

/// Serve one VLESS UDP tunnel (request command = 2) against a fixed destination.
pub async fn serve<S>(stream: S, dest: SocketAddr) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let sock = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    sock.connect(dest).await?;
    serve_socket(stream, sock).await
}

/// 同 `serve`，但目标按字符串给出：域名交给 `connect` 解析（官方 dispatcher 先解析再拨号）。
pub async fn serve_host<S>(
    stream: S,
    host: String,
    port: u16,
    sid: u32,
    dest_label: &str,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let sock = Arc::new(UdpSocket::bind("0.0.0.0:0").await?);
    sock.connect((host.as_str(), port)).await?;
    // 官方 freedom UDP 拨号成功：`connection opened to udp:<dest>, local endpoint
    // [::]:<port>, remote endpoint <addr>`（wildcard 绑定口径同 udpdirect）。
    let remote = sock.peer_addr().ok();
    if let Some(remote) = remote {
        let local_ep = sock
            .local_addr()
            .map(|a| format!("[::]:{}", a.port()))
            .unwrap_or_else(|_| "[::]:0".to_string());
        crate::session::log_info(
            sid,
            &format!(
                "proxy/freedom: connection opened to {dest_label}, local endpoint {local_ep}, remote endpoint {remote}"
            ),
        );
    }
    serve_socket(stream, sock).await
}

/// 走代理出站的 UDP 隧道：framed 流 <-> `OutUdp` 双向桥接，不再是「一包一往返」。
pub async fn serve_forward<S>(stream: S, mut conn: crate::OutUdp) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let mut pend: Vec<u8> = Vec::new();
    let mut buf = vec![0u8; 8192];
    loop {
        tokio::select! {
            n = rd.read(&mut buf) => {
                let n = n?;
                if n == 0 {
                    return Ok(());
                }
                pend.extend_from_slice(&buf[..n]);
                while let Some(d) = take_frame(&mut pend) {
                    // 官方 `LengthPacketReader` 读到长度 0 时给的是空 MultiBuffer，
                    // 上层 `SplitFirst` 拿到 nil 直接跳过：不发数据报、也不回帧。
                    if d.is_empty() {
                        continue;
                    }
                    conn.send(d);
                }
            }
            r = conn.recv() => {
                let Some(d) = r else { return Ok(()) };
                wr.write_all(&frame(&d)).await?;
                wr.flush().await?;
            }
        }
    }
}

async fn serve_socket<S>(stream: S, sock: Arc<UdpSocket>) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, wr) = tokio::io::split(stream);
    let writer: Arc<Mutex<tokio::io::WriteHalf<S>>> = Arc::new(Mutex::new(wr));

    let up = async {
        let mut buf = vec![0u8; 8192];
        let mut pend: Vec<u8> = Vec::new();
        loop {
            let n = rd.read(&mut buf).await?;
            if n == 0 {
                break Ok::<(), io::Error>(());
            }
            pend.extend_from_slice(&buf[..n]);
            while let Some(d) = take_frame(&mut pend) {
                if d.is_empty() {
                    continue;
                }
                sock.send(&d).await?;
            }
        }
    };

    let down = async {
        let mut buf = vec![0u8; MAX_DATAGRAM + 1];
        loop {
            let n = sock.recv(&mut buf).await?;
            if n > MAX_DATAGRAM {
                continue;
            }
            let mut w = writer.lock().await;
            w.write_all(&frame(&buf[..n])).await?;
            w.flush().await?;
        }
    };

    tokio::select! {
        r = up => r,
        r = down => r,
    }
}

/// Client half: keep feeding framed datagrams and delivering replies.
pub struct Client {
    tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    pub local: SocketAddr,
}

/// Open a UDP tunnel; replies are written to `client`'s SOCKS5 UDP address via `reply_hdr`.
pub async fn spawn_client<S>(
    stream: S,
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    reply_hdr: Vec<u8>,
    local: SocketAddr,
    inbound_tag: String,
    outbound_tag: String,
    // socks UDP associate 的 ctx id；0 表示调用方不需要 `writing back` 这条 Debug。
    sid: u32,
) -> io::Result<Client>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();

    tokio::spawn(async move {
        let mut pend: Vec<u8> = Vec::new();
        let mut hdr_left = 2usize;
        let mut buf = vec![0u8; 8192];
        loop {
            tokio::select! {
                up = rx.recv() => {
                    let Some(data) = up else { break };
                    if wr.write_all(&frame(&data)).await.is_err() { break; }
                    let _ = wr.flush().await;
                    crate::stats::add_inbound(&inbound_tag, data.len() as u64, 0);
                    crate::stats::add_outbound(&outbound_tag, data.len() as u64, 0);
                }
                read = rd.read(&mut buf) => {
                    let n = match read {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    let mut body = &buf[..n];
                    if hdr_left > 0 {
                        let skip = hdr_left.min(body.len());
                        hdr_left -= skip;
                        body = &body[skip..];
                    }
                    if body.is_empty() { continue; }
                    pend.extend_from_slice(body);
                    while let Some(d) = take_frame(&mut pend) {
                        if sid != 0 {
                            crate::log_line(
                                crate::LogLevel::Debug,
                                &format!("[{sid}] proxy/socks: writing back UDP response with {} bytes", d.len()),
                            );
                        }
                        let mut out = Vec::with_capacity(reply_hdr.len() + d.len());
                        out.extend_from_slice(&reply_hdr);
                        out.extend_from_slice(&d);
                        let _ = socket.send_to(&out, peer).await;
                        crate::stats::add_inbound(&inbound_tag, 0, d.len() as u64);
                        crate::stats::add_outbound(&outbound_tag, 0, d.len() as u64);
                    }
                }
            }
        }
    });

    Ok(Client { tx, local })
}

/// 裸 payload 中继：与 `spawn_client` 同一条 framed 流，但不再拼 SOCKS5 UDP 头，
/// 交给调用方按自己的封装（如 hysteria `UDPMessage`）回填。
pub struct Raw {
    pub(crate) tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    pub(crate) rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
}

impl Raw {
    pub fn send(&self, data: Vec<u8>) {
        let _ = self.tx.send(data);
    }

    /// 下一帧下行 payload；流关闭时返回 `None`。
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }
}

/// 把 `stream` 当成 vless 形态的 framed UDP 通道，产出裸 payload 双向通道。
pub async fn spawn_raw<S>(stream: S, inbound_tag: String, outbound_tag: String) -> io::Result<Raw>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut rd, mut wr) = tokio::io::split(stream);
    let (tx_up, mut rx_up) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (tx_down, rx_down) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();

    tokio::spawn(async move {
        while let Some(data) = rx_up.recv().await {
            if wr.write_all(&frame(&data)).await.is_err() {
                break;
            }
            let _ = wr.flush().await;
            crate::stats::add_inbound(&inbound_tag, data.len() as u64, 0);
            crate::stats::add_outbound(&outbound_tag, data.len() as u64, 0);
        }
    });
    tokio::spawn(async move {
        let mut pend: Vec<u8> = Vec::new();
        // 与 `spawn_client` 一致：downlink 首帧前有 2 字节头。
        let mut hdr_left = 2usize;
        let mut buf = vec![0u8; 8192];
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
            pend.extend_from_slice(body);
            while let Some(d) = take_frame(&mut pend) {
                if tx_down.send(d).is_err() {
                    return;
                }
            }
        }
    });

    Ok(Raw {
        tx: tx_up,
        rx: rx_down,
    })
}

impl Client {
    pub(crate) fn from_tx(
        tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        local: SocketAddr,
    ) -> Self {
        Client { tx, local }
    }

    pub fn send(&self, data: Vec<u8>) {
        let _ = self.tx.send(data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_round_trip() {
        let f = frame(b"hello");
        let mut pend = f.clone();
        assert_eq!(take_frame(&mut pend).unwrap(), b"hello");
        assert!(pend.is_empty());
    }

    #[tokio::test]
    async fn raw_relay_round_trip() {
        use tokio::io::AsyncWriteExt;
        let (a, b) = tokio::io::duplex(4096);
        let raw = spawn_raw(a, "in".into(), "out".into()).await.unwrap();
        raw.send(b"up".to_vec());
        let mut server = b;
        let mut head = [0u8; 2];
        AsyncReadExt::read_exact(&mut server, &mut head)
            .await
            .unwrap();
        assert_eq!(head, [0, 2]);
        let mut body = [0u8; 2];
        AsyncReadExt::read_exact(&mut server, &mut body)
            .await
            .unwrap();
        assert_eq!(&body, b"up");
        // 下行首帧前的 2 字节头与 `spawn_client` 保持一致。
        server.write_all(&[0, 0]).await.unwrap();
        server.write_all(&frame(b"hi")).await.unwrap();
        let mut raw = raw;
        assert_eq!(raw.recv().await.unwrap(), b"hi");
    }

    #[test]
    fn partial_frames_are_held() {
        let f = frame(b"abcdef");
        let mut pend = f[..4].to_vec();
        assert!(take_frame(&mut pend).is_none());
        pend.extend_from_slice(&f[4..]);
        assert_eq!(take_frame(&mut pend).unwrap(), b"abcdef");
    }

    #[test]
    fn frame_encodes_big_endian_length_and_empty() {
        // 空 payload 编码为 [0,0]。
        assert_eq!(frame(b""), vec![0u8, 0]);
        // 256 = 0x0100 → 头 [0x01,0x00]，总长 258。
        let f256 = frame(&[0u8; 256]);
        assert_eq!(&f256[..2], &[0x01, 0x00]);
        assert_eq!(f256.len(), 258);
        // 8190 = 0x1FFE → 头 [0x1F,0xFE]，总长 8192。
        let fmax = frame(&[0u8; MAX_DATAGRAM]);
        assert_eq!(&fmax[..2], &[0x1F, 0xFE]);
        assert_eq!(fmax.len(), MAX_DATAGRAM + 2);
        assert_eq!(MAX_DATAGRAM, 8190);
    }

    #[test]
    fn take_frame_empty_short_truncated_and_zero_len() {
        // 空缓冲与不足 2 字节头。
        assert!(take_frame(&mut Vec::new()).is_none());
        assert!(take_frame(&mut vec![0x00]).is_none());
        // 声明长度大于实际：返回 None 且不 drain（缓冲原样保留）。
        let mut pend = vec![0x00, 0x05, b'a'];
        assert!(take_frame(&mut pend).is_none());
        assert_eq!(pend.len(), 3);
        // 超大声明长度不 panic。
        let mut huge = vec![0xFF, 0xFF, 0x00];
        assert!(take_frame(&mut huge).is_none());
        // 零长度帧：[0,0] 取出空 payload 并消费 2 字节头。
        let mut zero = vec![0x00, 0x00];
        let got = take_frame(&mut zero).unwrap();
        assert!(got.is_empty());
        assert!(zero.is_empty());
    }

    #[test]
    fn take_frame_multiple_frames_and_remainder() {
        // 两帧拼接：逐帧取出，缓冲清空。
        let mut pend = frame(b"a");
        pend.extend_from_slice(&frame(b"bc"));
        assert_eq!(take_frame(&mut pend).unwrap(), b"a");
        assert_eq!(take_frame(&mut pend).unwrap(), b"bc");
        assert!(pend.is_empty());

        // 第一帧完整、第二帧只有长度头：先取第一帧，第二帧等待更多字节。
        let mut pend = frame(b"x");
        pend.extend_from_slice(&[0x00, 0x05]);
        assert_eq!(take_frame(&mut pend).unwrap(), b"x");
        assert_eq!(pend.len(), 2);
        assert!(take_frame(&mut pend).is_none());
        assert_eq!(pend.len(), 2, "等待中的长度头不应被消费");
    }

    #[tokio::test]
    async fn client_send_delivers_to_channel() {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let addr: SocketAddr = "127.0.0.1:1234".parse().unwrap();
        let client = Client::from_tx(tx, addr);
        assert_eq!(client.local, addr);
        client.send(b"ping".to_vec());
        assert_eq!(rx.recv().await.unwrap(), b"ping");
    }

    #[tokio::test]
    async fn raw_send_recv_channel() {
        let (tx_up, mut rx_up) = tokio::sync::mpsc::unbounded_channel();
        let (tx_down, rx_down) = tokio::sync::mpsc::unbounded_channel();
        let raw = Raw {
            tx: tx_up,
            rx: rx_down,
        };
        // 上行 send 进入内部 channel。
        raw.send(b"up".to_vec());
        assert_eq!(rx_up.recv().await.unwrap(), b"up");
        // 下行 channel 投递后 raw.recv 取出。
        tx_down.send(b"down".to_vec()).unwrap();
        let mut raw = raw;
        assert_eq!(raw.recv().await.unwrap(), b"down");
    }
}
