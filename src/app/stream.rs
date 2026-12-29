//! 传输流类型：TCP/TLS 之上的统一读写包装。

#![allow(unused_imports)]

use crate::*;

pub(crate) enum Transport {
    Tcp(TcpStream),
    Tls(tls13::Tls13Stream),
    Vision(Box<vision::UnpadReader<Transport>>),
    Ws(Box<ws::WsStream<Transport>>),
    /// `wsSettings.ed > 0`：握手推迟到首包，首包塞进 `Sec-WebSocket-Protocol`
    /// （官方 `delayDialConn`）。这里持有桥接出来的明文 duplex，握手在后台 pump 里做。
    WsEd(Box<tokio::io::DuplexStream>),
    /// `network: "httpupgrade"`：纯字节流。`Prefixed` 承载握手时多读进来的残留
    /// （官方 #7511，`connection.go` 的 `remainData`）。
    Hung(Box<ws::Prefixed<Transport>>),
    /// `XRAY_BROWSER_DIALER`：拨号由页面里的浏览器代做，本端只是帧层直传。
    Browser(tokio::io::DuplexStream),
    H2(Box<xhttp::XhttpStream>),
    Kcp(Box<kcp::KcpStream>),
    // mux 传输分支未接线（mux 走 mux_pool 单独路径），保留枚举位。
    #[allow(dead_code)]
    Mux(Box<mux::MuxClient<Transport>>),
    Vmess(Box<vmess_stream::VmessStream>),
    /// hysteria2 传输（QUIC 裸流，首写自带 `0x401` 前缀，对齐官方 `interConn`）。
    Hyst(Box<hysteria::HystStream>),
    /// `finalmask.tcp.fragment`：在 TCP/TLS 之下按官方规则分片写入（读侧透传）。
    Frag(Box<fragment_stream::FragStream<Transport>>),
    /// `finalmask.tcp.sudoku`：TCP 侧的 classic（上行）/ packed（下行）编解码。
    Sudoku(Box<sudoku_stream::SudokuStream<Transport>>),
    /// RAW `tcpSettings.header.type=http`：客户端首包加 HTTP 请求头、服务端剥头。
    Obfs(Box<raw_http_obfs::HttpObfsStream<Transport>>),
    /// `finalmask.tcp.xmc`：Minecraft 伪装握手 + configuration payload 通道。
    /// 握手在内层完成，这里持有的是桥接出来的明文 duplex。
    Xmc(tokio::io::DuplexStream),
    /// VLESS Encryption（`mlkem768x25519plus.*`）：记录层在后台 pump 里跑，
    /// 这里持有桥接出来的明文 duplex。
    Enc(tokio::io::DuplexStream),
    /// `network: "xdrive"`：连接建立在对象存储目录树上的分片流。
    Xdrive(Box<xdrive::XdriveConn>),
}

impl AsyncRead for Transport {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Transport::Tcp(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Tls(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Vision(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Ws(s) => Pin::new(s).poll_read(cx, buf),
            Transport::WsEd(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Hung(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Transport::Browser(s) => Pin::new(s).poll_read(cx, buf),
            Transport::H2(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Kcp(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Mux(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Vmess(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Hyst(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Frag(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Sudoku(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Obfs(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Xmc(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Enc(s) => Pin::new(s).poll_read(cx, buf),
            Transport::Xdrive(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Transport {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Transport::Tcp(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Tls(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Vision(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Ws(s) => Pin::new(s).poll_write(cx, buf),
            Transport::WsEd(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Hung(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Transport::Browser(s) => Pin::new(s).poll_write(cx, buf),
            Transport::H2(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Kcp(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Mux(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Vmess(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Hyst(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Frag(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Sudoku(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Obfs(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Xmc(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Enc(s) => Pin::new(s).poll_write(cx, buf),
            Transport::Xdrive(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Transport::Tcp(s) => Pin::new(s).poll_flush(cx),
            Transport::Tls(s) => Pin::new(s).poll_flush(cx),
            Transport::Vision(s) => Pin::new(s).poll_flush(cx),
            Transport::Ws(s) => Pin::new(s).poll_flush(cx),
            Transport::WsEd(s) => Pin::new(s).poll_flush(cx),
            Transport::Hung(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Transport::Browser(s) => Pin::new(s).poll_flush(cx),
            Transport::H2(s) => Pin::new(s).poll_flush(cx),
            Transport::Kcp(s) => Pin::new(s).poll_flush(cx),
            Transport::Mux(s) => Pin::new(s).poll_flush(cx),
            Transport::Vmess(s) => Pin::new(s).poll_flush(cx),
            Transport::Hyst(s) => Pin::new(s).poll_flush(cx),
            Transport::Frag(s) => Pin::new(s).poll_flush(cx),
            Transport::Sudoku(s) => Pin::new(s).poll_flush(cx),
            Transport::Obfs(s) => Pin::new(s).poll_flush(cx),
            Transport::Xmc(s) => Pin::new(s).poll_flush(cx),
            Transport::Enc(s) => Pin::new(s).poll_flush(cx),
            Transport::Xdrive(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Transport::Tcp(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Tls(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Vision(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Ws(s) => Pin::new(s).poll_shutdown(cx),
            Transport::WsEd(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Hung(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Transport::Browser(s) => Pin::new(s).poll_shutdown(cx),
            Transport::H2(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Kcp(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Mux(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Vmess(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Hyst(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Frag(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Sudoku(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Obfs(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Xmc(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Enc(s) => Pin::new(s).poll_shutdown(cx),
            Transport::Xdrive(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Shadowsocks method selection: the legacy AEAD family or the 2022 edition.
#[derive(Clone, Copy, Debug)]
pub(crate) enum SsMethod {
    Legacy(shadowsocks::Method),
    V2022(ss2022::Method),
}

impl SsMethod {
    pub(crate) fn parse(name: &str) -> Option<Self> {
        if let Some(m) = shadowsocks::Method::parse(name) {
            return Some(SsMethod::Legacy(m));
        }
        ss2022::Method::parse(name).map(SsMethod::V2022)
    }
}

/// Unified shadowsocks stream so inbound/outbound code can stay generic.
pub(crate) enum SsStream<S> {
    Legacy(shadowsocks::SsIo<S>),
    V2022(ss2022::Ss2022Io<S>),
}

impl<S> SsStream<S> {
    pub(crate) async fn write_request_header(
        &mut self,
        host: &str,
        port: u16,
        payload: &[u8],
    ) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match self {
            SsStream::Legacy(io) => shadowsocks::write_header(io, host, port).await,
            SsStream::V2022(io) => io.write_request_header(host, port, payload).await,
        }
    }

    pub(crate) async fn read_request_header(&mut self) -> io::Result<(String, u16)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        match self {
            SsStream::Legacy(io) => shadowsocks::read_header(io).await,
            SsStream::V2022(io) => io.read_request_header().await,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for SsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            SsStream::Legacy(s) => Pin::new(s).poll_read(cx, buf),
            SsStream::V2022(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for SsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            SsStream::Legacy(s) => Pin::new(s).poll_write(cx, buf),
            SsStream::V2022(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            SsStream::Legacy(s) => Pin::new(s).poll_flush(cx),
            SsStream::V2022(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            SsStream::Legacy(s) => Pin::new(s).poll_shutdown(cx),
            SsStream::V2022(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// 数据面双向拷贝的缓冲区大小。
///
/// tokio 的 `copy_bidirectional` 固定用 8 KiB，意味着每 8 KiB 就要一次 read +
/// 一次 write 系统调用；这里取 32 KiB，与 Go `io.Copy` 的默认缓冲一致，系统调用
/// 次数降到 1/4，同时单连接内存占用和官方实现保持同一量级（每个方向一块）。
/// 缓冲区按连接各自分配，不共享。
pub(crate) const RELAY_BUF: usize = 32 * 1024;

/// 双向拷贝，两个方向都用 `RELAY_BUF`，返回 `(a→b 字节, b→a 字节)`。
///
/// 与 `tokio::io::copy_bidirectional` 的语义完全一致（包括关闭语义与半关闭处理），
/// 只是换了缓冲尺寸；统计口径不变，调用方仍按返回的字节数记账。
pub(crate) async fn copy_both<A, B>(a: &mut A, b: &mut B) -> std::io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    tokio::io::copy_bidirectional_with_sizes(a, b, RELAY_BUF, RELAY_BUF).await
}

/// 惰性前缀写入器：前缀只在**第一次真实写入**时先发出去，之后再原样透传字节。
///
/// 官方 VLESS 入站的响应头（版本 0 + addons 长度 0）是先写进
/// `buf.NewBufferedWriter` 再 `SetFlushNext()`（`proxy/vless/inbound/inbound.go:610-621`），
/// 所以这 2 字节只会跟着首个下行载荷一起冲刷：链路被 finalRules 黑洞、或目标连上后
/// 一直静默时，客户端一个字节都收不到，连关闭也不补发（26.11.9 实测）。本仓原先在
/// 分发前直接 `write_all`，客户端立刻能读到空载荷的响应头，时序与官方不同。
pub(crate) struct LazyHeader<S> {
    inner: S,
    header: Vec<u8>,
    sent: usize,
}

impl<S> LazyHeader<S> {
    pub(crate) fn new(inner: S, header: Vec<u8>) -> Self {
        Self {
            inner,
            header,
            sent: 0,
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for LazyHeader<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for LazyHeader<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        // 前缀没发完就一直推进它；此时借用客户端这次写的数据当「有载荷了」的信号。
        while me.sent < me.header.len() {
            if buf.is_empty() {
                // 空写入不代表有载荷，别把前缀提前抖出去。
                return Poll::Ready(Ok(0));
            }
            let rest = &me.header[me.sent..];
            match Pin::new(&mut me.inner).poll_write(cx, rest)? {
                Poll::Ready(n) => me.sent += n,
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut me.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // 官方响应头是 `buf.Writer` 里的缓冲字节，`Flush()` 会把它们一并写出；
        // 所以这里必须先补前缀再冲刷底层（xhttp 的 stream-up 下行就靠传输层 flush 推头）。
        let me = self.get_mut();
        while me.sent < me.header.len() {
            let rest = &me.header[me.sent..];
            match Pin::new(&mut me.inner).poll_write(cx, rest)? {
                Poll::Ready(n) => me.sent += n,
                Poll::Pending => return Poll::Pending,
            }
        }
        Pin::new(&mut me.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // 官方在连接关闭时同样不会补发响应头，所以 shutdown 也不写前缀。
        let me = self.get_mut();
        Pin::new(&mut me.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 前缀只在「有载荷」或「显式 flush」时才出去：既不在写入前抢跑，也不被空写提前抖出。
    #[tokio::test]
    async fn lazy_header_waits_for_first_write() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (a, b) = tokio::io::duplex(64);
        let mut a = LazyHeader::new(a, vec![0u8, 0u8]);
        let mut b = b;
        // 空写不发前缀。
        assert_eq!(a.write(&[]).await.unwrap(), 0);
        let mut probe = [0u8; 8];
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), b.read(&mut probe))
                .await
                .is_err()
        );
        // 首个载荷把前缀一起带出去。
        a.write_all(b"ping").await.unwrap();
        a.flush().await.unwrap();
        let mut buf = [0u8; 8];
        let n = b.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"\x00\x00ping");
    }

    /// 官方 `Flush()` 会把缓冲的响应头一起写出，所以 flush 也要补前缀。
    #[tokio::test]
    async fn lazy_header_flushed_by_flush() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (a, b) = tokio::io::duplex(64);
        let mut a = LazyHeader::new(a, vec![0u8, 0u8]);
        let mut b = b;
        a.flush().await.unwrap();
        let mut buf = [0u8; 4];
        let n = b.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"\x00\x00");
    }

    #[tokio::test]
    async fn lazy_header_not_sent_on_shutdown() {
        use tokio::io::AsyncWriteExt;
        let (a, b) = tokio::io::duplex(64);
        let (mut a, mut b) = (LazyHeader::new(a, vec![0u8, 0u8]), b);
        a.shutdown().await.unwrap();
        let mut buf = [0u8; 8];
        assert!(matches!(b.read(&mut buf).await, Ok(0)));
    }
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// 双向拷贝把两侧数据原样搬到对端，并如实返回两个方向的字节数。
    #[tokio::test]
    async fn copy_both_moves_data_both_ways_and_counts_bytes() {
        // 上行故意超过一个缓冲区，覆盖跨块搬运。
        let up: Vec<u8> = (0..RELAY_BUF + 1234).map(|i| (i % 251) as u8).collect();
        let down: Vec<u8> = (0..4096u32).map(|i| (i % 97) as u8).collect();
        let up_len = up.len() as u64;
        let down_len = down.len() as u64;

        let (mut a_app, mut a_node) = tokio::io::duplex(RELAY_BUF * 4);
        let (mut b_app, mut b_node) = tokio::io::duplex(RELAY_BUF * 4);

        let app = async move {
            a_app.write_all(&up).await.unwrap();
            a_app.shutdown().await.unwrap();
            b_app.write_all(&down).await.unwrap();
            let mut got_by_b = vec![0u8; up.len()];
            b_app.read_exact(&mut got_by_b).await.unwrap();
            let mut got_by_a = vec![0u8; down.len()];
            a_app.read_exact(&mut got_by_a).await.unwrap();
            b_app.shutdown().await.unwrap();
            (got_by_a, got_by_b)
        };
        let relay = async { copy_both(&mut a_node, &mut b_node).await };

        let ((got_by_a, got_by_b), relay_res) = tokio::join!(app, relay);
        let (up_bytes, down_bytes) = relay_res.unwrap();

        assert_eq!(up_bytes, up_len, "a→b 字节数");
        assert_eq!(down_bytes, down_len, "b→a 字节数");
        assert!(got_by_b
            .iter()
            .enumerate()
            .all(|(i, b)| *b == (i % 251) as u8));
        assert!(got_by_a
            .iter()
            .enumerate()
            .all(|(i, b)| *b == (i % 97) as u8));
    }

    /// 一侧直接关闭（没有数据）时，拷贝以 0/0 正常结束，不报错。
    #[tokio::test]
    async fn copy_both_empty_close_is_not_an_error() {
        let (mut a_app, mut a_node) = tokio::io::duplex(RELAY_BUF);
        let (mut b_app, mut b_node) = tokio::io::duplex(RELAY_BUF);
        let relay = tokio::spawn(async move { copy_both(&mut a_node, &mut b_node).await });
        a_app.shutdown().await.unwrap();
        b_app.shutdown().await.unwrap();
        assert_eq!(relay.await.unwrap().unwrap(), (0, 0));
    }

    fn is_legacy(m: &SsMethod) -> bool {
        matches!(m, SsMethod::Legacy(_))
    }

    fn is_v2022(m: &SsMethod) -> bool {
        matches!(m, SsMethod::V2022(_))
    }

    #[test]
    fn ss_method_legacy_family_routed_to_legacy() {
        for name in ["aes-256-gcm", "aes-128-gcm", "chacha20-ietf-poly1305"] {
            let m = SsMethod::parse(name).unwrap_or_else(|| panic!("{name} 应解析为经典方法"));
            assert!(is_legacy(&m), "{name} 应走 Legacy 分支");
        }
    }

    #[test]
    fn ss_method_2022_family_routed_to_v2022() {
        for name in [
            "2022-blake3-aes-256-gcm",
            "2022-blake3-aes-128-gcm",
            "2022-blake3-chacha20-poly1305",
        ] {
            let m = SsMethod::parse(name).unwrap_or_else(|| panic!("{name} 应解析为 2022 方法"));
            assert!(is_v2022(&m), "{name} 应走 V2022 分支");
        }
    }

    #[test]
    fn ss_method_unknown_or_empty_returns_none() {
        assert!(SsMethod::parse("not-a-real-method").is_none());
        assert!(SsMethod::parse("").is_none());
    }
}
