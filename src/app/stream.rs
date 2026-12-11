//! 传输流类型：TCP/TLS 之上的统一读写包装。

#![allow(unused_imports)]

use crate::*;

pub(crate) enum Transport {
    Tcp(TcpStream),
    Tls(tls13::Tls13Stream),
    Vision(Box<vision::UnpadReader<Transport>>),
    Ws(Box<ws::WsStream<Transport>>),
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

#[cfg(test)]
mod tests {
    use super::*;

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
