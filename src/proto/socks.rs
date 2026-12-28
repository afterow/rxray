use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

/// 握手阶段的读写字节计数：官方 `inbound>>>tag>>>traffic>>>uplink/downlink`
/// 统计的是**入站连接上的全部字节**（含 SOCKS 握手与请求），不是只算转发的 payload。
/// 一次 5 字节回环官方记 uplink 18（3+10+5）、downlink 17（2+10+5），就是这里差出来的。
struct Counting<S> {
    inner: S,
    read: u64,
    written: u64,
}

impl<S> Counting<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            read: 0,
            written: 0,
        }
    }

    fn finish(self) -> (S, u64, u64) {
        (self.inner, self.read, self.written)
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Counting<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = &mut *self;
        let before = buf.remaining();
        let r = Pin::new(&mut me.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r {
            me.read += (before - buf.remaining()) as u64;
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Counting<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = &mut *self;
        let r = Pin::new(&mut me.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &r {
            me.written += *n as u64;
        }
        r
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[derive(Clone, Debug)]
pub struct Request {
    pub host: String,
    pub port: u16,
    /// 1 = CONNECT，3 = UDP ASSOCIATE。
    pub cmd: u8,
    /// SOCKS4 请求：成功应答在 `handshake_ex` 里已按 v4 格式写过，dispatch 阶段不能再写
    /// socks5 应答（官方 `handshake4` 写 `[0,90,...]` 后 dispatcher 直接接管）。
    pub socks4: bool,
    /// socks5 账密认证通过的用户名（26.12.22 起 access 行尾部写 `email: <user>`；
    /// noauth / socks4 为 `None`）。
    pub user: Option<String>,
}

/// 官方 `proxy/socks` 的握手失败都会打一条 `connection ends`
/// （`app/proxyman/inbound: connection ends > proxy/socks: failed to read request > proxy/socks: <err>`，
/// 写点在 `app/proxyman/inbound/worker.go:124`，`Process` 返回 err 后统一 `LogInfoInner`）。
///
/// b470：standalone socks 与 mixed 同走官方 `proxy/socks.Server`（`infra/conf/xray.go` 中
/// `"mixed"` 也映射 `SocksServerConfig`），故两端共用本门控。覆盖口径：
///   - 无动态后缀的精确文案（认证/方法/UDP/BIND/SOCKS4 鉴权）；
///   - 带 Go err 文本或数值后缀的错误族，用前缀匹配（读头/读方法/读账密/读请求/读地址/
///     SOCKS4a 域名/未知命令/SOCKS4 不支持命令）。
///     `unknown Socks version` 由调用方在写 rejected 前过滤（首字节非 5/4 实际走 HTTP 回退），
///     这里再显式排除一次，避免未来调用方误纳入。
pub fn handshake_writes_ends(msg: &str) -> bool {
    if msg.starts_with("unknown Socks version") {
        return false;
    }
    const EXACT: &[&str] = &[
        "UDP is not enabled.",
        "TCP bind is not supported.",
        "invalid username or password",
        "no matching auth method",
        "socks 4 is not allowed when auth is required.",
    ];
    if EXACT.contains(&msg) {
        return true;
    }
    const PREFIX: &[&str] = &[
        // D4：mixed/standalone socks 读头失败（只发半包/对端干净 EOF），对齐官方 O-min:78。
        "insufficient header > ",
        "failed to read auth methods > ",
        "failed to read username and password for authentication > ",
        "failed to read request > ",
        "failed to read address > ",
        "failed to read domain for socks 4a > ",
        "unknown command ",
        "unsupported command: ",
    ];
    PREFIX.iter().any(|p| msg.starts_with(p))
}

pub async fn accept(listener: &TcpListener) -> io::Result<(TcpStream, Request, u64, u64)> {
    accept_auth(listener, &[]).await
}

/// SOCKS5 accept with optional RFC 1929 username/password accounts.
pub async fn accept_auth(
    listener: &TcpListener,
    auth: &[(String, String)],
) -> io::Result<(TcpStream, Request, u64, u64)> {
    let (s, _) = listener.accept().await?;
    handshake(s, auth).await
}

/// SOCKS5 握手，作用在已经 accept 好的流上（`mixed` 入站先看首字节再决定走哪条）。
/// 错误文本逐字对齐官方 `proxy/socks/protocol.go`（写 access 行时再补 `proxy/socks: ` 前缀）。
pub fn is_bad_credentials(e: &std::io::Error) -> bool {
    e.to_string() == "invalid username or password"
}

fn err(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

/// 官方 `ReadUntilNull`：逐字节读到 NUL；失败文本沿用 Go 的 `EOF` / `unexpected EOF`。
async fn read_until_nul<S: tokio::io::AsyncRead + Unpin>(s: &mut S) -> Result<String, String> {
    let mut out = Vec::new();
    loop {
        let mut b = [0u8; 1];
        crate::trojan_server::read_full_go(s, &mut b).await?;
        if b[0] == 0 {
            return Ok(String::from_utf8_lossy(&out).into_owned());
        }
        out.push(b[0]);
        if out.len() > 4096 {
            return Ok(String::from_utf8_lossy(&out).into_owned());
        }
    }
}

pub async fn handshake(
    s: TcpStream,
    auth: &[(String, String)],
) -> io::Result<(TcpStream, Request, u64, u64)> {
    handshake_ex(s, auth, !auth.is_empty(), true).await
}

/// `udp_enabled` 对应官方 `ServerConfig.UdpEnabled`：`mixed` 的 socks 部分与 `socks` 入站
/// 各按自己的配置传；false 时 UDP ASSOCIATE 回 0x07 并报 `UDP is not enabled.`。
/// 返回 `(流, 请求, 已读字节, 已写字节)`：后两个是握手阶段的计数，调用方把它累加进
/// 入站流量统计（官方口径含握手与请求报文字节）。
/// 官方在写出失败应答（0xFF 等方法不匹配、口令错、BIND 不支持…）后直接 `conn.Close()`。
/// 本仓如果还有对端已发的字节没读，内核会把 close 变成 RST，客户端拿到
/// `ConnectionResetError` 而不是官方的干净 EOF。这里先短暂（100ms）把可读字节读掉，
/// 再半关写方向，保证对端看到的是 FIN。
async fn close_after_reply<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S) {
    let _ = tokio::time::timeout(std::time::Duration::from_millis(100), async {
        let mut sink = [0u8; 512];
        loop {
            match s.read(&mut sink).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    })
    .await;
    let _ = s.shutdown().await;
}

pub async fn handshake_ex(
    s: TcpStream,
    auth: &[(String, String)],
    auth_required: bool,
    udp_enabled: bool,
) -> io::Result<(TcpStream, Request, u64, u64)> {
    let mut s = Counting::new(s);
    // 官方 `Handshake`：先读 2 字节（VER + CMD/NMETHODS）
    let mut hdr = [0u8; 2];
    if let Err(e) = crate::trojan_server::read_full_go(&mut s, &mut hdr).await {
        return Err(err(format!("insufficient header > {e}")));
    }
    let version = hdr[0];
    if version == 4 {
        // 官方 `handshake4`：auth 模式直接回 socks4 rejected（CD=91）。
        if auth_required {
            let _ = s.write_all(&[0, 91, 0, 0, 0, 0, 0, 0]).await;
            return Err(err("socks 4 is not allowed when auth is required."));
        }
        // 再读 6 字节：port(2) + ip(4)
        let mut body = [0u8; 6];
        if let Err(e) = crate::trojan_server::read_full_go(&mut s, &mut body).await {
            return Err(err(format!("insufficient header > {e}")));
        }
        let port = u16::from_be_bytes([body[0], body[1]]);
        let ip = [body[2], body[3], body[4], body[5]];
        // userid 读到 NUL；官方这里直接返回底层错误（access 行里是裸 `EOF`，不带包名前缀）
        if let Err(e) = read_until_nul(&mut s).await {
            return Err(err(e));
        }
        let mut host = std::net::Ipv4Addr::from(ip).to_string();
        // SOCKS 4a：ip 是 0.0.0.x（x != 0）时后面跟域名
        if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
            match read_until_nul(&mut s).await {
                Ok(d) => host = d,
                Err(e) => return Err(err(format!("failed to read domain for socks 4a > {e}"))),
            }
        }
        // 官方只支持 CONNECT（cmd == 1）
        if hdr[1] != 1 {
            let _ = s.write_all(&[0, 91, 0, 0, 0, 0, 0, 0]).await;
            return Err(err(format!("unsupported command: {}", hdr[1])));
        }
        let _ = s.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).await;
        let (inner, read, written) = s.finish();
        return Ok((
            inner,
            Request {
                host,
                port,
                cmd: 1,
                socks4: true,
                user: None,
            },
            read,
            written,
        ));
    }
    if version != 5 {
        return Err(err(format!("unknown Socks version: {version}")));
    }
    let n = hdr[1] as usize;
    let mut methods = vec![0u8; n];
    if let Err(e) = crate::trojan_server::read_full_go(&mut s, &mut methods).await {
        return Err(err(format!("failed to read auth methods > {e}")));
    }
    // 官方 `auth5`：`expectedAuth` 只由 `settings.auth`（`AuthType`）决定，不是由
    // `accounts` 是否存在决定；只接受配置的那一种方法，否则回 0xFF 并报
    // no matching auth method。
    let mut authed_user: Option<String> = None;
    let expected: u8 = if auth_required { 2 } else { 0 };
    if !methods.contains(&expected) {
        let _ = s.write_all(&[5, 0xff]).await;
        close_after_reply(&mut s).await;
        return Err(err("no matching auth method"));
    }
    let _ = s.write_all(&[5, expected]).await;
    if expected == 2 {
        let mut head = [0u8; 2];
        if let Err(e) = crate::trojan_server::read_full_go(&mut s, &mut head).await {
            return Err(err(format!(
                "failed to read username and password for authentication > {e}"
            )));
        }
        if head[0] != 1 {
            let _ = s.write_all(&[1, 0xff]).await;
            close_after_reply(&mut s).await;
            return Err(err("invalid username or password"));
        }
        let mut user = vec![0u8; head[1] as usize];
        if let Err(e) = crate::trojan_server::read_full_go(&mut s, &mut user).await {
            return Err(err(format!(
                "failed to read username and password for authentication > {e}"
            )));
        }
        let mut pl = [0u8; 1];
        if let Err(e) = crate::trojan_server::read_full_go(&mut s, &mut pl).await {
            return Err(err(format!(
                "failed to read username and password for authentication > {e}"
            )));
        }
        let mut pass = vec![0u8; pl[0] as usize];
        if let Err(e) = crate::trojan_server::read_full_go(&mut s, &mut pass).await {
            return Err(err(format!(
                "failed to read username and password for authentication > {e}"
            )));
        }
        let u = String::from_utf8_lossy(&user).to_string();
        let pw = String::from_utf8_lossy(&pass).to_string();
        if !auth.iter().any(|(eu, ep)| *eu == u && *ep == pw) {
            let _ = s.write_all(&[1, 0xff]).await;
            close_after_reply(&mut s).await;
            return Err(err("invalid username or password"));
        }
        let _ = s.write_all(&[1, 0]).await;
        authed_user = Some(u);
    }
    // 官方 `handshake5`：再读 3 字节（VER + CMD + RSV）
    let mut req3 = [0u8; 3];
    if let Err(e) = crate::trojan_server::read_full_go(&mut s, &mut req3).await {
        return Err(err(format!("failed to read request > {e}")));
    }
    let cmd = req3[1];
    match cmd {
        // 官方把 Tor 的 0xF0/0xF1 也当 TCP
        1 | 0xF0 | 0xF1 => {}
        3 => {
            if !udp_enabled {
                let _ = s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                close_after_reply(&mut s).await;
                return Err(err("UDP is not enabled."));
            }
        }
        2 => {
            let _ = s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            close_after_reply(&mut s).await;
            return Err(err("TCP bind is not supported."));
        }
        other => {
            let _ = s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
            close_after_reply(&mut s).await;
            return Err(err(format!("unknown command {other}")));
        }
    }
    // 地址：官方 `addrParser.ReadAddressPort`，失败统一 `failed to read address > ...`
    let mut atyp = [0u8; 1];
    if let Err(e) = crate::trojan_server::read_full_go(&mut s, &mut atyp).await {
        return Err(err(format!("failed to read address > {e}")));
    }
    let host = match atyp[0] {
        1 => {
            let mut a = [0u8; 4];
            if let Err(e) = crate::trojan_server::read_full_go(&mut s, &mut a).await {
                return Err(err(format!("failed to read address > {e}")));
            }
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut l = [0u8; 1];
            if let Err(e) = crate::trojan_server::read_full_go(&mut s, &mut l).await {
                return Err(err(format!("failed to read address > {e}")));
            }
            let mut d = vec![0u8; l[0] as usize];
            if let Err(e) = crate::trojan_server::read_full_go(&mut s, &mut d).await {
                return Err(err(format!("failed to read address > {e}")));
            }
            String::from_utf8_lossy(&d).to_string()
        }
        4 => {
            let mut a = [0u8; 16];
            if let Err(e) = crate::trojan_server::read_full_go(&mut s, &mut a).await {
                return Err(err(format!("failed to read address > {e}")));
            }
            std::net::Ipv6Addr::from(a).to_string()
        }
        other => {
            // 官方 `addrParser.ReadAddressPort` 遇未知 ATYP 直接返回错误、不回报文；
            // 本仓同样不回报文，但要把对端剩余的字节读掉再关，否则 close 变成 RST。
            close_after_reply(&mut s).await;
            return Err(err(format!(
                "failed to read address > common/protocol: unknown address type: {other}"
            )));
        }
    };
    let mut p = [0u8; 2];
    if let Err(e) = crate::trojan_server::read_full_go(&mut s, &mut p).await {
        return Err(err(format!("failed to read address > {e}")));
    }
    let port = u16::from_be_bytes(p);
    let (inner, read, written) = s.finish();
    Ok((
        inner,
        Request {
            host,
            port,
            cmd,
            socks4: false,
            user: authed_user,
        },
        read,
        written,
    ))
}

pub async fn reply_ok<W: tokio::io::AsyncWrite + Unpin>(s: &mut W) -> io::Result<()> {
    s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await
}

/// 带 `BND.ADDR/BND.PORT` 的成功响应。官方在握手阶段就把入站 Gateway（监听地址+端口）
/// 填进 CONNECT 的成功响应（`proxy/socks/protocol.go` 的 `handshake5`），UDP associate
/// 则填 UDP hub 的实际地址。
pub async fn reply_addr<W: tokio::io::AsyncWrite + Unpin>(
    s: &mut W,
    addr: std::net::SocketAddr,
) -> io::Result<()> {
    let mut r = vec![5u8, 0, 0, 1];
    match addr {
        std::net::SocketAddr::V4(a) => {
            r.extend_from_slice(&a.ip().octets());
            r.extend_from_slice(&a.port().to_be_bytes());
        }
        std::net::SocketAddr::V6(a) => {
            r[3] = 4;
            r.extend_from_slice(&a.ip().octets());
            r.extend_from_slice(&a.port().to_be_bytes());
        }
    }
    s.write_all(&r).await?;
    s.flush().await
}

/// UDP associate 的回复：`BND` 填 hub 的实际地址（官方 `udpHub.LocalAddr()`）。
pub async fn reply_udp_bind(s: &mut TcpStream, addr: std::net::SocketAddr) -> io::Result<()> {
    reply_addr(s, addr).await
}

/// 拆一个 SOCKS5 UDP 数据报：返回 (host, port, payload)。
pub fn parse_udp(d: &[u8]) -> Option<(String, u16, Vec<u8>)> {
    if d.len() < 4 || d[2] != 0 {
        return None;
    }
    let mut off = 4usize;
    let host = match d[3] {
        1 => {
            let a = d.get(off..off + 4)?;
            off += 4;
            std::net::Ipv4Addr::from([a[0], a[1], a[2], a[3]]).to_string()
        }
        3 => {
            let l = *d.get(off)? as usize;
            off += 1;
            let a = d.get(off..off + l)?;
            off += l;
            String::from_utf8_lossy(a).into_owned()
        }
        4 => {
            let a = d.get(off..off + 16)?;
            off += 16;
            let mut b = [0u8; 16];
            b.copy_from_slice(a);
            std::net::Ipv6Addr::from(b).to_string()
        }
        _ => return None,
    };
    let p = d.get(off..off + 2)?;
    off += 2;
    let port = u16::from_be_bytes([p[0], p[1]]);
    Some((host, port, d[off..].to_vec()))
}

/// Build the SOCKS5 UDP reply header for a destination.
pub fn udp_header(host: &str, port: u16) -> Vec<u8> {
    let mut h = vec![0u8, 0, 0];
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        h.push(1);
        h.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        h.push(4);
        h.extend_from_slice(&ip.octets());
    } else {
        h.push(3);
        h.push(host.len() as u8);
        h.extend_from_slice(host.as_bytes());
    }
    h.extend_from_slice(&port.to_be_bytes());
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_datagram_round_trip() {
        let hdr = udp_header("1.2.3.4", 53);
        let mut d = hdr.clone();
        d.extend_from_slice(b"PING");
        let (host, port, payload) = parse_udp(&d).expect("parse");
        assert_eq!(host, "1.2.3.4");
        assert_eq!(port, 53);
        assert_eq!(payload, b"PING");
    }

    #[tokio::test]
    async fn reply_addr_writes_bnd() {
        let mut out = Vec::new();
        reply_addr(&mut out, "127.0.0.1:24801".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(out, [5, 0, 0, 1, 127, 0, 0, 1, 0x60, 0xe1]);
        let mut out = Vec::new();
        reply_addr(&mut out, "[::1]:24801".parse().unwrap())
            .await
            .unwrap();
        assert_eq!(&out[..4], &[5, 0, 0, 4]);
        assert_eq!(out.len(), 4 + 16 + 2);
        // 无 Gateway 时（`listen` 是域名等解析不出来的情况）保持官方早期行为：全零。
        let mut out = Vec::new();
        reply_ok(&mut out).await.unwrap();
        assert_eq!(out, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    }

    /// 批次 384：socks 握手错误文本逐字对齐官方 `proxy/socks/protocol.go`。
    #[tokio::test]
    async fn batch384_handshake_error_texts() {
        use tokio::io::AsyncWriteExt as _;
        async fn one_shot(bytes: Vec<u8>, udp: bool) -> String {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let h = tokio::spawn(async move {
                let (s, _) = l.accept().await.unwrap();
                handshake_ex(s, &[], false, udp)
                    .await
                    .err()
                    .map(|e| e.to_string())
            });
            let mut c = TcpStream::connect(addr).await.unwrap();
            let _ = c.write_all(&bytes).await;
            let _ = c.shutdown().await;
            h.await.unwrap().unwrap_or_default()
        }
        // 半包头
        assert_eq!(
            one_shot(vec![0x05], true).await,
            "insufficient header > unexpected EOF"
        );
        // 未知版本
        assert_eq!(
            one_shot(vec![0x06, 0x01, 0x00], true).await,
            "unknown Socks version: 6"
        );
        // BIND
        let mut b = vec![
            0x05, 0x01, 0x00, 0x05, 0x02, 0x00, 0x01, 127, 0, 0, 1, 0, 80,
        ];
        assert_eq!(
            one_shot(std::mem::take(&mut b), true).await,
            "TCP bind is not supported."
        );
        // 未知命令
        let b = vec![
            0x05, 0x01, 0x00, 0x05, 0x09, 0x00, 0x01, 127, 0, 0, 1, 0, 80,
        ];
        assert_eq!(one_shot(b, true).await, "unknown command 9");
        // UDP 未启用
        let b = vec![
            0x05, 0x01, 0x00, 0x05, 0x03, 0x00, 0x01, 127, 0, 0, 1, 0, 80,
        ];
        assert_eq!(one_shot(b, false).await, "UDP is not enabled.");
        // 非法 ATYP
        let b = vec![
            0x05, 0x01, 0x00, 0x05, 0x01, 0x00, 0x09, 127, 0, 0, 1, 0, 80,
        ];
        assert_eq!(
            one_shot(b, true).await,
            "failed to read address > common/protocol: unknown address type: 9"
        );
        // 认证方法不匹配（客户端只给 0x02，服务端要 0x00）
        let b = vec![0x05, 0x01, 0x02];
        assert_eq!(one_shot(b, true).await, "no matching auth method");
    }

    /// 批次 385：socks4 的 `ReadUntilNull` 语义（官方逐字节读到 NUL，失败文本是 Go 的 EOF 家族）。
    /// socks4/4a 的端到端行为由 `testenv/socks4_e2e.py`（6 断言，官方与 rxray 各 6/6）覆盖。
    #[tokio::test]
    async fn batch385_read_until_nul() {
        let mut r: &[u8] = b"user\x00rest";
        assert_eq!(read_until_nul(&mut r).await.unwrap(), "user");
        let mut r: &[u8] = b"abc";
        assert_eq!(read_until_nul(&mut r).await.unwrap_err(), "EOF");
        // 空 userid 也合法（只发一个 NUL）
        let mut r: &[u8] = b"\x00";
        assert_eq!(read_until_nul(&mut r).await.unwrap(), "");
    }

    /// `handshake_writes_ends` 错误文案门控：精确文案 + 前缀族 + 显式排除。
    #[test]
    fn handshake_writes_ends_classification() {
        // 显式排除：未知版本由调用方在写 rejected 前过滤，任何后缀都不纳入
        assert!(!handshake_writes_ends("unknown Socks version: 6"));
        assert!(!handshake_writes_ends("unknown Socks version: 5"));

        for msg in [
            "UDP is not enabled.",
            "TCP bind is not supported.",
            "invalid username or password",
            "no matching auth method",
            "socks 4 is not allowed when auth is required.",
        ] {
            assert!(handshake_writes_ends(msg), "应命中精确文案: {msg}");
        }

        for msg in [
            "insufficient header > unexpected EOF",
            "failed to read auth methods > EOF",
            "failed to read username and password for authentication > EOF",
            "failed to read request > EOF",
            "failed to read address > common/protocol: unknown address type: 9",
            "failed to read domain for socks 4a > EOF",
            "unknown command 9",
            "unsupported command: 2",
        ] {
            assert!(handshake_writes_ends(msg), "应命中前缀: {msg}");
        }

        // 不相关文案、空串、前缀不在开头、缺句号的近似精确串都不命中
        assert!(!handshake_writes_ends("connection ends"));
        assert!(!handshake_writes_ends(""));
        assert!(!handshake_writes_ends("xinsufficient header > EOF"));
        assert!(!handshake_writes_ends("UDP is not enabled"));
    }

    #[test]
    fn bad_credentials_predicate() {
        assert!(is_bad_credentials(&io::Error::other(
            "invalid username or password"
        )));
        assert!(!is_bad_credentials(&io::Error::other("EOF")));
        // 必须整串相等，带后缀不算
        assert!(!is_bad_credentials(&io::Error::other(
            "invalid username or password x"
        )));
    }

    /// `parse_udp` 三地址族与各类畸形输入。
    #[test]
    fn parse_udp_families_and_malformed() {
        // IPv6
        let mut d = vec![0, 0, 0, 4];
        d.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        d.extend_from_slice(&853u16.to_be_bytes());
        d.extend_from_slice(b"x");
        let (h, p, pl) = parse_udp(&d).unwrap();
        assert_eq!(h, "2001:db8::1");
        assert_eq!(p, 853);
        assert_eq!(pl, b"x");

        // 域名（长度字节 + 域名 + 端口 + 空 payload）
        let mut d = vec![0, 0, 0, 3, 11];
        d.extend_from_slice(b"example.com");
        d.extend_from_slice(&53u16.to_be_bytes());
        let (h, p, pl) = parse_udp(&d).unwrap();
        assert_eq!(h, "example.com");
        assert_eq!(p, 53);
        assert!(pl.is_empty());

        // 畸形：过短 / RSV 非零 / 坏 atyp / 地址截断 / 端口截断
        assert!(parse_udp(&[0, 0]).is_none());
        assert!(parse_udp(&[0, 0, 1, 1, 1, 2, 3, 4, 0, 80]).is_none());
        assert!(parse_udp(&[0, 0, 0, 9, 0, 80]).is_none());
        assert!(parse_udp(&[0, 0, 0, 1, 1, 2]).is_none());
        assert!(parse_udp(&[0, 0, 0, 1, 1, 2, 3, 4, 0]).is_none());

        // 域名长度 0 合法，host 为空串
        let (h, p, _) = parse_udp(&[0, 0, 0, 3, 0, 0, 80]).unwrap();
        assert_eq!(h, "");
        assert_eq!(p, 80);
    }

    /// `udp_header` 三地址族字节布局。
    #[test]
    fn udp_header_encodes_families() {
        assert_eq!(
            udp_header("1.2.3.4", 53),
            vec![0, 0, 0, 1, 1, 2, 3, 4, 0, 53]
        );

        let h = udp_header("2001:db8::1", 853);
        assert_eq!(&h[..4], &[0, 0, 0, 4]);
        assert_eq!(
            &h[4..20],
            &[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(&h[20..22], &853u16.to_be_bytes());

        let h = udp_header("example.com", 53);
        assert_eq!(&h[..5], &[0, 0, 0, 3, 11]);
        assert_eq!(&h[5..16], b"example.com");
        assert_eq!(&h[16..18], &53u16.to_be_bytes());

        // 非法 IP 字符串回退域名分支
        let h = udp_header("not-an-ip", 1);
        assert_eq!(h[3], 3);
        assert_eq!(h[4], "not-an-ip".len() as u8);
    }

    /// `Counting` 包装器按实际读写字节累计（握手统计口径含全部字节）。
    #[tokio::test]
    async fn counting_wrapper_tallies_read_and_write() {
        use tokio::io::AsyncReadExt as _;
        let (a, mut b) = tokio::io::duplex(128);
        let mut c = Counting::new(a);
        c.write_all(b"hello").await.unwrap();
        let mut buf = [0u8; 5];
        b.read_exact(&mut buf).await.unwrap();
        b.write_all(b"world!").await.unwrap();
        let mut rbuf = [0u8; 6];
        c.read_exact(&mut rbuf).await.unwrap();
        let (_inner, read, written) = c.finish();
        assert_eq!(written, 5);
        assert_eq!(read, 6);
    }

    /// SOCKS5 握手成功路径：CONNECT(1) 与 UDP ASSOCIATE(3)，校验请求字段与字节计数。
    #[tokio::test]
    async fn handshake5_connect_and_udp_happy_path() {
        use tokio::io::AsyncReadExt as _;
        for (cmd, expect_cmd) in [(1u8, 1u8), (3u8, 3u8)] {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (s, _) = l.accept().await.unwrap();
                handshake_ex(s, &[], false, true).await
            });
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(&[5, 1, 0]).await.unwrap(); // 方法协商：仅 0x00
            c.write_all(&[5, cmd, 0, 1, 127, 0, 0, 1, 0, 80])
                .await
                .unwrap();
            let mut method = [0u8; 2];
            c.read_exact(&mut method).await.unwrap();
            assert_eq!(method, [5, 0]);

            let (_s, req, read, written) = server.await.unwrap().unwrap();
            assert_eq!(req.host, "127.0.0.1");
            assert_eq!(req.port, 80);
            assert_eq!(req.cmd, expect_cmd);
            assert!(!req.socks4);
            // 读：方法头 2 + 方法列表 1 + 请求头 3 + atyp 1 + IPv4 4 + 端口 2
            assert_eq!(read, 2 + 1 + 3 + 1 + 4 + 2);
            assert_eq!(written, 2); // 仅方法选择应答 [5,0]
        }
    }

    /// SOCKS4 普通 IPv4 与 SOCKS4a 域名两条成功路径。
    #[tokio::test]
    async fn handshake4_connect_and_4a_domain() {
        use tokio::io::AsyncReadExt as _;
        // 普通 SOCKS4：127.0.0.1:80，userid 以 NUL 结束
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            handshake_ex(s, &[], false, true).await
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&[4, 1, 0, 80, 127, 0, 0, 1, b'u', 0])
            .await
            .unwrap();
        let mut reply = [0u8; 8];
        c.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [0, 90, 0, 0, 0, 0, 0, 0]);
        let (_s, req, _, written) = server.await.unwrap().unwrap();
        assert_eq!(req.host, "127.0.0.1");
        assert_eq!(req.port, 80);
        assert_eq!(req.cmd, 1);
        assert!(req.socks4);
        assert_eq!(written, 8);

        // SOCKS4a：0.0.0.1 触发域名读取
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            handshake_ex(s, &[], false, true).await
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        let mut pkt = vec![4, 1, 0, 80, 0, 0, 0, 1, b'u', 0];
        pkt.extend_from_slice(b"example.com\x00");
        c.write_all(&pkt).await.unwrap();
        let mut reply = [0u8; 8];
        c.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply[1], 90);
        let (_s, req, _, _) = server.await.unwrap().unwrap();
        assert_eq!(req.host, "example.com");
        assert_eq!(req.port, 80);
        assert!(req.socks4);
    }
    /// `settings.auth` 决定协商方法，与 `accounts` 是否配置无关（官方 `socks.go` 的
    /// `AuthMethod` + `protocol.go` 的 `auth5`）：只配 accounts 时客户端发「只支持口令」
    /// 的问候应得 `0x05 0xff`，而不是进入口令子协商。
    #[tokio::test]
    async fn auth_type_follows_settings_not_accounts() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let auth = vec![("u".to_string(), "p".to_string())];
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let h = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            handshake_ex(s, &auth, false, false)
                .await
                .err()
                .map(|e| e.to_string())
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&[5, 1, 2]).await.unwrap();
        let mut reply = [0u8; 2];
        c.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0xff]);
        let err = h.await.unwrap().unwrap_or_default();
        assert!(err.contains("no matching auth method"), "{err}");

        // 同一份 accounts、客户端把 0x00 也列进来 → 官方选 0x00 并进入请求阶段
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let auth = vec![("u".to_string(), "p".to_string())];
        let h = tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            handshake_ex(s, &auth, false, true).await
        });
        let mut c = TcpStream::connect(addr).await.unwrap();
        c.write_all(&[5, 2, 0, 2]).await.unwrap();
        let mut reply = [0u8; 2];
        c.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0]);
        c.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        let (_s, req, _, _) = h.await.unwrap().unwrap();
        assert_eq!(req.port, 80);
    }
}
