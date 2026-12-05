//! `finalmask.udp.xicmp` 的 `AsyncUdpSocket` 两侧实现。
//!
//! 客户端只发 `echo request`、只认 `echo reply`；服务端相反。两端都通过
//! `IcmpIo` 拿真实 socket（或测试用的进程内 loop），因此协议层可以在无
//! `CAP_NET_RAW` 的环境里跑全流程。

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};

use super::config::XicmpCfg;
use super::icmp::{
    self, client_id_to_addr, V4_ECHO, V4_ECHO_REPLY, V6_ECHO_REPLY, V6_ECHO_REQUEST,
};
use super::link::{Inbox, SrcIo};
use super::os::OsIcmp;

/// 官方 `Config.WrapPacketConnClient` 的 `empty ip addresses`：
/// 目标还是域名（尚未解析）且没配 `ips` 时直接失败。
pub const ERR_EMPTY_IPS: &str = "empty ip addresses";

pub struct XicmpClientSocket {
    io: Arc<dyn SrcIo>,
    inbox: Inbox,
    client_id: [u8; 8],
    /// raw 模式下用来过滤他人 echo reply 的 id；dgram 模式内核会改写 id，
    /// 官方因此只在 `!udp` 时校验，这里保持一致。
    id: u16,
    seq: AtomicU16,
    ips: Vec<IpAddr>,
    default_ip: IpAddr,
    dgram: bool,
    peer: std::sync::Mutex<Option<SocketAddr>>,
}

impl XicmpClientSocket {
    /// `dest_ip`/`dest_is_domain` 来自上层（hysteria 出站）的原始目标。
    pub fn new(cfg: &XicmpCfg, dest_ip: Option<IpAddr>, dest_is_domain: bool) -> io::Result<Arc<Self>> {
        let ips = cfg.ip_addrs();
        if dest_is_domain && ips.is_empty() {
            return Err(io::Error::new(io::ErrorKind::Other, ERR_EMPTY_IPS));
        }
        let default_ip = match dest_ip {
            Some(ip) => ip,
            None => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "xicmp: destination has no ip",
                ))
            }
        };
        let inbox = Inbox::pair().1;
        let os = OsIcmp::bind(cfg.dgram, false, inbox.clone())?;
        let mut client_id = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut client_id);
        let id = rand::random::<u16>();
        Ok(Arc::new(Self {
            io: os,
            inbox,
            client_id,
            id,
            seq: AtomicU16::new(1),
            ips,
            default_ip,
            dgram: cfg.dgram,
            peer: std::sync::Mutex::new(None),
        }))
    }

    /// 测试/进程内用：注入任意 `IcmpIo`。
    pub fn with_io(
        io: Arc<dyn SrcIo>,
        inbox: Inbox,
        cfg: &XicmpCfg,
        default_ip: IpAddr,
    ) -> Arc<Self> {
        let mut client_id = [0u8; 8];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut client_id);
        let id = rand::random::<u16>();
        Arc::new(Self {
            io,
            inbox,
            client_id,
            id,
            seq: AtomicU16::new(1),
            ips: cfg.ip_addrs(),
            default_ip,
            dgram: cfg.dgram,
            peer: std::sync::Mutex::new(None),
        })
    }

    fn pick_ip(&self) -> IpAddr {
        if self.ips.is_empty() {
            self.default_ip
        } else {
            self.ips[rand::random::<usize>() % self.ips.len()]
        }
    }
}

#[derive(Debug)]
struct ReadyPoller;

impl UdpPoller for ReadyPoller {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn meta(len: usize, addr: SocketAddr) -> RecvMeta {
    RecvMeta {
        len,
        // quinn 用 stride 切分一次 `poll_recv` 返回的连续 datagram：单包时 stride == len。
        // 写成 1 会让 quinn 把 1200 字节的 Initial 切成 1200 个单字节"包"，
        // 服务端全部解析失败、握手永远不成立。
        stride: len.max(1),
        addr,
        ecn: None,
        dst_ip: Some(addr.ip()),
    }
}

impl std::fmt::Debug for XicmpClientSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XicmpClientSocket").finish()
    }
}

impl AsyncUdpSocket for XicmpClientSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        // 官方 `LocalAddr` 固定返回 `0.0.0.0:0`。
        Ok(SocketAddr::new(IpAddr::from([0u8; 4]), 0))
    }

    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ReadyPoller)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let payload = transmit.contents;
        // 官方 `WriteTo`：`len+16 > UDPSize` 时记日志并**返回成功**（丢包）。
        if icmp::would_drop(payload.len(), 16) {
            crate::log_line(
                crate::LogLevel::Error,
                &format!(
                    "xicmp: drop packet to {} with size {}",
                    transmit.destination,
                    payload.len()
                ),
            );
            return Ok(());
        }
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let ip = self.pick_ip();
        let mut body = Vec::with_capacity(8 + payload.len());
        body.extend_from_slice(&self.client_id);
        body.extend_from_slice(payload);
        let ty = if ip.is_ipv4() { V4_ECHO } else { V6_ECHO_REQUEST };
        self.io.send(ip, ty, self.id, seq, &body)?;
        if let Ok(mut p) = self.peer.lock() {
            *p = Some(transmit.destination);
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.inbox.poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "xicmp: link closed",
                    )))
                }
                Poll::Ready(Some(f)) => {
                    // 只认本族的 echo reply（官方 recv4 看 `ICMPTypeEchoReply`、
                    // recv6 看 `ICMPTypeEchoReply`(129)）。
                    let expect = if f.src.is_ipv4() { V4_ECHO_REPLY } else { V6_ECHO_REPLY };
                    if f.ty != expect {
                        continue;
                    }
                    // dgram 模式下 id 被内核改写成 socket 端口，不能比。
                    if !self.dgram && f.id != self.id {
                        continue;
                    }
                    // 自己发出去的 echo 被环回（或对端原样回显）时跳过前 8 字节等于
                    // clientID 的包 —— 官方同一处判断。
                    if f.data.len() > 8 && f.data[..8] == self.client_id {
                        continue;
                    }
                    if f.data.len() > bufs[0].len() {
                        continue;
                    }
                    let n = f.data.len();
                    bufs[0][..n].copy_from_slice(&f.data);
                    let peer = self
                        .peer
                        .lock()
                        .ok()
                        .and_then(|p| *p)
                        .unwrap_or_else(|| SocketAddr::new(f.src, 0));
                    metas[0] = meta(n, peer);
                    return Poll::Ready(Ok(1));
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Record {
    id: u16,
    seq: u16,
    /// 真实源地址（回包 `sendto` 的目标）。
    addr: IpAddr,
    /// 请求的目标地址（回包指定源地址用，官方 Linux 走 `cm.Dst`）。
    dst: IpAddr,
    last: Instant,
}

pub struct XicmpServerSocket {
    io: Arc<dyn SrcIo>,
    inbox: Inbox,
    ips: Vec<IpAddr>,
    rec: std::sync::Mutex<(HashMap<IpAddr, Record>, Instant)>,
}

impl XicmpServerSocket {
    pub fn new(cfg: &XicmpCfg) -> io::Result<Arc<Self>> {
        let inbox = Inbox::pair().1;
        let os = OsIcmp::bind(false, true, inbox.clone())?;
        Ok(Self::with_io(os, inbox, cfg))
    }

    pub fn with_io(io: Arc<dyn SrcIo>, inbox: Inbox, cfg: &XicmpCfg) -> Arc<Self> {
        Arc::new(Self {
            io,
            inbox,
            ips: cfg.ip_addrs(),
            rec: std::sync::Mutex::new((HashMap::new(), Instant::now())),
        })
    }

    /// 官方 `clean()`：每 30s 扫一次，超过 1 分钟没更新的会话删掉。
    fn maybe_clean(&self, now: Instant) {
        let Ok(mut g) = self.rec.lock() else { return };
        if now.duration_since(g.1) < Duration::from_secs(30) {
            return;
        }
        g.1 = now;
        g.0.retain(|_, r| now.duration_since(r.last) <= Duration::from_secs(60));
    }
}

impl std::fmt::Debug for XicmpServerSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("XicmpServerSocket").finish()
    }
}

impl AsyncUdpSocket for XicmpServerSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::from([0u8; 4]), 0))
    }

    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ReadyPoller)
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let payload = transmit.contents;
        let key = transmit.destination.ip();
        let now = Instant::now();
        // 官方 `WriteTo` 的两个丢包分支：超长、以及没有对应会话记录。
        let Some(rec) = self
            .rec
            .lock()
            .ok()
            .and_then(|mut g| g.0.get_mut(&key).map(|r| r.clone()))
        else {
            crate::log_line(
                crate::LogLevel::Error,
                &format!(
                    "xicmp: drop packet to {} with size {}",
                    transmit.destination,
                    payload.len()
                ),
            );
            return Ok(());
        };
        if icmp::would_drop(payload.len(), 8) {
            crate::log_line(
                crate::LogLevel::Error,
                &format!(
                    "xicmp: drop packet to {} with size {}",
                    transmit.destination,
                    payload.len()
                ),
            );
            return Ok(());
        }
        if let Ok(mut g) = self.rec.lock() {
            if let Some(r) = g.0.get_mut(&key) {
                r.last = now;
            }
        }
        let ty = if rec.addr.is_ipv4() { V4_ECHO_REPLY } else { V6_ECHO_REPLY };
        self.io
            .send_req_with_src(rec.addr, Some(rec.dst), ty, rec.id, rec.seq, payload)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        metas: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            match self.inbox.poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "xicmp: link closed",
                    )))
                }
                Poll::Ready(Some(f)) => {
                    let expect = if f.src.is_ipv4() { V4_ECHO } else { V6_ECHO_REQUEST };
                    if f.ty != expect {
                        continue;
                    }
                    // 官方：`len(echo.Data) <= 8` 直接丢（没有 clientID 段）。
                    if f.data.len() <= 8 {
                        continue;
                    }
                    if !self.ips.is_empty() && !self.ips.contains(&f.src) {
                        continue;
                    }
                    let mut id = [0u8; 8];
                    id.copy_from_slice(&f.data[..8]);
                    let caddr = client_id_to_addr(id);
                    let now = Instant::now();
                    if let Ok(mut g) = self.rec.lock() {
                        g.0.insert(
                            caddr,
                            Record {
                                id: f.id,
                                seq: f.seq,
                                addr: f.src,
                                dst: f.dst,
                                last: now,
                            },
                        );
                    }
                    self.maybe_clean(now);
                    let body = &f.data[8..];
                    if body.len() > bufs[0].len() {
                        continue;
                    }
                    let n = body.len();
                    bufs[0][..n].copy_from_slice(body);
                    metas[0] = meta(n, SocketAddr::new(caddr, 0));
                    return Poll::Ready(Ok(1));
                }
            }
        }
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use crate::xicmp::config::XicmpCfg;
    use crate::xicmp::link::loop_pair;
    use std::net::SocketAddr;
    use std::sync::Arc;

    fn cfg(ips: &[&str], dgram: bool) -> XicmpCfg {
        let v = serde_json::json!({"dgram": dgram, "ips": ips});
        XicmpCfg::from_settings(Some(&v)).unwrap()
    }

    fn noop_ctx() -> std::task::Context<'static> {
        struct Noop;
        impl std::task::Wake for Noop {
            fn wake(self: Arc<Self>) {}
        }
        static W: std::sync::OnceLock<std::task::Waker> = std::sync::OnceLock::new();
        let w = W
            .get_or_init(|| std::task::Waker::from(Arc::new(Noop)))
            .clone();
        // 泄漏一个 waker 引用以拿到 'static 生命周期（测试用，量很小）。
        std::task::Context::from_waker(Box::leak(Box::new(w)))
    }

    fn transmit<'a>(dst: SocketAddr, data: &'a [u8]) -> Transmit<'a> {
        Transmit {
            destination: dst,
            ecn: None,
            contents: data,
            segment_size: None,
            src_ip: None,
        }
    }

    /// 客户端 → 服务端 → 客户端的一整圈：请求正文是 `clientID+payload`，
    /// 服务端按 clientID 记会话、回裸 payload，客户端只认 reply。
    #[test]
    fn loop_roundtrip_preserves_payload_and_id_seq() {
        let p = loop_pair(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
        );
        let cli = XicmpClientSocket::with_io(
            p.client_io,
            p.client_inbox,
            &cfg(&[], false),
            "10.0.0.2".parse().unwrap(),
        );
        let srv = XicmpServerSocket::with_io(p.server_io, p.server_inbox, &cfg(&[], false));
        let dst: SocketAddr = "10.0.0.2:443".parse().unwrap();

        cli.try_send(&transmit(dst, b"hello")).unwrap();
        let mut buf = [0u8; 2048];
        let mut iov = [std::io::IoSliceMut::new(&mut buf)];
        let mut metas = [meta(0, dst)];
        let n = match srv.poll_recv(&mut noop_ctx(), &mut iov, &mut metas) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("服务端应收到请求: {other:?}"),
        };
        assert_eq!(n, 1);
        assert_eq!(&buf[..5], b"hello");
        // 服务端看到的是伪地址。
        let fake = metas[0].addr;
        assert!(crate::xicmp::icmp::addr_to_client_id(fake.ip()).is_some());

        // 服务端回包：源地址用请求的目的地址（LoopIo 里就是 me）。
        srv.try_send(&transmit(fake, b"world")).unwrap();
        let mut buf2 = [0u8; 2048];
        let mut iov2 = [std::io::IoSliceMut::new(&mut buf2)];
        let mut metas2 = [meta(0, dst)];
        let n = match cli.poll_recv(&mut noop_ctx(), &mut iov2, &mut metas2) {
            Poll::Ready(Ok(n)) => n,
            other => panic!("客户端应收到应答: {other:?}"),
        };
        assert_eq!(n, 1);
        assert_eq!(&buf2[..5], b"world");
        // quinn 用 meta.addr 认 peer，必须是它发出去时的目标地址。
        assert_eq!(metas2[0].addr, dst);
    }

    #[test]
    fn server_filters_by_ips_and_short_bodies() {
        let p = loop_pair("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        // 白名单里只有 10.9.9.9，真实源 10.0.0.2 会被丢。
        let cli = XicmpClientSocket::with_io(
            p.client_io,
            p.client_inbox,
            &cfg(&[], false),
            "10.0.0.2".parse().unwrap(),
        );
        let srv = XicmpServerSocket::with_io(p.server_io, p.server_inbox, &cfg(&["10.9.9.9"], false));
        let dst: SocketAddr = "10.0.0.2:443".parse().unwrap();
        cli.try_send(&transmit(dst, b"x")).unwrap();
        let mut buf = [0u8; 2048];
        let mut iov = [std::io::IoSliceMut::new(&mut buf)];
        let mut metas = [meta(0, dst)];
        assert!(matches!(
            srv.poll_recv(&mut noop_ctx(), &mut iov, &mut metas),
            Poll::Pending
        ));
    }

    #[test]
    fn oversized_packets_are_dropped_silently() {
        let p = loop_pair("10.0.0.1".parse().unwrap(), "10.0.0.2".parse().unwrap());
        let cli = XicmpClientSocket::with_io(
            p.client_io,
            p.client_inbox,
            &cfg(&[], false),
            "10.0.0.2".parse().unwrap(),
        );
        let srv = XicmpServerSocket::with_io(p.server_io, p.server_inbox, &cfg(&[], false));
        let dst: SocketAddr = "10.0.0.2:443".parse().unwrap();
        // 官方 `WriteTo`：`len+16 > UDPSize` 返回 `(0, nil)` —— 不算错误、也不发。
        let big = vec![7u8; icmp::UDPSIZE - 15];
        cli.try_send(&transmit(dst, &big)).unwrap();
        let mut buf = [0u8; 4096];
        let mut iov = [std::io::IoSliceMut::new(&mut buf)];
        let mut metas = [meta(0, dst)];
        assert!(matches!(
            srv.poll_recv(&mut noop_ctx(), &mut iov, &mut metas),
            Poll::Pending
        ));
        // 恰好 4096-16 字节可以通过。
        let ok = vec![7u8; icmp::UDPSIZE - 16];
        cli.try_send(&transmit(dst, &ok)).unwrap();
        assert!(matches!(
            srv.poll_recv(&mut noop_ctx(), &mut iov, &mut metas),
            Poll::Ready(Ok(1))
        ));
    }

    #[test]
    fn client_requires_ips_for_domain_destination() {
        let err = XicmpClientSocket::new(&cfg(&[], true), None, true).unwrap_err();
        assert_eq!(err.to_string(), super::ERR_EMPTY_IPS);
    }

    /// 端到端：真实 QUIC（quinn）两端都跑在 xicmp 上，验证握手/双向流/数据完整性。
    /// 容器里服务端 raw 不可用，所以用进程内等价 ICMP 传输（`loop_pair`）——
    /// 协议层（报文编解码、clientID→伪地址、id/seq 复用、按族过滤）全部走真实实现。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quic_over_xicmp_loop_end_to_end() {
        use quinn::{ClientConfig, Endpoint, EndpointConfig, ServerConfig, TokioRuntime};
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

        let _ = rustls::crypto::ring::default_provider().install_default();
        let client_ip: IpAddr = "127.0.0.1".parse().unwrap();
        let server_ip: IpAddr = "127.0.0.1".parse().unwrap();
        let p = loop_pair(client_ip, server_ip);
        let c = cfg(&[], false);
        let server_sock: Arc<dyn AsyncUdpSocket> =
            XicmpServerSocket::with_io(p.server_io, p.server_inbox, &c);
        let client_sock: Arc<dyn AsyncUdpSocket> =
            XicmpClientSocket::with_io(p.client_io, p.client_inbox, &c, server_ip);

        let rc = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = CertificateDer::from(rc.cert.der().to_vec());
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(rc.key_pair.serialize_der()));
        let srv_tls = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
        let srv_cfg = ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(srv_tls).unwrap(),
        ));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert).unwrap();
        let cli_tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let cli_cfg = ClientConfig::new(Arc::new(
            quinn::crypto::rustls::QuicClientConfig::try_from(cli_tls).unwrap(),
        ));

        let server_ep = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            Some(srv_cfg),
            server_sock,
            Arc::new(TokioRuntime),
        )
        .unwrap();
        let mut client_ep = Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            client_sock,
            Arc::new(TokioRuntime),
        )
        .unwrap();
        client_ep.set_default_client_config(cli_cfg);

        let server = tokio::spawn(async move {
            let incoming = server_ep.accept().await.expect("应收到 QUIC 握手");
            let conn = incoming.await.expect("QUIC 握手失败");
            let (mut send, mut recv) = conn.accept_bi().await.expect("应收到双向流");
            let msg = recv.read_to_end(256).await.expect("读失败");
            send.write_all(&msg).await.expect("写失败");
            send.finish().ok();
            conn.closed().await;
        });

        let conn = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            client_ep.connect("127.0.0.1:4433".parse().unwrap(), "localhost").unwrap(),
        )
        .await
        .expect("15s 内完成握手")
        .expect("客户端连接失败");
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        send.write_all(b"hello-xicmp-icmp-echo").await.unwrap();
        send.finish().ok();
        let echoed = tokio::time::timeout(std::time::Duration::from_secs(10), recv.read_to_end(256))
            .await
            .expect("10s 内收到回显")
            .unwrap();
        assert_eq!(echoed, b"hello-xicmp-icmp-echo");
        conn.close(0u32.into(), b"done");
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), server).await;
    }

    /// 官方 Linux 服务端恒用 raw ICMP；容器里 `CapEff=0` 且 bounding set 不含
    /// `CAP_NET_RAW`，这条会以 EPERM 失败 —— 记录该环境限制，不当作回归。
    #[test]
    #[ignore = "需要 CAP_NET_RAW"]
    fn server_bind_needs_raw_cap() {
        let err = XicmpServerSocket::new(&cfg(&[], false)).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EPERM));
    }
}
