//! `xdns` 的 UDP 侧：客户端把包编进 DNS 查询、服务端把包塞进应答。
//!
//! 对应官方 `xdns/client.go`、`server.go`、`resolver_udp.go`/`resolver_tcp.go` 与 `frag.go`。
//! resolver 实现 `udp:`、`tcp:`（DNS over TCP，2 字节长度前缀）与 `https:`（DoH，h2，见 `doh.rs`）。

use std::{
    collections::VecDeque,
    fmt, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    pin::Pin,
    sync::{
        atomic::{AtomicU32, AtomicUsize, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
    time::Duration,
};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use super::config::{ResolverKind, XdnsSettings};
use super::dns::{
    Message, Name, Question, RData, Resource, CLASS_INET, RCODE_FORMAT_ERROR, RCODE_NAME_ERROR,
    RCODE_NOT_IMPLEMENTED, RCODE_SUCCESS, TYPE_OPT,
};
use super::domain::{type_map, type_map_rev, Domain};
use super::frag::{FragKey, FragManager};
use super::resp::Resp;
use super::send::SendManager;

/// 官方 `initPollDelay` / `maxPollDelay` / `pollDelayMultiplier`。
const INIT_POLL_DELAY: Duration = Duration::from_millis(500);
const MAX_POLL_DELAY: Duration = Duration::from_secs(10);
const POLL_MULTIPLIER: u32 = 2;

fn client_id_from_bytes(mut id: [u8; 8]) -> [u8; 8] {
    id[0] &= 0xFC;
    id
}

fn client_id_to_addr(id: [u8; 8]) -> SocketAddr {
    let mut ip = [0u8; 16];
    ip[0] = 0xFD;
    ip[8..].copy_from_slice(&id);
    SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::from(ip), 0, 0, 0))
}

fn client_id_from_addr(addr: &SocketAddr) -> Option<[u8; 8]> {
    match addr {
        SocketAddr::V6(v6) => {
            let ip = v6.ip().octets();
            let mut id = [0u8; 8];
            id.copy_from_slice(&ip[8..]);
            Some(id)
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// UDP resolver
// ---------------------------------------------------------------------------

struct UdpResolver {
    sock: Arc<tokio::net::UdpSocket>,
    addr: SocketAddr,
}

impl UdpResolver {
    async fn connect(addr: &str) -> io::Result<Self> {
        let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
        sock.connect(addr).await?;
        let addr = sock.peer_addr()?;
        Ok(Self {
            sock: Arc::new(sock),
            addr,
        })
    }
}

/// 官方 `TCPResolver`：DNS over TCP，`[len:2][payload]` 帧，断线自动重拨。
/// 官方把 TCP 对端伪装成一个 `*net.UDPAddr`（`Addr()` 返回 tcp remote 的 ip:port）；
/// 这里同样把 `addr` 当作上层可见的「伪 UDP 地址」，`read_tx` 的源地址就是它。
struct TcpResolver {
    addr: SocketAddr,
    tx: mpsc::UnboundedSender<Vec<u8>>,
    rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<Vec<u8>>>,
}

impl TcpResolver {
    /// 官方 `NewTCPResolver` 先解析 `net.ParseDestination("tcp:"+Addr)` 再立刻 dial
    /// （首连失败即报错，之后的重连失败只丢包）。
    async fn connect(addr: &str) -> io::Result<Self> {
        let mut it = tokio::net::lookup_host(addr).await?;
        let addr = it
            .next()
            .ok_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no address"))?;
        let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (resp_tx, resp_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(tcp_pump(addr, rx, resp_tx));
        Ok(Self {
            addr,
            tx,
            rx: tokio::sync::Mutex::new(resp_rx),
        })
    }
}

/// 单个 TCP resolver 的收发泵：连接存活时边收边发，断开后按 100ms 退避重拨。
/// 官方是「reader goroutine + `Send` 里懒重拨」，语义等价（未发出的包留在队列里）。
async fn tcp_pump(
    addr: SocketAddr,
    mut tx_rx: mpsc::UnboundedReceiver<Vec<u8>>,
    resp: mpsc::UnboundedSender<Vec<u8>>,
) {
    // 官方 `pool4K` / 单帧上限都是 4096。
    const MAX_FRAME: usize = 4096;
    loop {
        let stream = match tokio::net::TcpStream::connect(addr).await {
            Ok(s) => s,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        let (mut rd, mut wr) = stream.into_split();
        let mut pending: VecDeque<Vec<u8>> = VecDeque::new();
        let mut partial: Vec<u8> = Vec::new();
        let mut buf = vec![0u8; MAX_FRAME];
        'conn: loop {
            while let Some(p) = pending.front() {
                let mut frame = Vec::with_capacity(2 + p.len());
                frame.extend_from_slice(&(p.len() as u16).to_be_bytes());
                frame.extend_from_slice(p);
                if wr.write_all(&frame).await.is_err() {
                    break 'conn;
                }
                pending.pop_front();
            }
            let _ = wr.flush().await;
            tokio::select! {
                maybe = tx_rx.recv() => match maybe {
                    Some(p) => pending.push_back(p),
                    None => return,
                },
                r = rd.read(&mut buf) => match r {
                    Ok(0) | Err(_) => break 'conn,
                    Ok(n) => {
                        partial.extend_from_slice(&buf[..n]);
                        loop {
                            if partial.len() < 2 {
                                break;
                            }
                            let n2 = u16::from_be_bytes([partial[0], partial[1]]) as usize;
                            if partial.len() < 2 + n2 {
                                break;
                            }
                            let frame = partial[2..2 + n2].to_vec();
                            partial.drain(..2 + n2);
                            // 官方 `recv`：n==0 或 >4096 的帧整帧丢弃后继续读。
                            if n2 == 0 || n2 > MAX_FRAME {
                                continue;
                            }
                            if resp.send(frame).is_err() {
                                return;
                            }
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

enum Resolver {
    Udp(UdpResolver),
    Tcp(TcpResolver),
    Doh(crate::xdns::doh::DohResolver),
}

impl Resolver {
    fn addr(&self) -> SocketAddr {
        match self {
            Resolver::Udp(u) => u.addr,
            Resolver::Tcp(t) => t.addr,
            Resolver::Doh(d) => d.addr(),
        }
    }

    async fn send(&self, wire: &[u8]) -> io::Result<()> {
        match self {
            Resolver::Udp(u) => u.sock.send(wire).await.map(|_| ()),
            // 官方 `Send` 在 dial 失败时静默丢包，这里同样不把错误抛给调用方。
            Resolver::Tcp(t) => {
                let _ = t.tx.send(wire.to_vec());
                Ok(())
            }
            Resolver::Doh(d) => {
                d.send(wire);
                Ok(())
            }
        }
    }

    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Resolver::Udp(u) => u.sock.recv(buf).await,
            Resolver::Tcp(t) => {
                let mut guard = t.rx.lock().await;
                let v = guard
                    .recv()
                    .await
                    .ok_or_else(|| io::Error::other("resolver closed"))?;
                let n = v.len().min(buf.len());
                buf[..n].copy_from_slice(&v[..n]);
                Ok(n)
            }
            Resolver::Doh(d) => d.recv(buf).await,
        }
    }
}

// ---------------------------------------------------------------------------
// 客户端
// ---------------------------------------------------------------------------

struct ClientInner {
    domains: Vec<Arc<Domain>>,
    resolvers: Vec<Arc<Resolver>>,
    extra_poll: i32,
    client_id: [u8; 8],
    frag_id: AtomicU32,
    resolver_index: AtomicUsize,
    resolver_sends: Vec<AtomicU32>,
    send_tx: mpsc::UnboundedSender<Vec<u8>>,
    read_tx: mpsc::UnboundedSender<(Vec<u8>, SocketAddr)>,
    wake: Arc<tokio::sync::Notify>,
    local: SocketAddr,
    /// 上层真正投递的目标地址（`transmit.destination`）。官方 `Addr()` 报的是 resolver
    /// 自己的地址，但 quinn 会按「收包源地址 == 连接对端」过滤；TCP resolver 的伪地址
    /// 与真实目标不同，所以这里回报上层投递的目标，UDP 模式下两者本就相同。
    peer: std::sync::Mutex<Option<SocketAddr>>,
}

/// 客户端 socket：`try_send` 把包编进 DNS 查询发出，`poll_recv` 交出解码后的业务包。
pub struct XdnsClientSocket {
    inner: Arc<ClientInner>,
    rx: Mutex<mpsc::UnboundedReceiver<(Vec<u8>, SocketAddr)>>,
}

impl fmt::Debug for XdnsClientSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XdnsClientSocket").finish()
    }
}

impl ClientInner {
    /// 官方 `send`：把载荷（空载荷表示心跳）编成一次 DNS 查询，按轮询挑 resolver。
    fn encode_query(&self, p: &[u8]) -> Option<Vec<u8>> {
        if self.domains.is_empty() {
            return None;
        }
        let idx = rand::random::<usize>() % self.domains.len();
        let domain = &self.domains[idx];
        if domain.types.is_empty() {
            return None;
        }
        let qtype = domain.types[rand::random::<usize>() % domain.types.len()];
        let tm = type_map(qtype)?;

        let mut data = vec![0u8; 255];

        let payload: Vec<u8> = if p.is_empty() {
            data[..8].copy_from_slice(&self.client_id);
            data[0] |= tm;
            data[8] = 8;
            let r: [u8; 8] = rand::random();
            data[9..17].copy_from_slice(&r);
            data[..17].to_vec()
        } else if p.len() <= domain.cap.saturating_sub(12) {
            data[..8].copy_from_slice(&self.client_id);
            data[0] |= tm;
            data[8] = 3;
            data[9..12].copy_from_slice(&rand::random::<[u8; 3]>());
            data[12..12 + p.len()].copy_from_slice(p);
            data[..12 + p.len()].to_vec()
        } else if p.len() <= 255 * domain.cap.saturating_sub(15) {
            data[..8].copy_from_slice(&self.client_id);
            data[0] |= tm;
            data[8] = 3 | 0xC0;
            data[9..12].copy_from_slice(&rand::random::<[u8; 3]>());
            let frag_id = self.frag_id.fetch_add(1, Ordering::Relaxed) as u8;
            let chunk = domain.cap.saturating_sub(15);
            if chunk == 0 {
                return None;
            }
            let mut frag_n = p.len() / chunk;
            if !p.len().is_multiple_of(chunk) {
                frag_n += 1;
            }
            // 官方把多片拆成多次独立的 `send` 调用；这里合成一个查询批次返回
            // 由调用方逐条发送（每片一条查询）。
            let mut out = Vec::new();
            let mut rest = p;
            for i in 0..frag_n {
                data[12] = frag_id;
                data[13] = i as u8;
                data[14] = frag_n as u8;
                let size = rest.len().min(chunk);
                data[15..15 + size].copy_from_slice(&rest[..size]);
                out.push((data[..15 + size].to_vec(), qtype, domain.clone()));
                rest = &rest[size..];
            }
            return self.build_messages(out);
        } else {
            return None;
        };
        self.build_one(payload, qtype, domain.clone())
    }

    fn build_messages(&self, batch: Vec<(Vec<u8>, u16, Arc<Domain>)>) -> Option<Vec<u8>> {
        // 一次只返回一条查询；多片由 `send_chunks` 逐条发出。
        let first = batch.into_iter().next()?;
        self.build_one(first.0, first.1, first.2)
    }

    fn build_one(&self, payload: Vec<u8>, qtype: u16, domain: Arc<Domain>) -> Option<Vec<u8>> {
        let mut msg = Message::default();
        msg.header.recursion_desired = true;
        msg.questions.push(Question {
            name: domain.encode(&payload),
            qtype,
            qclass: CLASS_INET,
        });
        if domain.edns0 > 0 {
            msg.additionals.push(Resource {
                name: Name::root(),
                rtype: TYPE_OPT,
                class: domain.edns0,
                ttl: 0,
                rdata: RData::Opt,
            });
        }
        let mut wire = msg.pack();
        let id: [u8; 2] = rand::random();
        wire[..2].copy_from_slice(&id);
        Some(wire)
    }

    /// 官方 `send` 的 resolver 轮询：优先发给「发送计数最少」的下一個。
    fn pick_resolver(&self) -> usize {
        let n = self.resolvers.len();
        if n == 0 {
            return 0;
        }
        let index = self.resolver_index.load(Ordering::Relaxed) % n;
        let cur = self.resolver_sends[index].fetch_add(1, Ordering::Relaxed) + 1;
        let mut i = index;
        loop {
            i = (i + 1) % n;
            if i == index {
                break;
            }
            if cur > self.resolver_sends[i].load(Ordering::Relaxed) {
                break;
            }
        }
        self.resolver_index.store(i, Ordering::Relaxed);
        index
    }

    /// 把业务包（或心跳）编码成一组查询并逐条发出。
    fn dispatch(&self, p: &[u8]) {
        if p.is_empty() || p.len() <= self.chunk_threshold() {
            let Some(query) = self.encode_query(p) else {
                return;
            };
            self.send_wire(query);
        } else {
            self.dispatch_chunks(p);
        }
    }

    fn send_wire(&self, wire: Vec<u8>) {
        let idx = self.pick_resolver();
        let resolver = self.resolvers[idx].clone();
        tokio::spawn(async move {
            let _ = resolver.send(&wire).await;
        });
    }

    fn dispatch_chunks(&self, p: &[u8]) {
        // 按官方 `send` 的分片逻辑重放：每片独立构造查询、独立挑 resolver。
        let idx = rand::random::<usize>() % self.domains.len();
        let domain = self.domains[idx].clone();
        let qtype = domain.types[rand::random::<usize>() % domain.types.len()];
        let tm = type_map(qtype).unwrap_or(2);
        let chunk = domain.cap.saturating_sub(15);
        if chunk == 0 {
            return;
        }
        let frag_id = self.frag_id.fetch_add(1, Ordering::Relaxed) as u8;
        let mut frag_n = p.len() / chunk;
        if !p.len().is_multiple_of(chunk) {
            frag_n += 1;
        }
        let mut rest = p;
        for i in 0..frag_n {
            let mut data = vec![0u8; 255];
            data[..8].copy_from_slice(&self.client_id);
            data[0] |= tm;
            data[8] = 3 | 0xC0;
            data[9..12].copy_from_slice(&rand::random::<[u8; 3]>());
            data[12] = frag_id;
            data[13] = i as u8;
            data[14] = frag_n as u8;
            let size = rest.len().min(chunk);
            data[15..15 + size].copy_from_slice(&rest[..size]);
            let wire = self.build_one(data[..15 + size].to_vec(), qtype, domain.clone());
            rest = &rest[size..];
            let Some(wire) = wire else { return };
            self.send_wire(wire);
        }
    }
}

impl XdnsClientSocket {
    /// 官方 `NewClient`：域名与 resolver 都不能为空、`extraPoll` 在 0..=3。
    pub async fn new(settings: &XdnsSettings) -> io::Result<Arc<Self>> {
        let extra_poll = settings.extra_poll;
        if settings.domains.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty domains"));
        }
        if settings.resolvers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "empty resolvers",
            ));
        }
        if !(0..=3).contains(&extra_poll) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "c.ExtraPoll < 0 || c.ExtraPoll > 3",
            ));
        }
        // 客户端 `types` 为空时官方默认只用 TXT。
        let domains = settings
            .build_domains(&[crate::xdns::dns::TYPE_TXT])
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let mut resolvers = Vec::new();
        for r in &settings.resolvers {
            let resolver = match r.kind {
                ResolverKind::Udp => Resolver::Udp(UdpResolver::connect(&r.addr).await?),
                ResolverKind::Tcp => Resolver::Tcp(TcpResolver::connect(&r.addr).await?),
                ResolverKind::Https => Resolver::Doh(
                    crate::xdns::doh::DohResolver::connect(
                        &r.addr,
                        r.tls.as_ref(),
                        r.quic.as_ref(),
                        r.worker,
                    )
                    .await?,
                ),
            };
            resolvers.push(Arc::new(resolver));
        }
        let (send_tx, mut send_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let (read_tx, read_rx) = mpsc::unbounded_channel::<(Vec<u8>, SocketAddr)>();
        let inner = Arc::new(ClientInner {
            domains,
            resolver_sends: (0..resolvers.len()).map(|_| AtomicU32::new(0)).collect(),
            local: resolvers[0].addr(),
            resolvers,
            extra_poll,
            client_id: client_id_from_bytes(rand::random()),
            frag_id: AtomicU32::new(0),
            resolver_index: AtomicUsize::new(0),
            send_tx,
            read_tx,
            wake: Arc::new(tokio::sync::Notify::new()),
            peer: std::sync::Mutex::new(None),
        });
        let socket = Arc::new(Self {
            inner: inner.clone(),
            rx: Mutex::new(read_rx),
        });

        // 发送任务：从队列取业务包 → 编码成 DNS 查询 → 逐条发出。
        {
            let inner = inner.clone();
            tokio::spawn(async move {
                while let Some(p) = send_rx.recv().await {
                    let n = inner.extra_poll.max(0) as usize;
                    if p.len() > 4096 {
                        continue;
                    }
                    if p.len() <= inner.chunk_threshold() {
                        inner.dispatch(&p);
                    } else {
                        inner.dispatch_chunks(&p);
                    }
                    inner.wake.notify_waiters();
                    for _ in 0..n {
                        inner.dispatch(&[]);
                    }
                }
            });
        }

        // 每个 resolver 一个接收任务：解析应答 → 拆包 → 交给上层。
        for i in 0..inner.resolvers.len() {
            let inner = inner.clone();
            tokio::spawn(async move {
                let resolver = inner.resolvers[i].clone();
                let mut buf = vec![0u8; 4096];
                loop {
                    let Ok(n) = resolver.recv(&mut buf).await else {
                        return;
                    };
                    inner.handle_response(&buf[..n]);
                }
            });
        }

        // 心跳任务：官方 `poll()` —— 500ms 起、每次翻倍到 10s，收到业务包时重置。
        {
            let inner = inner.clone();
            tokio::spawn(async move {
                let mut delay = INIT_POLL_DELAY;
                loop {
                    tokio::select! {
                        _ = inner.wake.notified() => {
                            delay = INIT_POLL_DELAY;
                            continue;
                        }
                        _ = tokio::time::sleep(delay) => {}
                    }
                    inner.dispatch(&[]);
                    for _ in 0..inner.extra_poll.max(0) {
                        inner.dispatch(&[]);
                    }
                    delay = (delay * POLL_MULTIPLIER).min(MAX_POLL_DELAY);
                }
            });
        }
        Ok(socket)
    }
}

impl ClientInner {
    fn chunk_threshold(&self) -> usize {
        self.domains
            .iter()
            .map(|d| d.cap.saturating_sub(12))
            .max()
            .unwrap_or(0)
    }

    /// 官方 `read`：校验应答、找域名、解码、按 `[last|len][payload]` 拆出多个业务包。
    fn handle_response(&self, wire: &[u8]) {
        let Ok(msg) = Message::unpack(wire) else {
            return;
        };
        if !msg.header.response
            || msg.header.truncated
            || msg.header.rcode != RCODE_SUCCESS
            || msg.questions.len() != 1
        {
            return;
        }
        let qname = &msg.questions[0].name;
        let Some(domain) = self.domains.iter().find(|d| d.is_domain(qname)).cloned() else {
            return;
        };
        if !domain.has_type(msg.questions[0].qtype) {
            return;
        }
        let edns0 = msg
            .additionals
            .iter()
            .find(|r| r.rtype == TYPE_OPT)
            .map(|r| r.class)
            .unwrap_or(0);
        let resp = Resp::new(&msg, domain, edns0);
        let decoded = resp.decode(&msg);
        if decoded.is_empty() {
            return;
        }
        let mut b = &decoded[..];
        let mut packets = Vec::new();
        while b.len() > 1 {
            let last = b[0] & 0xC0 == 0xC0;
            let length = ((b[0] & 0x3F) as usize) << 8 | b[1] as usize;
            b = &b[2..];
            if length > b.len() {
                packets.clear();
                break;
            }
            packets.push(b[..length].to_vec());
            if last {
                break;
            }
            b = &b[length..];
        }
        let peer = self
            .peer
            .lock()
            .map(|g| *g)
            .unwrap_or(None)
            .unwrap_or(self.local);
        for p in packets {
            let _ = self.read_tx.send((p, peer));
        }
    }
}

impl AsyncUdpSocket for XdnsClientSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AlwaysPoller)
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if transmit.contents.len() > 4096 {
            return Ok(());
        }
        if let Ok(mut g) = self.inner.peer.lock() {
            *g = Some(transmit.destination);
        }
        let _ = self.inner.send_tx.send(transmit.contents.to_vec());
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut rx = self.rx.lock().unwrap_or_else(|e| e.into_inner());
        match rx.poll_recv(cx) {
            Poll::Ready(Some((p, addr))) => {
                let cap = bufs[0].len();
                let len = p.len().min(cap);
                bufs[0][..len].copy_from_slice(&p[..len]);
                meta[0].len = len;
                meta[0].stride = len;
                meta[0].addr = addr;
                meta[0].ecn = None;
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "xdns client closed",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
    }
}

struct AlwaysPoller;

impl fmt::Debug for AlwaysPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XdnsPoller")
    }
}

impl UdpPoller for AlwaysPoller {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// ---------------------------------------------------------------------------
// 服务端
// ---------------------------------------------------------------------------

struct ServerInner {
    raw: Arc<dyn AsyncUdpSocket>,
    domains: Vec<Arc<Domain>>,
    frag: FragManager,
    send: SendManager,
    pending: Mutex<VecDeque<(Vec<u8>, SocketAddr)>>,
}

/// 服务端 socket：包在裸 UDP socket 外面，把收到的 DNS 查询解成业务包、把回包挂到应答上。
pub struct XdnsServerSocket {
    inner: Arc<ServerInner>,
}

impl fmt::Debug for XdnsServerSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XdnsServerSocket").finish()
    }
}

impl XdnsServerSocket {
    /// 官方 `NewServer`：域名不能为空（resolver 在服务端不参与）。
    pub fn new(settings: &XdnsSettings, raw: Arc<dyn AsyncUdpSocket>) -> io::Result<Arc<Self>> {
        if settings.domains.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty domains"));
        }
        // 服务端 `types` 为空时官方默认四种全开。
        let domains = settings
            .build_domains(&super::config::DEFAULT_TYPES)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(Arc::new(Self {
            inner: Arc::new(ServerInner {
                raw,
                domains,
                frag: FragManager::new(),
                send: SendManager::new(),
                pending: Mutex::new(VecDeque::new()),
            }),
        }))
    }
}

impl ServerInner {
    fn reply(&self, msg: &Message, addr: SocketAddr, rcode: u8) {
        let mut out = msg.clone();
        out.header.response = true;
        out.header.rcode = rcode;
        let wire = out.pack();
        let tx = Transmit {
            destination: addr,
            ecn: None,
            contents: &wire,
            segment_size: None,
            src_ip: None,
        };
        let _ = self.raw.try_send(&tx);
    }

    /// 处理一个 DNS 报文；解出业务包时压入 `pending`。
    fn handle_request(&self, wire: &[u8], addr: SocketAddr) {
        let Ok(msg) = Message::unpack(wire) else {
            return;
        };
        if msg.header.response {
            return;
        }
        if msg.header.opcode != 0 {
            self.reply(&msg, addr, RCODE_NOT_IMPLEMENTED);
            return;
        }
        if msg.questions.len() != 1 {
            self.reply(&msg, addr, RCODE_FORMAT_ERROR);
            return;
        }
        let mut opt_seen = false;
        for r in &msg.additionals {
            if r.rtype == TYPE_OPT {
                if opt_seen {
                    self.reply(&msg, addr, RCODE_FORMAT_ERROR);
                    return;
                }
                opt_seen = true;
                if (r.ttl >> 16) & 0xFF != 0 {
                    // EDNS0 非 0 版本：回一个 version=1 的空应答
                    let mut out = msg.clone();
                    out.header.response = true;
                    out.header.rcode = RCODE_SUCCESS;
                    let wire = out.pack();
                    let tx = Transmit {
                        destination: addr,
                        ecn: None,
                        contents: &wire,
                        segment_size: None,
                        src_ip: None,
                    };
                    let _ = self.raw.try_send(&tx);
                    return;
                }
            }
        }
        let q = &msg.questions[0];
        let Some(domain) = self.domains.iter().find(|d| d.is_domain(&q.name)).cloned() else {
            self.reply(&msg, addr, RCODE_NAME_ERROR);
            return;
        };
        if !domain.has_type(q.qtype) {
            let mut out = msg.clone();
            out.header.response = true;
            out.header.authoritative = true;
            out.header.rcode = RCODE_SUCCESS;
            let wire = out.pack();
            let tx = Transmit {
                destination: addr,
                ecn: None,
                contents: &wire,
                segment_size: None,
                src_ip: None,
            };
            let _ = self.raw.try_send(&tx);
            return;
        }
        let decoded = domain.decode(&q.name);
        let payload = {
            let mut p = 0u8;
            if parsed_valid_payload(&decoded, q.qtype) {
                p = 1
            }
            p
        };
        if payload == 0 {
            self.flush_reply(&msg, addr, &domain, [0u8; 8]);
            return;
        }
        let client_id = client_id_from_bytes({
            let mut id = [0u8; 8];
            id.copy_from_slice(&decoded[..8]);
            id
        });
        let kind = decoded[8] & 0x3F;
        if kind == 8 {
            // 心跳查询：只回应答
            self.flush_reply(&msg, addr, &domain, client_id);
            return;
        }
        if decoded[8] & 0xC0 == 0xC0 {
            if decoded.len() < 15 {
                self.flush_reply(&msg, addr, &domain, client_id);
                return;
            }
            let key = FragKey {
                client_id,
                frag_id: decoded[12],
            };
            let out = self
                .frag
                .feed(key, decoded[13], decoded[14], &decoded[15..]);
            self.flush_reply(&msg, addr, &domain, client_id);
            if let Some(out) = out {
                self.pending
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push_back((out, client_id_to_addr(client_id)));
            }
        } else {
            let body = decoded[12..].to_vec();
            self.flush_reply(&msg, addr, &domain, client_id);
            self.pending
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push_back((body, client_id_to_addr(client_id)));
        }
    }

    /// 官方 `send`：把该客户端待发的包按 `cap` 装进同一次应答，装不下的留到下次。
    /// `client_id` 必须来自请求载荷本身：`try_send` 收下的是伪 IPv6 地址反解出的 id，
    /// 两边用同一个 key 才能取到同一队列。
    fn flush_reply(
        &self,
        msg: &Message,
        addr: SocketAddr,
        domain: &Arc<Domain>,
        client_id: [u8; 8],
    ) {
        let slot = self.send.pop(client_id);
        let edns0 = msg
            .additionals
            .iter()
            .find(|r| r.rtype == TYPE_OPT)
            .map(|r| r.class)
            .unwrap_or(0)
            .clamp(512, 4096);
        let resp = Resp::new(msg, domain.clone(), edns0);
        // 官方 `send` 是「从 channel 逐个取、装不下就 Stash 一个然后 break」：没取走的包还留在
        // channel 里。rxray 是一次性取空队列，所以装不下的包必须原序放回队首，否则会丢包
        // （早期版本用「stash 只存 1 个」实现，导致 1200 字节的 QUIC 包被吞掉、握手不成立）。
        let all: Vec<Vec<u8>> = slot.stash.into_iter().chain(slot.queue).collect();
        let mut left = resp.cap as i64;
        let mut taken = 0usize;
        while taken < all.len() {
            left -= 2 + all[taken].len() as i64;
            if left < 0 {
                break;
            }
            taken += 1;
        }
        let packets: Vec<Vec<u8>> = all[..taken].to_vec();
        let mut rest: Vec<Vec<u8>> = all[taken..].to_vec();
        if packets.is_empty() && !rest.is_empty() {
            // 官方首包就超容量：记 `err size N` 并丢掉该包（不阻塞后续包）。
            rest.remove(0);
        }
        for p in rest.into_iter().rev() {
            self.send.put_front(client_id, p);
        }
        let mut data = Vec::new();
        for (i, p) in packets.iter().enumerate() {
            let mut l = p.len();
            if i + 1 == packets.len() {
                l |= 0xC000;
            }
            data.extend_from_slice(&[(l >> 8) as u8, l as u8]);
            data.extend_from_slice(p);
        }
        let wire = resp.encode(&data);
        let tx = Transmit {
            destination: addr,
            ecn: None,
            contents: &wire,
            segment_size: None,
            src_ip: None,
        };
        let _ = self.raw.try_send(&tx);
    }
}

/// 官方服务端对解码结果的结构校验。
fn parsed_valid_payload(decoded: &[u8], qtype: u16) -> bool {
    if decoded.len() < 9 {
        return false;
    }
    if type_map_rev(decoded[0] & 3) != qtype {
        return false;
    }
    let kind = decoded[8] & 0x3F;
    if kind != 3 && kind != 8 {
        return false;
    }
    if kind == 3 && decoded.len() < 9 + 3 + 1 {
        return false;
    }
    if kind == 8 && decoded.len() != 9 + 8 {
        return false;
    }
    true
}

impl AsyncUdpSocket for XdnsServerSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let inner = self.inner.raw.clone().create_io_poller();
        Box::pin(ServerPoller { inner })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        if transmit.contents.is_empty() || transmit.contents.len() > 4096 {
            return Ok(());
        }
        if let Some(id) = client_id_from_addr(&transmit.destination) {
            let _hex: String = transmit
                .contents
                .iter()
                .take(6)
                .map(|b| format!("{:02x}", b))
                .collect();
            self.inner.send.push(id, transmit.contents.to_vec());
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if bufs.is_empty() || meta.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // 一次轮询最多处理 8 个数据报，避免饥饿；有业务包就先交付。
        for _ in 0..8 {
            {
                let mut p = self.inner.pending.lock().unwrap_or_else(|e| e.into_inner());
                if let Some((payload, addr)) = p.pop_front() {
                    let _hex: String = payload
                        .iter()
                        .take(6)
                        .map(|b| format!("{:02x}", b))
                        .collect();
                    let cap = bufs[0].len();
                    let len = payload.len().min(cap);
                    bufs[0][..len].copy_from_slice(&payload[..len]);
                    meta[0].len = len;
                    meta[0].stride = len;
                    meta[0].addr = addr;
                    meta[0].ecn = None;
                    return Poll::Ready(Ok(1));
                }
            }
            let n = match std::task::ready!(self.inner.raw.poll_recv(cx, bufs, meta)) {
                Ok(n) => n,
                Err(e) => return Poll::Ready(Err(e)),
            };
            for i in 0..n {
                let len = meta[i].len;
                let addr = meta[i].addr;
                let wire = bufs[i][..len].to_vec();
                self.inner.handle_request(&wire, addr);
            }
        }
        // 本轮没读到业务包：最后一次 `ready!` 已经注册了 waker，返回 Pending 由调用方重试。
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.raw.local_addr()
    }
}

struct ServerPoller {
    inner: Pin<Box<dyn UdpPoller>>,
}

impl fmt::Debug for ServerPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("XdnsServerPoller")
    }
}

impl UdpPoller for ServerPoller {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().inner.as_mut().poll_writable(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xdns::config;

    fn settings(domains: &[&str], addrs: &[&str]) -> XdnsSettings {
        let v = serde_json::json!({
            "domains": domains.iter().map(|d| serde_json::json!({"names":[d]})).collect::<Vec<_>>(),
            "resolvers": addrs.iter().map(|a| serde_json::json!({"addrs":[a]})).collect::<Vec<_>>(),
        });
        config::from_settings(Some(&v)).unwrap()
    }

    /// DNS over TCP 的 2 字节长度前缀收发：一次请求 → 一次应答，且应答帧能被解出。
    #[test]
    fn tcp_resolver_frames_round_trip() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let ls = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = ls.local_addr().unwrap();
            tokio::spawn(async move {
                let (mut conn, _) = ls.accept().await.unwrap();
                let mut hdr = [0u8; 2];
                conn.read_exact(&mut hdr).await.unwrap();
                let n = u16::from_be_bytes(hdr) as usize;
                let mut q = vec![0u8; n];
                conn.read_exact(&mut q).await.unwrap();
                // 应答：长度前缀 + 载荷（模拟 DNS 应答帧）
                let resp = b"dns-response";
                conn.write_all(&(resp.len() as u16).to_be_bytes())
                    .await
                    .unwrap();
                conn.write_all(resp).await.unwrap();
                conn.flush().await.unwrap();
            });
            let r = Resolver::Tcp(TcpResolver::connect(&addr.to_string()).await.unwrap());
            assert_eq!(r.addr(), addr);
            r.send(b"dns-query").await.unwrap();
            let mut buf = vec![0u8; 64];
            let n = tokio::time::timeout(Duration::from_secs(2), r.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..n], b"dns-response");
        });
    }

    /// 连接断开后自动重拨：第二个连接仍能完成一次请求/应答。
    #[test]
    fn tcp_resolver_reconnects() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let ls = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = ls.local_addr().unwrap();
            tokio::spawn(async move {
                for round in 0..2 {
                    let (mut conn, _) = ls.accept().await.unwrap();
                    let mut hdr = [0u8; 2];
                    conn.read_exact(&mut hdr).await.unwrap();
                    let n = u16::from_be_bytes(hdr) as usize;
                    let mut q = vec![0u8; n];
                    conn.read_exact(&mut q).await.unwrap();
                    let resp = format!("r{round}");
                    conn.write_all(&(resp.len() as u16).to_be_bytes())
                        .await
                        .unwrap();
                    conn.write_all(resp.as_bytes()).await.unwrap();
                    conn.flush().await.unwrap();
                    if round == 0 {
                        // 主动断链，逼 resolver 重拨
                        drop(conn);
                    }
                }
            });
            let r = Resolver::Tcp(TcpResolver::connect(&addr.to_string()).await.unwrap());
            let mut buf = vec![0u8; 64];
            for round in 0..2u8 {
                r.send(b"q").await.unwrap();
                let n = tokio::time::timeout(Duration::from_secs(3), r.recv(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(&buf[..n], format!("r{round}").as_bytes());
            }
        });
    }

    #[test]
    fn client_id_addr_round_trip() {
        let id = client_id_from_bytes([0xFF; 8]);
        assert_eq!(id[0], 0xFC);
        let addr = client_id_to_addr(id);
        assert_eq!(client_id_from_addr(&addr), Some(id));
    }

    #[test]
    fn payload_validation_matches_official() {
        let mut d = vec![0u8; 17];
        d[0] = 2; // TXT
        d[8] = 8;
        assert!(parsed_valid_payload(&d, 16));
        assert!(!parsed_valid_payload(&d, 1));
        d[8] = 3;
        // kind=3 要求至少 9+3+1 = 13 字节
        assert!(!parsed_valid_payload(&d[..12], 16));
        assert!(parsed_valid_payload(&d, 16));
        d[8] = 0xC3;
        assert!(parsed_valid_payload(&d, 16));
        d[8] = 1;
        assert!(!parsed_valid_payload(&d, 16));
    }

    #[test]
    fn runtime_types_follow_official_defaults() {
        // 客户端 `types` 为空 → 官方只用 TXT；服务端为空 → 四种全开。
        let s = settings(&["a.example.com"], &["1.1.1.1:53"]);
        let cli = s.build_domains(&[crate::xdns::dns::TYPE_TXT]).unwrap();
        assert_eq!(cli[0].types, vec![crate::xdns::dns::TYPE_TXT]);
        let srv = s
            .build_domains(&super::super::config::DEFAULT_TYPES)
            .unwrap();
        assert_eq!(srv[0].types.len(), 4);
        // 显式配置的类型必须原样生效（批次 43 的 e2e 就靠这一条：服务端只开 TXT 时
        // 客户端若仍随机发 A/CNAME/AAAA，握手包会被服务端空应答丢掉）。
        let v = serde_json::json!({
            "domains": [{"names": ["a.example.com"], "types": [16], "edns0": 4096}],
            "resolvers": [{"addrs": ["1.1.1.1:53"]}],
        });
        let s = config::from_settings(Some(&v)).unwrap();
        let cli = s.build_domains(&[crate::xdns::dns::TYPE_TXT]).unwrap();
        assert_eq!(cli[0].types, vec![16]);
        assert_eq!(cli[0].edns0, 4096);
        // 配置期固定用四种默认类型构建（官方 `XDNS.Build` 行为），所以非法 types 不在配置期报错。
        let bad = serde_json::json!({
            "domains": [{"names": ["a.example.com"], "types": [99]}],
            "resolvers": [{"addrs": ["1.1.1.1:53"]}],
        });
        let s = config::from_settings(Some(&bad)).unwrap();
        assert_eq!(s.build_domains(&[16]).unwrap_err(), "unknown types");
    }

    #[test]
    fn resp_cap_never_underflows() {
        // 短域名 + 小 edns0 时官方 `NewResp` 会算出负数容量，Go 里允许为负；
        // Rust 侧必须夹到 0，否则 `usize` 下溢 panic（批次 43 的首个 panic 即此）。
        use crate::xdns::dns::{
            Message, Question, CLASS_INET, TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_TXT,
        };
        let d = Arc::new(
            crate::xdns::domain::Domain::new("a.example.com", 255, 63, vec![1, 5, 16, 28], 0)
                .unwrap(),
        );
        for qtype in [TYPE_A, TYPE_CNAME, TYPE_TXT, TYPE_AAAA] {
            let mut msg = Message::default();
            msg.header.recursion_desired = true;
            msg.questions.push(Question {
                name: d.encode(b"x"),
                qtype,
                qclass: CLASS_INET,
            });
            let r = crate::xdns::resp::Resp::new(&msg, d.clone(), 0);
            assert!(r.cap <= 4096);
        }
        // 数据极短（len=0/1）时 `4*n-n-1` 会算出负数，同样不能 panic。
        for len in [0usize, 1] {
            let mut msg = Message::default();
            msg.questions.push(Question {
                name: d.encode(&vec![0u8; len]),
                qtype: TYPE_CNAME,
                qclass: CLASS_INET,
            });
            let r = crate::xdns::resp::Resp::new(&msg, d.clone(), 0);
            assert!(r.cap <= 512);
        }
    }

    #[test]
    fn compressed_answer_fits_client_recv_buffer() {
        // 官方客户端 recv buf 是 4096；一个 1200 字节的 QUIC 包用 TXT 装进应答时，
        // 不压缩名字每段 Answer 都要重复 254 字符的 qname，会超过 4096 被截断。
        use crate::xdns::dns::{Message, Question, CLASS_INET, TYPE_TXT};
        let d = Arc::new(
            crate::xdns::domain::Domain::new("a.example.com", 255, 63, vec![16], 4096).unwrap(),
        );
        let mut msg = Message::default();
        msg.questions.push(Question {
            name: d.encode(&[7u8; 147]),
            qtype: TYPE_TXT,
            qclass: CLASS_INET,
        });
        msg.additionals.push(crate::xdns::dns::Resource {
            name: crate::xdns::dns::Name::root(),
            rtype: crate::xdns::dns::TYPE_OPT,
            class: 4096,
            ttl: 0,
            rdata: crate::xdns::dns::RData::Opt,
        });
        let r = crate::xdns::resp::Resp::new(&msg, d.clone(), 4096);
        let mut body = Vec::new();
        body.extend_from_slice(&[0xC0, 120u8]);
        body.extend(std::iter::repeat_n(0x5Au8, 1200));
        let packed = r.encode(&body);
        // 用不压缩序列化对照：官方 `dnsmessage` 就是这么发的，会超过 4096。
        let mut plain = Message::unpack(&packed).unwrap();
        plain.header.id = msg.header.id;
        let raw = plain.pack();
        assert!(
            raw.len() > packed.len(),
            "压缩应显著更小 raw={} packed={}",
            raw.len(),
            packed.len()
        );
        assert!(
            packed.len() <= 4096,
            "压缩后 {} 字节超过客户端 4096 缓冲",
            packed.len()
        );
        let parsed = Message::unpack(&packed).unwrap();
        assert_eq!(r.decode(&parsed), body);
    }

    #[tokio::test]
    async fn client_rejects_missing_config() {
        let s = settings(&[], &["1.1.1.1"]);
        let err = match XdnsClientSocket::new(&s).await {
            Ok(_) => panic!("应当报 empty domains"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("empty domains"));
    }

    #[test]
    fn parsed_valid_payload_checks_type_kind_and_length() {
        // 不足 9 字节头部直接拒绝。
        assert!(!parsed_valid_payload(&[], 1));
        assert!(!parsed_valid_payload(&[0u8; 8], 1));

        // decoded[0] 低 2 位经 type_map_rev 映射，与 qtype 不符拒绝。
        let mut bad_type = vec![0u8; 17];
        bad_type[0] = 0; // → A
        bad_type[8] = 8;
        assert!(!parsed_valid_payload(&bad_type, 28)); // 期望 AAAA

        // kind 必须是 3（分片/查询）或 8（单条）。
        let mut bad_kind = vec![0u8; 17];
        bad_kind[0] = 0;
        bad_kind[8] = 5;
        assert!(!parsed_valid_payload(&bad_kind, 1));

        // kind=3 至少 9+3+1=13 字节。
        let mut kind3_short = vec![0u8; 10];
        kind3_short[0] = 0;
        kind3_short[8] = 3;
        assert!(!parsed_valid_payload(&kind3_short, 1));
        let mut kind3_ok = vec![0u8; 13];
        kind3_ok[0] = 0;
        kind3_ok[8] = 3;
        assert!(parsed_valid_payload(&kind3_ok, 1));
        // 高位 0xC0 与 0x3F 掩码后仍是 kind=3。
        let mut kind3_masked = vec![0u8; 13];
        kind3_masked[0] = 0;
        kind3_masked[8] = 0xC3;
        assert!(parsed_valid_payload(&kind3_masked, 1));

        // kind=8 必须恰好 9+8=17 字节。
        let mut kind8_short = vec![0u8; 16];
        kind8_short[0] = 0;
        kind8_short[8] = 8;
        assert!(!parsed_valid_payload(&kind8_short, 1));
        let mut kind8_long = vec![0u8; 18];
        kind8_long[0] = 0;
        kind8_long[8] = 8;
        assert!(!parsed_valid_payload(&kind8_long, 1));
        let mut kind8_ok = vec![0u8; 17];
        kind8_ok[0] = 0;
        kind8_ok[8] = 8;
        assert!(parsed_valid_payload(&kind8_ok, 1));

        // decoded[0] 高位不影响低 2 位映射：0xFF & 3 = 3 → AAAA。
        let mut aaaa = vec![0u8; 17];
        aaaa[0] = 0xFF;
        aaaa[8] = 8;
        assert!(parsed_valid_payload(&aaaa, 28));
    }
}
