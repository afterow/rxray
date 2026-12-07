//! `finalmask.udp.realm` 的运行期：把一个底层 `AsyncUdpSocket`（裸 UDP）
//! 包成「先 STUN 发现外网地址 → 走 HTTP 信令找对端 → UDP 打洞 → 之后所有包只发给对端」。
//!
//! 官方结构（`client.go` / `server.go`）是 `net.PacketConn` 包装，这里要套进 quinn 的
//! `AsyncUdpSocket`，所以改成「一个 reader task 独占底层 socket + mpsc 把数据递给 quinn」：
//! reader 负责把 STUN 应答、打洞包挑出来，剩下的原样交给上层。
//!
//! `portMapping`（批次 54）：NAT-PMP 分支已落地，映射到的外网地址会像官方 `insertAddr`
//! 那样插进 `locals`；UPnP-IGD 的 SSDP 发现仍未做。

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use quinn::udp::{RecvMeta, Transmit};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::sync::{mpsc, Mutex};

use super::config::RealmCfg;
use super::portmap::{PortMapCfg, PortMapper};
use super::punch::{PunchMetadata, PunchPacket, PunchPacketType};
use super::signal::SignalClient;
use super::stun::{self, Family};

/// 官方 `defaultSTUNTimeout` / `defaultPunchTimeout` / `defaultPunchInterval`。
pub const STUN_TIMEOUT: Duration = Duration::from_secs(4);
pub const PUNCH_TIMEOUT: Duration = Duration::from_secs(10);
pub const PUNCH_INTERVAL: Duration = Duration::from_millis(100);
/// 官方 `defaultStunCacheTTL` / `defaultHeartbeatInterval`。
pub const STUN_CACHE_TTL: Duration = Duration::from_secs(10);
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
/// 官方 `defaultEventBuffer`。
const EVENT_BUFFER: usize = 16;
const MAX_DATAGRAM: usize = 2048;

/// reader task 与业务逻辑之间的控制面。
struct Ctrl {
    /// 正在等待应答的 STUN 事务 id。
    stun_pending: Mutex<Vec<[u8; stun::TRANSACTION_ID_SIZE]>>,
    stun_tx: mpsc::Sender<([u8; stun::TRANSACTION_ID_SIZE], SocketAddr)>,
    /// 需要监听的打洞 metadata（client 只有自己那把，server 会随事件动态加/删）。
    metas: Mutex<Vec<(PunchMetadata, mpsc::Sender<(SocketAddr, PunchPacket)>)>>,
    data_tx: mpsc::Sender<(Vec<u8>, SocketAddr)>,
}

impl Ctrl {
    fn new() -> (
        Arc<Self>,
        mpsc::Receiver<([u8; stun::TRANSACTION_ID_SIZE], SocketAddr)>,
        mpsc::Receiver<(Vec<u8>, SocketAddr)>,
    ) {
        let (stun_tx, stun_rx) = mpsc::channel(64);
        let (data_tx, data_rx) = mpsc::channel(64);
        (
            Arc::new(Self {
                stun_pending: Mutex::new(Vec::new()),
                stun_tx,
                metas: Mutex::new(Vec::new()),
                data_tx,
            }),
            stun_rx,
            data_rx,
        )
    }

    async fn add_meta(&self, meta: PunchMetadata) -> mpsc::Receiver<(SocketAddr, PunchPacket)> {
        let (tx, rx) = mpsc::channel(EVENT_BUFFER);
        self.metas.lock().await.push((meta, tx));
        rx
    }

    async fn drop_meta(&self, meta: &PunchMetadata) {
        self.metas.lock().await.retain(|(m, _)| m != meta);
    }
}

async fn reader_loop(inner: Arc<dyn AsyncUdpSocket>, ctrl: Arc<Ctrl>) {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    loop {
        let (len, addr) = match poll_once(&inner, &mut buf).await {
            Ok(v) => v,
            Err(_) => return,
        };
        let data = &buf[..len];
        // STUN 应答：只认自己发出去的事务，其余丢弃（官方同样按 txid 过滤）。
        if let Ok((txid, mapped)) = stun::parse_binding_response(data) {
            let mut pending = ctrl.stun_pending.lock().await;
            if let Some(pos) = pending.iter().position(|t| *t == txid) {
                pending.remove(pos);
                drop(pending);
                let _ = ctrl.stun_tx.try_send((txid, mapped));
                continue;
            }
        }
        // 打洞包：混淆后与随机字节无差别，只能逐个 meta 试解。
        let metas = ctrl.metas.lock().await;
        let mut matched = false;
        for (meta, tx) in metas.iter() {
            if let Ok(packet) = super::punch::decode_packet(data, meta) {
                let _ = tx.try_send((addr, packet));
                matched = true;
                break;
            }
        }
        drop(metas);
        if matched {
            continue;
        }
        // 其余交给上层（容量满时丢弃，QUIC 自己会重传）。
        let _ = ctrl.data_tx.try_send((data.to_vec(), addr));
    }
}

/// 用 `poll_fn` 从底层 socket 收一个包（reader task 是唯一读方）。
async fn poll_once(
    inner: &Arc<dyn AsyncUdpSocket>,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr)> {
    std::future::poll_fn(|cx| {
        let mut io_bufs = [std::io::IoSliceMut::new(&mut buf[..])];
        let mut metas = [RecvMeta::default()];
        match inner.poll_recv(cx, &mut io_bufs, &mut metas) {
            Poll::Ready(Ok(0)) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            // 返回的是「包个数」，真实字节数在 `meta[i].len`（quinn 的约定）。
            Poll::Ready(Ok(_n)) => Poll::Ready(Ok((metas[0].len, metas[0].addr))),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

async fn send_to(inner: &Arc<dyn AsyncUdpSocket>, addr: SocketAddr, data: &[u8]) -> io::Result<()> {
    let t = Transmit {
        destination: addr,
        ecn: None,
        contents: data,
        segment_size: None,
        src_ip: None,
    };
    match inner.try_send(&t) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            let poller = inner.clone().create_io_poller();
            let mut poller = poller;
            std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await?;
            inner.try_send(&t)
        }
        Err(e) => Err(e),
    }
}

/// 服务端共享的 STUN 应答通道：heartbeat 与 events 两侧都可能触发重新 discover，
/// 官方两边各自 `getlocals`，这里用同一把锁串行化。
type StunRx =
    Arc<tokio::sync::Mutex<mpsc::Receiver<([u8; stun::TRANSACTION_ID_SIZE], SocketAddr)>>>;

/// 官方 `discover`：向所有 STUN 服务器发 Binding Request，按 txid 收集映射地址。
async fn discover(
    inner: &Arc<dyn AsyncUdpSocket>,
    ctrl: &Arc<Ctrl>,
    stun_rx: &mut mpsc::Receiver<([u8; stun::TRANSACTION_ID_SIZE], SocketAddr)>,
    local_ip: IpAddr,
    servers: &[String],
    family: Family,
) -> Vec<SocketAddr> {
    let resolved = stun::resolve_servers(Some(local_ip), servers, family);
    let mut pending: Vec<[u8; stun::TRANSACTION_ID_SIZE]> = Vec::new();
    // 注意：**先登记 txid 再发包**。回环 RTT 极短，reader task 可能在登记前就把
    // 应答读走、因「不在 pending 列表」而丢弃，表现为应答明明到了却 `empty locals`。
    for _ in resolved.iter() {
        let mut txid = [0u8; stun::TRANSACTION_ID_SIZE];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut txid);
        pending.push(txid);
    }
    ctrl.stun_pending
        .lock()
        .await
        .extend(pending.iter().copied());
    for (i, server) in resolved.iter().enumerate() {
        // 发送失败等价于该 server 无应答，交由超时统一收敛（官方同样不单独报错）。
        let req = stun::binding_request(&pending[i]);
        let _ = send_to(inner, *server, &req).await;
    }

    let mut out: Vec<SocketAddr> = Vec::new();
    let deadline = Instant::now() + STUN_TIMEOUT;
    while !pending.is_empty() {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        match tokio::time::timeout(deadline - now, stun_rx.recv()).await {
            Ok(Some((txid, addr))) => {
                if pending.contains(&txid) {
                    pending.retain(|t| *t != txid);
                    stun::insert_addr(&mut out, Some(addr));
                }
            }
            _ => break,
        }
    }
    ctrl.stun_pending.lock().await.clear();
    out.sort_by_key(|a| a.to_string());
    out
}

/// 官方 `punch`：每 100ms 向所有候选发 hello，10s 内收到任何合法打洞包即成功
/// （收到 hello 要回 ack）。
async fn punch(
    inner: &Arc<dyn AsyncUdpSocket>,
    mut events: mpsc::Receiver<(SocketAddr, PunchPacket)>,
    meta: &PunchMetadata,
    peers: &[SocketAddr],
) -> io::Result<SocketAddr> {
    let deadline = Instant::now() + PUNCH_TIMEOUT;
    let mut next_send = Instant::now();
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "realm punch timeout",
            ));
        }
        if now >= next_send {
            if let Ok(hello) = super::punch::encode_packet(PunchPacketType::Hello, meta) {
                for peer in peers {
                    let _ = send_to(inner, *peer, &hello).await;
                }
            }
            next_send = now + PUNCH_INTERVAL;
        }
        let wake = next_send.min(deadline);
        match tokio::time::timeout(wake - now, events.recv()).await {
            Ok(Some((addr, packet))) => {
                if packet.ty == PunchPacketType::Hello {
                    if let Ok(ack) = super::punch::encode_packet(PunchPacketType::Ack, meta) {
                        let _ = send_to(inner, addr, &ack).await;
                    }
                }
                return Ok(addr);
            }
            Ok(None) => tokio::time::sleep(wake - now).await,
            Err(_) => {}
        }
    }
}

/// 两侧共用的 `AsyncUdpSocket`：客户端把发送目标改写成打洞得到的 peer，
/// 服务端保持 quinn 给的目标（官方服务端 `WriteTo` 直传）。
pub struct RealmSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    peer: Option<SocketAddr>,
    rx: Mutex<mpsc::Receiver<(Vec<u8>, SocketAddr)>>,
    local: SocketAddr,
}

impl std::fmt::Debug for RealmSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealmSocket")
            .field("peer", &self.peer)
            .field("local", &self.local)
            .finish()
    }
}

#[derive(Debug)]
struct ReadyPoller;

impl UdpPoller for ReadyPoller {
    fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl RealmSocket {
    fn start(
        inner: Arc<dyn AsyncUdpSocket>,
        peer: Option<SocketAddr>,
        rx: mpsc::Receiver<(Vec<u8>, SocketAddr)>,
        local: SocketAddr,
    ) -> Arc<Self> {
        Arc::new(Self {
            inner,
            peer,
            rx: Mutex::new(rx),
            local,
        })
    }
}

impl AsyncUdpSocket for RealmSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(ReadyPoller)
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let dest = self.peer.unwrap_or(transmit.destination);
        let t = Transmit {
            destination: dest,
            ecn: transmit.ecn,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: None,
        };
        self.inner.try_send(&t)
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
        let mut rx = match self.rx.try_lock() {
            Ok(g) => g,
            Err(_) => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        };
        match rx.poll_recv(cx) {
            Poll::Ready(Some((data, addr))) => {
                let n = data.len().min(bufs[0].len());
                bufs[0][..n].copy_from_slice(&data[..n]);
                meta[0] = RecvMeta {
                    len: n,
                    stride: n.max(1),
                    addr,
                    ecn: None,
                    dst_ip: Some(addr.ip()),
                };
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Ok(0)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.local)
    }
}

fn io_err(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

fn json_addresses(v: &serde_json::Value) -> Vec<String> {
    v.get("addresses")
        .and_then(|a| a.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

/// `realm+http` 明文可用；`realm`（https）与官方一致：`tlsConfig` 可省略
/// （官方 `NewClient` 用 `http.DefaultClient`，即系统根 + SNI），
/// 只有 tlsConfig 里的 pin/vcn 自身写错才在建连前报错。
fn check_scheme(cfg: &RealmCfg) -> io::Result<()> {
    match cfg.scheme.as_str() {
        "http" => Ok(()),
        "https" => SignalClient::new(cfg).check_tls_policy(),
        other => Err(io_err(format!("realm 信令不支持 scheme {other}"))),
    }
}

/// 官方 `NewPortMapper` + `portMapLoop`：`portMapping.enabled` 时建映射、把外网地址
/// 插进 locals，并按 `Lifetime/2` 续期；任何一步失败都只记日志、不阻断 realm 建连。
async fn start_port_mapping(cfg: &RealmCfg, local: SocketAddr) -> Option<Arc<Mutex<PortMapper>>> {
    let pm = cfg.port_mapping.as_ref().filter(|p| p.enabled)?;
    let port = local.port();
    let start = Instant::now();
    let pm_cfg = match PortMapCfg::from_secs(pm.timeout, pm.lifetime) {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "rxray: [realm] [port mapping] [{port}] init failed after {:?}: {e}",
                start.elapsed()
            );
            return None;
        }
    };
    let mapper = match PortMapper::new(pm_cfg, port, local.ip()).await {
        Ok(m) => m,
        Err(e) => {
            eprintln!(
                "rxray: [realm] [port mapping] [{port}] init failed after {:?}: {e}",
                start.elapsed()
            );
            return None;
        }
    };
    eprintln!(
        "rxray: [realm] [port mapping] [{port}] gateway {}, external {}",
        mapper.gateway_type(),
        mapper
            .external_addr()
            .map(|a| a.to_string())
            .unwrap_or_default()
    );
    eprintln!(
        "rxray: [realm] [port mapping] [{port}] init success with {:?}",
        start.elapsed()
    );
    let mapper = Arc::new(Mutex::new(mapper));
    let renew = mapper.clone();
    tokio::spawn(async move {
        let interval = renew.lock().await.lifetime() / 2;
        let mut failing = false;
        loop {
            tokio::time::sleep(interval).await;
            let mut m = renew.lock().await;
            match m.renew().await {
                Ok((changed, addr)) => {
                    if failing {
                        eprintln!(
                            "rxray: [realm] [port mapping] [{}] recovered",
                            m.internal_port()
                        );
                        failing = false;
                    }
                    eprintln!(
                        "rxray: [realm] [port mapping] [{}] external {}, changed {}",
                        m.internal_port(),
                        addr,
                        changed
                    );
                }
                Err(e) => {
                    // 官方 `renewal failed` 只记错误链，下一轮继续尝试。
                    eprintln!(
                        "rxray: [realm] [port mapping] [{}] renewal failed: {e}",
                        m.internal_port()
                    );
                    failing = true;
                }
            }
        }
    });
    Some(mapper)
}

/// 官方 `insertAddr(results, mapper.ExternalAddr())`。
async fn insert_mapped_addr(locals: &mut Vec<SocketAddr>, mapper: Option<&Arc<Mutex<PortMapper>>>) {
    if let Some(m) = mapper {
        let ext = m.lock().await.external_addr();
        stun::insert_addr(locals, ext);
    }
}

/// 官方 `NewConnClient`：STUN 发现 → 信令 `connect` → 打洞。
pub async fn new_client(
    cfg: &RealmCfg,
    inner: Arc<dyn AsyncUdpSocket>,
) -> io::Result<Arc<RealmSocket>> {
    check_scheme(cfg)?;
    let local = inner.local_addr()?;
    let family = Family::from_ip_mode(&cfg.ip_mode);
    let (ctrl, mut stun_rx, data_rx) = Ctrl::new();
    let reader = inner.clone();
    let ctrl_reader = ctrl.clone();
    tokio::spawn(async move { reader_loop(reader, ctrl_reader).await });

    let mapper = start_port_mapping(cfg, local).await;
    let mut locals = discover(
        &inner,
        &ctrl,
        &mut stun_rx,
        local.ip(),
        &cfg.stun_servers,
        family,
    )
    .await;
    insert_mapped_addr(&mut locals, mapper.as_ref()).await;
    if locals.is_empty() {
        return Err(io_err("empty locals"));
    }

    let meta = PunchMetadata::new_random();
    let punch_rx = ctrl.add_meta(meta.clone()).await;
    let sig = SignalClient::new(cfg);
    let resp = sig
        .connect(&cfg.id, &stun::addr_port_strings(&locals), &meta)
        .await
        .map_err(|e| io_err(e.to_string()))?;

    let peers = stun::parse_addr_ports(&json_addresses(&resp)).unwrap_or_default();
    let (filtered, seen) = stun::candidate_punch_addrs(&locals, &peers, family);
    let expanded = stun::expand_symmetric_nat_candidates(&filtered, &seen);
    if expanded.is_empty() {
        return Err(io_err("empty peers"));
    }

    let peer = punch(&inner, punch_rx, &meta, &expanded)
        .await
        .map_err(|e| io_err(format!("punch fail: {}", e)))?;
    eprintln!("rxray: [realm] punch {} SUCCESS {}", meta.nonce_hex(), peer);
    Ok(RealmSocket::start(inner, Some(peer), data_rx, local))
}

/// 官方 `NewConnServer`：后台 `run()` 负责 register / heartbeat / SSE 事件 / 事件触发的打洞，
/// 打洞成功后所有非控制包原样交给上层。
pub async fn new_server(
    cfg: &RealmCfg,
    inner: Arc<dyn AsyncUdpSocket>,
) -> io::Result<Arc<RealmSocket>> {
    check_scheme(cfg)?;
    let local = inner.local_addr()?;
    let (ctrl, stun_rx, data_rx) = Ctrl::new();
    let reader = inner.clone();
    let ctrl_reader = ctrl.clone();
    tokio::spawn(async move { reader_loop(reader, ctrl_reader).await });

    let socket = RealmSocket::start(inner.clone(), None, data_rx, local);
    let cfg = cfg.clone();
    tokio::spawn(async move {
        let _ = server_run(&cfg, &inner, &ctrl, stun_rx, local).await;
    });
    Ok(socket)
}

struct LocalsCache {
    value: Vec<SocketAddr>,
    last: Option<Instant>,
}

async fn get_locals(
    inner: &Arc<dyn AsyncUdpSocket>,
    ctrl: &Arc<Ctrl>,
    stun_rx: &StunRx,
    cache: &Mutex<LocalsCache>,
    cfg: &RealmCfg,
    local_ip: IpAddr,
    force: bool,
) -> Vec<SocketAddr> {
    let mut c = cache.lock().await;
    let stale = match c.last {
        Some(t) => t.elapsed() > STUN_CACHE_TTL,
        None => true,
    };
    if force || stale {
        let family = Family::from_ip_mode(&cfg.ip_mode);
        let mut guard = stun_rx.lock().await;
        let locals = discover(inner, ctrl, &mut guard, local_ip, &cfg.stun_servers, family).await;
        if !locals.is_empty() {
            c.value = locals;
            c.last = Some(Instant::now());
        }
    }
    c.value.clone()
}

async fn server_run(
    cfg: &RealmCfg,
    inner: &Arc<dyn AsyncUdpSocket>,
    ctrl: &Arc<Ctrl>,
    stun_rx: mpsc::Receiver<([u8; stun::TRANSACTION_ID_SIZE], SocketAddr)>,
    local: SocketAddr,
) -> io::Result<()> {
    let stun_rx: StunRx = Arc::new(tokio::sync::Mutex::new(stun_rx));
    let sig = SignalClient::new(cfg);
    let cache = Mutex::new(LocalsCache {
        value: Vec::new(),
        last: None,
    });
    let mapper = start_port_mapping(cfg, local).await;
    let family = Family::from_ip_mode(&cfg.ip_mode);
    let mut backoff = Duration::from_secs(1);

    loop {
        let mut locals = get_locals(inner, ctrl, &stun_rx, &cache, cfg, local.ip(), false).await;
        insert_mapped_addr(&mut locals, mapper.as_ref()).await;
        let reg = sig
            .register(&cfg.id, &stun::addr_port_strings(&locals))
            .await;
        let (sid, ttl) = match reg {
            Ok(v) => {
                backoff = Duration::from_secs(1);
                (
                    v.get("session_id")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string(),
                    v.get("ttl").and_then(|x| x.as_i64()).unwrap_or(0),
                )
            }
            Err(_) => {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };

        // heartbeat 与 SSE 事件流并发；任一报“会话失效/丢失”就重注册。
        // 注意：`events_loop` 需要独占 `stun_rx` 与 `cache`，所以不 spawn、直接在
        // `select!` 里借用；heartbeat 不需要它们，可以独立 spawn。
        let hb = tokio::spawn(heartbeat_loop(
            cfg.clone(),
            sid.clone(),
            ttl,
            inner.clone(),
            ctrl.clone(),
            stun_rx.clone(),
            local,
        ));
        tokio::select! {
            res = hb => {
                if let Ok(reason) = res {
                    eprintln!("rxray: [realm] session {} end: {reason}", sid);
                }
            }
            _ = events_loop(
                cfg,
                &sid,
                inner.clone(),
                ctrl.clone(),
                &cache,
                &stun_rx,
                local,
                family,
            ) => {}
        }
        let _ = sig.deregister(&cfg.id, &sid).await;
    }
}

/// 官方 `heartbeatLoop`：每个 tick 重新 `getlocals(false)`，**地址变化才随心跳上报**；
/// 401/404 视为 session invalid 立即退出，其它错误累计到 ttl 才判 session lost。
async fn heartbeat_loop(
    cfg: RealmCfg,
    sid: String,
    mut ttl: i64,
    inner: Arc<dyn AsyncUdpSocket>,
    ctrl: Arc<Ctrl>,
    stun_rx: StunRx,
    local: SocketAddr,
) -> &'static str {
    let sig = SignalClient::new(&cfg);
    let cache = Mutex::new(LocalsCache {
        value: Vec::new(),
        last: None,
    });
    let mut interval = if ttl > 0 {
        Duration::from_secs((ttl / 2).max(1) as u64)
    } else {
        HEARTBEAT_INTERVAL
    };
    let mut cur: Vec<SocketAddr> =
        get_locals(&inner, &ctrl, &stun_rx, &cache, &cfg, local.ip(), false).await;
    let mut last_ok = Instant::now();
    loop {
        tokio::time::sleep(interval).await;
        let new = get_locals(&inner, &ctrl, &stun_rx, &cache, &cfg, local.ip(), false).await;
        let report = heartbeat_addresses(&new, &mut cur);
        match sig.heartbeat(&cfg.id, &sid, report.as_deref()).await {
            Ok(v) => {
                last_ok = Instant::now();
                let new_ttl = v.get("ttl").and_then(|x| x.as_i64()).unwrap_or(0);
                if new_ttl > 0 && new_ttl != ttl {
                    ttl = new_ttl;
                    interval = Duration::from_secs((ttl / 2).max(1) as u64);
                }
            }
            Err(e) => {
                let code = status_code(&e);
                if matches!(code, Some(401) | Some(404)) {
                    return "session invalid";
                }
                if ttl > 0 && last_ok.elapsed() > Duration::from_secs(ttl as u64) {
                    return "session lost";
                }
            }
        }
    }
}

/// 地址与上次不同才返回要上报的字符串列表（官方 `!slices.Equal(cur, new)`）。
fn heartbeat_addresses(new: &[SocketAddr], cur: &mut Vec<SocketAddr>) -> Option<Vec<String>> {
    if new == cur.as_slice() {
        return None;
    }
    *cur = new.to_vec();
    Some(stun::addr_port_strings(new))
}

/// 从 `realm server returned <code>: ...` 里取状态码。
fn status_code(e: &io::Error) -> Option<u16> {
    let t = e.to_string();
    let rest = t.strip_prefix("realm server returned ")?;
    rest.split(':').next()?.trim().parse().ok()
}

async fn events_loop(
    cfg: &RealmCfg,
    sid: &str,
    inner: Arc<dyn AsyncUdpSocket>,
    ctrl: Arc<Ctrl>,
    cache: &Mutex<LocalsCache>,
    stun_rx: &StunRx,
    local: SocketAddr,
    family: Family,
) {
    let sig = SignalClient::new(cfg);
    let mut backoff = Duration::from_secs(1);
    loop {
        let stream = match sig.events(&cfg.id, sid).await {
            Ok(s) => {
                backoff = Duration::from_secs(1);
                s
            }
            Err(_) => {
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        let mut stream = stream;
        while let Ok(Some(ev)) = stream.next().await {
            let locals = get_locals(&inner, &ctrl, stun_rx, cache, cfg, local.ip(), false).await;
            handle_punch_event(cfg, &sig, sid, &inner, &ctrl, &locals, &ev, family).await;
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

async fn handle_punch_event(
    cfg: &RealmCfg,
    sig: &SignalClient,
    sid: &str,
    inner: &Arc<dyn AsyncUdpSocket>,
    ctrl: &Arc<Ctrl>,
    locals: &[SocketAddr],
    ev: &serde_json::Value,
    family: Family,
) {
    let nonce = ev.get("nonce").and_then(|x| x.as_str()).unwrap_or("");
    let obfs = ev.get("obfs").and_then(|x| x.as_str()).unwrap_or("");
    let Ok(meta) = PunchMetadata::from_hex(nonce, obfs) else {
        return;
    };

    let peers = stun::parse_addr_ports(&json_addresses(ev)).unwrap_or_default();
    let (filtered, seen) = stun::candidate_punch_addrs(locals, &peers, family);
    let expanded = stun::expand_symmetric_nat_candidates(&filtered, &seen);
    if expanded.is_empty() {
        return;
    }
    let _ = sig
        .connect_response(&cfg.id, sid, nonce, &stun::addr_port_strings(locals))
        .await;
    let rx = ctrl.add_meta(meta.clone()).await;
    match punch(inner, rx, &meta, &expanded).await {
        Ok(addr) => eprintln!("rxray: [realm] punch {} SUCCESS {}", meta.nonce_hex(), addr),
        Err(_) => eprintln!("rxray: [realm] punch {} FAIL > timeout", meta.nonce_hex()),
    }
    ctrl.drop_meta(&meta).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::realm::config::from_settings;

    fn cfg_json(v: serde_json::Value) -> RealmCfg {
        from_settings(Some(&v)).unwrap()
    }

    #[test]
    fn ctrl_meta_registry() {
        let (ctrl, _stun_rx, _data_rx) = Ctrl::new();
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let meta = PunchMetadata::new_random();
            let _rx = ctrl.add_meta(meta.clone()).await;
            assert_eq!(ctrl.metas.lock().await.len(), 1);
            ctrl.drop_meta(&meta).await;
            assert!(ctrl.metas.lock().await.is_empty());
        });
    }

    #[test]
    fn https_without_pin_uses_system_roots() {
        let cfg = cfg_json(serde_json::json!({
            "url": "realm://tok@127.0.0.1:9000/myid",
            "stunServers": ["127.0.0.1:3478"]
        }));
        assert_eq!(cfg.scheme, "https");
        // 官方 `NewClient`：没有 tlsConfig 就用 http.DefaultClient（系统根 + SNI），合法。
        assert!(check_scheme(&cfg).is_ok());

        // 带 pin 即放行（证书内容运行期才用，配置期只认 32 字节 hex）。
        let cfg = cfg_json(serde_json::json!({
            "url": "realm://tok@127.0.0.1:9000/myid",
            "stunServers": ["127.0.0.1:3478"],
            "tlsConfig": {"pinnedPeerCertSha256": "3c7f75578ffde88883f689310ef79b4cb693c0e2b990e55aec310bd3c64099be"}
        }));
        assert!(check_scheme(&cfg).is_ok());

        let cfg = cfg_json(serde_json::json!({
            "url": "realm+http://tok@127.0.0.1:9000/myid",
            "stunServers": ["127.0.0.1:3478"]
        }));
        assert!(check_scheme(&cfg).is_ok());
    }

    /// 起一个最小的 STUN 应答器（Binding Request → XOR-MAPPED 127.0.0.1:45678），
    /// 返回端口与请求计数，用来验证 `get_locals` 的 10s 缓存语义与官方一致。
    async fn spawn_stun_mock() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        const MAGIC: u32 = 0x2112_A442;
        const BINDING_SUCCESS: u16 = 0x0101;
        const ATTR_XOR: u16 = 0x0020;
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = count.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 128];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                if n < 20 {
                    continue;
                }
                c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut body = Vec::new();
                body.extend_from_slice(&ATTR_XOR.to_be_bytes());
                body.extend_from_slice(&8u16.to_be_bytes());
                body.extend_from_slice(&[0u8, 0x01]);
                let port: u16 = 45678;
                body.extend_from_slice(&(port ^ ((MAGIC >> 16) as u16)).to_be_bytes());
                let ip: [u8; 4] = [127, 0, 0, 1];
                body.extend_from_slice(&[
                    ip[0] ^ (MAGIC >> 24) as u8,
                    ip[1] ^ (MAGIC >> 16) as u8,
                    ip[2] ^ (MAGIC >> 8) as u8,
                    ip[3] ^ MAGIC as u8,
                ]);
                let mut out = Vec::new();
                out.extend_from_slice(&BINDING_SUCCESS.to_be_bytes());
                out.extend_from_slice(&(body.len() as u16).to_be_bytes());
                out.extend_from_slice(&MAGIC.to_be_bytes());
                out.extend_from_slice(&buf[8..20]);
                out.extend_from_slice(&body);
                let _ = sock.send_to(&out, from).await;
            }
        });
        (addr, count)
    }

    #[test]
    fn get_locals_reuses_cache_within_ttl() {
        use crate::finalmask_udp::PlainUdpSocket;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let (stun_addr, count) = spawn_stun_mock().await;
            let inner: Arc<dyn AsyncUdpSocket> =
                PlainUdpSocket::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let (ctrl, stun_rx, _data_rx) = Ctrl::new();
            let rx = Arc::new(tokio::sync::Mutex::new(stun_rx));
            tokio::spawn(reader_loop(inner.clone(), ctrl.clone()));
            let cfg = cfg_json(serde_json::json!({
                "url": "realm://tok@127.0.0.1:9000/myid",
                "stunServers": [format!("127.0.0.1:{}", stun_addr.port())]
            }));
            let cache = Mutex::new(LocalsCache {
                value: Vec::new(),
                last: None,
            });
            let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
            let locals = get_locals(&inner, &ctrl, &rx, &cache, &cfg, local.ip(), false).await;
            assert_eq!(
                locals,
                vec!["127.0.0.1:45678".parse::<SocketAddr>().unwrap()]
            );
            assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);

            // TTL 内直接复用缓存，不再发 STUN。
            let locals = get_locals(&inner, &ctrl, &rx, &cache, &cfg, local.ip(), false).await;
            assert_eq!(
                locals,
                vec!["127.0.0.1:45678".parse::<SocketAddr>().unwrap()]
            );
            assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 1);

            // 把 last 拨到 TTL 之外，触发重新 discover（官方 getlocals 同样逻辑）。
            cache.lock().await.last =
                Some(Instant::now() - STUN_CACHE_TTL - Duration::from_secs(1));
            let locals = get_locals(&inner, &ctrl, &rx, &cache, &cfg, local.ip(), false).await;
            assert_eq!(
                locals,
                vec!["127.0.0.1:45678".parse::<SocketAddr>().unwrap()]
            );
            assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2);

            // force=true 无视 TTL。
            let locals = get_locals(&inner, &ctrl, &rx, &cache, &cfg, local.ip(), true).await;
            assert_eq!(
                locals,
                vec!["127.0.0.1:45678".parse::<SocketAddr>().unwrap()]
            );
            assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 3);
        });
    }

    #[test]
    fn heartbeat_reports_only_on_change() {
        let a: SocketAddr = "127.0.0.1:5000".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:5001".parse().unwrap();
        let mut cur: Vec<SocketAddr> = Vec::new();
        // 首次 tick 发现地址即上报。
        let first = heartbeat_addresses(&[a], &mut cur).unwrap();
        assert_eq!(first, vec!["127.0.0.1:5000".to_string()]);
        // 未变化则空请求。
        assert!(heartbeat_addresses(&[a], &mut cur).is_none());
        assert_eq!(cur, vec![a]);
        // 变化后上报新集合，并更新基线。
        let changed = heartbeat_addresses(&[a, b], &mut cur).unwrap();
        assert_eq!(
            changed,
            vec!["127.0.0.1:5000".to_string(), "127.0.0.1:5001".to_string()]
        );
        assert_eq!(cur, vec![a, b]);
        // 回落为空集合也算变化（官方 slices.Equal 语义）。
        assert_eq!(heartbeat_addresses(&[], &mut cur), Some(Vec::new()));
    }

    #[test]
    fn heartbeat_status_code_from_io_error() {
        let e = io::Error::other("realm server returned 401: unauthorized");
        assert_eq!(status_code(&e), Some(401));
        let e = io::Error::other("realm server returned 404: not found");
        assert_eq!(status_code(&e), Some(404));
        let e = io::Error::other("realm: connect refused");
        assert_eq!(status_code(&e), None);
    }

    #[test]
    fn json_addresses_parse() {
        let v: serde_json::Value =
            serde_json::from_str(r#"{"addresses":["127.0.0.1:5000","[::1]:6000"],"nonce":"00"}"#)
                .unwrap();
        assert_eq!(json_addresses(&v), vec!["127.0.0.1:5000", "[::1]:6000"]);
        let empty: serde_json::Value = serde_json::from_str("{}").unwrap();
        assert!(json_addresses(&empty).is_empty());
    }
}
