//! masque 入站的 HTTP/3（QUIC）传输。
//!
//! 官方 `transport/internet/masque/hub.go` 在 h3 分支上用 quic-go 的 http3：QUIC 上跑
//! extended CONNECT（`:protocol: connect-ip`），capsule 走请求流的 DATA 帧，
//! IP 包走 QUIC DATAGRAM（RFC 9221 + RFC 9297 的 quarter-stream-id 作为 context id）。
//!
//! rxray 没有可用的 h3 server 侧 datagram 封装（vendored `h3` 0.0.8 不带 datagram API），
//! 所以这里只做 masque 需要的最小子集：SETTINGS 控制流、QPACK 静态表解码请求头、
//! 200 响应头、请求流上的 capsule、以及 QUIC DATAGRAM 上的 IP 包。

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use std::collections::HashMap;

use bytes::Bytes;
use quinn::{Connection, Endpoint, RecvStream, SendStream, TransportConfig, VarInt};
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};

use crate::masque::MasqueServerSettings;
use crate::masque_h2_server::{self, MasquePool, TunnelChannels};

const STREAM_TYPE_CONTROL: u64 = 0x0;
const STREAM_TYPE_QPACK_ENCODER: u64 = 0x2;
const STREAM_TYPE_QPACK_DECODER: u64 = 0x3;

const FRAME_DATA: u64 = 0x0;
const FRAME_HEADERS: u64 = 0x1;
const FRAME_SETTINGS: u64 = 0x4;
const SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x8;
const SETTINGS_H3_DATAGRAM: u64 = 0x33;

const MASQUE_H3_IDLE: std::time::Duration = std::time::Duration::from_secs(30);

fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut v = (first & 0x3f) as u64;
    for b in &buf[1..len] {
        v = (v << 8) | *b as u64;
    }
    Some((v, len))
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    if v < 1 << 6 {
        out.push(v as u8);
    } else if v < 1 << 14 {
        out.extend_from_slice(&[0x40 | (v >> 8) as u8, v as u8]);
    } else if v < 1 << 30 {
        out.extend_from_slice(&[
            0x80 | (v >> 24) as u8,
            (v >> 16) as u8,
            (v >> 8) as u8,
            v as u8,
        ]);
    } else {
        out.push(0xc0 | (v >> 56) as u8);
        for shift in (0..7).rev() {
            out.push((v >> (shift * 8)) as u8);
        }
    }
    let _ = &mut v;
}

/// 启动 h3 监听：一个 QUIC endpoint，每条连接按 HTTP/3 处理。
pub async fn serve(
    addr: SocketAddr,
    cert_path: &str,
    key_path: &str,
    settings: Arc<MasqueServerSettings>,
    pool: Arc<MasquePool>,
    quic: Option<&crate::config::QuicParams>,
    filter: Option<Arc<crate::maskfilter::MaskFilter>>,
    usage: Option<&str>,
    build_chain: bool,
    curve_groups: &[u16],
) -> io::Result<()> {
    let layers = settings.udp_layers.clone();
    let opts = settings.sockopt.clone().unwrap_or_default();
    let has_opts = settings.sockopt_active();
    // 官方 `hub.go`：`finalmask` 的 `filter` 与其它 udp 层走同一个 `ListenPacket` 包装链，
    // 被拒来源的 QUIC 包在读出来时就被丢掉；`ListenSystemPacket` 还会先套 `sockopt`
    // （mark/interface）。三者任一存在，都必须换成自建 socket。
    let endpoint = if layers.is_empty() && filter.is_none() && !has_opts {
        endpoint_with_quic_cert(
            addr,
            cert_path,
            key_path,
            quic,
            usage,
            build_chain,
            curve_groups,
        )?
    } else {
        if !layers.is_empty() {
            // 官方 `masque/hub.go`：`FinalMask.ListenPacket` 包住入站的 QUIC socket。
            crate::log_line(
                crate::LogLevel::Info,
                &format!("masque h3 入站: finalmask udp 链 {} 层", layers.len()),
            );
        }
        endpoint_with_masks_cert(
            addr,
            cert_path,
            key_path,
            quic,
            &layers,
            filter,
            &opts,
            usage,
            build_chain,
            curve_groups,
        )
        .await?
    };
    serve_endpoint(endpoint, settings, pool).await
}

/// 建 h3 监听端点（QUIC + DATAGRAM 缓冲）。单测复用它拿 ephemeral 端口。
pub(crate) fn endpoint(addr: SocketAddr, cert_path: &str, key_path: &str) -> io::Result<Endpoint> {
    endpoint_with_quic(addr, cert_path, key_path, None)
}

/// 入站 h3 的拥塞控制：官方 `quicParams.congestion` 对服务端同样生效（quic-go 允许在
/// `quic.Config` 里指定，影响所有连接）。只有显式配置才切控制器。
pub(crate) fn endpoint_with_quic(
    addr: SocketAddr,
    cert_path: &str,
    key_path: &str,
    quic: Option<&crate::config::QuicParams>,
) -> io::Result<Endpoint> {
    endpoint_with_quic_cert(addr, cert_path, key_path, quic, None, false, &[])
}

fn endpoint_with_quic_cert(
    addr: SocketAddr,
    cert_path: &str,
    key_path: &str,
    quic: Option<&crate::config::QuicParams>,
    usage: Option<&str>,
    build_chain: bool,
    curve_groups: &[u16],
) -> io::Result<Endpoint> {
    let server_cfg = h3_server_config(cert_path, key_path, quic, usage, build_chain, curve_groups)?;
    Endpoint::server(server_cfg, addr)
}

/// 挂了 `finalmask.udp` 链 / `finalmask.filter` 的入站端点：与 `endpoint_with_quic` 相比只换了底层 socket
/// （自己 bind → 逐层包裹 → `Endpoint::new_with_abstract_socket`）。
pub(crate) async fn endpoint_with_masks(
    addr: SocketAddr,
    cert_path: &str,
    key_path: &str,
    quic: Option<&crate::config::QuicParams>,
    layers: &[crate::finalmask_udp::UdpLayer],
    filter: Option<Arc<crate::maskfilter::MaskFilter>>,
    opts: &crate::config::Sockopt,
) -> io::Result<Endpoint> {
    endpoint_with_masks_cert(
        addr,
        cert_path,
        key_path,
        quic,
        layers,
        filter,
        opts,
        None,
        false,
        &[],
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn endpoint_with_masks_cert(
    addr: SocketAddr,
    cert_path: &str,
    key_path: &str,
    quic: Option<&crate::config::QuicParams>,
    layers: &[crate::finalmask_udp::UdpLayer],
    filter: Option<Arc<crate::maskfilter::MaskFilter>>,
    opts: &crate::config::Sockopt,
    usage: Option<&str>,
    build_chain: bool,
    curve_groups: &[u16],
) -> io::Result<Endpoint> {
    // 包了 finalmask 之后 quinn 的 PLPMTUD 拿不到「底层真实 MTU」（线程/探测都经过包装层），
    // 会退化成初始 MTU，于是对端看到的 `max_datagram_frame_size` 掉到 1200 出头、
    // 隧道包长不足 1280。这里显式给 1500 作为初始 MTU。
    let server_cfg = h3_server_config_with_mtu(
        cert_path,
        key_path,
        quic,
        Some(1500),
        usage,
        build_chain,
        curve_groups,
    )?;
    let mut raw: std::sync::Arc<dyn quinn::AsyncUdpSocket> =
        crate::finalmask_udp::PlainUdpSocket::bind_with_opts_inbound(addr, opts)?;
    if let Some(f) = filter {
        // 与官方 `filter.packetConn.ReadFrom` 同语义：被拒来源的包直接丢，QUIC 层无感。
        raw = crate::udp_filter::FilteredSocket::new(raw, f)
            as std::sync::Arc<dyn quinn::AsyncUdpSocket>;
    }
    let sock = crate::finalmask_udp::wrap_layers(
        raw,
        layers,
        false,
        crate::finalmask_udp::WrapDest::default(),
    )
    .await
    .map_err(|e| io::Error::other(format!("masque/h3: finalmask: {e}")))?;
    Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server_cfg),
        sock,
        std::sync::Arc::new(quinn::TokioRuntime),
    )
}

fn h3_server_config(
    cert_path: &str,
    key_path: &str,
    quic: Option<&crate::config::QuicParams>,
    usage: Option<&str>,
    build_chain: bool,
    curve_groups: &[u16],
) -> io::Result<quinn::ServerConfig> {
    h3_server_config_with_mtu(
        cert_path,
        key_path,
        quic,
        None,
        usage,
        build_chain,
        curve_groups,
    )
}

fn h3_server_config_with_mtu(
    cert_path: &str,
    key_path: &str,
    quic: Option<&crate::config::QuicParams>,
    initial_mtu: Option<u16>,
    usage: Option<&str>,
    build_chain: bool,
    curve_groups: &[u16],
) -> io::Result<quinn::ServerConfig> {
    let mut server_cfg = crate::http3::server_config_with_cert(
        cert_path,
        key_path,
        &["h3"],
        quic,
        usage,
        build_chain,
        curve_groups,
    )?;
    let mut transport = TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(1 << 20));
    transport.datagram_send_buffer_size(1 << 20);
    if let Some(m) = initial_mtu {
        transport.initial_mtu(m);
    }
    // 官方 `hub.go:96-113`：入站 h3 的 quic.Config 与出站同源（同一份 quicParams）——
    // 空闲超时、保活周期、收发窗口、最大入站流都要落到 quinn 上，否则就是「配置期通过、运行期缺省」。
    let plan = crate::http3::masque_quic_plan(quic);
    transport.max_idle_timeout(plan.idle_timeout.and_then(|t| t.try_into().ok()));
    if let Some(Some(ka)) = plan.keep_alive {
        transport.keep_alive_interval(Some(ka));
    }
    if let Some(n) = plan.stream_window {
        if let Ok(v) = VarInt::try_from(n) {
            transport.stream_receive_window(v);
        }
    }
    if let Some(n) = plan.conn_window {
        if let Ok(v) = VarInt::try_from(n) {
            transport.receive_window(v);
        }
    }
    // 官方 hub 传给 quic-go 的是 `quicParams.MaxIncomingStreams`（0 → quic-go 缺省 100）。
    let max_in = crate::quic_params::max_incoming_streams(quic, 100).min(u32::MAX as u64) as u32;
    transport.max_concurrent_bidi_streams(max_in.into());
    let cc = plan.cc;
    if let Some(cc) = cc {
        transport.congestion_controller_factory(cc.factory());
        crate::log_line(
            crate::LogLevel::Info,
            &format!("masque h3 入站: 拥塞控制 {}", cc.describe()),
        );
    }
    server_cfg.transport_config(Arc::new(transport));
    Ok(server_cfg)
}

pub(crate) async fn serve_endpoint(
    endpoint: Endpoint,
    settings: Arc<MasqueServerSettings>,
    pool: Arc<MasquePool>,
) -> io::Result<()> {
    while let Some(incoming) = endpoint.accept().await {
        let settings = Arc::clone(&settings);
        let pool = Arc::clone(&pool);
        tokio::spawn(async move {
            match incoming.await {
                Ok(conn) => {
                    if let Err(e) = handle_connection(conn, settings, pool).await {
                        eprintln!("rxray: masque h3: {e}");
                    }
                }
                Err(e) => eprintln!("rxray: masque h3 handshake: {e}"),
            }
        });
    }
    Ok(())
}

async fn handle_connection(
    conn: Connection,
    settings: Arc<MasqueServerSettings>,
    pool: Arc<MasquePool>,
) -> io::Result<()> {
    // 自己的控制流：SETTINGS 必须声明「扩展 CONNECT」与「H3 DATAGRAM」，否则对端
    // 分别在建隧道和发 datagram 时直接拒绝（quic-go 报 `server didn't enable Extended CONNECT`）。
    let mut ctrl = conn.open_uni().await?;
    let mut settings_payload = Vec::new();
    put_varint(&mut settings_payload, SETTINGS_ENABLE_CONNECT_PROTOCOL);
    put_varint(&mut settings_payload, 1);
    put_varint(&mut settings_payload, SETTINGS_H3_DATAGRAM);
    put_varint(&mut settings_payload, 1);
    let mut body = Vec::new();
    put_varint(&mut body, STREAM_TYPE_CONTROL);
    put_varint(&mut body, FRAME_SETTINGS);
    put_varint(&mut body, settings_payload.len() as u64);
    body.extend_from_slice(&settings_payload);
    ctrl.write_all(&body).await?;
    // 控制流不能关闭，交给一个任务挂着。
    tokio::spawn(async move {
        let _hold = ctrl;
        std::future::pending::<()>().await;
    });

    // 客户端单向流：SETTINGS / QPACK encoder / decoder，读掉类型即可（不做动态表）。
    let conn_u = conn.clone();
    tokio::spawn(async move {
        loop {
            match conn_u.accept_uni().await {
                Ok(mut r) => {
                    let mut head = [0u8; 8];
                    let mut got = Vec::new();
                    loop {
                        match r.read(&mut head).await {
                            Ok(Some(n)) if n > 0 => {
                                got.extend_from_slice(&head[..n]);
                                if let Some((ty, used)) = read_varint(&got) {
                                    let _ = (ty, used);
                                    break;
                                }
                                if got.len() > 8 {
                                    break;
                                }
                            }
                            _ => break,
                        }
                    }
                    // 后续内容丢弃；QPACK 动态表 rxray 不用，encoder/decoder 流都无需应答。
                    tokio::spawn(async move {
                        let mut sink = vec![0u8; 4096];
                        loop {
                            match r.read(&mut sink).await {
                                Ok(Some(n)) if n > 0 => continue,
                                _ => break,
                            }
                        }
                    });
                }
                Err(_) => return,
            }
        }
    });

    // 一条 QUIC 连接可以承载多条 CONNECT-IP 请求流（官方 h3 服务端也是这样）。
    // DATAGRAM 必须由**连接级唯一的一个读循环**分发：每条隧道按 quarter stream id（context id）
    // 注册自己的投递通道，否则两条隧道会互相抢包。
    let dg_routes: DgRoutes = Arc::new(std::sync::Mutex::new(HashMap::new()));
    {
        let conn_r = conn.clone();
        let routes = Arc::clone(&dg_routes);
        tokio::spawn(async move {
            loop {
                let dg = match conn_r.read_datagram().await {
                    Ok(d) => d,
                    Err(_) => return,
                };
                let bytes = dg.to_vec();
                let Some((cid, used)) = read_varint(&bytes) else {
                    continue;
                };
                // h3 datagram = [Quarter Stream ID varint][connect-ip context id (0x00)][IP 包]。
                let Some((ctx, ctx_used)) = read_varint(&bytes[used..]) else {
                    continue;
                };
                if ctx != 0 {
                    continue;
                }
                let payload = bytes[used + ctx_used..].to_vec();
                let tx = routes.lock().ok().and_then(|m| m.get(&cid).cloned());
                // 还没建隧道（或隧道已结束）的 context id：直接丢弃；
                // 发送失败说明隧道已结束，顺手把注册项摘掉。
                // 三层嵌套在 2021 edition 下不能用 let-chain，保留展开写法。
                #[allow(clippy::collapsible_if)]
                if let Some(tx) = tx {
                    if tx.send(payload).is_err() {
                        if let Ok(mut m) = routes.lock() {
                            m.remove(&cid);
                        }
                    }
                }
            }
        });
    }

    loop {
        let (send, recv) = match conn.accept_bi().await {
            Ok(v) => v,
            Err(_) => break,
        };
        let conn2 = conn.clone();
        let s = Arc::clone(&settings);
        let p = Arc::clone(&pool);
        let r = Arc::clone(&dg_routes);
        tokio::spawn(async move {
            if let Err(e) = handle_request(conn2, send, recv, s, p, r).await {
                eprintln!("rxray: masque h3 request: {e}");
            }
        });
    }
    Ok(())
}

struct RequestHead {
    method: String,
    protocol: String,
    path: String,
    query: Option<String>,
    capsule_protocol: bool,
    authorization: Option<String>,
}

fn parse_headers(fields: &[crate::h3_qpack::HeaderField]) -> RequestHead {
    let mut h = RequestHead {
        method: String::new(),
        protocol: String::new(),
        path: String::new(),
        query: None,
        capsule_protocol: false,
        authorization: None,
    };
    for f in fields {
        let name = String::from_utf8_lossy(&f.name).to_ascii_lowercase();
        let value = String::from_utf8_lossy(&f.value).to_string();
        match name.as_str() {
            ":method" => h.method = value,
            ":protocol" => h.protocol = value,
            ":path" => {
                let (p, q) = value
                    .split_once('?')
                    .map(|(p, q)| (p.to_string(), Some(q.to_string())))
                    .unwrap_or((value, None));
                h.path = p;
                h.query = q;
            }
            "capsule-protocol" => {
                h.capsule_protocol = value.trim() == "?1" || value.trim().starts_with("?1;")
            }
            "authorization" => h.authorization = Some(value),
            _ => {}
        }
    }
    h
}

/// 读一个请求流上的帧头，返回 (type, len)。
async fn read_frame_head(recv: &mut RecvStream) -> io::Result<Option<(u64, usize)>> {
    // 帧头和头部块共用同一条流，必须一字节一字节地读，不能多读（多读的字节会丢）。
    let mut got: Vec<u8> = Vec::new();
    loop {
        if let Some((ty, n1)) = read_varint(&got) {
            if let Some((len, _n2)) = read_varint(&got[n1..]) {
                return Ok(Some((ty, len as usize)));
            }
        }
        let mut one = [0u8; 1];
        match recv.read(&mut one).await? {
            Some(n) if n > 0 => got.push(one[0]),
            _ => return Ok(None),
        }
    }
}

type DgRoutes = Arc<std::sync::Mutex<HashMap<u64, UnboundedSender<Vec<u8>>>>>;

async fn handle_request(
    conn: Connection,
    mut send: SendStream,
    mut recv: RecvStream,
    settings: Arc<MasqueServerSettings>,
    pool: Arc<MasquePool>,
    dg_routes: DgRoutes,
) -> io::Result<()> {
    // HEADERS 帧：type=1，随后是 QPACK 编码的头部块。
    let Some((ty, len)) = read_frame_head(&mut recv).await? else {
        return Ok(());
    };
    if ty != FRAME_HEADERS {
        let _ = respond_status(&mut send, 400).await;
        return Ok(());
    }
    let mut block = vec![0u8; len];
    let mut filled = 0usize;
    while filled < len {
        match recv.read(&mut block[filled..]).await? {
            Some(n) if n > 0 => filled += n,
            _ => return Ok(()),
        }
    }
    let decoded =
        crate::h3_qpack::decode_stateless(&mut std::io::Cursor::new(&block[..]), u64::MAX)
            .map_err(|e| io::Error::other(format!("qpack: {e:?}")))?;
    let head = parse_headers(&decoded.fields);

    // 与 h2 分支同顺序的状态码：path → 405 → 501 → 400（capsule-protocol）→ 401。
    if !settings.path_matches(&head.path, head.query.as_deref()) {
        let _ = respond_status(&mut send, 404).await;
        return Ok(());
    }
    if head.method != "CONNECT" {
        let _ = respond_status(&mut send, 405).await;
        return Ok(());
    }
    if head.protocol != "connect-ip" {
        let _ = respond_status(&mut send, 501).await;
        return Ok(());
    }
    if !head.capsule_protocol {
        let _ = respond_status(&mut send, 400).await;
        return Ok(());
    }
    let auth_ok = {
        let mut map = http::HeaderMap::new();
        if let Some(a) = head.authorization.as_deref() {
            if let Ok(v) = a.parse() {
                map.insert("authorization", v);
            }
        }
        masque_h2_server::check_basic_auth(&map, &settings.users)
    };
    if !auth_ok {
        let _ = respond_status(&mut send, 401).await;
        return Ok(());
    }

    let tunnel_addrs = masque_h2_server::TunnelAddrs {
        pool: Arc::clone(&pool),
        addrs: pool.tunnel_addrs(),
    };
    if tunnel_addrs.is_empty() {
        let _ = respond_status(&mut send, 503).await;
        return Ok(());
    }
    respond_status(&mut send, 200).await?;
    if std::env::var("RXRAY_MASQUE_DEBUG").is_ok() {
        eprintln!(
            "rxray: masque tunnel addrs {:?}",
            tunnel_addrs.addrs.as_slice()
        );
    }

    let cid_u = recv.id().index();
    let context_id = VarInt::from_u64(cid_u).unwrap_or(VarInt::from_u32(0));

    // ---- 请求流 ⇄ capsule 通道 ----
    let (caps_out_tx, mut caps_out_rx) = unbounded_channel::<Vec<u8>>();
    let (caps_in_tx, caps_in_rx) = unbounded_channel::<(u64, Vec<u8>)>();
    tokio::spawn(async move {
        while let Some(cap) = caps_out_rx.recv().await {
            let mut frame = Vec::new();
            put_varint(&mut frame, FRAME_DATA);
            put_varint(&mut frame, cap.len() as u64);
            frame.extend_from_slice(&cap);
            if send.write_all(&frame).await.is_err() {
                return;
            }
        }
    });
    tokio::spawn(async move {
        let mut buf: Vec<u8> = Vec::new();
        loop {
            // 先解出 DATA 帧头，再把 payload 交给 capsule 解析。
            let mut chunk = vec![0u8; 4096];
            let n = match recv.read(&mut chunk).await {
                Ok(Some(n)) if n > 0 => n,
                _ => break,
            };
            buf.extend_from_slice(&chunk[..n]);
            loop {
                if buf.len() < 2 {
                    break;
                }
                let Some((ty, n1)) = read_varint(&buf) else {
                    break;
                };
                let Some((len, n2)) = read_varint(&buf[n1..]) else {
                    break;
                };
                let end = n1 + n2 + len as usize;
                if buf.len() < end {
                    break;
                }
                let payload = buf[n1 + n2..end].to_vec();
                buf.drain(..end);
                if ty != FRAME_DATA {
                    continue;
                }
                // DATA 里是 capsule 流：可能一条里有多条 capsule。
                let mut inner: Vec<u8> = payload;
                while let Some((ctype, cpayload, used)) = crate::masque_h2::take_capsule(&inner) {
                    inner.drain(..used);
                    if caps_in_tx.send((ctype, cpayload)).is_err() {
                        return;
                    }
                }
            }
        }
    });

    // ---- QUIC DATAGRAM ⇄ IP 包通道（context id = quarter stream id） ----
    let (ips_out_tx, mut ips_out_rx) = unbounded_channel::<Vec<u8>>();
    let (ips_in_tx, ips_in_rx) = unbounded_channel::<Vec<u8>>();
    {
        let conn_w = conn.clone();
        tokio::spawn(async move {
            while let Some(p) = ips_out_rx.recv().await {
                let mut dg = Vec::new();
                put_varint(&mut dg, context_id.into_inner());
                put_varint(&mut dg, 0);
                dg.extend_from_slice(&p);
                if let Err(e) = conn_w.send_datagram(Bytes::from(dg)) {
                    eprintln!("rxray: masque h3 send_datagram: {e}");
                    return;
                }
            }
        });
        // 回程 DATAGRAM 由连接级分发器按 context id 投进来，这里只登记通道。
        if let Ok(mut m) = dg_routes.lock() {
            m.insert(cid_u, ips_in_tx);
        }
    }

    masque_h2_server::run_tunnel(
        settings,
        pool,
        tunnel_addrs,
        TunnelChannels {
            caps_out: caps_out_tx,
            caps_in: caps_in_rx,
            ips_out: ips_out_tx,
            ips_in: ips_in_rx,
        },
    )
    .await;
    if let Ok(mut m) = dg_routes.lock() {
        m.remove(&cid_u);
    }
    Ok(())
}

async fn respond_status(send: &mut SendStream, status: u16) -> io::Result<()> {
    let mut block = Vec::new();
    let field = crate::h3_qpack::HeaderField::new(":status", status.to_string().into_bytes());
    crate::h3_qpack::encode_stateless(&mut block, [field])
        .map_err(|e| io::Error::other(format!("qpack encode: {e:?}")))?;
    let mut frame = Vec::new();
    put_varint(&mut frame, FRAME_HEADERS);
    put_varint(&mut frame, block.len() as u64);
    frame.extend_from_slice(&block);
    send.write_all(&frame)
        .await
        .map_err(|e| io::Error::other(format!("h3 write: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::h3_qpack::HeaderField;
    use crate::masque;
    use crate::masque::{IpPrefix, MasqueServerAddress, MasqueServerUser};

    const CERT: &str = "testenv/certs/h3.crt";
    const KEY: &str = "testenv/certs/h3.key";

    fn settings() -> Arc<MasqueServerSettings> {
        Arc::new(MasqueServerSettings {
            users: vec![MasqueServerUser {
                email: "u1".into(),
                pass: "p1".into(),
                level: 0,
            }],
            path: "/.well-known/masque/ip/*/*/".into(),
            path_query: Vec::new(),
            udp_layers: Vec::new(),
            address: vec![MasqueServerAddress {
                prefix: IpPrefix::new(vec![10, 0, 0, 0], 24).unwrap(),
                server: vec![10, 0, 0, 1],
                raw: String::new(),
            }],
            mtu: 1280,
            sockopt: None,
        })
    }

    fn csum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u32::from_be_bytes([0, 0, data[i], data[i + 1]]);
            i += 2;
        }
        if i < data.len() {
            sum += u32::from_be_bytes([0, 0, data[i], 0]);
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// 组一个 IPv4/UDP 包：10.0.0.2:40000 → dst:port。
    fn udp_packet(dst: std::net::Ipv4Addr, dport: u16, payload: &[u8]) -> Vec<u8> {
        let total = 20 + 8 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[8] = 64;
        p[9] = 17;
        p[12..16].copy_from_slice(&[10, 0, 0, 2]);
        p[16..20].copy_from_slice(&dst.octets());
        let sum = csum(&p[..20]);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
        p[20..22].copy_from_slice(&40000u16.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..26].copy_from_slice(&(8 + payload.len() as u16).to_be_bytes());
        p[28..].copy_from_slice(payload);
        p
    }

    async fn read_frame(recv: &mut RecvStream, buf: &mut Vec<u8>) -> Option<(u64, Vec<u8>)> {
        loop {
            if let Some((ty, n1)) = read_varint(buf) {
                if let Some((len, n2)) = read_varint(&buf[n1..]) {
                    let end = n1 + n2 + len as usize;
                    if buf.len() >= end {
                        let payload = buf[n1 + n2..end].to_vec();
                        buf.drain(..end);
                        return Some((ty, payload));
                    }
                }
            }
            let mut chunk = vec![0u8; 4096];
            match recv.read(&mut chunk).await {
                Ok(Some(n)) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                _ => return None,
            }
        }
    }

    fn status_of(block: &[u8]) -> Option<String> {
        let decoded =
            crate::h3_qpack::decode_stateless(&mut std::io::Cursor::new(block), u64::MAX).ok()?;
        decoded
            .fields
            .iter()
            .find(|f| f.name.as_ref() == b":status")
            .map(|f| String::from_utf8_lossy(&f.value).to_string())
    }

    async fn status_for(addr: SocketAddr, path: &str, capsule: Option<&str>) -> Option<String> {
        let cfg = crate::http3::quic_client_config(
            None,
            Some("0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"),
            None,
        )
        .await
        .unwrap();
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        ep.set_default_client_config(cfg);
        let conn = ep.connect(addr, "localhost").unwrap().await.unwrap();
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let mut fields = vec![
            HeaderField::new(b":method".to_vec(), b"CONNECT".to_vec()),
            HeaderField::new(b":protocol".to_vec(), b"connect-ip".to_vec()),
            HeaderField::new(b":path".to_vec(), path.as_bytes().to_vec()),
            HeaderField::new(b"authorization".to_vec(), b"Basic dTE6cDE=".to_vec()),
        ];
        if let Some(c) = capsule {
            fields.push(HeaderField::new(
                b"capsule-protocol".to_vec(),
                c.as_bytes().to_vec(),
            ));
        }
        let mut block = Vec::new();
        crate::h3_qpack::encode_stateless(&mut block, &fields).unwrap();
        let mut frame = Vec::new();
        put_varint(&mut frame, FRAME_HEADERS);
        put_varint(&mut frame, block.len() as u64);
        frame.extend_from_slice(&block);
        send.write_all(&frame).await.unwrap();
        let mut buf = Vec::new();
        let (ty, payload) = read_frame(&mut recv, &mut buf).await?;
        assert_eq!(ty, FRAME_HEADERS);
        status_of(&payload)
    }

    /// h3 入站的状态码顺序：path → 405 → 501 → 400（capsule-protocol）→ 401。
    #[tokio::test]
    async fn h3_request_status_codes() {
        let endpoint = endpoint("127.0.0.1:0".parse().unwrap(), CERT, KEY).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let pool = Arc::new(MasquePool::new(&settings().address));
        tokio::spawn(async move {
            let _ = serve_endpoint(endpoint, settings(), pool).await;
        });
        assert_eq!(
            status_for(addr, "/nope/", Some("?1")).await.as_deref(),
            Some("404")
        );
        assert_eq!(
            status_for(addr, "/.well-known/masque/ip/*/*/", None)
                .await
                .as_deref(),
            Some("400")
        );
    }

    /// 一条 QUIC 连接上两条 CONNECT-IP 请求流：各自建隧道、各自的 DATAGRAM 按 context id
    /// 分发，互不抢包（官方 h3 服务端同样支持多流）。
    #[tokio::test]
    async fn h3_two_request_streams_one_connection() {
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = vec![0u8; 2048];
            loop {
                let Ok((n, peer)) = echo.recv_from(&mut b).await else {
                    return;
                };
                let mut out = b"echo:".to_vec();
                out.extend_from_slice(&b[..n]);
                let _ = echo.send_to(&out, peer).await;
            }
        });

        let endpoint = endpoint("127.0.0.1:0".parse().unwrap(), CERT, KEY).unwrap();
        let addr = endpoint.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = serve_endpoint(
                endpoint,
                settings(),
                Arc::new(MasquePool::new(&settings().address)),
            )
            .await;
        });

        let cfg = crate::http3::quic_client_config(
            None,
            Some("0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"),
            None,
        )
        .await
        .unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(cfg);
        let conn = client
            .connect(addr, "localhost")
            .unwrap()
            .await
            .expect("QUIC 握手");

        // 控制流：SETTINGS（enable-connect + h3-datagram）
        let mut ctrl = conn.open_uni().await.unwrap();
        let mut body = Vec::new();
        put_varint(&mut body, STREAM_TYPE_CONTROL);
        put_varint(&mut body, FRAME_SETTINGS);
        put_varint(&mut body, 4);
        put_varint(&mut body, SETTINGS_ENABLE_CONNECT_PROTOCOL);
        put_varint(&mut body, 1);
        put_varint(&mut body, SETTINGS_H3_DATAGRAM);
        put_varint(&mut body, 1);
        ctrl.write_all(&body).await.unwrap();
        tokio::spawn(async move {
            let _hold = ctrl;
            std::future::pending::<()>().await;
        });

        let mut streams = Vec::new();
        for _ in 0..2 {
            let (mut send, mut recv) = conn.open_bi().await.unwrap();
            let fields = vec![
                HeaderField::new(b":method".to_vec(), b"CONNECT".to_vec()),
                HeaderField::new(b":protocol".to_vec(), b"connect-ip".to_vec()),
                HeaderField::new(b":path".to_vec(), b"/.well-known/masque/ip/*/*/".to_vec()),
                HeaderField::new(b"capsule-protocol".to_vec(), b"?1".to_vec()),
                HeaderField::new(b"authorization".to_vec(), b"Basic dTE6cDE=".to_vec()),
            ];
            let mut block = Vec::new();
            crate::h3_qpack::encode_stateless(&mut block, &fields).unwrap();
            let mut frame = Vec::new();
            put_varint(&mut frame, FRAME_HEADERS);
            put_varint(&mut frame, block.len() as u64);
            frame.extend_from_slice(&block);
            send.write_all(&frame).await.unwrap();
            let mut buf = Vec::new();
            let (ty, payload) = read_frame(&mut recv, &mut buf).await.expect("响应头");
            assert_eq!(ty, FRAME_HEADERS);
            assert_eq!(
                status_of(&payload).as_deref(),
                Some("200"),
                "两条请求流都应当 200"
            );
            let mut caps = Vec::new();
            while caps.len() < 2 {
                let (ty, payload) = read_frame(&mut recv, &mut buf).await.expect("capsule 帧");
                if ty == FRAME_DATA {
                    caps.push(payload);
                }
            }
            let parsed = masque::parse_capsules(&caps.concat()).expect("capsule 解析");
            assert!(
                parsed
                    .iter()
                    .any(|c| c.type_id == masque::CAPSULE_ADDRESS_ASSIGN),
                "每条流都要有自己的 ADDRESS_ASSIGN"
            );
            streams.push((send, recv));
        }

        // 两条流各自发一个 UDP 往返，payload 不同，用来判断回包有没有串流。
        for (i, (send, _)) in streams.iter().enumerate() {
            let ctx = send.id().index();
            let tag = if i == 0 {
                b"first".to_vec()
            } else {
                b"second".to_vec()
            };
            let pkt = udp_packet(
                echo_addr.ip().to_string().parse().unwrap(),
                echo_addr.port(),
                &tag,
            );
            let mut dg = Vec::new();
            put_varint(&mut dg, ctx);
            put_varint(&mut dg, 0);
            dg.extend_from_slice(&pkt);
            conn.send_datagram(Bytes::from(dg)).expect("发 datagram");
        }

        let mut cids: Vec<u64> = Vec::new();
        let mut seen: Vec<Vec<u8>> = Vec::new();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(8);
        while seen.len() < 2 && tokio::time::Instant::now() < deadline {
            let Ok(d) =
                tokio::time::timeout(std::time::Duration::from_millis(500), conn.read_datagram())
                    .await
            else {
                continue;
            };
            let Ok(bytes) = d else { continue };
            let bytes = bytes.to_vec();
            let Some((cid, n1)) = read_varint(&bytes) else {
                continue;
            };
            let Some((c, n2)) = read_varint(&bytes[n1..]) else {
                continue;
            };
            if c != 0 {
                continue;
            }
            let payload = bytes[n1 + n2..].to_vec();
            if !cids.contains(&cid) {
                cids.push(cid);
            }
            seen.push(payload);
        }
        assert_eq!(seen.len(), 2, "两条流都应当收到回程 IP 包");
        assert_eq!(cids.len(), 2, "回程 context id 应当有两条（各流独立）");
        let mut echoed: Vec<Vec<u8>> = seen
            .iter()
            .map(|p| p[28..].to_vec())
            .filter(|p| p.starts_with(b"echo:"))
            .collect();
        echoed.sort();
        let mut want = vec![b"echo:first".to_vec(), b"echo:second".to_vec()];
        want.sort();
        assert_eq!(echoed, want, "每条流只应收到自己那一路的回包，不能串流");
    }

    /// h3 入站数据面：extended CONNECT → 200 → ADDRESS_ASSIGN → QUIC DATAGRAM 里跑一个 UDP 往返。
    #[tokio::test]
    async fn h3_connect_ip_datagram_udp_echo() {
        // 本地 UDP echo（真实目标）
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut b = vec![0u8; 2048];
            loop {
                let Ok((n, peer)) = echo.recv_from(&mut b).await else {
                    return;
                };
                let mut out = b"echo:".to_vec();
                out.extend_from_slice(&b[..n]);
                let _ = echo.send_to(&out, peer).await;
            }
        });

        // 服务端
        let endpoint = endpoint("127.0.0.1:0".parse().unwrap(), CERT, KEY).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let pool = Arc::new(MasquePool::new(&settings().address));
        let srv_settings = settings();
        tokio::spawn(async move {
            let _ = serve_endpoint(endpoint, srv_settings, pool).await;
        });

        // 客户端
        let cfg = crate::http3::quic_client_config(
            None,
            Some("0e36d0801f367733eb36c072c43e81c645e1ac8b273d253162766e7038d2b58a"),
            None,
        )
        .await
        .unwrap();
        let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        client.set_default_client_config(cfg);
        let conn = client
            .connect(addr, "localhost")
            .unwrap()
            .await
            .expect("QUIC 握手");

        // 客户端控制流（SETTINGS：enable-connect + h3-datagram）
        let mut ctrl = conn.open_uni().await.unwrap();
        let mut body = Vec::new();
        put_varint(&mut body, STREAM_TYPE_CONTROL);
        put_varint(&mut body, FRAME_SETTINGS);
        put_varint(&mut body, 4);
        put_varint(&mut body, SETTINGS_ENABLE_CONNECT_PROTOCOL);
        put_varint(&mut body, 1);
        put_varint(&mut body, SETTINGS_H3_DATAGRAM);
        put_varint(&mut body, 1);
        ctrl.write_all(&body).await.unwrap();
        tokio::spawn(async move {
            let _hold = ctrl;
            std::future::pending::<()>().await;
        });

        // 请求流：extended CONNECT + capsule-protocol + Basic 认证
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let fields = vec![
            HeaderField::new(b":method".to_vec(), b"CONNECT".to_vec()),
            HeaderField::new(b":protocol".to_vec(), b"connect-ip".to_vec()),
            HeaderField::new(b":path".to_vec(), b"/.well-known/masque/ip/*/*/".to_vec()),
            HeaderField::new(b"capsule-protocol".to_vec(), b"?1".to_vec()),
            HeaderField::new(b"authorization".to_vec(), b"Basic dTE6cDE=".to_vec()),
        ];
        let mut block = Vec::new();
        crate::h3_qpack::encode_stateless(&mut block, &fields).unwrap();
        let mut frame = Vec::new();
        put_varint(&mut frame, FRAME_HEADERS);
        put_varint(&mut frame, block.len() as u64);
        frame.extend_from_slice(&block);
        send.write_all(&frame).await.unwrap();

        let mut buf = Vec::new();
        let (ty, payload) = read_frame(&mut recv, &mut buf).await.expect("响应头");
        assert_eq!(ty, FRAME_HEADERS);
        assert_eq!(
            status_of(&payload).as_deref(),
            Some("200"),
            "extended CONNECT 应当 200"
        );

        // ADDRESS_ASSIGN / ROUTE_ADVERTISEMENT（可能分在多个 DATA 帧里）
        let mut caps = Vec::new();
        while caps.len() < 2 {
            let (ty, payload) = read_frame(&mut recv, &mut buf).await.expect("capsule 帧");
            if ty == FRAME_DATA {
                caps.push(payload);
            }
        }
        let parsed = masque::parse_capsules(&caps.concat()).expect("capsule 解析");
        let assigned: Vec<&masque::Capsule> = parsed
            .iter()
            .filter(|c| c.type_id == masque::CAPSULE_ADDRESS_ASSIGN)
            .collect();
        assert_eq!(assigned.len(), 1, "应当先发一条 ADDRESS_ASSIGN");
        let addrs = masque::parse_address_assign(&assigned[0].payload).expect("ADDRESS_ASSIGN");
        assert_eq!(addrs.len(), 1);
        assert_eq!(addrs[0].prefix.ip, vec![10, 0, 0, 2]);
        assert_eq!(addrs[0].prefix.bits, 32);

        // ADDRESS_REQUEST：h3 入站与 h2 共用 run_tunnel 的地址申请循环，但 capsule 要走
        // 请求流的 DATA 帧、回程走 caps_out 通道，这里的往返必须单独验证。
        let ask =
            masque::encode_address_request(&[(9, IpPrefix::new(vec![0, 0, 0, 0], 0).unwrap())]);
        let mut ask_frame = Vec::new();
        put_varint(&mut ask_frame, FRAME_DATA);
        put_varint(&mut ask_frame, ask.len() as u64);
        ask_frame.extend_from_slice(&ask);
        send.write_all(&ask_frame).await.unwrap();
        let mut got_assign = None;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while tokio::time::Instant::now() < deadline && got_assign.is_none() {
            let Some((ty, payload)) = read_frame(&mut recv, &mut buf).await else {
                continue;
            };
            if ty != FRAME_DATA {
                continue;
            }
            let Ok(parsed) = masque::parse_capsules(&payload) else {
                continue;
            };
            for c in parsed {
                if c.type_id != masque::CAPSULE_ADDRESS_ASSIGN {
                    continue;
                }
                if let Ok(list) = masque::parse_address_assign(&c.payload) {
                    if let Some(a) = list.iter().find(|a| a.request_id == 9) {
                        got_assign = Some(a.prefix.clone());
                    }
                }
            }
        }
        let got = got_assign.expect("ADDRESS_REQUEST 之后应当收到 request_id=9 的 ADDRESS_ASSIGN");
        assert_eq!(
            got.ip,
            vec![10, 0, 0, 2],
            "同一隧道内重复申请应返回已分配的 v4 地址"
        );
        assert_eq!(got.bits, 32);

        // QUIC DATAGRAM：context id（quarter stream id）+ connect-ip 的 0x00 头 + IP 包
        let ctx = send.id().index();
        let pkt = udp_packet(
            echo_addr.ip().to_string().parse().unwrap(),
            echo_addr.port(),
            b"hi-h3",
        );
        let mut dg = Vec::new();
        put_varint(&mut dg, ctx);
        put_varint(&mut dg, 0);
        dg.extend_from_slice(&pkt);
        conn.send_datagram(Bytes::from(dg)).expect("发 datagram");

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(8);
        let mut got = None;
        while tokio::time::Instant::now() < deadline {
            let Ok(d) =
                tokio::time::timeout(std::time::Duration::from_millis(500), conn.read_datagram())
                    .await
            else {
                continue;
            };
            let bytes = match d {
                Ok(b) => b.to_vec(),
                Err(_) => continue,
            };
            let Some((cid, n1)) = read_varint(&bytes) else {
                continue;
            };
            if cid != ctx {
                continue;
            }
            let Some((c, n2)) = read_varint(&bytes[n1..]) else {
                continue;
            };
            assert_eq!(c, 0, "connect-ip context id 必须是 0");
            got = Some(bytes[n1 + n2..].to_vec());
            break;
        }
        let reply = got.expect("应当收到回程 IP 包");
        assert_eq!(reply[9], 17, "回程应当是 UDP");
        let sport = u16::from_be_bytes([reply[20], reply[21]]);
        let dport = u16::from_be_bytes([reply[22], reply[23]]);
        assert_eq!(dport, 40000, "回程目的端口应当是隧道客户端的源端口");
        assert_eq!(sport, echo_addr.port(), "回程源端口应当是真实目标的端口");
        let payload = &reply[28..];
        assert_eq!(payload, b"echo:hi-h3", "UDP 往返内容应一致");
        let _ = send.finish();
    }

    #[test]
    fn varint_roundtrips_across_all_prefix_lengths() {
        // 覆盖 1/2/4/8 字节四档的边界值与典型值（QUIC varint 合法上限 2^62-1）。
        for v in [
            0u64,
            63,
            64,
            16383,
            16384,
            1_073_741_823,
            1_073_741_824,
            (1u64 << 62) - 1,
            0x0102_0304_0506_0708,
        ] {
            let mut buf = Vec::new();
            put_varint(&mut buf, v);
            let (decoded, used) = read_varint(&buf).expect("应能解码");
            assert_eq!(decoded, v, "v={v} 往返不一致");
            assert_eq!(used, buf.len(), "v={v} 应消费全部字节");
        }
        // 超出 2^62 的值在 8 字节档会被首字节低 6 位截断，属当前实现的已知边界。
        let mut buf = Vec::new();
        put_varint(&mut buf, u64::MAX);
        let (decoded, _) = read_varint(&buf).unwrap();
        assert_eq!(decoded, (1u64 << 62) - 1);
    }

    #[test]
    fn varint_rejects_empty_and_truncated_buffers() {
        assert!(read_varint(&[]).is_none(), "空缓冲返回 None");
        // 首字节前缀声明 4 字节，但只给 2 字节。
        assert!(read_varint(&[0x80, 0x01]).is_none());
        // 首字节前缀声明 8 字节，但只给 3 字节。
        assert!(read_varint(&[0xc0, 0x00, 0x00]).is_none());
    }

    #[test]
    fn parse_headers_extracts_pseudo_and_capsule_fields() {
        let fields = vec![
            HeaderField::new(":method", "CONNECT"),
            HeaderField::new(":protocol", "capsule"),
            HeaderField::new(":path", "/.well-known/masque/ip/10.0.0.1/32/?x=1&y=2"),
            HeaderField::new("Capsule-Protocol", "?1"),
            HeaderField::new("Authorization", "Bearer tok"),
            HeaderField::new("X-Ignored", "nope"),
        ];
        let h = parse_headers(&fields);
        assert_eq!(h.method, "CONNECT");
        assert_eq!(h.protocol, "capsule");
        assert_eq!(h.path, "/.well-known/masque/ip/10.0.0.1/32/");
        assert_eq!(h.query.as_deref(), Some("x=1&y=2"));
        assert!(h.capsule_protocol);
        assert_eq!(h.authorization.as_deref(), Some("Bearer tok"));
    }

    #[test]
    fn parse_headers_handles_path_without_query_and_capsule_variants() {
        // 无 query：query 为 None，path 原样。
        let h = parse_headers(&[HeaderField::new(":path", "/masque")]);
        assert_eq!(h.path, "/masque");
        assert!(h.query.is_none());
        assert!(!h.capsule_protocol);

        // 带参数的 capsule 写法（?1; 开头）也算启用。
        let h = parse_headers(&[HeaderField::new("capsule-protocol", "?1; version=1")]);
        assert!(h.capsule_protocol);

        // 非 ?1 值不启用；名字大小写不敏感（已在上面用混合大小写覆盖）。
        let h = parse_headers(&[HeaderField::new("capsule-protocol", "?0")]);
        assert!(!h.capsule_protocol);

        // 空字段集：全部默认值。
        let h = parse_headers(&[]);
        assert!(h.method.is_empty() && h.protocol.is_empty());
        assert!(h.path.is_empty() && h.query.is_none());
        assert!(!h.capsule_protocol && h.authorization.is_none());
    }
}
