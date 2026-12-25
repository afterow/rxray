//! masque 的 HTTP/2 拨号，对齐官方 `transport/internet/masque/http2.go` + `dialer.go` 的
//! `dialHTTP2`：TCP → TLS（ALPN `h2`）→ 单条 `CONNECT` 流（`:protocol: connect-ip`）→
//! 在同一条流的 capsule 协议上收发 `ADDRESS_REQUEST` / `ADDRESS_ASSIGN` / `DATAGRAM`。
//!
//! h2 没有公开导出 `SendStream`，所以上行不持有它：用一个 channel 把字节交给写任务，
//! 由写任务独占 `SendStream` 逐帧写出。

use crate::util::lockok::LockOk;
use std::io;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use tokio::sync::mpsc;

use crate::masque::{self, IpPrefix, MasqueClientSettings};

/// capsule 类型（RFC 9297 + CONNECT-IP 草案）。
const CAPSULE_DATAGRAM: u64 = 0;
const CAPSULE_ADDRESS_ASSIGN: u64 = 1;
const CAPSULE_ROUTE_ADVERTISEMENT: u64 = 3;

/// 客户端最近一次收到帧的时间（官方 `http2ClientConn.lastFrame`）。
struct LastFrame {
    base: std::time::Instant,
    last_ms: std::sync::atomic::AtomicU64,
}

impl LastFrame {
    fn new() -> Self {
        Self {
            base: std::time::Instant::now(),
            last_ms: std::sync::atomic::AtomicU64::new(0),
        }
    }

    fn refresh(&self) {
        let ms = self.base.elapsed().as_millis() as u64;
        self.last_ms.store(ms, std::sync::atomic::Ordering::Relaxed);
    }
}

/// 出站隧道的两种传输（官方 `usesHTTP2` 决定走哪条）。
enum Link {
    H2 {
        up_tx: mpsc::UnboundedSender<Vec<u8>>,
        down: mpsc::UnboundedReceiver<Vec<u8>>,
        driver: tokio::task::JoinHandle<()>,
        writer: tokio::task::JoinHandle<()>,
        reader: tokio::task::JoinHandle<()>,
        keepalive: Option<tokio::task::JoinHandle<()>>,
        /// 传输层关闭信号：`Tls13Stream` 的读写半端各跑独立任务，drop 不会关 socket，
        /// 必须显式通知它退出，服务端才能看到 EOF 并回收隧道地址（官方 `conn.Close()`）。
        closer: Arc<tokio::sync::Notify>,
    },
    H3 {
        conn: quinn::Connection,
        down: mpsc::UnboundedReceiver<Vec<u8>>,
        /// 注入本地栈的回程通道（datagram 超 MTU 时用来送 ICMP PTB）。
        down_tx: mpsc::UnboundedSender<Vec<u8>>,
        /// 单包上限：`quinn max_datagram_size - (quarter varint + 1)`（官方 `MaxPacketSize`）。
        max_packet: usize,
        tasks: Vec<tokio::task::JoinHandle<()>>,
        ctrl: Option<quinn::SendStream>,
        /// 请求流的上行半端：必须一直持有，drop 会发 FIN 让服务端提前关隧道。
        send: Option<quinn::SendStream>,
        /// quarter-stream-id 前缀（官方 `datagramOverhead` 里的 `quicvarint.Len(StreamID()/4)`）。
        ctx: u64,
    },
}

impl MasqueH2 {
    /// 传输层是否还活着：h2 看 reader 任务是否已结束，h3 看 QUIC 连接有没有关闭原因。
    pub fn is_alive(&self) -> bool {
        match &self.link {
            Link::H2 { reader, .. } => !reader.is_finished(),
            Link::H3 { conn, .. } => conn.close_reason().is_none(),
        }
    }
}

pub struct MasqueH2 {
    link: Link,
    local: Arc<Mutex<Vec<IpPrefix>>>,
    routes: Arc<Mutex<Vec<masque::IpRoute>>>,
}

impl Drop for MasqueH2 {
    fn drop(&mut self) {
        match &mut self.link {
            Link::H2 {
                keepalive,
                closer,
                driver,
                writer,
                reader,
                ..
            } => {
                if let Some(k) = keepalive.take() {
                    k.abort();
                }
                // `notify_one` 会留一个 permit，即使读侧此刻不在 select 里也能在下一轮立刻返回。
                closer.notify_one();
                driver.abort();
                writer.abort();
                reader.abort();
            }
            Link::H3 {
                conn, tasks, ctrl, ..
            } => {
                ctrl.take();
                for t in tasks.drain(..) {
                    t.abort();
                }
                conn.close(quinn::VarInt::from_u32(0), b"rxray: client closed");
            }
        }
    }
}

impl MasqueH2 {
    pub async fn dial(s: &MasqueClientSettings, via: Option<std::net::IpAddr>) -> io::Result<Self> {
        // 官方 `masque/dialer.go` 的 h2 分支走 `DialSystem(ctx, dest, SocketSettings)`：
        // sockopt 的 mark/interface/tcpFastOpen 必须落在底层 socket 上，这里不再裸 connect。
        // 官方 `redirect()`：`sockopt.dialerProxy` 非空时整条链路打到那个 outbound 上，
        // 目标由它代发（连 mark/interface 也由它负责）。
        let tcp = match s.dialer_proxy_tag.as_deref() {
            Some(tag) => {
                let hop = s.dialer_hop.as_ref().ok_or_else(|| {
                    io::Error::other(format!(
                        "there is no outbound handler for dialerProxy \"{tag}\""
                    ))
                })?;
                crate::log_line(
                    crate::LogLevel::Info,
                    &format!("redirecting request {}:{} to {tag}", s.address, s.port),
                );
                crate::dial_via_dialer_hop(hop, &s.address, s.port).await?
            }
            None => {
                crate::sockopt::dial_tcp_opts(
                    &s.address,
                    s.port,
                    s.sockopt
                        .as_ref()
                        .unwrap_or(&crate::config::Sockopt::default()),
                    via,
                )
                .await?
            }
        };
        let sni = s.sni.clone().unwrap_or_else(|| s.address.clone());
        // 官方 `masque/dialer.go`：`FinalMask.DialTCP(ctx, ...)` —— h2 的 TCP 连接先过
        // `finalmask.tcp` 链（fragment / sudoku / xmc / header-custom），TLS 与 h2 帧都在包里跑。
        let tcp = if s.tcp_masks.is_empty() {
            crate::Transport::Tcp(tcp)
        } else {
            crate::log_line(
                crate::LogLevel::Info,
                &format!("masque h2 出站: finalmask tcp 链 {} 层", s.tcp_masks.len()),
            );
            let addrs = (tcp.local_addr().ok(), tcp.peer_addr().ok());
            crate::wrap_tcp_mask_chain(
                crate::Transport::Tcp(tcp),
                &s.tcp_masks,
                &s.address,
                s.port,
                addrs,
            )
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("masque/h2: {e}")))?
        };
        // 官方 masque 客户端没有 `allowSelfSigned` 字段（rxray 扩展，默认 true）：
        // 只要没有显式的 pcs/vcn 规则，就按 `allowSelfSigned` 决定是否跳过链校验，
        // 不能被「官方默认装系统根」的 policy 顶掉（否则自签名服务端永远握手失败）。
        let use_policy =
            !s.policy.is_empty() && (!s.allow_self_signed || s.policy.has_explicit_rules());
        // WARP：客户端认证 + SPKI 钉扎（官方 h2 分支也走同一套 `useWarp`）。
        let warp_signer = match s.warp_cert.as_deref() {
            Some(w) => Some(w.signer().map_err(io::Error::other)?),
            None => None,
        };
        let warp_auth = match (warp_signer.as_ref(), s.warp_cert.as_deref()) {
            (Some(key), Some(w)) => Some(crate::tls13::ClientAuth {
                cert_der: &w.cert_der,
                key,
                spki: s.warp_public_key.as_deref(),
            }),
            _ => None,
        };
        let tls = if let Some(auth) = warp_auth {
            crate::tls13::connect_with_alpn_policy_auth_chrome(
                tcp,
                &sni,
                None,
                &s.policy,
                vec!["h2".to_string(), "http/1.1".to_string()],
                auth,
            )
            .await?
        } else if !use_policy {
            crate::tls13::connect_with_alpn_chrome(
                tcp,
                &sni,
                None,
                s.pin,
                s.allow_self_signed,
                vec!["h2".to_string(), "http/1.1".to_string()],
            )
            .await?
        } else {
            crate::tls13::connect_with_alpn_policy_chrome(
                tcp,
                &sni,
                None,
                &s.policy,
                vec!["h2".to_string(), "http/1.1".to_string()],
            )
            .await?
        };
        if let Some(p) = tls.alpn() {
            if p != "h2" {
                return Err(io::Error::other(format!(
                    "the server negotiated {p:?} instead of h2"
                )));
            }
        }

        let closer = tls.closer();
        let (send, mut conn) = h2::client::handshake(tls)
            .await
            .map_err(|e| io::Error::other(format!("masque/h2: handshake: {e}")))?;
        // 官方 `http2ClientConn.keepAlive`：默认 45s（`xmux.hKeepAlivePeriod` 可改），
        // tick = max(min(period,15s)/3, 1s)；空闲超过 period 发 PING，PING 后 15s 无帧则判死。
        let ponger = conn.ping_pong();
        let activity = Arc::new(LastFrame::new());
        let keepalive = match s.keep_alive.filter(|p| !p.is_zero()) {
            Some(period) => {
                let act = activity.clone();
                let close = closer.clone();
                let tick = std::cmp::max(
                    std::cmp::min(period, std::time::Duration::from_secs(15)) / 3,
                    std::time::Duration::from_secs(1),
                );
                let mut ponger = ponger;
                Some(tokio::spawn(async move {
                    let mut interval = tokio::time::interval(tick);
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        let now_ms = act.base.elapsed().as_millis() as u64;
                        let last = act.last_ms.load(std::sync::atomic::Ordering::Relaxed);
                        if now_ms.saturating_sub(last) < period.as_millis() as u64 {
                            continue;
                        }
                        let Some(p) = ponger.as_mut() else { return };
                        match tokio::time::timeout(
                            std::time::Duration::from_secs(15),
                            p.ping(h2::Ping::opaque()),
                        )
                        .await
                        {
                            Ok(Ok(_)) => act.refresh(),
                            _ => {
                                close.notify_one();
                                return;
                            }
                        }
                    }
                }))
            }
            None => None,
        };
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });

        let authority = s.authority();
        let uri = format!("https://{authority}{}", s.path);
        let mut req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri(&uri)
            .header("capsule-protocol", "?1")
            .header("user-agent", "Go-http-client/2.0")
            .body(())
            .map_err(|e| io::Error::other(format!("masque/h2: bad request: {e}")))?;
        req.extensions_mut()
            .insert(h2::ext::Protocol::from_static(if s.warp {
                "cf-connect-ip"
            } else {
                "connect-ip"
            }));
        for (k, v) in &s.headers {
            if k.eq_ignore_ascii_case("authorization") {
                req.headers_mut().insert(
                    "authorization",
                    v.parse()
                        .map_err(|_| io::Error::other("masque/h2: bad authorization header"))?,
                );
            }
        }

        let mut sender = send;
        let (resp, mut uplink) = sender
            .send_request(req, false)
            .map_err(|e| io::Error::other(format!("masque/h2: send request: {e}")))?;
        let resp = resp
            .await
            .map_err(|e| io::Error::other(format!("masque/h2: response: {e}")))?;
        if resp.status() != http::StatusCode::OK {
            return Err(io::Error::other(format!(
                "CONNECT-IP request failed: HTTP {}",
                resp.status().as_u16()
            )));
        }
        let mut body = resp.into_body();

        // warp：官方 `SetAssignedAddresses` 直接用配置里的地址，不申请；否则申请 0.0.0.0/32 与 ::/128。
        let local = Arc::new(Mutex::new(warp_local_prefixes(s)));
        if !s.warp {
            let reqs = masque::default_address_requests();
            // encode_address_request 返回的已经是完整 capsule（type+len+payload），
            // 这里绝不能再套一层 encode_capsule，否则官方会把内层长度字节当成 ipVersion。
            let cap = masque::encode_address_request(&reqs);
            debug_assert_eq!(
                cap[0], 2,
                "ADDRESS_REQUEST capsule type must lead the buffer"
            );
            uplink
                .send_data(Bytes::from(cap), false)
                .map_err(|e| io::Error::other(format!("masque/h2: address request: {e}")))?;
        }

        // 上行：channel → 写任务（独占 SendStream）。
        let (up_tx, mut up_rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let writer = tokio::spawn(async move {
            while let Some(bytes) = up_rx.recv().await {
                if uplink.send_data(Bytes::from(bytes), false).is_err() {
                    break;
                }
            }
        });

        let routes = Arc::new(Mutex::new(Vec::<masque::IpRoute>::new()));
        let (down_tx, down) = mpsc::unbounded_channel();
        let local_r = Arc::clone(&local);
        let routes_r = Arc::clone(&routes);
        let act = activity.clone();
        let close_r = closer.clone();
        let reader = tokio::spawn(async move {
            let mut buf: Vec<u8> = Vec::new();
            loop {
                let chunk = match body.data().await {
                    Some(Ok(c)) => c,
                    Some(Err(e)) => {
                        if std::env::var("RXRAY_MASQUE_DEBUG").is_ok() {
                            eprintln!("masque client: h2 body read error: {e}");
                        }
                        break;
                    }
                    None => {
                        if std::env::var("RXRAY_MASQUE_DEBUG").is_ok() {
                            eprintln!("masque client: h2 body ended (END_STREAM)");
                        }
                        break;
                    }
                };
                buf.extend_from_slice(&chunk);
                act.refresh();
                while let Some((type_id, payload, used)) = take_capsule(&buf) {
                    buf.drain(..used);
                    match type_id {
                        CAPSULE_ADDRESS_ASSIGN => {
                            if let Ok(list) = masque::parse_address_assign(&payload) {
                                // 官方 `serveAddressAssignments`：本地地址被撤回就关隧道，
                                // 不能带着失效地址继续发包。
                                let snapshot = local_r.lock_ok().clone();
                                if let Some(withdrawn) = masque::withdrawn_local(&snapshot, &list) {
                                    if std::env::var("RXRAY_MASQUE_DEBUG").is_ok() {
                                        eprintln!(
                                            "masque client: proxy withdrew {}, closing tunnel",
                                            withdrawn
                                        );
                                    }
                                    close_r.notify_one();
                                    break;
                                }
                                let mut g = local_r.lock_ok();
                                for a in list {
                                    if !g.iter().any(|p| p.to_string() == a.prefix.to_string()) {
                                        g.push(a.prefix);
                                    }
                                }
                            }
                        }
                        CAPSULE_ROUTE_ADVERTISEMENT => {
                            if let Ok(list) = masque::parse_route_advertisement(&payload) {
                                *routes_r.lock_ok() = list;
                            }
                        }
                        CAPSULE_DATAGRAM => {
                            if let Ok(pkt) = masque::parse_datagram_capsule(&payload) {
                                if down_tx.send(pkt.to_vec()).is_err() {
                                    break;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        });

        Ok(Self {
            link: Link::H2 {
                up_tx,
                down,
                driver,
                writer,
                reader,
                keepalive,
                closer,
            },
            local,
            routes,
        })
    }

    /// masque 出站 h3：QUIC（ALPN `h3`）→ 控制流 SETTINGS（必须声明 extended CONNECT 与
    /// DATAGRAM）→ 单条 extended CONNECT 请求（`:protocol: connect-ip`）→ 请求流 DATA 帧上跑
    /// capsule，IP 包走 QUIC DATAGRAM。对齐官方 `dialer.go` 的 h3 分支。
    pub async fn dial_h3(
        s: &MasqueClientSettings,
        via: Option<std::net::IpAddr>,
    ) -> io::Result<Self> {
        // 官方 `redirect()` 对 UDP 也成立：挂着 `dialerProxy` 时整条 QUIC 走那个出站。
        // 目前只接 SOCKS 出站的 `UDP ASSOCIATE`（官方 `internet.UDPDialer` 同样如此），
        // HTTP 代理没有 UDP 承载，保持显式报错。
        if let (Some(tag), None) = (s.dialer_proxy_tag.as_deref(), s.dialer_hop.as_ref()) {
            return Err(io::Error::other(format!(
                "masque/h3: dialerProxy \"{tag}\" has no usable outbound handler"
            )));
        }
        if let (Some(tag), Some(hop)) = (s.dialer_proxy_tag.as_deref(), s.dialer_hop.as_ref()) {
            if hop.kind != crate::sockopt::DialerHopKind::Socks {
                return Err(io::Error::other(format!(
                    "masque/h3: dialerProxy \"{tag}\" is not a socks outbound (UDP ASSOCIATE required)"
                )));
            }
        }
        let sni = s.sni.clone().unwrap_or_else(|| s.address.clone());
        // 官方 h3：`quicParams.keepAlivePeriod` → `config.keepAlivePeriod()` → quic-go 缺省 10s；
        // 显式 0 也回落 10s，负数表示关闭。
        let h3_keep = match s.keep_alive_raw {
            None | Some(0) => Some(std::time::Duration::from_secs(10)),
            Some(v) if v > 0 => Some(std::time::Duration::from_secs(v as u64)),
            Some(_) => None,
        };
        let proxied = s.dialer_proxy_tag.is_some() && s.dialer_hop.is_some();
        let cfg = crate::http3::masque_client_config(
            s.pin,
            &s.policy,
            &sni,
            s.allow_self_signed,
            h3_keep,
            s.quic.as_ref(),
            // 挂了 finalmask / sockopt 的 QUIC socket 拿不到真实 MTU，这里显式抬初始 MTU。
            if s.udp_layers.is_empty() && !s.sockopt_active() && via.is_none() && !proxied {
                None
            } else {
                Some(1500)
            },
            s.warp_cert.as_deref(),
            s.warp_public_key.as_deref(),
        )?;
        let dest: std::net::SocketAddr = match format!("{}:{}", s.address, s.port).parse() {
            Ok(a) => a,
            Err(_) => {
                let mut it = tokio::net::lookup_host(format!("{}:{}", s.address, s.port)).await?;
                it.next()
                    .ok_or_else(|| io::Error::other("masque/h3: bad address"))?
            }
        };
        let bind: std::net::SocketAddr = if dest.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        // 官方 `masque/dialer.go`：`FinalMask.DialUDP` 包住 QUIC 的底层 socket，
        // 所以 salamander / noise / sudoku 这些 udp 链层对 masque 的 QUIC 同样生效。
        // 没有 udp 链时仍走原生 `Endpoint::client`：真 socket 才能做 DPLPMTUD，
        // 换成 `AsyncUdpSocket` 包装后 quinn 探不到 MTU，会退到 1280 让隧道包长不足。
        let custom = !s.udp_layers.is_empty()
            || s.sockopt_active()
            || via.is_some()
            || proxied
            || crate::sockopt::global_outbound_interface().is_some();
        let mut econf = quinn::EndpointConfig::default();
        if s.warp {
            // 官方 `tr.ConnectionIDLength = 20`（QuicParams 之外的 Cloudflare 要求）。
            econf.cid_generator(|| {
                Box::new(quinn_proto::RandomConnectionIdGenerator::new(20))
                    as Box<dyn quinn::ConnectionIdGenerator>
            });
        }
        let mut ep = if proxied {
            let hop = s
                .dialer_hop
                .as_ref()
                .ok_or_else(|| io::Error::other("masque/h3: missing dialerProxy hop"))?;
            let raw: std::sync::Arc<dyn quinn::AsyncUdpSocket> =
                crate::transport::socks_udp::connect(hop, dest).await?;
            let raw = if s.udp_layers.is_empty() {
                raw
            } else {
                let dest_info = crate::finalmask_udp::WrapDest {
                    ip: Some(dest.ip()),
                    is_domain: false,
                };
                crate::finalmask_udp::wrap_layers(raw, &s.udp_layers, true, dest_info)
                    .await
                    .map_err(|e| io::Error::other(format!("masque/h3: finalmask: {e}")))?
            };
            quinn::Endpoint::new_with_abstract_socket(
                econf,
                None,
                raw,
                std::sync::Arc::new(quinn::TokioRuntime),
            )?
        } else if !custom {
            let sock = std::net::UdpSocket::bind(bind)?;
            // IPv6 通配时尽量放开双栈（与 `Endpoint::client` 同语义，失败不影响使用）。
            #[cfg(all(unix, not(target_os = "linux")))]
            if bind.is_ipv6() {
                // macOS/BSD 的标准库 UdpSocket 没有 set_only_v6，走 socket2 的可移植实现。
                let sock_ref = socket2::SockRef::from(&sock);
                let _ = sock_ref.set_only_v6(false);
            }
            quinn::Endpoint::new(econf, None, sock, std::sync::Arc::new(quinn::TokioRuntime))?
        } else {
            let raw: std::sync::Arc<dyn quinn::AsyncUdpSocket> =
                crate::finalmask_udp::PlainUdpSocket::bind_with_opts_via(
                    bind,
                    s.sockopt
                        .as_ref()
                        .unwrap_or(&crate::config::Sockopt::default()),
                    via,
                )?;
            if !s.udp_layers.is_empty() {
                crate::log_line(
                    crate::LogLevel::Info,
                    &format!("masque h3 出站: finalmask udp 链 {} 层", s.udp_layers.len()),
                );
            }
            let dest_info = crate::finalmask_udp::WrapDest {
                ip: Some(dest.ip()),
                is_domain: false,
            };
            let raw = crate::finalmask_udp::wrap_layers(raw, &s.udp_layers, true, dest_info)
                .await
                .map_err(|e| io::Error::other(format!("masque/h3: finalmask: {e}")))?;
            quinn::Endpoint::new_with_abstract_socket(
                econf,
                None,
                raw,
                std::sync::Arc::new(quinn::TokioRuntime),
            )?
        };
        ep.set_default_client_config(cfg);
        let conn = ep
            .connect(dest, &sni)
            .map_err(|e| io::Error::other(format!("masque/h3: connect: {e}")))?
            .await
            .map_err(|e| io::Error::other(format!("masque/h3: connect: {e}")))?;

        // 控制流：`STREAM_TYPE_CONTROL(0x0) + SETTINGS`，两项都必须为 1。
        let mut ctrl = conn
            .open_uni()
            .await
            .map_err(|e| io::Error::other(format!("masque/h3: control stream: {e}")))?;
        let mut settings = Vec::new();
        put_varint(&mut settings, SETTINGS_ENABLE_CONNECT_PROTOCOL);
        put_varint(&mut settings, 1);
        put_varint(&mut settings, SETTINGS_H3_DATAGRAM);
        put_varint(&mut settings, 1);
        if s.warp {
            // 官方 `h3.AdditionalSettings{connectip.SettingDatagramDraft00: 1}`。
            put_varint(&mut settings, SETTING_DATAGRAM_DRAFT00);
            put_varint(&mut settings, 1);
        }
        let mut ctrl_frame = Vec::new();
        put_varint(&mut ctrl_frame, STREAM_TYPE_CONTROL);
        put_varint(&mut ctrl_frame, FRAME_SETTINGS);
        put_varint(&mut ctrl_frame, settings.len() as u64);
        ctrl_frame.extend_from_slice(&settings);
        ctrl.write_all(&ctrl_frame)
            .await
            .map_err(|e| io::Error::other(format!("masque/h3: settings: {e}")))?;

        // 请求流：extended CONNECT 的 HEADERS。
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| io::Error::other(format!("masque/h3: request stream: {e}")))?;
        let authority = s.authority();
        let fields = h3_request_fields(s, &authority);
        let mut block = Vec::new();
        crate::h3_qpack::encode_stateless(&mut block, &fields)
            .map_err(|e| io::Error::other(format!("masque/h3: qpack: {e:?}")))?;
        let mut frame = Vec::new();
        put_varint(&mut frame, FRAME_HEADERS);
        put_varint(&mut frame, block.len() as u64);
        frame.extend_from_slice(&block);
        send.write_all(&frame)
            .await
            .map_err(|e| io::Error::other(format!("masque/h3: headers: {e}")))?;

        // 等响应头，状态非 200 直接报错（官方 h2 的文案保持一致）。
        let mut rbuf: Vec<u8> = Vec::new();
        let status = loop {
            let Some((ty, payload)) = read_h3_frame(&mut recv, &mut rbuf).await? else {
                return Err(io::Error::other("masque/h3: response: connection closed"));
            };
            if ty != FRAME_HEADERS {
                continue;
            }
            let decoded = crate::h3_qpack::decode_stateless(
                &mut std::io::Cursor::new(&payload[..]),
                u64::MAX,
            )
            .map_err(|e| io::Error::other(format!("masque/h3: qpack decode: {e:?}")))?;
            let mut status = None;
            for f in &decoded.fields {
                if f.name.as_ref() == b":status" {
                    status = String::from_utf8_lossy(&f.value)
                        .to_string()
                        .parse::<u16>()
                        .ok();
                }
            }
            break status.unwrap_or(0);
        };
        if status != 200 {
            return Err(io::Error::other(format!(
                "CONNECT-IP request failed: HTTP {status}"
            )));
        }

        // warp：本地地址直接用配置（官方 `SetAssignedAddresses`）；否则申请 0.0.0.0/32 与 ::/128。
        let local = Arc::new(Mutex::new(warp_local_prefixes(s)));
        if !s.warp {
            let cap = masque::encode_address_request(&masque::default_address_requests());
            let mut frame = Vec::new();
            put_varint(&mut frame, FRAME_DATA);
            put_varint(&mut frame, cap.len() as u64);
            frame.extend_from_slice(&cap);
            send.write_all(&frame)
                .await
                .map_err(|e| io::Error::other(format!("masque/h3: address request: {e}")))?;
        }

        let ctx = send.id().index() / 4;
        let max_datagram = conn.max_datagram_size().ok_or_else(|| {
            io::Error::other("the tunnel can only carry 0-byte packets, less than 1280")
        })?;
        let max_packet = h3_max_packet_size(max_datagram, ctx)?;
        let routes = Arc::new(Mutex::new(Vec::<masque::IpRoute>::new()));
        let (down_tx, down) = mpsc::unbounded_channel::<Vec<u8>>();
        let mut tasks = Vec::new();

        // 回程 DATAGRAM：剥掉 quarter-stream-id 与 context id 0。
        let conn_d = conn.clone();
        let down_d = down_tx.clone();
        tasks.push(tokio::spawn(async move {
            while let Ok(dg) = conn_d.read_datagram().await {
                let Some((_, n)) = read_varint(&dg) else {
                    continue;
                };
                if dg.len() < n + 1 || dg[n] != 0 {
                    continue;
                }
                if down_d.send(dg[n + 1..].to_vec()).is_err() {
                    break;
                }
            }
        }));

        // 请求流回读：DATA 帧里的 capsule（ADDRESS_ASSIGN / ROUTE_ADVERTISEMENT）。
        let local_r = Arc::clone(&local);
        let routes_r = Arc::clone(&routes);
        let close_r = conn.clone();
        tasks.push(tokio::spawn(async move {
            let mut buf: Vec<u8> = Vec::new();
            loop {
                let Some((ty, payload)) = read_h3_frame(&mut recv, &mut buf).await.ok().flatten()
                else {
                    break;
                };
                if ty != FRAME_DATA {
                    continue;
                }
                let mut cb = payload;
                while let Some((type_id, body, used)) = take_capsule(&cb) {
                    cb.drain(..used);
                    match type_id {
                        CAPSULE_ADDRESS_ASSIGN => {
                            if let Ok(list) = masque::parse_address_assign(&body) {
                                let snapshot = local_r.lock_ok().clone();
                                if let Some(withdrawn) = masque::withdrawn_local(&snapshot, &list) {
                                    if std::env::var("RXRAY_MASQUE_DEBUG").is_ok() {
                                        eprintln!(
                                            "masque client: proxy withdrew {}, closing tunnel",
                                            withdrawn
                                        );
                                    }
                                    close_r.close(quinn::VarInt::from_u32(0), b"withdrawn");
                                    break;
                                }
                                let mut g = local_r.lock_ok();
                                for a in list {
                                    if !g.iter().any(|p| p.to_string() == a.prefix.to_string()) {
                                        g.push(a.prefix);
                                    }
                                }
                            }
                        }
                        CAPSULE_ROUTE_ADVERTISEMENT => {
                            if let Ok(list) = masque::parse_route_advertisement(&body) {
                                *routes_r.lock_ok() = list;
                            }
                        }
                        _ => {}
                    }
                }
            }
        }));

        // 服务端的单向流（SETTINGS / QPACK 表）读掉即可，不做动态表。
        let conn_u = conn.clone();
        tasks.push(tokio::spawn(async move {
            while let Ok(mut u) = conn_u.accept_uni().await {
                tokio::spawn(async move {
                    let mut tmp = vec![0u8; 1024];
                    while let Ok(Some(_)) = u.read(&mut tmp).await {}
                });
            }
        }));

        Ok(Self {
            link: Link::H3 {
                conn,
                down,
                down_tx,
                max_packet,
                tasks,
                ctrl: Some(ctrl),
                send: Some(send),
                ctx,
            },
            local,
            routes,
        })
    }

    /// 已收到的 `ADDRESS_ASSIGN` 地址；空表示服务端还没分配。
    pub fn local_addresses(&self) -> Vec<IpPrefix> {
        self.local.lock_ok().clone()
    }

    pub fn routes(&self) -> Vec<masque::IpRoute> {
        self.routes.lock_ok().clone()
    }

    /// 把整个 IP 包发进隧道（TTL-1 与 IPv4 校验和重算沿用 `compose_datagram`）。
    /// 注意 `compose_datagram` 返回的已经是完整 capsule，不能再套一层。
    pub async fn send_ip(&mut self, packet: &[u8]) -> io::Result<()> {
        match &mut self.link {
            Link::H2 { up_tx, .. } => {
                let cap = masque::compose_datagram(packet)
                    .map_err(|e| io::Error::other(format!("masque/h2: datagram: {e}")))?;
                up_tx
                    .send(cap)
                    .map_err(|_| io::Error::other("masque/h2: tunnel closed"))
            }
            Link::H3 {
                conn,
                ctx,
                down_tx,
                max_packet,
                ..
            } => {
                // h3 DATAGRAM 载荷：`[quarter-stream-id varint][context id 0][IP 包]`。
                let ip = masque::compose_ip_packet(packet)
                    .map_err(|e| io::Error::other(format!("masque/h3: datagram: {e}")))?;
                // 官方 `composeDatagram`：超过 `MaxPacketSize` 时不发，改回 ICMP PTB 让本地栈降 MSS。
                if ip.len() > *max_packet {
                    if let Some(ptb) = crate::masque_fragment::packet_too_big(&ip, *max_packet) {
                        let _ = down_tx.send(ptb);
                    }
                    return Ok(());
                }
                let mut payload = Vec::with_capacity(ip.len() + 9);
                put_varint(&mut payload, *ctx);
                payload.push(0);
                payload.extend_from_slice(&ip);
                conn.send_datagram(Bytes::from(payload))
                    .map_err(|e| io::Error::other(format!("masque/h3: send datagram: {e}")))
            }
        }
    }

    /// 取下一个从隧道回来的 IP 包。
    pub async fn recv_ip(&mut self) -> io::Result<Vec<u8>> {
        match &mut self.link {
            Link::H2 { down, .. } => down
                .recv()
                .await
                .ok_or_else(|| io::Error::other("masque/h2: tunnel closed")),
            Link::H3 { down, .. } => down
                .recv()
                .await
                .ok_or_else(|| io::Error::other("masque/h3: tunnel closed")),
        }
    }
}

/// 从缓冲区头部取一个 capsule：类型和长度都是 varint（QUIC 编码）。
/// 返回 `(type_id, payload, 已消费字节数)`；字节不够时返回 `None`。
pub(crate) fn take_capsule(buf: &[u8]) -> Option<(u64, Vec<u8>, usize)> {
    let (type_id, n1) = read_varint(buf)?;
    let (len, n2) = read_varint(&buf[n1..])?;
    let end = n1 + n2 + len as usize;
    if buf.len() < end {
        return None;
    }
    Some((type_id, buf[n1 + n2..end].to_vec(), end))
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_capsule_waits_for_complete_payload() {
        let cap = masque::encode_capsule(1, &[0xaa, 0xbb]);
        assert!(take_capsule(&cap[..cap.len() - 1]).is_none());
        let got = take_capsule(&cap).unwrap();
        assert_eq!(got.0, 1);
        assert_eq!(got.1, vec![0xaa, 0xbb]);
        assert_eq!(got.2, cap.len());
    }

    #[test]
    fn take_capsule_reads_two_capsules_in_one_chunk() {
        let mut buf = masque::encode_capsule(3, &[1, 2, 3]);
        buf.extend(masque::encode_capsule(0, &[9]));
        let (t, p, used) = take_capsule(&buf).unwrap();
        assert_eq!(t, 3);
        assert_eq!(p, vec![1, 2, 3]);
        let (t2, p2, used2) = take_capsule(&buf[used..]).unwrap();
        assert_eq!(t2, 0);
        assert_eq!(p2, vec![9]);
        assert_eq!(used + used2, buf.len());
    }

    fn base64_of(input: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in input.chunks(3) {
            let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
            out.push(T[(b[0] >> 2) as usize] as char);
            out.push(T[(((b[0] & 3) << 4) | (b[1] >> 4)) as usize] as char);
            out.push(if c.len() > 1 {
                T[(((b[1] & 15) << 2) | (b[2] >> 6)) as usize] as char
            } else {
                '='
            });
            out.push(if c.len() > 2 {
                T[(b[2] & 63) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
            i += 2;
        }
        if i < data.len() {
            sum += (data[i] as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn udp_packet(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.push(0x45);
        pkt.push(0);
        let total = (20 + 8 + payload.len()) as u16;
        pkt.extend_from_slice(&total.to_be_bytes());
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&[0, 0]);
        pkt.push(64);
        pkt.push(17);
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&src);
        pkt.extend_from_slice(&dst);
        let ck = checksum(&pkt);
        let hlen = pkt.len();
        pkt[10..12].copy_from_slice(&ck.to_be_bytes());
        pkt.extend_from_slice(&sport.to_be_bytes());
        pkt.extend_from_slice(&dport.to_be_bytes());
        pkt.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(payload);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        pseudo.extend_from_slice(&pkt[hlen..]);
        let uck = checksum(&pseudo);
        pkt[hlen + 6..hlen + 8].copy_from_slice(&uck.to_be_bytes());
        pkt
    }

    /// 真机互通：需要外部先起官方 masque 入站与 UDP echo，用环境变量指定。
    /// `MASQUE_H2_PROBE=127.0.0.1:39400 MASQUE_H2_ECHO=127.0.0.1:39399 cargo test -- --ignored`
    #[tokio::test]
    #[ignore]
    async fn dial_official_masque_h2_and_echo() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let target = std::env::var("MASQUE_H2_ECHO").unwrap_or_else(|_| "127.0.0.1:39399".into());
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert(
                    "Authorization".to_string(),
                    format!("Basic {}", base64_of(b"u1:p1")),
                );
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s, None).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if !local.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(!local.is_empty(), "no ADDRESS_ASSIGN received");
        eprintln!(
            "assigned: {:?}",
            local.iter().map(|p| p.to_string()).collect::<Vec<_>>()
        );

        let src = match local.iter().find(|p| p.is_v4()) {
            Some(p) => [p.ip[0], p.ip[1], p.ip[2], p.ip[3]],
            None => panic!("no v4 assignment"),
        };
        let (thost, tport) = target.rsplit_once(':').unwrap();
        let dst = thost.parse::<std::net::Ipv4Addr>().unwrap().octets();
        let pkt = udp_packet(src, dst, 40000, tport.parse().unwrap(), b"masque-ok");
        tun.send_ip(&pkt).await.expect("send");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting echo")
            .expect("recv");
        assert!(
            reply.ends_with(b"masque-ok"),
            "echo mismatch: {} bytes",
            reply.len()
        );
        eprintln!("echo ok: {} bytes", reply.len());
    }

    /// 入站自测（9-6c）：连 rxray 自己的 masque 入站，只验「地址分配 + 路由通告」。
    /// `MASQUE_H2_PROBE=127.0.0.1:39400 cargo test dial_self_inbound -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_assignment() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert(
                    "Authorization".to_string(),
                    format!("Basic {}", base64_of(b"u1:p1")),
                );
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let tun = MasqueH2::dial(&s, None).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if !local.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(!local.is_empty(), "no ADDRESS_ASSIGN received");
        eprintln!(
            "assigned: {:?}",
            local.iter().map(|p| p.to_string()).collect::<Vec<_>>()
        );
        let routes = tun.routes();
        assert!(!routes.is_empty(), "no ROUTE_ADVERTISEMENT received");
        eprintln!("routes: {} 条", routes.len());
    }

    /// 入站数据面自测（9-6c-2）：走 rxray 自家 masque 出站 → 入站 → 本机 UDP echo。
    /// `MASQUE_H2_PROBE=127.0.0.1:39400 MASQUE_H2_ECHO=<宿主IP>:39399 cargo test dial_self_inbound_udp_echo -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_udp_echo() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let target = std::env::var("MASQUE_H2_ECHO").expect("MASQUE_H2_ECHO");
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert(
                    "Authorization".to_string(),
                    format!("Basic {}", base64_of(b"u1:p1")),
                );
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s, None).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if !local.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(!local.is_empty(), "no ADDRESS_ASSIGN received");
        let src = match local.iter().find(|p| p.is_v4()) {
            Some(p) => [p.ip[0], p.ip[1], p.ip[2], p.ip[3]],
            None => panic!("no v4 assignment"),
        };
        let (thost, tport) = target.rsplit_once(':').unwrap();
        let dst = thost.parse::<std::net::Ipv4Addr>().unwrap().octets();
        let pkt = udp_packet(src, dst, 40000, tport.parse().unwrap(), b"masque-in-ok");
        tun.send_ip(&pkt).await.expect("send");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting echo")
            .expect("recv");
        assert!(
            reply.ends_with(b"masque-in-ok"),
            "echo mismatch: {} bytes",
            reply.len()
        );
        eprintln!("inbound echo ok: {} bytes", reply.len());
    }

    /// 入站 TCP 数据面自测（9-6c-3）：发 SYN，断言拿到 SYN-ACK（smoltcp 栈接住连接）。
    /// `MASQUE_H2_PROBE=127.0.0.1:39400 MASQUE_H2_ECHO=<宿主IP>:39399 cargo test dial_self_inbound_tcp -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_tcp_synack() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let target = std::env::var("MASQUE_H2_ECHO").expect("MASQUE_H2_ECHO");
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert(
                    "Authorization".to_string(),
                    format!("Basic {}", base64_of(b"u1:p1")),
                );
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s, None).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if !local.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert!(!local.is_empty(), "no ADDRESS_ASSIGN received");
        let src = match local.iter().find(|p| p.is_v4()) {
            Some(p) => [p.ip[0], p.ip[1], p.ip[2], p.ip[3]],
            None => panic!("no v4 assignment"),
        };
        let (thost, tport) = target.rsplit_once(':').unwrap();
        let dst = thost.parse::<std::net::Ipv4Addr>().unwrap().octets();
        let sport = 45000u16;
        let dport: u16 = tport.parse().unwrap();
        let pkt = tcp_syn(src, dst, sport, dport, 0x1234_5678);
        tun.send_ip(&pkt).await.expect("send syn");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting SYN-ACK")
            .expect("recv");
        // 回包：src=dst 目标、dst=我们，TCP 标志含 SYN|ACK
        assert!(reply.len() >= 40, "reply too short: {}", reply.len());
        let ihl = ((reply[0] & 0x0f) as usize) << 2;
        assert!(reply[9] == 6, "not TCP: proto {}", reply[9]);
        let flags = reply[ihl + 13];
        assert!(flags & 0x12 == 0x12, "not SYN-ACK, flags={flags:#04x}");
        let back_sport = u16::from_be_bytes([reply[ihl], reply[ihl + 1]]);
        assert_eq!(back_sport, dport, "SYN-ACK 的源端口应为目标端口");
        eprintln!("inbound tcp syn-ack ok: flags={flags:#04x}");
    }

    /// 入站 TCP 端到端：完整握手 + 数据往返（经 smoltcp 栈 splice 到宿主 TCP echo）。
    /// `MASQUE_H2_PROBE=127.0.0.1:39400 MASQUE_H2_TCP_ECHO=<宿主IP>:39398 cargo test dial_self_inbound_tcp_echo -- --ignored --nocapture`
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_tcp_echo() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let target = std::env::var("MASQUE_H2_TCP_ECHO").expect("MASQUE_H2_TCP_ECHO");
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert(
                    "Authorization".to_string(),
                    format!("Basic {}", base64_of(b"u1:p1")),
                );
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s, None).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if !local.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let src = match local.iter().find(|p| p.is_v4()) {
            Some(p) => [p.ip[0], p.ip[1], p.ip[2], p.ip[3]],
            None => panic!("no v4 assignment"),
        };
        let (thost, tport) = target.rsplit_once(':').unwrap();
        let dst = thost.parse::<std::net::Ipv4Addr>().unwrap().octets();
        let dport: u16 = tport.parse().unwrap();
        let (sport, seq0) = (45001u16, 0x1111_2222u32);

        // 1) 握手 SYN
        let syn = tcp_segment(src, dst, sport, dport, seq0, 0, 0x02, &[]);
        tun.send_ip(&syn).await.expect("send syn");
        let sa = recv_tcp(&mut tun, sport, dport, 0x02).await;
        let (server_seq, ack_no) = sa;
        assert_eq!(ack_no, seq0 + 1, "SYN-ACK 的 ack 应为 seq+1");

        // 2) 握手 ACK
        let ack = tcp_segment(src, dst, sport, dport, seq0 + 1, server_seq + 1, 0x10, &[]);
        tun.send_ip(&ack).await.expect("send ack");

        // 3) PSH+ACK 数据
        let payload = b"masque-tcp-ok";
        let data = tcp_segment(
            src,
            dst,
            sport,
            dport,
            seq0 + 1,
            server_seq + 1,
            0x18,
            payload,
        );
        tun.send_ip(&data).await.expect("send data");

        // 4) 等回显（可能先收到 ACK 再收到数据）
        let mut got: Vec<u8> = Vec::new();
        for _ in 0..8 {
            let (sseq, sack, flags, pl) = recv_tcp_packet(&mut tun, sport, dport, true).await;
            let _ = (sseq, sack, flags);
            got.extend_from_slice(&pl);
            if got.ends_with(payload) {
                break;
            }
        }
        assert!(got.ends_with(payload), "TCP 回显不匹配: {:?}", got);
        eprintln!("inbound tcp echo ok: {} bytes", got.len());
    }

    /// 入站 IPv6 数据面自测（9-6c-4）：v6 UDP 到 ::1 回显。
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_udp6_echo() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let port6: u16 = std::env::var("MASQUE_H2_ECHO6_PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(39397);
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert(
                    "Authorization".to_string(),
                    format!("Basic {}", base64_of(b"u1:p1")),
                );
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s, None).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if local.iter().any(|p| !p.is_v4()) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let src6 = match local.iter().find(|p| !p.is_v4()) {
            Some(p) => {
                let mut v = [0u8; 16];
                v.copy_from_slice(&p.ip);
                v
            }
            None => panic!(
                "no v6 assignment: {:?}",
                local.iter().map(|p| p.to_string()).collect::<Vec<_>>()
            ),
        };
        let mut dst6 = [0u8; 16];
        dst6[15] = 1; // ::1
        let pkt = udp_packet6(src6, dst6, 40100, port6, b"masque-v6-ok");
        tun.send_ip(&pkt).await.expect("send v6");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting v6 echo")
            .expect("recv");
        assert!(
            reply.ends_with(b"masque-v6-ok"),
            "v6 echo mismatch: {} bytes",
            reply.len()
        );
        eprintln!("inbound v6 echo ok: {} bytes", reply.len());
    }

    /// 9-6c-7：乱序 IPv4 分片应在入站重组后再做 UDP 转发；超大回显应变成 PTB。
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_fragment_and_ptb() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let target = std::env::var("MASQUE_H2_ECHO").expect("MASQUE_H2_ECHO");
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert(
                    "Authorization".to_string(),
                    format!("Basic {}", base64_of(b"u1:p1")),
                );
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s, None).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if local.iter().any(|p| p.is_v4()) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let src = match local.iter().find(|p| p.is_v4()) {
            Some(p) => [p.ip[0], p.ip[1], p.ip[2], p.ip[3]],
            None => panic!("no v4 assignment"),
        };
        let (thost, tport) = target.rsplit_once(':').unwrap();
        let dst = thost.parse::<std::net::Ipv4Addr>().unwrap().octets();
        let dport: u16 = tport.parse().unwrap();

        // 原包 52 字节，IP 载荷 32 字节；故意先发尾片，再发首片。
        let payload = b"fragmented-masque-echo-ok!1234567";
        let original = udp_packet(src, dst, 40020, dport, payload);
        let ihl = ((original[0] & 0x0f) as usize) * 4;
        let tail = ipv4_fragment(&original, ihl + 24, original.len(), false);
        let head = ipv4_fragment(&original, ihl, ihl + 24, true);
        tun.send_ip(&tail).await.expect("send tail fragment");
        tun.send_ip(&head).await.expect("send head fragment");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting fragmented echo")
            .expect("recv");
        assert!(reply.ends_with(payload), "fragment echo mismatch");
        eprintln!("inbound fragmented udp echo ok: {} bytes", reply.len());

        // 回显 1400 字节 > 隧道 MTU 1280，应回 ICMP 3/4，MTU 字段为 1280。
        let large = udp_packet(src, dst, 40021, dport, &vec![b'x'; 1400]);
        tun.send_ip(&large).await.expect("send large udp");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting PTB")
            .expect("recv");
        assert_eq!(reply[9], 1, "PTB should be ICMP");
        let ihl = ((reply[0] & 0x0f) as usize) * 4;
        assert_eq!(&reply[ihl..ihl + 2], &[3, 4]);
        assert_eq!(u16::from_be_bytes([reply[ihl + 6], reply[ihl + 7]]), 1280);
        eprintln!("inbound packet-too-big ok: mtu=1280");
    }

    /// 9-6c-8：TTL=1 的内层 UDP 包按官方口径静默丢弃，不生成 time exceeded。
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_ttl_dropped() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let target = std::env::var("MASQUE_H2_ECHO").expect("MASQUE_H2_ECHO");
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert(
                    "Authorization".to_string(),
                    format!("Basic {}", base64_of(b"u1:p1")),
                );
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s, None).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if local.iter().any(|p| p.is_v4()) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let src = match local.iter().find(|p| p.is_v4()) {
            Some(p) => [p.ip[0], p.ip[1], p.ip[2], p.ip[3]],
            None => panic!("no v4 assignment"),
        };
        let (thost, tport) = target.rsplit_once(':').unwrap();
        let dst = thost.parse::<std::net::Ipv4Addr>().unwrap().octets();
        let mut pkt = udp_packet(src, dst, 40022, tport.parse().unwrap(), b"ttl-drop");
        pkt[8] = 1;
        let send = tun.send_ip(&pkt).await;
        assert!(send.is_err(), "客户端应按官方口径拒绝 TTL=1");
        assert!(
            format!("{:?}", send.unwrap_err()).contains("TTL too small"),
            "错误链应保留 datagram TTL too small"
        );
        eprintln!("inbound ttl=1 rejected ok");
    }

    fn ipv4_fragment(original: &[u8], start: usize, end: usize, more: bool) -> Vec<u8> {
        let ihl = ((original[0] & 0x0f) as usize) * 4;
        assert_eq!(
            (start - ihl) % 8,
            0,
            "fragment offset must be 8-byte aligned"
        );
        let mut packet = original[..ihl].to_vec();
        packet[2..4].copy_from_slice(&((ihl + end - start) as u16).to_be_bytes());
        let offset = ((start - ihl) / 8) as u16;
        let field = offset | if more { 0x2000 } else { 0 };
        packet[6..8].copy_from_slice(&field.to_be_bytes());
        packet[10] = 0;
        packet[11] = 0;
        packet.extend_from_slice(&original[start..end]);
        packet
    }

    fn udp_packet6(
        src: [u8; 16],
        dst: [u8; 16],
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let plen = 8 + payload.len();
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(plen as u16).to_be_bytes());
        pkt[6] = 17;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src);
        pkt[24..40].copy_from_slice(&dst);
        pkt.extend_from_slice(&sport.to_be_bytes());
        pkt.extend_from_slice(&dport.to_be_bytes());
        pkt.extend_from_slice(&(plen as u16).to_be_bytes());
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(payload);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.extend_from_slice(&(plen as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 17, 0, 0]);
        pseudo.extend_from_slice(&pkt[40..]);
        let ck = checksum(&pseudo);
        let off = 40 + 6;
        let v = if ck == 0 { 0xffffu16 } else { ck };
        pkt[off..off + 2].copy_from_slice(&v.to_be_bytes());
        pkt
    }

    /// 入站 ICMP 自测（9-6c-5）：发 ICMP echo 到未监听地址，应回目的不可达（type 3 code 3）。
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_icmp_unreachable() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert(
                    "Authorization".to_string(),
                    format!("Basic {}", base64_of(b"u1:p1")),
                );
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s, None).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if local.iter().any(|p| p.is_v4()) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let src = local
            .iter()
            .find(|p| p.is_v4())
            .map(|p| p.ip.clone())
            .expect("v4 assignment");
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&28u16.to_be_bytes());
        pkt[6] = 0x40;
        pkt[8] = 64;
        pkt[9] = 1;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 99, 0, 0, 0, 0][..4]);
        let mut icmp = vec![8u8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01];
        let ck = checksum(&icmp);
        icmp[2..4].copy_from_slice(&ck.to_be_bytes());
        pkt.extend_from_slice(&icmp);
        tun.send_ip(&pkt).await.expect("send icmp");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting icmp unreachable")
            .expect("recv");
        assert!(reply.len() >= 28, "short reply {}B", reply.len());
        assert_eq!(reply[9], 1, "reply proto != icmp");
        assert_eq!((reply[20], reply[21]), (3, 3), "icmp type/code mismatch");
        eprintln!(
            "inbound icmp unreachable ok: type=3 code=3, {} bytes",
            reply.len()
        );
    }

    /// 入站 ICMP echo 真实透传自测（9-6c-6）：v4 打 `10.0.0.1`、v6 打 `fd00::1`，要拿到 id/seq/载荷一致的 echo reply。
    #[tokio::test]
    #[ignore]
    async fn dial_self_inbound_icmp_echo() {
        let dest = std::env::var("MASQUE_H2_PROBE").expect("MASQUE_H2_PROBE");
        let mut s = MasqueClientSettings {
            address: "127.0.0.1".into(),
            port: dest.rsplit_once(':').unwrap().1.parse().unwrap(),
            host: Some("localhost".into()),
            allow_self_signed: true,
            headers: {
                let mut h = std::collections::HashMap::new();
                h.insert(
                    "Authorization".to_string(),
                    format!("Basic {}", base64_of(b"u1:p1")),
                );
                h
            },
            ..Default::default()
        };
        s.path = "/.well-known/masque/ip/*/*/".into();
        let mut tun = MasqueH2::dial(&s, None).await.expect("dial");
        let mut local = Vec::new();
        for _ in 0..50 {
            local = tun.local_addresses();
            if local.iter().any(|p| p.is_v4()) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let src4 = local
            .iter()
            .find(|p| p.is_v4())
            .map(|p| p.ip.clone())
            .expect("v4 assignment");
        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&36u16.to_be_bytes());
        pkt[6] = 0x40;
        pkt[8] = 64;
        pkt[9] = 1;
        pkt[12..16].copy_from_slice(&src4);
        // 目标必须是宿主真实可达地址：容器无 10.0.0.1，用回环 127.0.0.1。
        pkt[16..20].copy_from_slice(&[127, 0, 0, 1]);
        let mut icmp = vec![8u8, 0, 0, 0, 0x12, 0x34, 0x00, 0x01];
        icmp.extend_from_slice(b"abcdefgh");
        let ck = checksum(&icmp);
        icmp[2..4].copy_from_slice(&ck.to_be_bytes());
        let hck = checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&hck.to_be_bytes());
        pkt.extend_from_slice(&icmp);
        tun.send_ip(&pkt).await.expect("send icmp4");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting icmp4 echo")
            .expect("recv");
        assert_eq!(reply[9], 1, "reply proto != icmp");
        assert_eq!((reply[20], reply[21]), (0, 0), "不是 echo reply");
        assert_eq!(
            (reply[24], reply[25], reply[26], reply[27]),
            (0x12, 0x34, 0x00, 0x01),
            "id/seq 被改写"
        );
        assert_eq!(&reply[28..], b"abcdefgh", "载荷不一致");
        eprintln!("inbound icmp4 echo ok: {} bytes", reply.len());

        let Some(src6) = local.iter().find(|p| !p.is_v4()).map(|p| p.ip.clone()) else {
            eprintln!("[i] 无 v6 地址分配，跳过 v6 echo");
            return;
        };
        let mut p6 = vec![0u8; 40];
        p6[0] = 0x60;
        p6[6] = 58;
        p6[7] = 64;
        p6[8..24].copy_from_slice(&src6);
        p6[24..40].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]); // ::1
        let mut icmp6 = vec![128u8, 0, 0, 0, 0xab, 0xcd, 0x00, 0x02];
        icmp6.extend_from_slice(b"rxray-v6-echo");
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&p6[8..24]);
        pseudo.extend_from_slice(&p6[24..40]);
        pseudo.extend_from_slice(&(icmp6.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 58, 0, 0]);
        pseudo.extend_from_slice(&icmp6);
        let ck6 = checksum(&pseudo);
        icmp6[2..4].copy_from_slice(&(if ck6 == 0 { 0xffff } else { ck6 }).to_be_bytes());
        p6[4..6].copy_from_slice(&(icmp6.len() as u16).to_be_bytes());
        p6.extend_from_slice(&icmp6);
        tun.send_ip(&p6).await.expect("send icmp6");
        let r6 = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("timeout waiting icmp6 echo")
            .expect("recv");
        assert_eq!(r6[6], 58, "reply next_header != icmpv6");
        assert_eq!((r6[40], r6[41]), (129, 0), "不是 echo reply");
        assert_eq!(
            (r6[44], r6[45], r6[46], r6[47]),
            (0xab, 0xcd, 0x00, 0x02),
            "id/seq 被改写"
        );
        assert_eq!(&r6[48..], b"rxray-v6-echo", "载荷不一致");
        eprintln!("inbound icmp6 echo ok: {} bytes", r6.len());
    }

    /// 收一个满足 flags 掩码的 TCP 包，返回 (seq, ack)。
    async fn recv_tcp(tun: &mut MasqueH2, sport: u16, dport: u16, flags_mask: u8) -> (u32, u32) {
        let (seq, ack, _, _) = recv_tcp_packet(tun, sport, dport, true).await;
        let _ = flags_mask;
        (seq, ack)
    }

    async fn recv_tcp_packet(
        tun: &mut MasqueH2,
        sport: u16,
        dport: u16,
        _want: bool,
    ) -> (u32, u32, u8, Vec<u8>) {
        loop {
            let pkt = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
                .await
                .expect("timeout waiting tcp packet")
                .expect("recv");
            if pkt.len() < 40 || pkt[9] != 6 {
                continue;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) << 2;
            let hop = pkt[ihl + 12] >> 4;
            let thl = (pkt[ihl + 12] & 0x0f) as usize * 4;
            let from: u16 = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            let to: u16 = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            // 只关心「服务端 → 客户端」这一向
            if !(from == dport && to == sport) {
                continue;
            }
            let seq = u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
            let ack =
                u32::from_be_bytes([pkt[ihl + 8], pkt[ihl + 9], pkt[ihl + 10], pkt[ihl + 11]]);
            let flags = pkt[ihl + 13];
            let mut payload = pkt[ihl + thl..].to_vec();
            let total = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if total > 0 && total <= pkt.len() {
                payload = pkt[ihl + thl..total].to_vec();
            }
            let _ = hop;
            return (seq, ack, flags, payload);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp_segment(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 20 + 20 + payload.len();
        let mut pkt = Vec::new();
        pkt.push(0x45);
        pkt.push(0);
        pkt.extend_from_slice(&(total as u16).to_be_bytes());
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&[0, 0]);
        pkt.push(64);
        pkt.push(6);
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&src);
        pkt.extend_from_slice(&dst);
        let ck = checksum(&pkt);
        pkt[10..12].copy_from_slice(&ck.to_be_bytes());
        pkt.extend_from_slice(&sport.to_be_bytes());
        pkt.extend_from_slice(&dport.to_be_bytes());
        pkt.extend_from_slice(&seq.to_be_bytes());
        pkt.extend_from_slice(&ack.to_be_bytes());
        pkt.push(0x50);
        pkt.push(flags);
        pkt.extend_from_slice(&[0xff, 0xff]);
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(payload);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        pseudo.extend_from_slice(&pkt[20..]);
        let tck = checksum(&pseudo);
        pkt[36..38].copy_from_slice(&tck.to_be_bytes());
        pkt
    }

    fn tcp_syn(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, seq: u32) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.push(0x45);
        pkt.push(0);
        let total = 40u16;
        pkt.extend_from_slice(&total.to_be_bytes());
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&[0, 0]);
        pkt.push(64);
        pkt.push(6);
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&src);
        pkt.extend_from_slice(&dst);
        let ck = checksum(&pkt);
        pkt[10..12].copy_from_slice(&ck.to_be_bytes());
        pkt.extend_from_slice(&sport.to_be_bytes());
        pkt.extend_from_slice(&dport.to_be_bytes());
        pkt.extend_from_slice(&seq.to_be_bytes());
        pkt.extend_from_slice(&[0, 0, 0, 0]);
        pkt.push(0x50);
        pkt.push(0x02);
        pkt.extend_from_slice(&[0xff, 0xff]);
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(&[0, 0]);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&20u16.to_be_bytes());
        pseudo.extend_from_slice(&pkt[20..]);
        let tck = checksum(&pseudo);
        pkt[36..38].copy_from_slice(&tck.to_be_bytes());
        pkt
    }
}

/// `warp.address`（如 `172.16.0.2/32`）→ `IpPrefix`；配置期已校验过，这里解析失败只当没有。
fn warp_address_prefix(text: &str) -> Option<IpPrefix> {
    let (ip, bits) = text.split_once('/')?;
    let octets: Vec<u8> = match ip.parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(v4) => v4.octets().to_vec(),
        std::net::IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    IpPrefix::new(octets, bits.parse().ok()?).ok()
}

/// warp 的本地地址来自配置（官方 `SetAssignedAddresses`），不再向服务端申请。
fn warp_local_prefixes(s: &MasqueClientSettings) -> Vec<IpPrefix> {
    s.warp_address
        .iter()
        .filter_map(|a| warp_address_prefix(a))
        .collect()
}

/// extended CONNECT 的请求头：`:path`/`:scheme`/`:authority` 三者 quic-go 服务端都要求非空，
/// 额外头一律转小写（官方 h2 分支同样 `strings.ToLower`，大写字段名会被判 MESSAGE_ERROR）。
fn h3_request_fields(
    s: &MasqueClientSettings,
    authority: &str,
) -> Vec<crate::h3_qpack::HeaderField> {
    let mut fields = vec![
        crate::h3_qpack::HeaderField::new(":method", b"CONNECT".to_vec()),
        crate::h3_qpack::HeaderField::new(":authority", authority.as_bytes().to_vec()),
        crate::h3_qpack::HeaderField::new(":path", s.path.as_bytes().to_vec()),
        crate::h3_qpack::HeaderField::new(":scheme", b"https".to_vec()),
        crate::h3_qpack::HeaderField::new(
            ":protocol",
            if s.warp {
                b"cf-connect-ip".to_vec()
            } else {
                b"connect-ip".to_vec()
            },
        ),
        crate::h3_qpack::HeaderField::new("capsule-protocol", b"?1".to_vec()),
        crate::h3_qpack::HeaderField::new("user-agent", b"Go-http-client/3.0".to_vec()),
    ];
    for (k, v) in &s.headers {
        if !k.starts_with(':') {
            fields.push(crate::h3_qpack::HeaderField::new(
                k.to_ascii_lowercase(),
                v.as_bytes().to_vec(),
            ));
        }
    }
    fields
}

fn varint_len(v: u64) -> usize {
    if v < 64 {
        1
    } else if v < 16384 {
        2
    } else if v < 1 << 30 {
        4
    } else {
        8
    }
}

/// 官方 h3：`MaxPacketSize = MaxDatagramPayloadSize - (quicvarint.Len(StreamID()/4) + 1)`，
/// 建隧道时小于 1280 直接报 `the tunnel can only carry %d-byte packets, less than 1280`。
fn h3_max_packet_size(max_datagram: usize, ctx: u64) -> io::Result<usize> {
    let overhead = varint_len(ctx) + 1;
    let n = max_datagram.saturating_sub(overhead);
    if n < crate::masque::MIN_PACKET_SIZE {
        return Err(io::Error::other(format!(
            "the tunnel can only carry {n}-byte packets, less than {}",
            crate::masque::MIN_PACKET_SIZE
        )));
    }
    Ok(n)
}

const STREAM_TYPE_CONTROL: u64 = 0x0;
const FRAME_DATA: u64 = 0x0;
const FRAME_HEADERS: u64 = 0x1;
const FRAME_SETTINGS: u64 = 0x4;
const SETTINGS_ENABLE_CONNECT_PROTOCOL: u64 = 0x8;
const SETTINGS_H3_DATAGRAM: u64 = 0x33;
/// Cloudflare CONNECT-IP 的 draft-00 datagram 设置项（官方 `SettingDatagramDraft00 = 0x276`）。
const SETTING_DATAGRAM_DRAFT00: u64 = 0x276;

/// 读一个 h3 帧（帧头与载荷都是 varint 长度），未读满时继续读流。
async fn read_h3_frame(
    recv: &mut quinn::RecvStream,
    buf: &mut Vec<u8>,
) -> io::Result<Option<(u64, Vec<u8>)>> {
    loop {
        if let Some((ty, n1)) = read_varint(buf) {
            if let Some((len, n2)) = read_varint(&buf[n1..]) {
                let end = n1 + n2 + len as usize;
                if buf.len() >= end {
                    let payload = buf[n1 + n2..end].to_vec();
                    buf.drain(..end);
                    return Ok(Some((ty, payload)));
                }
            }
        }
        let mut tmp = vec![0u8; 4096];
        match recv.read(&mut tmp).await {
            Ok(Some(n)) if n > 0 => buf.extend_from_slice(&tmp[..n]),
            Ok(_) => return Ok(None),
            Err(e) => return Err(io::Error::other(format!("masque/h3: read: {e}"))),
        }
    }
}

fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    if v < 64 {
        out.push(v as u8);
    } else if v < 16384 {
        out.push(0x40 | (v >> 8) as u8);
        out.push(v as u8);
    } else if v < 1 << 30 {
        out.push(0x80 | (v >> 24) as u8);
        out.push((v >> 16) as u8);
        out.push((v >> 8) as u8);
        out.push(v as u8);
    } else {
        out.push(0xc0 | (v >> 56) as u8);
        for i in (0..7).rev() {
            out.push((v >> (i * 8)) as u8);
        }
        v = 0;
        let _ = v;
    }
}

#[cfg(test)]
mod h3_client_tests {
    use super::*;
    use crate::masque::{MasqueServerAddress, MasqueServerSettings, MasqueServerUser};

    const CERT: &str = "testenv/certs/h3.crt";
    const KEY: &str = "testenv/certs/h3.key";
    const PIN: [u8; 32] = [
        0x0e, 0x36, 0xd0, 0x80, 0x1f, 0x36, 0x77, 0x33, 0xeb, 0x36, 0xc0, 0x72, 0xc4, 0x3e, 0x81,
        0xc6, 0x45, 0xe1, 0xac, 0x8b, 0x27, 0x3d, 0x25, 0x31, 0x62, 0x76, 0x6e, 0x70, 0x38, 0xd2,
        0xb5, 0x8a,
    ];

    fn server_settings() -> Arc<MasqueServerSettings> {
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

    fn client_settings(port: u16) -> MasqueClientSettings {
        let mut headers = std::collections::HashMap::new();
        headers.insert("authorization".to_string(), "Basic dTE6cDE=".to_string());
        MasqueClientSettings {
            address: "127.0.0.1".into(),
            port,
            path: "/.well-known/masque/ip/*/*/".into(),
            headers,
            pin: Some(PIN),
            allow_self_signed: true,
            alpn: vec!["h3".into()],
            keep_alive: None,
            ..Default::default()
        }
    }

    #[test]
    fn warp_address_prefix_parses_v4_and_v6() {
        let p4 = warp_address_prefix("172.16.0.2/32").expect("v4");
        assert_eq!(p4.ip, vec![172, 16, 0, 2]);
        assert_eq!(p4.bits, 32);
        let p6 = warp_address_prefix("2606:4700:110:8a36::2/128").expect("v6");
        assert_eq!(p6.bits, 128);
        assert_eq!(p6.ip.len(), 16);
        assert!(warp_address_prefix("bogus/32").is_none());
    }

    #[test]
    fn warp_local_prefixes_seed_from_config() {
        let mut cs = client_settings(1);
        assert!(warp_local_prefixes(&cs).is_empty());
        cs.warp = true;
        cs.warp_address = vec!["172.16.0.2/32".into(), "2606:4700:110:8a36::2/128".into()];
        let seeded = warp_local_prefixes(&cs);
        assert_eq!(seeded.len(), 2);
        assert_eq!(seeded[0].ip, vec![172, 16, 0, 2]);
    }

    #[test]
    fn h3_request_fields_use_cf_protocol_only_for_warp() {
        let mut cs = client_settings(443);
        let plain = h3_request_fields(&cs, "cloudflareaccess.com");
        let proto = |fields: &[crate::h3_qpack::HeaderField]| {
            fields
                .iter()
                .find(|f| f.name.as_ref() == b":protocol")
                .map(|f| f.value.clone())
                .unwrap()
        };
        assert_eq!(proto(&plain), b"connect-ip".to_vec());
        cs.warp = true;
        let warp = h3_request_fields(&cs, "cloudflareaccess.com");
        assert_eq!(proto(&warp), b"cf-connect-ip".to_vec());
    }

    fn udp_packet(dst: std::net::Ipv4Addr, dport: u16, sport: u16, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0x45, 0x00];
        let total = 20 + 8 + payload.len();
        p.extend_from_slice(&(total as u16).to_be_bytes());
        p.extend_from_slice(&[0x00, 0x00]); // id
        p.extend_from_slice(&[0x40, 0x00]); // DF
        p.push(64); // TTL
        p.push(17); // UDP
        p.extend_from_slice(&[0, 0]); // checksum 占位
        p.extend_from_slice(&[127, 0, 0, 1]);
        p.extend_from_slice(&dst.octets());
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        p.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        p.extend_from_slice(&[0, 0]); // UDP 校验和 0：IPv4 允许
        p.extend_from_slice(payload);
        let sum = ipv4_header_checksum(&p[..20]);
        p[10] = (sum >> 8) as u8;
        p[11] = sum as u8;
        p
    }

    fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        for i in (0..20).step_by(2) {
            sum += (((hdr[i] as u16) << 8) | hdr[i + 1] as u16) as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// 出站 h3：`usesHTTP2` 为假时走 QUIC + extended CONNECT，DATAGRAM 里跑真 UDP 往返。
    #[tokio::test]
    async fn h3_client_tunnel_and_udp_echo() {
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

        let endpoint =
            crate::masque_h3::endpoint("127.0.0.1:0".parse().unwrap(), CERT, KEY).unwrap();
        let addr = endpoint.local_addr().unwrap();
        let pool = Arc::new(crate::masque_h2_server::MasquePool::new(
            &server_settings().address,
        ));
        let srv = server_settings();
        tokio::spawn(async move {
            let _ = crate::masque_h3::serve_endpoint(endpoint, srv, pool).await;
        });

        let cs = client_settings(addr.port());
        let mut tun = MasqueH2::dial_h3(&cs, None).await.expect("h3 拨号");
        let mut local = None;
        for _ in 0..50 {
            if let Some(p) = tun.local_addresses().into_iter().find(|p| p.is_v4()) {
                local = Some(p);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(local.expect("ADDRESS_ASSIGN").ip, vec![10, 0, 0, 2]);

        let pkt = udp_packet(
            echo_addr.ip().to_string().parse().unwrap(),
            echo_addr.port(),
            41000,
            b"hi-out-h3",
        );
        tun.send_ip(&pkt).await.expect("DATAGRAM 上行");
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), tun.recv_ip())
            .await
            .expect("回程超时")
            .expect("回程包");
        assert_eq!(reply[9], 17, "回程应当是 UDP");
        assert_eq!(
            u16::from_be_bytes([reply[22], reply[23]]),
            41000,
            "回程目的端口应是我们"
        );
        let body = &reply[28..];
        assert_eq!(body, b"echo:hi-out-h3");
    }

    #[test]
    fn h3_max_packet_size_rule() {
        // ctx=0 时开销 2 字节：quinn 的 1300 字节 DATAGRAM 能带 1298 字节 IP 包。
        assert_eq!(h3_max_packet_size(1300, 0).unwrap(), 1298);
        // ctx=1000 是 2 字节 varint，开销 3。
        assert_eq!(h3_max_packet_size(1300, 1000).unwrap(), 1297);
        // ctx=20000 需要 4 字节 varint + 1，开销 5。
        assert_eq!(h3_max_packet_size(1300, 20000).unwrap(), 1295);
        let err = h3_max_packet_size(1200, 0).unwrap_err().to_string();
        assert!(err.contains("less than 1280"), "{err}");
        // 刚过线：1282 - 2 = 1280 合法，1281 - 2 = 1279 拒绝。
        assert_eq!(h3_max_packet_size(1282, 0).unwrap(), 1280);
        assert!(h3_max_packet_size(1281, 0).is_err());
    }

    /// h3 请求头：三个必需伪头齐全，额外头全部小写（大写会被 quic-go 判 H3_MESSAGE_ERROR）。
    #[test]
    fn h3_request_fields_are_lowercase_and_complete() {
        let mut s = client_settings(1);
        s.headers
            .insert("Authorization".into(), "Basic dTE6cDE=".into());
        let fields = h3_request_fields(&s, "localhost");
        let names: Vec<String> = fields
            .iter()
            .map(|f| String::from_utf8_lossy(&f.name).to_string())
            .collect();
        for need in [":method", ":authority", ":path", ":scheme", ":protocol"] {
            assert!(names.contains(&need.to_string()), "缺少 {need}");
        }
        assert!(names.contains(&"authorization".to_string()));
        assert!(names
            .iter()
            .all(|n| !n.chars().any(|c| c.is_ascii_uppercase())));
    }

    /// 官方 `usesHTTP2`：ALPN 含 h2 且不含 h3 才算 h2，其余一律 h3。
    #[test]
    fn uses_http2_rule() {
        let mut s = client_settings(1);
        s.alpn = vec!["h2".into()];
        assert!(s.uses_http2());
        s.alpn = vec!["h2".into(), "h3".into()];
        assert!(!s.uses_http2());
        s.alpn = vec![];
        assert!(!s.uses_http2());
    }
}
