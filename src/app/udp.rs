//! 出站 UDP：vmess/dokodemo/分片与回包。

#![allow(unused_imports)]

use crate::*;

pub(crate) async fn handle_udp(
    ctx: &Ctx,
    client: &mut TcpStream,
    server: &str,
    uuid: &[u8; 16],
    flow: &str,
    ss: Option<StreamSettings>,
    vmess_security: Option<u8>,
    vmess_experiments: Option<String>,
    ss_server: Option<(String, SsMethod, String)>,
    trojan_password: Option<String>,
    inbound_tag: &str,
    outbound_tag: &str,
    enc: Option<&VlessEncSpec>,
    mux_enabled: bool,
    mux_concurrency: usize,
    xudp_concurrency: usize,
    udp443: &str,
    // `udp443: skip` 的包要回落成「普通出站 UDP」（官方 `goto out` 后走
    // `h.proxy.Process`），需要整条出站对象来按协议开 UDP 通道。
    out: Option<&std::sync::Arc<crate::app::outbound::ProxyOut>>,
) -> io::Result<()> {
    // 官方 26.12.22 已允许 Vision（`xtls-rprx-vision`）承载 UDP：`singleXUDP` 把 Vision
    // 纳入「走载波」判定，只有 UDP/443 目标在 `proxy/vless/outbound:186` 被
    // `proxy.DropUDP` + `XTLS rejected UDP/443 traffic` 拒绝。
    let ss = ss.unwrap_or(StreamSettings {
        quic_params: None,
        network: Some("tcp".into()),
        security: None,
        address: None,
        port: None,
        reality_settings: None,
        tls_settings: None,
        ws_settings: None,
        httpupgrade_settings: None,
        xhttp_settings: None,
        grpc_settings: None,
        kcp_settings: None,
        sockopt: None,
        tcp_settings: None,
        finalmask: None,
        hysteria_settings: None,
        masque_settings: None,
        xdrive_settings: None,
    });
    // 官方 `app/proxyman/outbound/handler.go:207-236`：mux 打开时 UDP 目标先过
    // `h.xudp` / `h.mux`（都是同一条 mux.cool 载波上的 xudp 子流），数据报各自成帧；
    // `udp443` 策略在**每个数据报**上判定：`reject` 丢弃、`skip` 回落直连、`allow`
    // 照常走载波。所以判定下沉到 `handle_udp_mux` 的包循环里，入口只看 mux 开关。
    if mux_enabled {
        return handle_udp_mux(
            ctx,
            client,
            server,
            uuid,
            flow,
            ss,
            vmess_security,
            vmess_experiments,
            ss_server,
            trojan_password,
            inbound_tag,
            outbound_tag,
            enc,
            mux_concurrency,
            xudp_concurrency,
            udp443,
            out,
            None,
        )
        .await;
    }
    // UDP 关联同样按出站 `sendThrough` 选源地址：`origin`/`srcip` 取这条入站 TCP
    // 连接的本地/对端地址（UDP 数据面本身没有连接语义，只能借用控制连接）。
    let via = ctx.via_for_conn(
        outbound_tag,
        client.local_addr().ok().map(|a| a.ip()),
        client.peer_addr().ok().map(|a| a.ip()),
    );
    let socket = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
    let local = socket.local_addr()?;
    socks::reply_udp_bind(client, local).await?;

    let mut sessions: std::collections::HashMap<(String, u16), udp::Client> =
        std::collections::HashMap::new();
    // 默认 cone 路径的 xudp 专用会话（每个 UDP 目标一条专用 mux.cool 载波）。
    let mut xudp: std::collections::HashMap<(String, u16), std::sync::Arc<mux::UdpSessionCore>> =
        std::collections::HashMap::new();
    let mut buf = vec![0u8; 65536];
    let mut tcpbuf = [0u8; 256];
    // 官方 socks UDP associate 的整个 socket 共用一个 ctx/logger：整条会话同一个 id。
    let sid = crate::session::new_id();
    let mut client_peer: Option<std::net::SocketAddr> = None;
    // 官方 `proxy.DropUDP` 状态：Vision 下 udp/443 目标不拨号，只在读端排空数据报，
    // 直到入站关闭（或 30+rand(60)s 无活动）后向上抛 `XTLS rejected UDP/443 traffic`。
    let drop443_dur = std::time::Duration::from_secs(30 + rand::random::<u64>() % 60);
    let mut drop443 = false;
    let mut drop443_deadline: Option<tokio::time::Instant> = None;
    loop {
        tokio::select! {
            // 控制用的 TCP 连接决定该关联的生命周期。
            r = client.read(&mut tcpbuf) => {
                let _ = r;
                // 官方：（客户端 `app/routing/udp.go:144` 的 Debug）与 inbound 层收尾。
                // 关联结束时 inbound 先落 `connection ends > read udp <relay>`，路由层的
                // 上行读随之报本地关闭，再落一条 Debug `UDP input closed locally`。
                crate::session::log_info(
                    sid,
                    &format!(
                        "app/proxyman/inbound: connection ends > read udp {}: use of closed network connection",
                        crate::logsink::fmt_addr(local.ip(), local.port())
                    ),
                );
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!(
                        "[{sid}] app/routing: UDP input closed locally > io: read/write on closed pipe"
                    ),
                );
                if drop443 {
                    crate::app::dispatch::log_outbound_failure_with_sid(
                        Some(sid),
                        Some("proxy/vless/outbound"),
                        &io::Error::other("XTLS rejected UDP/443 traffic"),
                    );
                }
                return Ok(());
            }
            // 官方 `signal.CancelAfterInactivity` 到期：读端 interrupt，Process 返回错误。
            _ = async { tokio::time::sleep_until(drop443_deadline.unwrap_or_else(|| tokio::time::Instant::now() + drop443_dur)).await }, if drop443_deadline.is_some() => {
                drop443 = false;
                drop443_deadline = None;
                crate::app::dispatch::log_outbound_failure_with_sid(
                    Some(sid),
                    Some("proxy/vless/outbound"),
                    &io::Error::other("XTLS rejected UDP/443 traffic"),
                );
            }
            r = socket.recv_from(&mut buf) => {
                let (n, peer) = r?;
                let Some((host, port, payload)) = socks::parse_udp(&buf[..n]) else { continue };
                // 官方 `proxy/socks/server.go`：空载荷直接丢弃。
                if payload.is_empty() {
                    continue;
                }
                if drop443 {
                    // 官方 DropUDP 的 `buf.UpdateActivity(timer)`：每个数据报刷新静默计时。
                    drop443_deadline = Some(tokio::time::Instant::now() + drop443_dur);
                    continue;
                }
                let key = (host.clone(), port);
                // 官方 `proxy/socks/server.go:246/266`：首次包打一次 `client UDP connection from`，
                // 之后每包一条 `send packet to …`，再一条 `app/routing: dispatch request to`。
                if client_peer.is_none() {
                    client_peer = Some(peer);
                    crate::session::log_info(
                        sid,
                        &format!("proxy/socks: client UDP connection from udp:{peer}"),
                    );
                }
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!(
                        "[{sid}] proxy/socks: send packet to udp:{} with {} bytes",
                        crate::logsink::fmt_host(&host, port),
                        payload.len()
                    ),
                );
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!("[{sid}] app/routing: dispatch request to: udp:{}", crate::logsink::fmt_host(&host, port)),
                );
                // 官方 `proxy/vless/outbound:303` / `proxy/vmess/outbound:146` 的默认 cone
                // 分支（`XRAY_CONE` 未显式设为 `true` 时开启）：UDP 目标（53/443 端口除外）
                // 改写成到 `v1.mux.cool:666` 的 mux 请求，一条专用连接承载一个 xudp 会话。
                // mux 打开时走上面的 mux 管理器，不会到这里。
                // 官方 `singleXUDP`：vmess 只看端口（53/443 除外），vless 另外在
                // Vision（`xtls-rprx-vision`）下所有端口都走载波。
                let vision = flow == "xtls-rprx-vision";
                let single_xudp = if vmess_security.is_some() {
                    port != 53 && port != 443
                } else {
                    vision || (port != 53 && port != 443)
                };
                if !mux_enabled
                    && cone_enabled()
                    && (vmess_security.is_some() || (trojan_password.is_none() && ss_server.is_none()))
                    && single_xudp
                {
                    if !xudp.contains_key(&key) {
                        // 官方这条路径与普通 UDP 出站共用 dispatcher：一样先落
                        // `establishing new connection`、dispatcher 行、access 行，
                        // 再由 vless/vmess 出站打拨号与 `tunneling request`。
                        crate::session::log_info(
                            sid,
                            &format!(
                                "app/routing: establishing new connection for udp:{}",
                                crate::logsink::fmt_host(&host, port)
                            ),
                        );
                        let rule_tag = ctx.route_hit_rule(
                            &host,
                            port,
                            "udp",
                            inbound_tag,
                            &crate::route::RouteMeta::default(),
                        );
                        let hit = rule_tag.is_some();
                        crate::session::log_info(
                            sid,
                            &udp_dispatcher_line(
                                &format!("udp:{}", crate::logsink::fmt_host(&host, port)),
                                outbound_tag,
                                rule_tag.as_deref(),
                            ),
                        );
                        crate::logsink::write_access_detour(
                            &log_timestamp(),
                            &format!("udp:{peer}"),
                            &format!("udp:{}", crate::logsink::fmt_host(&host, port)),
                            Some(&udp_access_detour(inbound_tag, outbound_tag, hit)),
                            None,
                        );
                        // 官方 `proxy/vless/outbound:186-188`：非 native 的 Vision + UDP/443
                        // 不建连，`proxy.DropUDP` 排空入站数据报后抛
                        // `XTLS rejected UDP/443 traffic`（`drop443` 状态在收尾/超时处落日志）。
                        if vision && port == 443 {
                            drop443 = true;
                            drop443_deadline = Some(tokio::time::Instant::now() + drop443_dur);
                            continue;
                        }
                        crate::session::log_info(
                            sid,
                            &format!("transport/internet/raw: dialing TCP to tcp:{server}"),
                        );
                        crate::log_line(
                            crate::LogLevel::Debug,
                            &format!("[{sid}] transport/internet: dialing to tcp:{server}"),
                        );
                        let worker = if let Some(security) = vmess_security {
                            crate::mux_dedicated_vmess(
                                server,
                                uuid,
                                &ss,
                                security,
                                vmess_experiments.clone(),
                                via,
                            )
                            .await?
                        } else {
                            crate::mux_dedicated_vless(
                                server,
                                uuid,
                                if flow.is_empty() { None } else { Some(flow) },
                                &ss,
                                via,
                                enc,
                            )
                            .await?
                        };
                        let gid = xudp_global_id(&format!("udp:{peer}"));
                        crate::session::log_info(
                            sid,
                            &format!(
                                "proxy/{}: tunneling request to udp:{} via {server}",
                                if vmess_security.is_some() { "vmess/outbound" } else { "vless/outbound" },
                                crate::logsink::fmt_host(&host, port)
                            ),
                        );
                        let mut sess = worker.open_udp_session(mux::Target::new(&host, port), gid, sid)?;
                        let handle = sess.handle();
                        xudp.insert(key.clone(), handle);
                        let up = socket.clone();
                        let hdr = socks::udp_header(&host, port);
                        let sid_back = sid;
                        tokio::spawn(async move {
                            while let Some(data) = sess.recv_packet().await {
                                crate::log_line(
                                    crate::LogLevel::Debug,
                                    &format!(
                                        "[{sid_back}] proxy/socks: writing back UDP response with {} bytes",
                                        data.len()
                                    ),
                                );
                                let mut out = Vec::with_capacity(hdr.len() + data.len());
                                out.extend_from_slice(&hdr);
                                out.extend_from_slice(&data);
                                let _ = up.send_to(&out, peer).await;
                            }
                        });
                    }
                    if let Some(h) = xudp.get(&key) {
                        let _ = h.send_packet(&payload);
                    }
                    continue;
                }
                if !sessions.contains_key(&key) {
                    // UDP 路由：建中继会话前按目标应用
                    // `network: udp` 规则（xray 按数据报路径判定）。
                    let mut probe = socks::Request { host: host.clone(), port, cmd: 3, socks4: false, user: None };
                    match ctx.resolve(&mut probe, inbound_tag, "udp").await {
                        // 批次 467：`MissingTag` 按 block 兜底（该路径不置位 defer）。
                        Target::Block | Target::BlockDelay(_) | Target::MissingTag(_) => {
                            eprintln!("rxray: route block udp {host}:{port}");
                            continue;
                        }
                        _ => {}
                    }
                    // 回包头的地址：socks 入站用原始目标（域名保留），其余入站（ss/vmess/vless/
                    // trojan/...）官方用解析后的 IP——实测 ss 用域名目标时官方回 ATYP=1。
                    let reply_host = if ctx.udp_tags.iter().any(|t| t == inbound_tag) {
                        host.clone()
                    } else {
                        ctx.resolver
                            .lookup(&host)
                            .await
                            .and_then(|ips| ips.first().copied())
                            .map(|ip| ip.to_string())
                            .unwrap_or_else(|| host.clone())
                    };
                    let reply_hdr = socks::udp_header(&reply_host, port);
                    // 官方 `app/routing/udp.go:87` 的 `establishing new connection for <dest>`
                    // （Info，模块名 app/routing），之后 dispatcher 派发成功写 access（`->`）
                    // 与 `taking detour`。
                    crate::session::log_info(
                        sid,
                        &format!("app/routing: establishing new connection for udp:{}", crate::logsink::fmt_host(&host, port)),
                    );
                    let rule_tag = ctx.route_hit_rule(
                        &host,
                        port,
                        "udp",
                        inbound_tag,
                        &crate::route::RouteMeta::default(),
                    );
                    let hit = rule_tag.is_some();
                    crate::logsink::write_access_detour(
                        &log_timestamp(),
                        &format!("udp:{peer}"),
                        &format!("udp:{}", crate::logsink::fmt_host(&host, port)),
                        Some(&udp_access_detour(inbound_tag, outbound_tag, hit)),
                        None,
                    );
                    crate::session::log_info(
                        sid,
                        &udp_dispatcher_line(
                            &format!("udp:{}", crate::logsink::fmt_host(&host, port)),
                            outbound_tag,
                            rule_tag.as_deref(),
                        ),
                    );
                    let c = if let Some((saddr, SsMethod::V2022(m), pw)) = ss_server.as_ref() {
                        crate::log_line(
                            crate::LogLevel::Debug,
                            &format!("[{sid}] transport/internet: dialing to udp:{saddr}"),
                        );
                        let (mut relay, mut replies, _down) =
                            ss2022_udp::spawn_client(saddr.clone(), *m, pw.clone(), via).await?;
                        // 官方 `proxy/shadowsocks_2022/outbound.go:78`：包名带 `_2022`，
                        // via 是裸服务端地址（不带 `UDP:` 前缀）。
                        let (ss_pkg, ss_via) =
                            crate::app::serve::ss_tunneling_via(true, "UDP", saddr);
                        crate::session::log_info(
                            sid,
                            &format!("{ss_pkg}: tunneling request to udp:{host}:{port} via {ss_via}"),
                        );
                        let s2 = socket.clone();
                        let peer2 = peer;
                        let hdr2 = reply_hdr.clone();
                        let itag = inbound_tag.to_string();
                        let otag = outbound_tag.to_string();
                        tokio::spawn(async move {
                            while let Some((_h, _port, payload)) = replies.recv().await {
                                crate::stats::add_inbound(&itag, 0, payload.len() as u64);
                                crate::stats::add_outbound(&otag, 0, payload.len() as u64);
                                crate::log_line(crate::LogLevel::Debug, &format!("[{sid}] proxy/socks: writing back UDP response with {} bytes", payload.len()));
                                let mut out = Vec::with_capacity(hdr2.len() + payload.len());
                                out.extend_from_slice(&hdr2);
                                out.extend_from_slice(&payload);
                                let _ = s2.send_to(&out, peer2).await;
                            }
                        });
                        let host2 = host.clone();
                        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                        tokio::spawn(async move {
                            while let Some(data) = rx.recv().await {
                                relay.send(&host2, port, &data);
                            }
                        });
                        udp::Client::from_tx(tx, local)
                    } else if let Some((saddr, SsMethod::Legacy(m), pw)) = ss_server.as_ref() {
                        // 该关联用一条到服务端的已连接 UDP 套接字
                        // （官方 `dialer.Dial(net_udp)`），回复
                        // 按地址头解复用。
                        crate::log_line(
                            crate::LogLevel::Debug,
                            &format!("[{sid}] transport/internet: dialing to udp:{saddr}"),
                        );
                        let cli = ss_udp::SsUdpClient::connect(saddr, *m, pw, via).await?;
                        crate::session::log_info(
                            sid,
                            &format!("proxy/shadowsocks: tunneling request to udp:{host}:{port} via UDP:{saddr}"),
                        );
                        let mut replies = cli.subscribe(&host, port).await;
                        let s2 = socket.clone();
                        let hdr2 = reply_hdr.clone();
                        let peer2 = peer;
                        let itag = inbound_tag.to_string();
                        let otag = outbound_tag.to_string();
                        tokio::spawn(async move {
                            while let Some(resp) = replies.recv().await {
                                crate::stats::add_inbound(&itag, 0, resp.len() as u64);
                                crate::stats::add_outbound(&otag, 0, resp.len() as u64);
                                crate::log_line(crate::LogLevel::Debug, &format!("[{sid}] proxy/socks: writing back UDP response with {} bytes", resp.len()));
                                let mut out = hdr2.clone();
                                out.extend_from_slice(&resp);
                                let _ = s2.send_to(&out, peer2).await;
                            }
                        });
                        let host2 = host.clone();
                        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                        tokio::spawn(async move {
                            while let Some(data) = rx.recv().await {
                                if !cli.send(&host2, port, &data).await {
                                    break;
                                }
                            }
                        });
                        udp::Client::from_tx(tx, local)
                    } else if let Some(pw) = trojan_password.as_ref() {
                        // trojan 的 UDP 走 `UDP ASSOCIATE`：一条 TCP 连接承载所有目标，
                        // 每包自带地址（`src/trojan.rs` 的 write_packet/read_packet）。
                        log_outbound_tcp_dial(sid, server, &ss);
                        let mut st = open_transport(server, &ss, via).await?;
                        trojan::write_request_udp(&mut st, pw, &host, port).await?;
                        log_tunneling_request(sid, "proxy/trojan", &format!("udp:{}", crate::logsink::fmt_host(&host, port)), server);
                        let (mut rd, mut wr) = tokio::io::split(st);
                        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                        let s2 = socket.clone();
                        let hdr2 = reply_hdr.clone();
                        let peer2 = peer;
                        let itag = inbound_tag.to_string();
                        let otag = outbound_tag.to_string();
                        tokio::spawn(async move {
                            while let Ok((_h, _p, payload)) = trojan::read_packet(&mut rd).await {
                                crate::stats::add_inbound(&itag, 0, payload.len() as u64);
                                crate::stats::add_outbound(&otag, 0, payload.len() as u64);
                                crate::log_line(crate::LogLevel::Debug, &format!("[{sid}] proxy/socks: writing back UDP response with {} bytes", payload.len()));
                                let mut out = hdr2.clone();
                                out.extend_from_slice(&payload);
                                let _ = s2.send_to(&out, peer2).await;
                            }
                        });
                        let host2 = host.clone();
                        tokio::spawn(async move {
                            while let Some(data) = rx.recv().await {
                                if trojan::write_packet(&mut wr, &host2, port, &data).await.is_err() {
                                    break;
                                }
                            }
                        });
                        udp::Client::from_tx(tx, local)
                    } else {
                        match vmess_security {
                        Some(sec) => {
                            log_outbound_tcp_dial(sid, server, &ss);
                            let c = spawn_vmess_udp_client(
                                server,
                                &ss,
                                uuid,
                sec,
                vmess_experiments.clone(),
                                &host,
                                port,
                                socket.clone(),
                                peer,
                                reply_hdr,
                                local,
                                inbound_tag.to_string(),
                                outbound_tag.to_string(),
                                sid,
                            )
                            .await?;
                            log_tunneling_request(sid, "proxy/vmess/outbound", &format!("udp:{}", crate::logsink::fmt_host(&host, port)), server);
                            c
                        }
                        None => {
                            log_outbound_tcp_dial(sid, server, &ss);
                            let mut st = open_transport(server, &ss, None).await?;
                            if let Some(spec) = enc {
                                let inst = enc_client_for(spec)?;
                                let conn = {
                                    let mut g = inst.lock().await;
                                    g.handshake(st, true)
                                        .await
                                        .map_err(|e| io::Error::new(e.kind(), format!("vless enc: {e}")))?
                                };
                                let (plain, enc_side) =
            tokio::io::duplex(crate::app::policy::pipe_capacity(0));
                                tokio::spawn(async move {
                                    let _ = vless_enc::pump(conn, enc_side).await;
                                });
                                st = Transport::Enc(plain);
                            }
                            vless::write_udp_request(&mut st, uuid, None, &host, port).await?;
                            log_tunneling_request(sid, "proxy/vless/outbound", &format!("udp:{}", crate::logsink::fmt_host(&host, port)), server);
                            udp::spawn_client(
                                st,
                                socket.clone(),
                                peer,
                                reply_hdr,
                                local,
                                inbound_tag.to_string(),
                                outbound_tag.to_string(),
                                sid,
                            )
                            .await?
                        }
                        }
                    };
                    sessions.insert(key.clone(), c);
                }
                if let Some(c) = sessions.get(&key) {
                    c.send(payload);
                }
            }
        }
    }
}

/// VMess UDP（命令 0x02）：每个方向上每个 body chunk 一个数据报。
/// 返回裸 payload 双向通道（回包不拼 SOCKS5 UDP 头）。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn open_vmess_udp(
    server: &str,
    ss: &StreamSettings,
    uuid: &[u8; 16],
    security: u8,
    experiments: Option<String>,
    host: &str,
    port: u16,
    inbound_tag: String,
    outbound_tag: String,
) -> io::Result<(
    tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
)> {
    let mut st = open_transport(server, ss, None).await?;
    let key = crate::vmess::cmd_key(uuid);
    let option = crate::vmess::body_option(security, experiments.as_deref());
    let keys = crate::vmess::client_handshake(
        &mut st,
        &key,
        host,
        port,
        security,
        option,
        crate::vmess::CMD_UDP,
    )
    .await?;

    let (mut rd, mut wr) = tokio::io::split(st);
    let mut writer =
        crate::vmess::BodyWriter::new(security, &keys.body_key, &keys.body_iv, option)?;
    let keys = keys.clone();
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (tx_out, rx_out) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();

    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt as _;
        let up = async {
            while let Some(data) = rx.recv().await {
                use crate::stats;
                stats::add_inbound(&inbound_tag, data.len() as u64, 0);
                stats::add_outbound(&outbound_tag, data.len() as u64, 0);
                if writer.write_chunk(&mut wr, &data).await.is_err() {
                    return;
                }
                let _ = wr.flush().await;
            }
        };
        let down = async {
            // xray 会把响应头缓存到首个下行载荷才发，
            // 因此这次读取完成前必须允许上行先发出。
            if crate::vmess::read_response_header(&mut rd, &keys)
                .await
                .is_err()
            {
                return;
            }
            let mut reader = match crate::vmess::BodyReader::new_with_len(
                security,
                &keys.response_body_key,
                &keys.response_body_iv,
                &keys.body_key,
                &keys.body_iv,
                option,
            ) {
                Ok(r) => r,
                Err(_) => return,
            };
            loop {
                let mut buf = Vec::new();
                match reader.read_chunk(&mut rd, &mut buf).await {
                    Ok(true) => {}
                    _ => return,
                }
                crate::stats::add_inbound(&inbound_tag, 0, buf.len() as u64);
                if tx_out.send(buf).is_err() {
                    return;
                }
            }
        };
        tokio::join!(up, down);
    });

    Ok((tx, rx_out))
}

/// SOCKS5 UDP 形态的 vmess 客户端：回包拼 `reply_hdr` 写回 `peer`。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn spawn_vmess_udp_client(
    server: &str,
    ss: &StreamSettings,
    uuid: &[u8; 16],
    security: u8,
    experiments: Option<String>,
    host: &str,
    port: u16,
    socket: std::sync::Arc<tokio::net::UdpSocket>,
    peer: std::net::SocketAddr,
    reply_hdr: Vec<u8>,
    local: std::net::SocketAddr,
    inbound_tag: String,
    outbound_tag: String,
    sid: u32,
) -> io::Result<udp::Client> {
    let (tx, mut rx) = open_vmess_udp(
        server,
        ss,
        uuid,
        security,
        experiments,
        host,
        port,
        inbound_tag,
        outbound_tag,
    )
    .await?;
    tokio::spawn(async move {
        while let Some(buf) = rx.recv().await {
            crate::log_line(
                crate::LogLevel::Debug,
                &format!(
                    "[{sid}] proxy/socks: writing back UDP response with {} bytes",
                    buf.len()
                ),
            );
            let mut out = Vec::with_capacity(reply_hdr.len() + buf.len());
            out.extend_from_slice(&reply_hdr);
            out.extend_from_slice(&buf);
            let _ = socket.send_to(&out, peer).await;
        }
    });
    Ok(udp::Client::from_tx(tx, local))
}

/// hysteria UDP 会话被 routing 判给 proxy 出站时的裸 payload 双向通道。
pub(crate) struct OutUdp {
    pub(crate) tx: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    pub(crate) rx: tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
}

impl OutUdp {
    /// 拆成「发送侧 + 接收侧」，供 dokodemo 这类自己泵回包的入站复用。
    pub(crate) fn into_parts(
        self,
    ) -> (
        tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
        tokio::sync::mpsc::UnboundedReceiver<Vec<u8>>,
        (),
    ) {
        (self.tx, self.rx, ())
    }

    pub(crate) fn send(&self, data: Vec<u8>) {
        let _ = self.tx.send(data);
    }

    pub(crate) async fn recv(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }

    /// 发送侧的克隆句柄，供需要长期持有通道的会话（ss2022 入站 UDP 转发）使用。
    pub(crate) fn sender(&self) -> tokio::sync::mpsc::UnboundedSender<Vec<u8>> {
        self.tx.clone()
    }
}

/// wireguard/masque 隧道内层承载真实 IP 包，域名目标先解析成 IP（与
/// `udpdirect.rs` 的 SOCKS UDP 隧道分支口径一致）；hysteria 直接把 `host:port`
/// 字符串放进 UDPMessage，不需要本地解析。
async fn resolve_tunnel_ips(host: &str, port: u16) -> io::Result<Vec<std::net::IpAddr>> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(vec![ip]);
    }
    let ips: Vec<std::net::IpAddr> = tokio::net::lookup_host(format!("{host}:{port}"))
        .await?
        .map(|a| a.ip())
        .collect();
    if ips.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("隧道出站无法解析目标 {host}:{port}"),
        ));
    }
    Ok(ips)
}

/// 隧道型出站（wireguard/hysteria/masque）的服务端 UDP 数据面：把 `UdpVia`
/// 接到各自的 `connect_udp`，用一对 unbounded mpsc 通道把「入站裸 payload」与
/// 「出站回包」桥成 [`OutUdp`]。调用方 drop 发送侧后 `rx.recv()` 返回 None，
/// 泵任务退出并关闭隧道，等价官方 dispatcher 的 UDP link 生命周期。
pub(crate) async fn open_tunnel_udp(
    tunnel: crate::UdpVia,
    host: &str,
    port: u16,
    via_ip: Option<std::net::IpAddr>,
) -> io::Result<OutUdp> {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (tx_out, rx_out) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    match tunnel {
        crate::UdpVia::Hysteria(ob) => {
            // hysteria 出站：目标串直接进 QUIC datagram（官方 proxy/hysteria UDP）。
            let addr = format!("{host}:{port}");
            let mut udp = ob.connect_udp(&addr).await?;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        maybe = rx.recv() => {
                            let Some(data) = maybe else { break };
                            if udp.send(&data).await.is_err() {
                                break;
                            }
                        }
                        r = udp.recv() => {
                            match r {
                                Ok(p) => {
                                    if tx_out.send(p).is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
                udp.close().await;
            });
        }
        crate::UdpVia::Masque(ob) => {
            // masque：内层是真实 IP 包，域名先解析成 IPv4，CONNECT-UDP 建会话。
            let ip = resolve_tunnel_ips(host, port)
                .await?
                .into_iter()
                .find(|i| i.is_ipv4())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("masque 出站未拿到 IPv4 目标 {host}"),
                    )
                })?;
            let dst = std::net::SocketAddr::new(ip, port);
            let mut udp = ob.connect_udp(dst, via_ip).await?;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        maybe = rx.recv() => {
                            let Some(data) = maybe else { break };
                            if udp.send(&data).await.is_err() {
                                break;
                            }
                        }
                        p = udp.recv() => {
                            let Some(p) = p else { break };
                            if tx_out.send(p).is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
        crate::UdpVia::Wireguard(ob) => {
            // wireguard：内层是真实 IP 包，按 sockopt.domainStrategy 收窄后挑 IP。
            let ips = resolve_tunnel_ips(host, port).await?;
            let ip = ob.pick_ip(&ips).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("wireguard 无法为 {host} 按 domainStrategy 选择 IP"),
                )
            })?;
            let dst = std::net::SocketAddr::new(ip, port);
            let mut udp = ob.connect_udp(dst).await?;
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        maybe = rx.recv() => {
                            let Some(data) = maybe else { break };
                            if udp.send(&data).await.is_err() {
                                break;
                            }
                        }
                        r = udp.recv() => {
                            match r {
                                Ok(p) => {
                                    if tx_out.send(p).is_err() {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                    }
                }
            });
        }
    }
    Ok(OutUdp { tx, rx: rx_out })
}

/// socks 出站承载 UDP 目标的数据面：ASSOCIATE + 独立 UDP socket 双向泵。
///
/// 官方 `proxy/socks/client.go:93-95`（UDP 目标自动切 `cmd=3`）、`:146-163`
/// （一条控制 TCP 对应一个目标，独立 UDP socket 双向泵）。控制 TCP 关闭即
/// 官方 `core/xray.go:195`：`XRAY_CONE` 环境变量显式等于 `"true"` 时关闭 cone
/// （UDP 回落成 cmd=2 的长度帧隧道），否则开启（UDP 走 mux.cool 上的 xudp）。
/// 官方 v26 的 cone 开关是 `xray.cone.disabled`（`common/platform.UseCone`），
/// `vless/vmess` 出站收到 UDP、端口不是 53/443 时把目标改写成 `v1.mux.cool:666`
/// 的专用载波。**本机实测**（socks 入站 UDP → vless 出站，缺省 / `=true` /
/// `=false` / `XRAY_CONE=true` 四种环境变量组合）官方都走普通 UDP 出站：
/// `establishing new connection` + `dialing TCP to` + `tunneling request to udp:<dest>`，
/// 不建 mux 载波。所以这里默认关闭，只有显式把 `xray.cone.disabled` 设为 `false`
/// 才启用，避免缺省状态劫走普通出站路径的日志与数据面。
pub(crate) fn cone_enabled() -> bool {
    // v26.12.22 起官方删掉了这条开关：`common/platform.UseCone` 与
    // `XRAY_CONE_DISABLED` 都不再存在，`proxy/vless/outbound` 里直接
    // `singleXUDP := UDP && (flow == XRV || (port != 53 && port != 443))`。
    // 本机实测（26.12.22 客户端 + 26.12.22 服务端，socks UDP → vless 出站
    // 到 udp:127.0.0.1:26702）服务端打印 `received request for tcp:v1.mux.cool:0`
    // 与 `proxy/vless/multiplex: received request for udp:…`，即无条件走载波。
    true
}

/// 官方 `common/xudp.GetGlobalID`：cone UDP 入站的 8 字节 global id 是
/// keyed BLAKE3-XOF(8) over `inbound.Source.String()`（如 `udp:127.0.0.1:1234`）。
/// base key 每进程随机，可用 `XRAY_XUDP_BASE_KEY`（Base64 RawURL 的 32 字节）覆盖；
/// 值本身不可跨进程比对，但必须非零，服务端才会按 full-cone 会话复用。
pub(crate) fn xudp_global_id(source: &str) -> [u8; 8] {
    use std::sync::OnceLock;
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    let key = KEY.get_or_init(|| {
        if let Ok(raw) = std::env::var("XRAY_XUDP_BASE_KEY") {
            use base64::Engine as _;
            if let Ok(k) = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(raw.trim()) {
                if k.len() == 32 {
                    let mut a = [0u8; 32];
                    a.copy_from_slice(&k);
                    return a;
                }
            }
        }
        use rand::RngCore;
        let mut k = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut k);
        k
    });
    let mut out = [0u8; 8];
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(source.as_bytes());
    h.finalize_xof().fill(&mut out);
    out
}

/// 官方 `common/mux/client.go:272` 的 UDP 分支：mux 打开时 UDP 目标不走直连 UDP，
/// 而是在 mux.cool 载波上开 xudp 子流，每个数据报一帧。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn handle_udp_mux(
    ctx: &Ctx,
    client: &mut TcpStream,
    server: &str,
    uuid: &[u8; 16],
    flow: &str,
    ss: StreamSettings,
    vmess_security: Option<u8>,
    vmess_experiments: Option<String>,
    ss_server: Option<(String, SsMethod, String)>,
    trojan_password: Option<String>,
    _inbound_tag: &str,
    outbound_tag: &str,
    enc: Option<&VlessEncSpec>,
    mux_concurrency: usize,
    xudp_concurrency: usize,
    udp443: &str,
    out: Option<&std::sync::Arc<crate::app::outbound::ProxyOut>>,
    // socks / http 出站的 mux 载波：走 `mux_acquire_hop`（官方对任何开了 mux 的
    // 出站都用 `mux.Dispatch` 承载 UDP，载体同样是 `v1.mux.cool:9527`）。
    hop: Option<&crate::sockopt::DialerHop>,
) -> io::Result<()> {
    // 官方 `handler.go`：`xudpConcurrency > 0` 时 UDP 走 `h.xudp`——**独立**的
    // 管理器，有自己的载波池和自己的并发上限（原值，不归一成 128）；否则
    // `h.xudp` 是 nil，UDP 与 TCP 一样落在 `h.mux` 的池里。
    let (pool_scope, concurrency) = if xudp_concurrency > 0 {
        ("xudp", xudp_concurrency)
    } else {
        ("mux", mux_concurrency)
    };
    // 官方 `ClientStrategy` 随池走：xudp 池用 `xudpMaxReuseTimes`，TCP 池用 `maxReuseTimes`。
    let reuse_times = if xudp_concurrency > 0 {
        out.map(|o| o.xudp_max_reuse_times).unwrap_or(0)
    } else {
        out.map(|o| o.max_reuse_times).unwrap_or(0)
    };
    let via = ctx.via_for_conn(
        outbound_tag,
        client.local_addr().ok().map(|a| a.ip()),
        client.peer_addr().ok().map(|a| a.ip()),
    );
    let socket = std::sync::Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
    let local = socket.local_addr()?;
    socks::reply_udp_bind(client, local).await?;
    let sid = crate::session::new_id();
    // 每个目标一条 xudp 子流：目标集合由客户端决定，会话句柄按 (host, port) 复用。
    let mut targets: std::collections::HashMap<(String, u16), std::sync::Arc<mux::UdpSessionCore>> =
        std::collections::HashMap::new();
    // `udp443: skip` 的 443 目标回落成普通出站 UDP（官方 `goto out` 后走
    // `h.proxy.Process`）：按目标保留一条通道，源端口稳定，回程照样封 socks 头写回。
    let mut direct: std::collections::HashMap<
        (String, u16),
        tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    > = std::collections::HashMap::new();
    let mut pumps: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let mut client_peer: Option<std::net::SocketAddr> = None;
    // 官方 `Client.Dispatch` 的 443 分支：`reject` 走 `proxy.DropUDP(ctx, link.Reader)`，
    // 把**整条 socks UDP 关联**的输入读空丢弃（不是逐包丢弃），直到关联关闭才返回，
    // 之后再落 `failed to process outbound traffic > …XUDP rejected UDP/443 traffic`。
    // 所以首个 443 包之后同一条关联里的任何目标都不再上载波，也不打 dial / dispatch。
    let mut rejected443 = false;
    let mut buf = vec![0u8; 65536];
    let mut tcpbuf = [0u8; 256];
    loop {
        tokio::select! {
            r = client.read(&mut tcpbuf) => {
                let _ = r;
                break;
            }
            r = socket.recv_from(&mut buf) => {
                let Ok((n, peer)) = r else { break };
                let Some((host, port, payload)) = socks::parse_udp(&buf[..n]) else { continue };
                if payload.is_empty() {
                    continue;
                }
                if client_peer.is_none() {
                    client_peer = Some(peer);
                    crate::session::log_info(
                        sid,
                        &format!("proxy/socks: client UDP connection from udp:{peer}"),
                    );
                }
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!(
                        "[{sid}] proxy/socks: send packet to udp:{} with {} bytes",
                        crate::logsink::fmt_host(&host, port),
                        payload.len()
                    ),
                );
                // 官方 `app/routing/udp.go:110`：每个数据报一条 Debug，位置在出站派发之前
                // ——443 被拒之后的包也照打（它们死在 `proxy.DropUDP` 里）。
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!(
                        "[{sid}] app/routing: dispatch request to: udp:{}",
                        crate::logsink::fmt_host(&host, port)
                    ),
                );
                // 官方 `handler.go:218-224`：mux 打开时 UDP/443 由 `xudpProxyUDP443` 决定，
                // 默认 `reject`（打一条 info 后丢弃），`allow` 继续走 mux，`skip` 回落直连。
                if rejected443 {
                    // 关联已被 443 拒绝吞掉：后续包只打过 socks 的两行 Debug，不进路由。
                    continue;
                }
                if port == 443 && udp443 == "reject" {
                    rejected443 = true;
                    continue;
                }
                // 官方 `handler.go`：`skip` 走 `goto out`，即这一条请求回落成普通出站
                // UDP（不经 mux 载波）。同一 socks 关联里非 443 的包仍照常走载波。
                if port == 443 && udp443 == "skip" {
                    crate::session::log_info(
                        sid,
                        &format!(
                            "app/routing: establishing new connection for udp:{}",
                            crate::logsink::fmt_host(&host, port)
                        ),
                    );
                    let key = (host.clone(), port);
                    let Some(out) = out else {
                        // socks / http 出站的 `udp443: skip` 暂无回落协议（官方走
                        // `h.proxy.Process`，socks 出站的 UDP 是独立 ASSOCIATE），丢弃这一包。
                        continue;
                    };
                    if !direct.contains_key(&key) {
                        let conn = open_udp_outbound(out, &host, port, _inbound_tag, via).await?;
                        let (tx, mut rx, _) = conn.into_parts();
                        let up = socket.clone();
                        let hdr = socks::udp_header(&host, port);
                        pumps.push(tokio::spawn(async move {
                            while let Some(data) = rx.recv().await {
                                let mut o = Vec::with_capacity(hdr.len() + data.len());
                                o.extend_from_slice(&hdr);
                                o.extend_from_slice(&data);
                                if up.send_to(&o, peer).await.is_err() {
                                    break;
                                }
                            }
                        }));
                        direct.insert(key.clone(), tx);
                    }
                    if let Some(tx) = direct.get(&key) {
                        let _ = tx.send(payload.clone());
                    }
                    continue;
                }
                let key = (host.clone(), port);
                if !targets.contains_key(&key) {
                    // socks / http 出站：载波走 hop 那套拨号（先 socks/http 握手到
                    // `v1.mux.cool:9527`，再在其上开 xudp 子流）。
                    if let Some(h) = hop {
                        let acquired =
                            crate::app::transport::mux_acquire_hop(
                                h,
                                concurrency,
                                0,
                                pool_scope,
                            )
                                .await;
                        let worker = match acquired {
                            Ok(w) => w,
                            Err(_) => {
                                crate::session::log_info(
                                    sid,
                                    &format!(
                                        "proxy/vless/multiplex: failed to fetch all input > read tcp {}: use of closed network connection",
                                        local
                                    ),
                                );
                                continue;
                            }
                        };
                        crate::session::log_info(
                            sid,
                            &format!(
                                "proxy/vless/multiplex: dispatching request to udp:{}",
                                crate::logsink::fmt_host(&host, port)
                            ),
                        );
                        let gid = xudp_global_id(&format!("udp:{peer}"));
                        let mut sess =
                            worker.open_udp_session(mux::Target::new(&host, port), gid, sid)?;
                        let handle = sess.handle();
                        targets.insert(key.clone(), handle);
                        let up = socket.clone();
                        let hdr = socks::udp_header(&host, port);
                        pumps.push(tokio::spawn(async move {
                            while let Some(data) = sess.recv_packet().await {
                                let mut o = Vec::with_capacity(hdr.len() + data.len());
                                o.extend_from_slice(&hdr);
                                o.extend_from_slice(&data);
                                if up.send_to(&o, peer).await.is_err() {
                                    break;
                                }
                            }
                        }));
                        if let Some(h) = targets.get(&key) {
                            let _ = h.send_packet(&payload);
                        }
                        continue;
                    }
                    // 官方 `app/routing/getLink`：首次为这个目标建 link 时落
                    // `app/routing: establishing new connection for <dest>`（Info），
                    // 派发成功后 dispatcher 再落 `taking detour [<tag>] for [<dest>]`。
                    // 同一目标后续数据报只有上面那条 dispatch request。
                    if !targets.contains_key(&key) {
                        crate::session::log_info(
                            sid,
                            &format!(
                                "app/routing: establishing new connection for udp:{}",
                                crate::logsink::fmt_host(&host, port)
                            ),
                        );
                        crate::session::log_info(
                            sid,
                            &format!(
                                "app/dispatcher: taking detour [{outbound_tag}] for [udp:{}]",
                                crate::logsink::fmt_host(&host, port)
                            ),
                        );
                    }
                    let acquired = match (trojan_password.as_deref(), vmess_security) {
                        (None, None) if ss_server.is_some() => {
                            let (addr, method, password) = ss_server.as_ref().expect("ss_server");
                            crate::mux_acquire_ss(
                                addr,
                                method,
                                password,
                                concurrency,
                                reuse_times,
                                via,
                                pool_scope,
                            )
                            .await
                        }
                        (Some(password), _) => {
                            crate::mux_acquire_trojan(
                                server,
                                password,
                                &ss,
                                concurrency,
                                reuse_times,
                                via,
                                pool_scope,
                            )
                            .await
                        }
                        (None, Some(security)) => {
                            crate::mux_acquire_vmess(
                                server,
                                uuid,
                                &ss,
                                security,
                                vmess_experiments.clone(),
                                concurrency,
                                reuse_times,
                                via,
                                pool_scope,
                            )
                            .await
                        }
                        (None, None) => {
                            crate::mux_acquire(
                                server,
                                uuid,
                                if flow.is_empty() { None } else { Some(flow) },
                                &ss,
                                concurrency,
                                reuse_times,
                                via,
                                enc,
                                pool_scope,
                            )
                            .await
                        }
                    };
                    let worker = match acquired {
                        Ok(w) => w,
                        Err(_) => {
                            crate::session::log_info(
                                sid,
                                &format!(
                                    "proxy/vless/multiplex: failed to fetch all input > read tcp {}: use of closed network connection",
                                    local
                                ),
                            );
                            continue;
                        }
                    };
                    // 官方 `fetchInput` 先落 `dispatching request to <target>`。
                    crate::session::log_info(
                        sid,
                        &format!(
                            "proxy/vless/multiplex: dispatching request to udp:{}",
                            crate::logsink::fmt_host(&host, port)
                        ),
                    );
                    let gid = xudp_global_id(&format!("udp:{peer}"));
                    let mut sess =
                        worker.open_udp_session(mux::Target::new(&host, port), gid, sid)?;
                    let handle = sess.handle();
                    targets.insert(key.clone(), handle);
                    let up = socket.clone();
                    let hdr = socks::udp_header(&host, port);
                    tokio::spawn(async move {
                        while let Some(data) = sess.recv_packet().await {
                            let mut out = Vec::with_capacity(hdr.len() + data.len());
                            out.extend_from_slice(&hdr);
                            out.extend_from_slice(&data);
                            let _ = up.send_to(&out, peer).await;
                        }
                    });
                }
                if let Some(h) = targets.get(&key) {
                    let _ = h.send_packet(&payload);
                }
            }
        }
    }
    // 控制连接结束即整个 UDP 关联结束：显式收尾每条子流，让载波上的并发名额
    // 立刻归还（否则下行泵任务一直持有会话句柄，每换一个目标就多拨一条载波）。
    for h in targets.values() {
        h.close();
    }
    for p in pumps {
        p.abort();
    }
    // 关联收尾的两行：官方由 inbound 的 UDP 关联关闭路径落
    // `connection ends > read udp <relay>: use of closed network connection`，
    // 路由层再补一条 Debug `UDP input closed locally > io: read/write on closed pipe`。
    // 443 被拒的关联多一行 outbound 失败链，且官方实测顺序是失败 → 路由 → inbound。
    if rejected443 {
        crate::session::log_info(
            sid,
            "app/proxyman/outbound: app/proxyman/outbound: failed to process outbound traffic > \
proxy/vless/multiplex: XUDP rejected UDP/443 traffic",
        );
        crate::log_line(
            crate::LogLevel::Debug,
            &format!(
                "[{sid}] app/routing: UDP input closed locally > io: read/write on closed pipe"
            ),
        );
        crate::session::log_info(
            sid,
            &format!(
                "app/proxyman/inbound: connection ends > read udp {local}: use of closed network connection"
            ),
        );
    } else {
        crate::session::log_info(
            sid,
            &format!(
                "app/proxyman/inbound: connection ends > read udp {local}: use of closed network connection"
            ),
        );
        crate::log_line(
            crate::LogLevel::Debug,
            &format!(
                "[{sid}] app/routing: UDP input closed locally > io: read/write on closed pipe"
            ),
        );
    }
    Ok(())
}

/// 整个会话结束。三处调用方共用：`open_udp_outbound`（代理出站承载 UDP）、
/// 三层栈 UDP 旁路（`l3stack::run_udp_flow`，wireguard / tun 入站）、
/// DNS 代发。
pub(crate) async fn open_socks_udp_stream(
    server: &str,
    user: Option<&str>,
    pass: Option<&str>,
    host: &str,
    port: u16,
) -> io::Result<OutUdp> {
    let (mut tcp, bnd) =
        crate::app::socksout::socks_udp_associate_endpoint(server, user, pass, None).await?;
    // BND 可能是 IPv6：本地 socket 的族要跟它一致，否则 connect 必失败。
    let bind_addr = if bnd.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let udp = tokio::net::UdpSocket::bind(bind_addr).await?;
    udp.connect(bnd).await?;
    let hdr = crate::socks::udp_header(host, port);
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    let (tx_out, rx_out) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65536];
        loop {
            tokio::select! {
                // 控制连接结束（上游关掉 associate）即整个会话结束。
                _ = async {
                    let mut b = [0u8; 1];
                    let _ = tokio::io::AsyncReadExt::read(&mut tcp, &mut b).await;
                } => return,
                p = rx.recv() => {
                    let Some(p) = p else { return };
                    let mut d = hdr.clone();
                    d.extend_from_slice(&p);
                    if udp.send(&d).await.is_err() {
                        return;
                    }
                }
                r = udp.recv(&mut buf) => {
                    let Ok(n) = r else { return };
                    let Some((_h, _p, payload)) = crate::socks::parse_udp(&buf[..n]) else {
                        continue;
                    };
                    if tx_out.send(payload).is_err() {
                        return;
                    }
                }
            }
        }
    });
    Ok(OutUdp { tx, rx: rx_out })
}

/// 按出站配置打开一条到 `host:port` 的 UDP 通道（裸 payload，不含 SOCKS5 头）。
///
/// 官方 hysteria 服务端把每个 datagram 交给 `dispatcher` 后的 outbound UDP 处理，
/// 因此这里同样按出站种类选择协议，而不是直连目标。
pub(crate) async fn open_udp_outbound(
    p: &ProxyOut,
    host: &str,
    port: u16,
    inbound_tag: &str,
    via: Option<std::net::IpAddr>,
) -> io::Result<OutUdp> {
    // 隧道型出站（wireguard/hysteria/masque）：UdpRouter 把它们合成成带 `udp_via`
    // 的 ProxyOut，这里优先走各自的 `connect_udp` 数据面（裸 payload，无 SOCKS 头），
    // 而不是落到末尾的 vless 兜底。`inbound_tag` 仅用于日志，隧道泵不直接使用。
    if let Some(tunnel) = p.udp_via.clone() {
        return open_tunnel_udp(tunnel, host, port, via).await;
    }
    // socks 出站承载 UDP 目标：官方 `proxy/socks/client.go` 对 UDP 自动切 `cmd=3`
    // （UDP ASSOCIATE），一条控制 TCP 对应一个目标，独立 UDP socket 双向泵。
    // 服务端路径（vless/vmess/trojan/mux 的 UDP）原先对 socks 出站直接 Drop。
    if let Some((server, user, pass)) = p.socks_server.clone() {
        return open_socks_udp_stream(&server, user.as_deref(), pass.as_deref(), host, port).await;
    }
    if let Some((saddr, m, pw)) = p.ss_server.clone() {
        match m {
            SsMethod::V2022(method) => {
                let (mut relay, mut replies, _down) =
                    ss2022_udp::spawn_client(saddr, method, pw, via).await?;
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                let (tx_out, rx_out) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                let host2 = host.to_string();
                tokio::spawn(async move {
                    while let Some(data) = rx.recv().await {
                        relay.send(&host2, port, &data);
                    }
                });
                tokio::spawn(async move {
                    while let Some((_h, _p, payload)) = replies.recv().await {
                        if tx_out.send(payload).is_err() {
                            break;
                        }
                    }
                });
                return Ok(OutUdp { tx, rx: rx_out });
            }
            SsMethod::Legacy(method) => {
                let cli = ss_udp::SsUdpClient::connect(&saddr, method, &pw, via).await?;
                let mut replies = cli.subscribe(host, port).await;
                let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                let (tx_out, rx_out) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                tokio::spawn(async move {
                    while let Some(resp) = replies.recv().await {
                        if tx_out.send(resp).is_err() {
                            break;
                        }
                    }
                });
                let host2 = host.to_string();
                tokio::spawn(async move {
                    while let Some(data) = rx.recv().await {
                        if !cli.send(&host2, port, &data).await {
                            break;
                        }
                    }
                });
                return Ok(OutUdp { tx, rx: rx_out });
            }
        }
    }
    // trojan 出站的 UDP：官方 `trojan.Client` 用 `UDP ASSOCIATE`（命令 0x03）在**同一条**
    // TCP 连接上收发，每包自带目标地址（`addr|port|len|CRLF|payload`），见 `src/trojan.rs`。
    if let Some(password) = p.trojan_password.clone() {
        let chosen = p.pick();
        let ss = p.ss.clone().unwrap_or_default();
        let mut stream = open_transport(&chosen.server, &ss, via).await?;
        trojan::write_request_udp(&mut stream, &password, host, port).await?;
        let (mut rd, mut wr) = tokio::io::split(stream);
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let (tx_out, rx_out) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        tokio::spawn(async move {
            while let Ok((_h, _p, payload)) = trojan::read_packet(&mut rd).await {
                if tx_out.send(payload).is_err() {
                    break;
                }
            }
        });
        let host_tx = host.to_string();
        tokio::spawn(async move {
            while let Some(data) = rx.recv().await {
                if trojan::write_packet(&mut wr, &host_tx, port, &data)
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        return Ok(OutUdp { tx, rx: rx_out });
    }
    let chosen = p.pick();
    if let Some(security) = p.vmess_security {
        let ss = p.ss.clone().unwrap_or_default();
        let (tx, rx) = open_vmess_udp(
            &chosen.server,
            &ss,
            &chosen.uuid,
            security,
            p.vmess_experiments.clone(),
            host,
            port,
            inbound_tag.to_string(),
            p.tag.clone(),
        )
        .await?;
        return Ok(OutUdp { tx, rx });
    }
    let ss = p.ss.clone().unwrap_or_default();
    let mut st = open_transport(&chosen.server, &ss, None).await?;
    vless::write_udp_request(&mut st, &chosen.uuid, None, host, port).await?;
    let raw = udp::spawn_raw(st, inbound_tag.to_string(), p.tag.clone()).await?;
    Ok(OutUdp {
        tx: raw.tx,
        rx: raw.rx,
    })
}

/// dokodemo-door UDP：每个客户端 peer 都会得到一条到固定目标
/// 的 VLESS UDP 隧道，回复直接回到该 peer（不带 SOCKS 头）。
/// dokodemo-door UDP 的每来源会话：proxy 走 vless 隧道，direct 直接发 UDP 报文。
pub(crate) enum DokoSession {
    Proxy(udp::Client),
    Direct(tokio::sync::mpsc::UnboundedSender<Vec<u8>>),
}

impl DokoSession {
    pub(crate) fn send(&self, d: Vec<u8>) {
        match self {
            Self::Proxy(c) => c.send(d),
            Self::Direct(tx) => {
                let _ = tx.send(d);
            }
        }
    }
}

/// 官方 `proxy/dokodemo/dokodemo.go:79-110` 的目标回落（TCP/UDP 共用）：
///
/// - `settings.address` 为空 → 取连接本地地址的 IP（IPv4 用 `127.0.0.1`、IPv6 用 `::1`，
///   拿不到本地地址时用 `localhost`）；
/// - `settings.port` 为 0 → 取本地端口（也就是监听端口）；
/// - `settings.portMap["<本地端口>"] = "host:port"` 命中时再覆盖一次（空 host 或空 port 的部分不改）。
///
/// 官方 `FollowRedirect` 为 true 时走另一条路（context 里的 outbound target / TLS SNI），
/// 不在这里处理。
pub(crate) fn dokodemo_target(
    address: &str,
    port: u16,
    local: Option<std::net::SocketAddr>,
    port_map: Option<&std::collections::HashMap<String, String>>,
) -> Option<(String, u16)> {
    let mut host = if address.trim().is_empty() {
        None
    } else {
        Some(address.to_string())
    };
    let mut p = port;
    if host.is_none() {
        host = Some(match local {
            Some(a) if a.is_ipv4() => "127.0.0.1".to_string(),
            Some(_) => "::1".to_string(),
            None => "localhost".to_string(),
        });
    }
    if p == 0 {
        if let Some(a) = local {
            p = a.port();
        }
    }
    if let (Some(map), Some(lp)) = (port_map, local.map(|a| a.port().to_string())) {
        if let Some(v) = map.get(&lp) {
            if let Some((h, pp)) = v.rsplit_once(':') {
                let h = h.trim_start_matches('[').trim_end_matches(']');
                if !h.is_empty() {
                    host = Some(h.to_string());
                }
                if let Ok(n) = pp.parse::<u16>() {
                    p = n;
                }
            }
        }
    }
    host.map(|h| (h, p))
}

pub(crate) fn spawn_dokodemo_udp(
    ctx: std::sync::Arc<Ctx>,
    listen: String,
    dest: (
        String,
        u16,
        Option<std::collections::HashMap<String, String>>,
    ),
    inbound_tag: String,
    filter: Option<std::sync::Arc<maskfilter::MaskFilter>>,
    follow_redirect: bool,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let socket = match tokio::net::UdpSocket::bind(&listen).await {
            Ok(s) => std::sync::Arc::new(s),
            Err(e) => {
                eprintln!("rxray: dokodemo udp bind {listen}: {e}");
                return;
            }
        };
        let local = socket.local_addr().ok();
        // `followRedirect: true` 的 UDP：让内核随每个包带上 REDIRECT 之前的原始目的地址
        // （官方是传输层 TPROXY/redirect 填 context，等价）。IPv4 才有这个选项，
        // 拿不到就退回普通 `recv_from`。
        let want_orig =
            follow_redirect && crate::net::origdst::enable_udp_orig_dst(&socket).is_ok();
        // 会话按「来源 + 原始目的」区分：同一来源重定向到不同目标时各自一个会话。
        type DokoKey = (std::net::SocketAddr, Option<String>);
        let mut sessions: std::collections::HashMap<DokoKey, DokoSession> =
            std::collections::HashMap::new();
        let mut buf = vec![0u8; 65536];
        loop {
            let (n, peer, orig) = if want_orig {
                match crate::net::origdst::recv_with_orig_dst(&socket, &mut buf).await {
                    Ok((n, p, o)) => (n, p, o),
                    Err(e) => {
                        eprintln!("rxray: dokodemo udp recv: {e}");
                        continue;
                    }
                }
            } else {
                match socket.recv_from(&mut buf).await {
                    Ok((n, p)) => (n, p, None),
                    Err(e) => {
                        eprintln!("rxray: dokodemo udp recv: {e}");
                        continue;
                    }
                }
            };
            let key: DokoKey = (peer, orig.map(|a| a.to_string()));
            // 官方 `filter` 包的 `PacketConn.ReadFrom` 会按来源直接丢包；
            // dokodemo UDP 在数据面同样先过一遍，丢弃的报文连会话都不建。
            if let Some(f) = filter.as_ref() {
                if f.rejects(peer.ip()) {
                    continue;
                }
            }
            if !sessions.contains_key(&key) {
                // 官方 UDP 与 TCP 共用 `DokodemoDoor.Process`：每个来源（PacketConn）一次
                // `processing connection from: <peer>` + `received request for <peer>`，同 ctx id。
                let sid = crate::session::new_id();
                let peer_text = crate::logsink::fmt_addr(peer.ip(), peer.port());
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!("[{sid}] proxy/dokodemo: processing connection from: {peer_text}"),
                );
                crate::session::log_info(
                    sid,
                    &format!("proxy/dokodemo: received request for {peer_text}"),
                );
                // 官方 dokodemo-door 的 UDP 也走 routing：命中 direct/freedom 就自己发包，
                // 命中代理出站才交给 vless 的 XUDP 隧道。
                let Some((host, port)) = orig
                    .map(|o| (o.ip().to_string(), o.port()))
                    .or_else(|| dokodemo_target(&dest.0, dest.1, local, dest.2.as_ref()))
                else {
                    continue;
                };
                let mut req = socks::Request {
                    host: host.clone(),
                    port,
                    cmd: 3,
                    socks4: false,
                    user: None,
                };
                // 官方 dokodemo 的 UDP 与 TCP 共用同一个 `session.Context`：路由 Warning 的
                // `[<id>]` 与 processing/received 两行同 id（批次 445）。
                let doko_meta = crate::route::RouteMeta {
                    sid: Some(sid),
                    ..Default::default()
                };
                // 批次 465：resolve 与日志摘要复用同一次 balancer 选择，random 下日志成员
                // 与实际拨号成员必然一致（原先 resolve_meta 与 route_summary 各 PickOutbound 一次）。
                let (target, (_, rule_tag, rule_out, _)) = ctx
                    .resolve_meta_summary(&mut req, &inbound_tag, "udp", &doko_meta)
                    .await;
                if matches!(
                    target,
                    Target::Block | Target::BlockDelay(_) | Target::MissingTag(_)
                ) {
                    continue;
                }
                // 官方 access 行：`from <peer> accepted udp:<dest> [<inTag> -> <outTag>]`（命中规则 `->`，
                // 默认出站 `>>`），与上面两行同 id（access 本身不带 `[id]` 前缀）。
                // `isPickRoute` 只在规则真的命中时置位（命中默认 tag 的规则也算命中），
                // 没命中规则的默认出站才打 `default route` 并用 `>>`。
                // 官方三态文案（批次 441）：命中规则才 `taking detour` / `Hit route rule`。
                let hit = rule_tag.is_some();
                let doko_out_tag = rule_out
                    .clone()
                    .unwrap_or_else(|| access_out_tag(&target).unwrap_or_default());
                if !doko_out_tag.is_empty() {
                    crate::session::log_info(
                        sid,
                        &udp_dispatcher_line(
                            &format!("udp:{}", crate::logsink::fmt_host(&host, port)),
                            &doko_out_tag,
                            rule_tag.as_deref(),
                        ),
                    );
                }
                if let Some(out_tag) = rule_out.clone().or_else(|| access_out_tag(&target)) {
                    crate::logsink::write_access_detour(
                        &log_timestamp(),
                        // 官方 dokodemo UDP 的 access 源地址是裸 `<peer>`（socks UDP 才带 `udp:` 前缀）。
                        &peer_text,
                        &format!("udp:{}", crate::logsink::fmt_host(&host, port)),
                        Some(&udp_access_detour(&inbound_tag, &out_tag, hit)),
                        None,
                    );
                }
                // dokodemo UDP 命中 `dns` 出站：官方把 link 直接交给 dns 出站的 UDP
                // handler，一问一答在本地完成，不产生真实上游套接字。
                if let Target::Misc(MiscOutbound::Dns(d), _) = &target {
                    match d.process(&buf[..n]).await {
                        crate::proto::dns_out::Verdict::Reply(bytes)
                        | crate::proto::dns_out::Verdict::ReplyStop(bytes) => {
                            if let Err(e) = socket.send_to(&bytes, peer).await {
                                eprintln!("rxray: dokodemo udp dns reply {peer}: {e}");
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
                if matches!(target, Target::Direct | Target::DirectTag(_)) {
                    let ip = match ctx
                        .screen_ips(&req.host)
                        .await
                        .and_then(|v| v.into_iter().next())
                    {
                        Some(ip) => ip,
                        None => match ctx
                            .resolver
                            .lookup(&req.host)
                            .await
                            .and_then(|v| v.into_iter().next())
                        {
                            Some(ip) => ip,
                            None => {
                                eprintln!("rxray: dokodemo udp resolve {} failed", req.host);
                                continue;
                            }
                        },
                    };
                    let dest_addr = std::net::SocketAddr::new(ip, req.port);
                    // 批次 472 取证（官方 dokodemo UDP direct，Debug 级）：`default route` 之后、
                    // `freedom: connection opened` 之前有一行
                    // `[<sid>] transport/internet: dialing to udp:<dest>`；UDP 包转发没有 TCP 的
                    // `transport/internet/raw: dialing TCP to` 与 `proxy: CopyRawConn splice`。
                    crate::log_line(
                        crate::LogLevel::Debug,
                        &format!(
                            "[{sid}] transport/internet: dialing to udp:{}",
                            crate::logsink::fmt_host(&host, port)
                        ),
                    );
                    // 官方 freedom 的 UDP 走 `net.ListenUDP("udp", nil)`，local endpoint 是 `[::]:<port>`
                    // （双栈）；这里跟着用 `[::]:0`，日志与官方一致，IPv4 目标靠 dual-stack 映射。
                    let local_bind: std::net::SocketAddr = "[::]:0".parse().unwrap();
                    let sock = match tokio::net::UdpSocket::bind(local_bind).await {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("rxray: dokodemo udp direct bind {local_bind}: {e}");
                            continue;
                        }
                    };
                    if let Err(e) = sock.connect(dest_addr).await {
                        eprintln!("rxray: dokodemo udp direct connect {dest_addr}: {e}");
                        continue;
                    }
                    // 官方 freedom UDP 拨号成功：`proxy/freedom: connection opened to udp:<dest>,
                    // local endpoint <[::]:port>, remote endpoint <dest>`（与入站同 id）。
                    // 官方是在未 connect 的 `[::]` socket 上 `WriteTo`，LocalAddr 就是 `[::]:<port>`；
                    // rxray 先 connect（local 会被映射成 `[::ffff:x.x.x.x]`），这里按官方口径取端口。
                    let local_ep = sock
                        .local_addr()
                        .map(|a| format!("[::]:{}", a.port()))
                        .unwrap_or_else(|_| "[::]:0".to_string());
                    crate::session::log_info(
                        sid,
                        &format!(
                            "proxy/freedom: connection opened to udp:{}, local endpoint {local_ep}, remote endpoint {dest_addr}",
                            crate::logsink::fmt_host(&host, port)
                        ),
                    );
                    let sock = std::sync::Arc::new(sock);
                    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
                    let up_sock = sock.clone();
                    let down_sock = sock.clone();
                    let tag = inbound_tag.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 65536];
                        loop {
                            tokio::select! {
                                up = rx.recv() => {
                                    let Some(d) = up else { break };
                                    let _ = up_sock.send(&d).await;
                                    crate::stats::add_inbound(&tag, d.len() as u64, 0);
                                }
                                down = down_sock.recv(&mut buf) => {
                                    let n = match down {
                                        Ok(0) | Err(_) => break,
                                        Ok(n) => n,
                                    };
                                    let _ = down_sock.send_to(&buf[..n], peer).await;
                                    crate::stats::add_inbound(&tag, 0, n as u64);
                                }
                            }
                        }
                    });
                    sessions.insert(key.clone(), DokoSession::Direct(tx));
                    if let Some(c) = sessions.get(&key) {
                        c.send(buf[..n].to_vec());
                    }
                    continue;
                }
                // 代理出站：官方把固定目标交给 dispatcher，出站按种类自己拨（vless/vmess/trojan 走
                // TCP 隧道，ss 走 UDP 中继）；`taking detour` + 拨号行 + `tunneling request` 与入站同 id。
                let Target::Proxy(p) = target else { continue };
                let chosen = p.pick();
                let ss_via = p.ss_server.as_ref().map(|(s, _, _)| s.clone());
                if let Some(saddr) = ss_via.as_ref() {
                    crate::log_line(
                        crate::LogLevel::Debug,
                        &format!("[{sid}] transport/internet: dialing to udp:{saddr}"),
                    );
                } else {
                    let ss = p.ss.clone().unwrap_or_default();
                    log_outbound_tcp_dial(sid, &chosen.server, &ss);
                }
                let out = match open_udp_outbound(&p, &host, port, &inbound_tag, None).await {
                    Ok(o) => o,
                    Err(e) => {
                        eprintln!("rxray: dokodemo udp outbound: {e}");
                        continue;
                    }
                };
                let pkg = if ss_via.is_some() {
                    "proxy/shadowsocks"
                } else if p.trojan_password.is_some() {
                    "proxy/trojan"
                } else if p.vmess_security.is_some() {
                    "proxy/vmess/outbound"
                } else {
                    "proxy/vless/outbound"
                };
                let via_text = match ss_via {
                    Some(s) => format!("UDP:{s}"),
                    None => chosen.server.clone(),
                };
                log_tunneling_request(
                    sid,
                    pkg,
                    &format!("udp:{}", crate::logsink::fmt_host(&host, port)),
                    &via_text,
                );
                let Some(local) = local else { continue };
                let (tx, mut rx, _) = out.into_parts();
                let sock = socket.clone();
                tokio::spawn(async move {
                    while let Some(d) = rx.recv().await {
                        let _ = sock.send_to(&d, peer).await;
                    }
                });
                sessions.insert(
                    key.clone(),
                    DokoSession::Proxy(udp::Client::from_tx(tx, local)),
                );
            }
            if let Some(c) = sessions.get(&key) {
                c.send(buf[..n].to_vec());
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(s: &str) -> Option<std::net::SocketAddr> {
        Some(s.parse().unwrap())
    }

    fn map(pairs: &[(&str, &str)]) -> std::collections::HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn explicit_address_and_port_win() {
        assert_eq!(
            dokodemo_target("example.com", 443, local("0.0.0.0:8000"), None),
            Some(("example.com".to_string(), 443))
        );
        // 空 host 与非零 port 混用：host 回落到本机，port 保留配置值。
        assert_eq!(
            dokodemo_target("", 443, local("0.0.0.0:8000"), None),
            Some(("127.0.0.1".to_string(), 443))
        );
    }

    #[test]
    fn empty_address_falls_back_to_loopback() {
        assert_eq!(
            dokodemo_target("", 0, local("127.0.0.1:8000"), None),
            Some(("127.0.0.1".to_string(), 8000))
        );
        assert_eq!(
            dokodemo_target("", 0, local("[::1]:8000"), None),
            Some(("::1".to_string(), 8000))
        );
        // 拿不到本地地址：host 用 localhost，port 保持 0。
        assert_eq!(
            dokodemo_target("", 0, None, None),
            Some(("localhost".to_string(), 0))
        );
        // 纯空白视作空地址。
        assert_eq!(
            dokodemo_target("   ", 0, local("0.0.0.0:9000"), None),
            Some(("127.0.0.1".to_string(), 9000))
        );
    }

    #[test]
    fn port_zero_takes_listen_port() {
        assert_eq!(
            dokodemo_target("example.com", 0, local("0.0.0.0:12345"), None),
            Some(("example.com".to_string(), 12345))
        );
        // 没有本地地址时 port 0 保持 0。
        assert_eq!(
            dokodemo_target("example.com", 0, None, None),
            Some(("example.com".to_string(), 0))
        );
    }

    #[test]
    fn port_map_overrides_both_parts() {
        let m = map(&[("8000", "1.2.3.4:9000")]);
        assert_eq!(
            dokodemo_target("", 0, local("0.0.0.0:8000"), Some(&m)),
            Some(("1.2.3.4".to_string(), 9000))
        );
        // 映射键是本地监听端口，不是配置里的 port。
        assert_eq!(
            dokodemo_target("ignored.example", 443, local("0.0.0.0:8000"), Some(&m)),
            Some(("1.2.3.4".to_string(), 9000))
        );
    }

    #[test]
    fn port_map_partial_and_invalid_values() {
        // 空 host 只改端口。
        let m = map(&[("8000", ":9000")]);
        assert_eq!(
            dokodemo_target("example.com", 443, local("0.0.0.0:8000"), Some(&m)),
            Some(("example.com".to_string(), 9000))
        );
        // 端口非法只改 host。
        let m = map(&[("8000", "1.2.3.4:abc")]);
        assert_eq!(
            dokodemo_target("example.com", 443, local("0.0.0.0:8000"), Some(&m)),
            Some(("1.2.3.4".to_string(), 443))
        );
        // 没有冒号时整条忽略。
        let m = map(&[("8000", "noport")]);
        assert_eq!(
            dokodemo_target("example.com", 443, local("0.0.0.0:8000"), Some(&m)),
            Some(("example.com".to_string(), 443))
        );
        // 方括号 IPv6 会去掉括号。
        let m = map(&[("8000", "[::1]:9000")]);
        assert_eq!(
            dokodemo_target("", 0, local("0.0.0.0:8000"), Some(&m)),
            Some(("::1".to_string(), 9000))
        );
    }

    #[test]
    fn port_map_needs_local_port() {
        let m = map(&[("8000", "1.2.3.4:9000")]);
        assert_eq!(
            dokodemo_target("example.com", 443, None, Some(&m)),
            Some(("example.com".to_string(), 443)),
            "拿不到本地端口时无法匹配映射键"
        );
        // 未命中的键保持原值。
        assert_eq!(
            dokodemo_target(
                "example.com",
                443,
                local("0.0.0.0:8000"),
                Some(&map(&[("1", "x:1")]))
            ),
            Some(("example.com".to_string(), 443))
        );
    }
}
