//! 直连 UDP 转发与 NAT 会话。

#![allow(unused_imports)]

use crate::util::lockok::LockOk;
use crate::*;

pub(crate) async fn handle_udp_direct(
    ctx: &Ctx,
    client: &mut TcpStream,
    inbound_tag: &str,
    // 逐包命中的出站 tag（`direct` 或 `DirectTag(tag)`）：官方 UDP 的上行/下行都记在
    // dispatcher 的 udp link 上，所以直连这一支也要按这个 tag 记 outbound 流量。
    outbound_tag: &str,
    via: Option<UdpVia>,
    via_ip: Option<std::net::IpAddr>,
    opts: Option<&config::Sockopt>,
    hop: Option<&crate::sockopt::DialerHop>,
    dialer_tag: Option<&str>,
    // socks UDP 的 access 行（官方在每次 `udpServer.Dispatch` 前创建 AccessMessage）：
    // 只传入站 tag，出站与 `->`/`>>` 取决于内层逐包路由结果。
    access: Option<&str>,
) -> io::Result<()> {
    use std::collections::HashMap;
    use std::sync::Arc;
    let socks_sock = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
    let local = socks_sock.local_addr()?;
    socks::reply_udp_bind(client, local).await?;
    let client_peer = Arc::new(std::sync::Mutex::new(None::<std::net::SocketAddr>));
    // target -> connected socket that pumps replies back to the SOCKS client
    let mut sessions: HashMap<(String, u16), Arc<tokio::net::UdpSocket>> = HashMap::new();
    // `dns` 出站会话：目标 -> 报文队列（应答由 serve_udp 自己写回 SOCKS 客户端）。
    let mut dns_sessions: HashMap<(String, u16), tokio::sync::mpsc::Sender<Vec<u8>>> =
        HashMap::new();
    // `sockopt.dialerProxy` 的 UDP 会话：目标 -> SOCKS5 UDP ASSOCIATE 中继队列。
    let mut hop_sessions: HashMap<(String, u16), tokio::sync::mpsc::Sender<Vec<u8>>> =
        HashMap::new();
    // `wireguard` 出站会话：目标 -> 隧道内 UDP 队列。
    let mut wg_sessions: HashMap<(String, u16), tokio::sync::mpsc::Sender<Vec<u8>>> =
        HashMap::new();
    let mut buf = vec![0u8; 65536];
    let mut tcpbuf = [0u8; 256];
    // 官方 socks UDP associate 的整个 socket 共用一个 ctx/logger，所以整条会话共用一个 id。
    let sid = crate::session::new_id();
    let in_tag = inbound_tag.to_string();
    let out_tag = outbound_tag.to_string();
    fn flush_access(pending: &mut Option<(String, String, String)>) {
        if let Some((from, to, detour)) = pending.take() {
            crate::logsink::write_access_detour(&log_timestamp(), &from, &to, Some(&detour), None);
        }
    }
    loop {
        tokio::select! {
            r = client.read(&mut tcpbuf) => {
                // SOCKS 控制连接关闭：官方 UDP worker 收尾两行，然后整个 associate 结束。
                let _ = r;
                break;
            }
            r = socks_sock.recv_from(&mut buf) => {
                let (n, peer) = r?;
                // 官方入站统计挂在 UDP socket 上（`SizeStatWriter`），读到多少算多少：
                // 含 socks UDP 头，且被 filter 丢掉的包在读出时已经计过了。
                crate::stats::add_inbound(inbound_tag, n as u64, 0);
                // 官方 `filter.packetConn.ReadFrom`：被拒来源的包在读出来时静默丢弃。
                if ctx.udp_filters.get(inbound_tag).is_some_and(|f| f.rejects(peer.ip())) {
                    continue;
                }
                // 官方 `proxy/socks/server.go:246`：UDP associate 的 socket 第一次收到包时
                // `changeRemote.Do` 打一次 `client UDP connection from udp:<peer>`（Info，同 ctx）。
                if client_peer.lock_ok().is_none() {
                    *client_peer.lock_ok() = Some(peer);
                    crate::session::log_info(
                        sid,
                        format!("proxy/socks: client UDP connection from udp:{},", crate::logsink::fmt_addr(peer.ip(), peer.port()))
                            .trim_end_matches(','),
                    );
                } else {
                    *client_peer.lock_ok() = Some(peer);
                }
                let Some((host, port, payload)) = socks::parse_udp(&buf[..n]) else { continue };
                // 官方 `proxy/socks/server.go`：`payload.IsEmpty()` 直接丢弃（不回包、不打日志）。
                if payload.is_empty() {
                    continue;
                }
                // 官方 `proxy/socks/server.go:266`：每个包一条 Debug（`payload.Len()` 只算载荷）。
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!(
                        "[{sid}] proxy/socks: send packet to udp:{host}:{port} with {} bytes",
                        payload.len()
                    ),
                );
                let key = (host.clone(), port);
                // 隧道型出站：所有目标都走隧道，不再做逐目标的真实 dial。
                if let Some(v) = via.as_ref() {
                    // ---- hysteria：一个目标一个 datagram 会话，目标串直接进 UDPMessage
                    if let UdpVia::Hysteria(ob) = v {
                        if !wg_sessions.contains_key(&key) {
                            // 官方 hysteria 出站：新拨 QUIC 时 `dialing to udp:`，随后
                            // `tunneling request to udp:<dest> via UDP:<server>`（批次 436 实测）。
                            if !ob.dialed_once() {
                                crate::log_line(
                                    crate::LogLevel::Debug,
                                    &format!("[{sid}] transport/internet: dialing to udp:{}", ob.server()),
                                );
                            }
                            let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
                            let addr = format!("{host}:{port}");
                            let mut udp = match ob.connect_udp(&addr).await {
                                Ok(u) => u,
                                Err(e) => {
                                    eprintln!("rxray: hysteria udp {addr}: {e}");
                                    continue;
                                }
                            };
                            crate::session::log_info(
                                sid,
                                &format!(
                                    "proxy/hysteria: tunneling request to udp:{addr} via UDP:{}",
                                    ob.server()
                                ),
                            );
                            let relay = std::sync::Arc::clone(&socks_sock);
                            let peer_slot = std::sync::Arc::clone(&client_peer);
                            let itag_t = in_tag.clone();
                            tokio::spawn(async move {
                                let mut rx = rx;
                                loop {
                                    tokio::select! {
                                        maybe = rx.recv() => {
                                            match maybe {
                                                Some(p) => { if udp.send(&p).await.is_err() { break; } }
                                                None => break,
                                            }
                                        }
                                        r = udp.recv() => {
                                            let Ok(p) = r else { break };
                                            let Some(peer) = *peer_slot.lock_ok() else { continue };
                                            let mut framed = socks::udp_header(&host, port);
                                            framed.extend_from_slice(&p);
                                            let len = framed.len() as u64;
                                            let _ = relay.send_to(&framed, peer).await;
                                            crate::stats::add_inbound(&itag_t, 0, len);
                                        }
                                    }
                                }
                                udp.close().await;
                            });
                            wg_sessions.insert(key.clone(), tx);
                        }
                        if let Some(tx) = wg_sessions.get(&key) {
                            if tx.send(payload.clone()).await.is_err() {
                                wg_sessions.remove(&key);
                            }
                        }
                        continue;
                    }
                    // ---- masque：内层也是真实 IP 包，域名先解析成 IPv4
                    if let UdpVia::Masque(ob) = v {
                        let ip = match host.parse::<std::net::IpAddr>() {
                            Ok(ip) => ip,
                            Err(_) => match tokio::net::lookup_host(format!("{host}:{port}")).await {
                                Ok(mut it) => match it.find(|a| a.is_ipv4()) {
                                    Some(a) => a.ip(),
                                    None => continue,
                                },
                                Err(_) => continue,
                            },
                        };
                        if !wg_sessions.contains_key(&key) {
                            let dst = std::net::SocketAddr::new(ip, port);
                            let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
                            let mut udp = match ob.connect_udp(dst, via_ip).await {
                                Ok(u) => u,
                                Err(e) => {
                                    eprintln!("rxray: masque udp {dst}: {e}");
                                    continue;
                                }
                            };
                            let relay = std::sync::Arc::clone(&socks_sock);
                            let peer_slot = std::sync::Arc::clone(&client_peer);
                            let itag_t = in_tag.clone();
                            let target_host = host.clone();
                            tokio::spawn(async move {
                                let mut rx = rx;
                                loop {
                                    tokio::select! {
                                        maybe = rx.recv() => {
                                            match maybe {
                                                Some(p) => { if udp.send(&p).await.is_err() { break; } }
                                                None => break,
                                            }
                                        }
                                        p = udp.recv() => {
                                            let Some(p) = p else { break };
                                            let Some(peer) = *peer_slot.lock_ok() else { continue };
                                            let mut framed = socks::udp_header(&target_host, port);
                                            framed.extend_from_slice(&p);
                                            let len = framed.len() as u64;
                                            let _ = relay.send_to(&framed, peer).await;
                                            crate::stats::add_inbound(&itag_t, 0, len);
                                        }
                                    }
                                }
                            });
                            wg_sessions.insert(key.clone(), tx);
                        }
                        if let Some(tx) = wg_sessions.get(&key) {
                            if tx.send(payload.clone()).await.is_err() {
                                wg_sessions.remove(&key);
                            }
                        }
                        continue;
                    }
                    // ---- wireguard：内层是真实 IP 包，域名先解析
                    let UdpVia::Wireguard(ob) = v else { unreachable!() };
                    let ip = match host.parse::<std::net::IpAddr>() {
                        Ok(ip) => ip,
                        Err(_) => match tokio::net::lookup_host(format!("{host}:{port}")).await {
                            Ok(it) => {
                                // 官方 `MakeResolveLocal`：按 sockopt.domainStrategy 收窄后随机挑。
                                let ips: Vec<std::net::IpAddr> = it.map(|a| a.ip()).collect();
                                match ob.pick_ip(&ips) {
                                    Some(ip) => ip,
                                    None => continue,
                                }
                            }
                            Err(_) => continue,
                        },
                    };
                    if !wg_sessions.contains_key(&key) {
                        let dst = std::net::SocketAddr::new(ip, port);
                        let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
                        let mut udp = match ob.connect_udp(dst).await {
                            Ok(u) => u,
                            Err(e) => {
                                eprintln!("rxray: wireguard udp {dst}: {e}");
                                continue;
                            }
                        };
                        let relay = std::sync::Arc::clone(&socks_sock);
                        let peer_slot = std::sync::Arc::clone(&client_peer);
                        let itag_t = in_tag.clone();
                        let framed_host = ip.to_string();
                        tokio::spawn(async move {
                            let mut rx = rx;
                            loop {
                                tokio::select! {
                                    maybe = rx.recv() => {
                                        match maybe {
                                            Some(p) => { if udp.send(&p).await.is_err() { break; } }
                                            None => break,
                                        }
                                    }
                                    r = udp.recv() => {
                                        let Ok(p) = r else { break };
                                        let Some(peer) = *peer_slot.lock_ok() else { continue };
                                        let mut framed = socks::udp_header(&framed_host, port);
                                        framed.extend_from_slice(&p);
                                        let len = framed.len() as u64;
                                        let _ = relay.send_to(&framed, peer).await;
                                        crate::stats::add_inbound(&itag_t, 0, len);
                                    }
                                }
                            }
                        });
                        wg_sessions.insert(key.clone(), tx);
                    }
                    if let Some(tx) = wg_sessions.get(&key) {
                        if tx.send(payload.clone()).await.is_err() {
                            wg_sessions.remove(&key);
                        }
                    }
                    continue;
                }
                if let Some(tx) = dns_sessions.get(&key) {
                    if tx.send(payload.clone()).await.is_err() {
                        dns_sessions.remove(&key);
                    }
                    continue;
                }
                if let Some(tx) = wg_sessions.get(&key) {
                    if tx.send(payload.clone()).await.is_err() {
                        wg_sessions.remove(&key);
                    }
                    continue;
                }
                // 官方 access 是 dispatcher 派发成功后由 `currentPacketCtx` 落盘的，
                // 也就是排在出站 `connection opened` / `tunneling request` 之后（每包一条）。
                let mut access_pending: Option<(String, String, String)> = None;
                // 官方 `transport/internet/udp/dispatcher.go:110`：每个包一条 Debug；
                // 首次为该 dest 建 conn ray 时才有 `establishing new connection`（Info）。
                crate::log_line(
                    crate::LogLevel::Debug,
                    &format!("[{sid}] transport/internet/udp: dispatch request to: udp:{host}:{port}"),
                );
                if !sessions.contains_key(&key) {
                    crate::session::log_info(
                        sid,
                        &format!("transport/internet/udp: establishing new connection for udp:{host}:{port}"),
                    );
                    // 官方 UDP 侧嗅探（QUIC）：首个报文就能拿到 SNI，之后按
                    // `destOverride: ["quic"]` + `routeOnly` 决定是只改路由还是连目标一起改。
                    let mut route_host = host.clone();
                    let mut dial_host = host.clone();
                    // 官方 UDP 侧同样把 `routing.Context` 带给规则：`source` 取 socks
                    // 客户端的对端地址，`protocol` 取 QUIC 嗅探结果（批次 288）。
                    // 真实源端口：UDP 直连路径同样要带给路由脚本的 sport / FindProcess。
                    // 取完即释放锁，不跨 await 持有。
                    let (src_ip, src_port) = client_peer
                        .lock()
                        .unwrap()
                        .as_ref()
                        .map(|p| (Some(p.ip()), p.port()))
                        .unwrap_or((None, 0));
                    let mut udp_meta = crate::route::RouteMeta {
                        source: src_ip,
                        source_port: src_port,
                        sid: Some(sid),
                        ..Default::default()
                    };
                    if let Some(sn) = ctx.sniffing_for(inbound_tag) {
                        let fake_pools = ctx.resolver.fake_pools();
                        if let Some(d) =
                            sniff::detect_udp_target(&payload, sn, &host, fake_pools.as_deref())
                                .filter(|d| !sniff::excluded(d, &host, sn))
                        {
                            udp_meta.protocol = Some(d.protocol.as_str().to_string());
                            // uTP 只有协议、没有域名：保持原目标不动。
                            if !d.domain.is_empty() {
                                route_host = d.domain.clone();
                                if !sn.route_only {
                                    dial_host = d.domain.clone();
                                }
                            }
                        }
                    }
                    let mut probe = socks::Request { host: route_host.clone(), port, cmd: 3, socks4: false };
                    // 批次 465：resolve 与日志摘要复用同一次 balancer 选择，random 下日志成员
                    // 与实际出站成员必然一致（原先 resolve_meta 与 route_summary 各 PickOutbound 一次）。
                    let (udp_target, (_, rule_tag, rule_out)) =
                        ctx.resolve_meta_summary(&mut probe, inbound_tag, "udp", &udp_meta).await;
                    if let Some(in_tag) = access {
                        // 官方 `isPickRoute`：命中规则 `->`、默认出站 `>>`。
                        // 官方 `isPickRoute` 只在路由规则真的命中时置位：默认出站（最后一条 freedom）
                        // 即使带 tag 也是 `default route`，access 里仍是 `>>` 而不是 `->`。
                        // 官方 `outTag := route.GetOutboundTag()`：命中时取规则目标（balancer 取成员、
                        // freedom 取自身 tag），handler 不存在时只报 `non existing outTag`（批次 443）。
                        let hit = rule_tag.is_some();
                        let out_tag = rule_out.unwrap_or_else(|| {
                            access_out_tag(&udp_target).unwrap_or_default()
                        });
                        if !out_tag.is_empty() {
                            crate::session::log_info(
                                sid,
                                &udp_dispatcher_line(
                                    &format!("udp:{}", crate::logsink::fmt_host(&host, port)),
                                    &out_tag,
                                    rule_tag.as_deref(),
                                ),
                            );
                        }
                        if !out_tag.is_empty() {
                            access_pending = Some((
                                format!("udp:{peer}"),
                                format!("udp:{}", crate::logsink::fmt_host(&host, port)),
                                udp_access_detour(in_tag, &out_tag, hit),
                            ));
                        }
                    }
                    // 官方 freedom 的内置 `defaultBlockPrivateRule` 同样作用于 UDP：
                    // 代理类入站（vless/vmess/trojan/shadowsocks*/wireguard/hysteria/masque）
                    // 往私网/保留地址发 UDP 时会被 blackhole 并打 Warning。
                    let mut udp_target = udp_target;
                    if matches!(udp_target, Target::Direct | Target::DirectTag(_)) {
                        let screened =
                            ctx.direct_target(&host, port, "udp", inbound_tag, None).await;
                        if matches!(screened, Target::Block | Target::BlockDelay(_)) {
                            // 延迟时长由 `block_delay_and_log` 决定并已打日志。
                            flush_access(&mut access_pending);
                            continue;
                        }
                    }
                    match udp_target {
                        // 批次 467：`MissingTag` 只在 socks UDP 缺 tag 时产生且已被 dispatcher 拦下，
                        // 这里按 block 兜底，避免落到后续分支被当成可用出站。
                        Target::Block | Target::BlockDelay(_) | Target::MissingTag(_) => {
                            eprintln!("rxray: route block udp {host}:{port}");
                            continue;
                        }
                        Target::Misc(MiscOutbound::Dns(d), _) => {
                            let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
                            match d.route(&host, port, false).await {
                                Ok(route) => {
                                    let relay = Arc::clone(&socks_sock);
                                    let peer = Arc::clone(&client_peer);
                                    let dst = format!("{host}:{port}");
                                    let own = ctx.resolver.is_own_link(inbound_tag);
                                    tokio::spawn(async move {
                                        dns_out::serve_udp((*d).clone(), route, relay, peer, dst, rx, own).await;
                                    });
                                    dns_sessions.insert(key.clone(), tx);
                                    let _ = dns_sessions.get(&key).map(|t| t.try_send(payload.clone()));
                                }
                                Err(e) => eprintln!("rxray: dns outbound {host}:{port}: {e}"),
                            }
                            flush_access(&mut access_pending);
                            continue;
                        }
                        _ => {}
                    }
                    let target = format!("{dial_host}:{port}");
                    // 官方把 UDP 也交给 dialerProxy 出站（`ConnectionOutputMultiUDP`）；
                    // rxray 的 UDP 链还没接，先明确报不静默直拨。
                    if let Some(h) = hop {
                        match h.kind {
                            crate::sockopt::DialerHopKind::Socks => {
                                let (tx, rx) = tokio::sync::mpsc::channel::<Vec<u8>>(32);
                                tokio::spawn(relay_udp_via_socks_hop(
                                    h.clone(),
                                    socks::udp_header(&host, port),
                                    Arc::clone(&socks_sock),
                                    Arc::clone(&client_peer),
                                    rx,
                                ));
                                hop_sessions.insert(key.clone(), tx);
                            }
                            crate::sockopt::DialerHopKind::Http => {
                                // 官方 http 出站没有 UDP 能力，这条错误来自
                                // app/proxyman/outbound 的 handler 分派（见 26.11.9 实测日志）。
                                let _ = dialer_tag;
                                eprintln!(
                                    "rxray: {target}: app/proxyman/outbound: failed to process outbound traffic > proxy/http: UDP is not supported by HTTP outbound"
                                );
                                continue;
                            }
                        }
                        if let Some(tx) = hop_sessions.get(&key) {
                            let _ = tx.try_send(payload.clone());
                        }
                        continue;
                    }
                    // freedom 出站带 sockopt 时，目标解析与 socket 选项都按官方
                    // `DialSystem` 的口径走（区配 `domainStrategy` 解析器、mark/interface）。
                    let addr = match opts {
                        Some(o) => match crate::sockopt::resolve_direct_addr(&dial_host, port, o).await {
                            Ok(a) => a,
                            Err(e) => {
                                eprintln!("rxray: freedom udp resolve {target}: {e}");
                                continue;
                            }
                        },
                        None => {
                            let Ok(resolved) = tokio::net::lookup_host(&target).await else { continue };
                            let Some(a) = resolved.into_iter().next() else { continue };
                            a
                        }
                    };
                    // freedom finalRules / default private-IP policy also cover
                    // relayed UDP: drop the packet instead of dialing the target.
                    if let Some(d) = ctx.final_rules.decide("udp", port, &[addr.ip()]) {
                        if matches!(d.action, crate::finalrule::Action::Block) {
                            eprintln!("rxray: freedom finalRules block udp {addr} (explicit rule)");
                            continue;
                        }
                    } else if ctx.proxy_inbound_tags.iter().any(|t| t == inbound_tag)
                        && crate::finalrule::default_blocked(addr.ip())
                    {
                        eprintln!("rxray: freedom finalRules block udp {addr} (default private-ip policy)");
                        continue;
                    }
                    // 源地址：出站 `sendThrough` 指定了就绑它，否则按目标族用 wildcard
                    // （绑 loopback 再 connect 非 loopback 目标会被内核拒绝，官方 `DialUDP` 默认 wildcard）。
                    let local: std::net::SocketAddr = match via_ip {
                        Some(ip) => std::net::SocketAddr::new(ip, 0),
                        None => send_through::wildcard_for(addr),
                    };
                    // 官方 `DialUDP(nil)` 绑的是 `[::]:0`，after `connect` 也会报 `[::]:<port>`。
                    let wildcard = local.ip().is_unspecified();
                    let sock = match opts {
                        Some(o) => match crate::sockopt::bind_udp(local, o)
                            .and_then(tokio::net::UdpSocket::from_std)
                        {
                            Ok(s) => s,
                            Err(e) => {
                                // 官方 `*BindError`（interface 失败）让拨号整体失败，其余只记日志。
                                eprintln!("rxray: freedom udp sockopt {target}: {e}");
                                continue;
                            }
                        },
                        None => match crate::sockopt::bind_udp(local, &Default::default())
                            .and_then(tokio::net::UdpSocket::from_std)
                        {
                            Ok(s) => s,
                            Err(e) => {
                                eprintln!("rxray: freedom udp bind {target}: {e}");
                                continue;
                            }
                        },
                    };
                    crate::log_line(
                        crate::LogLevel::Debug,
                        &format!("[{sid}] transport/internet: dialing to udp:{host}:{port}"),
                    );
                    if sock.connect(addr).await.is_err() { continue; }
                    // 官方 freedom UDP 拨号成功：`proxy/freedom: connection opened to udp:<dest>,
                    // local endpoint <l>, remote endpoint <dest>`（与入站同 id）。
                    let local_ep = sock
                        .local_addr()
                        .map(|a| {
                            if wildcard || a.ip().is_unspecified() {
                                format!("[::]:{}", a.port())
                            } else {
                                a.to_string()
                            }
                        })
                        .unwrap_or_else(|_| "[::]:0".to_string());
                    crate::session::log_info(
                        sid,
                        &format!(
                            "proxy/freedom: connection opened to udp:{}, local endpoint {local_ep}, remote endpoint {addr}",
                            crate::logsink::fmt_host(&host, port)
                        ),
                    );
                    // freedom `noises`：新目标的第一个真实包之前先发噪声（官方对 DNS 53 端口跳过）。
                    if port != 53 {
                        for n in &ctx.noises {
                            let Some(noise) = n.payload_for(addr.ip()) else { continue };
                            let _ = sock.send(&noise).await;
                            let d = n.delay_ms();
                            if d > 0 {
                                tokio::time::sleep(std::time::Duration::from_millis(d)).await;
                            }
                        }
                    }
                    let sock = Arc::new(sock);
                    sessions.insert(key.clone(), Arc::clone(&sock));
                    // Reply pump: every datagram from this target goes back to the client.
                    let out = Arc::clone(&socks_sock);
                    let client_peer = Arc::clone(&client_peer);
                    let itag_d = in_tag.clone();
                    let otag_d = out_tag.clone();
                    // 回包头里的地址：socks 入站用**原始目标**（域名回 ATYP=3 域名），
                    // 其它入站（ss/vless/vmess/...）官方用解析后的 IP（实测 ss 域名目标
                    // 回包是 ATYP=1）。区分依据是 `udp_tags`——socks/mixed 打开 udp 的 tag。
                    let socks_udp = ctx.udp_tags.iter().any(|t| t == inbound_tag);
                    let dst_host = if socks_udp {
                        host.clone()
                    } else {
                        addr.ip().to_string()
                    };
                    tokio::spawn(async move {
                        let mut rbuf = vec![0u8; 65536];
                        loop {
                            let n = match sock.recv(&mut rbuf).await {
                                Ok(n) => n,
                                Err(_) => return,
                            };
                            let Some(peer) = *client_peer.lock_ok() else { continue };
                            let mut framed = socks::udp_header(&dst_host, port);
                            // header 用原始目标地址形态（IP 或域名）+ 原端口
                            framed.extend_from_slice(&rbuf[..n]);
                            // 批次 b468：官方 socks 服务端每把回包写回客户端前打一行，
                            // 字节数只算载荷（不含 socks UDP header）。
                            crate::log_line(
                                crate::LogLevel::Debug,
                                &format!("[{sid}] proxy/socks: writing back UDP response with {n} bytes"),
                            );
                            let len = framed.len() as u64;
                            let _ = out.send_to(&framed, peer).await;
                            // 入站下行按「写回客户端的字节」计（含 socks UDP 头）；
                            // 出站下行按 freedom 收到的载荷计（官方 udp link 上的写计数）。
                            crate::stats::add_inbound(&itag_d, 0, len);
                            crate::stats::add_outbound(&otag_d, 0, n as u64);
                        }
                    });
                }
                if let Some(sock) = sessions.get(&key) {
                    let _ = sock.send(&payload).await;
                    // 出站上行按载荷计：官方 dispatcher 的 udp link 只包住 UDP 载荷，
                    // socks UDP 头在入站侧就已经剥掉了（实测官方 direct 出站 5/10）。
                    crate::stats::add_outbound(outbound_tag, payload.len() as u64, 0);
                }
                flush_access(&mut access_pending);
            }
        }
    }
    // 官方 `udp.handleInput` 在 conn 关闭后 Info `failed to handle UDP input`，随后
    // `app/proxyman/inbound: connection ends` 带上 socks UDP socket 的本地地址。
    crate::session::log_info(
        sid,
        "transport/internet/udp: failed to handle UDP input > io: read/write on closed pipe",
    );
    crate::session::log_info(
        sid,
        &format!(
            "app/proxyman/inbound: connection ends > read udp {local}: use of closed network connection"
        ),
    );
    Ok(())
}
