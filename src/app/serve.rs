//! 单连接服务入口 handle()。

#![allow(unused_imports)]

use crate::*;

/// 官方 `transport/internet/raw` 只在 `network` 是 tcp/raw（或未填）时生效。
pub(crate) fn net_is_plain_tcp(network: &str, _ss: &StreamSettings) -> bool {
    matches!(network, "" | "tcp" | "raw")
}

/// 出站拨到服务端的两行（官方 `transport/internet/raw` 的 Dialer 只在 `network` 为 tcp/raw
/// 时打）：`[Info] transport/internet/raw: dialing TCP to tcp:<server>` 与
/// `[Debug] transport/internet: dialing to tcp:<server>`，与入站同一个 ctx id。
pub(crate) fn log_outbound_tcp_dial(sid: u32, server: &str, ss: &StreamSettings) {
    if !net_is_plain_tcp(ss.network.as_deref().unwrap_or(""), ss) {
        return;
    }
    crate::session::log_info(
        sid,
        &format!("transport/internet/raw: dialing TCP to tcp:{server}"),
    );
    crate::log_line(
        crate::LogLevel::Debug,
        &format!("[{sid}] transport/internet: dialing to tcp:{server}"),
    );
}

/// trojan / vless 明文请求头的字节数。
///
/// 官方出站统计在 transport 层（`getLink` 上的 `SizeStatWriter`），所以这段头
/// 也会计入 uplink；rxray 的上下行循环只看到 payload，需要单独补一次。
/// IPv4 目标时 trojan 68、vless 26。
pub(crate) fn plain_header_len(trojan: bool, host: &str) -> u64 {
    let addr = if host.parse::<std::net::Ipv4Addr>().is_ok() {
        4
    } else if host.parse::<std::net::Ipv6Addr>().is_ok() {
        16
    } else {
        1 + host.len() as u64
    };
    if trojan {
        56 + 2 + 1 + 1 + addr + 2 + 2
    } else {
        1 + 16 + 1 + 1 + 2 + 1 + addr
    }
}

/// 官方各 proxy 出站请求头写完后的 `tunneling request to <network>:<dest> via <server>`
/// （vless/vmess/trojan/ss 的动词都是单 l 的 `tunneling`）。
/// ss 出站 `tunneling request` 行的（包名，via 文本）。官方两套实现不一致：
/// - 2022（`proxy/shadowsocks_2022/outbound.go:78`）：包名 `proxy/shadowsocks_2022`，
///   via 是**裸服务端地址**，且这行在拨号**之前**打；
/// - 经典（`proxy/shadowsocks/client.go:82`）：包名 `proxy/shadowsocks`，
///   via 是 `<network 枚举名>:<server>`（`TCP:`/`UDP:`），在拨号成功之后打。
pub(crate) fn ss_tunneling_via(v2022: bool, network: &str, server: &str) -> (&'static str, String) {
    if v2022 {
        ("proxy/shadowsocks_2022", server.to_string())
    } else {
        ("proxy/shadowsocks", format!("{network}:{server}"))
    }
}

pub(crate) fn log_tunneling_request(sid: u32, pkg: &str, dest: &str, server: &str) {
    crate::session::log_info(
        sid,
        &format!("{pkg}: tunneling request to {dest} via {server}"),
    );
}

pub(crate) async fn handle<C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    client: &mut C,
    server: &str,
    uuid: &[u8; 16],
    flow: &str,
    req: socks::Request,
    ss: Option<StreamSettings>,
    mux_enabled: bool,
    mux_concurrency: usize,
    mux_reuse_times: u32,
    inbound_tag: &str,
    outbound_tag: &str,
    reply: Reply,
    prelude: Vec<u8>,
    trojan_password: Option<String>,
    ss_server: Option<(String, SsMethod, String)>,
    vmess_security: Option<u8>,
    vmess_experiments: Option<String>,
    via: Option<std::net::IpAddr>,
    enc: Option<VlessEncSpec>,
    sid: u32,
    // 批次 473：入站客户端 socket 的 (local_addr, peer_addr)，供 mux fetch 行按真实
    // 地址拼 `read tcp {local}->{remote}: use of closed network connection`；observatory
    // duplex 探针等无 TCP 语义的调用方传 None（此时不拼地址行，禁止硬编码）。
    client_addrs: Option<(std::net::SocketAddr, std::net::SocketAddr)>,
) -> io::Result<()> {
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
    let vless_flow = if flow.is_empty() { None } else { Some(flow) };
    if mux_enabled {
        // xray 的 mux：一条 worker 连接最多承载 `concurrency` 个会话。
        // 官方 `common/mux/client.go:276-278`：dispatch 先打 `dispatching request to <target>`，
        // 首 payload 写失败再打 `failed to write first payload`（内层 EOF，因为会话已关）。
        // 两行共用一个 id，且不打 `failed to process outbound traffic`。
        let mux_id = crate::session::new_id();
        // 官方 mux 客户端对 trojan 出站也生效：载波先写 trojan 头到 `v1.mux.cool:9527`。
        // trojan 与 vmess 的配置不会同时出现，但这里按「trojan 优先」兜底。
        let acquired = match (trojan_password.as_deref(), vmess_security) {
            // ss 出站的 mux 载波：一条到 `v1.mux.cool:9527` 的 ss 隧道。
            (None, None) if ss_server.is_some() => {
                // ss 的服务端地址在 `settings.servers[0]` 里，不在通用的 `server` 参数上。
                let (addr, method, password) = ss_server.as_ref().expect("ss_server");
                mux_acquire_ss(
                    addr,
                    method,
                    password,
                    mux_concurrency,
                    mux_reuse_times,
                    via,
                    "mux",
                )
                .await
            }
            (Some(password), _) => {
                mux_acquire_trojan(
                    server,
                    password,
                    &ss,
                    mux_concurrency,
                    mux_reuse_times,
                    via,
                    "mux",
                )
                .await
            }
            (None, Some(security)) => {
                mux_acquire_vmess(
                    server,
                    uuid,
                    &ss,
                    security,
                    vmess_experiments.clone(),
                    mux_concurrency,
                    mux_reuse_times,
                    via,
                    "mux",
                )
                .await
            }
            (None, None) => {
                mux_acquire(
                    server,
                    uuid,
                    vless_flow,
                    &ss,
                    mux_concurrency,
                    mux_reuse_times,
                    via,
                    enc.as_ref(),
                    "mux",
                )
                .await
            }
        };
        // 官方 26.12.22：`dispatching request to <target>` 由 `fetchInput` 在子流 admission
        // 成功之后才打；载波建不起来时没有任何 `proxy/vless/multiplex:` 行，错误只由出站层
        // 包成 `failed to process outbound traffic > proxy/vless/outbound: failed to find an
        // available destination > common/retry: [...] > common/retry: all retry attempts failed`。
        let worker = acquired?;
        crate::session::log_info(
            mux_id,
            &format!(
                "proxy/vless/multiplex: dispatching request to tcp:{}",
                crate::logsink::fmt_host(&req.host, req.port)
            ),
        );
        let session = worker.open_session(mux::Target::new(&req.host, req.port))?;
        mux_relay(client, session, mux_id, client_addrs, reply).await?;
        return Ok(());
    }
    if let Some(security) = vmess_security {
        // VMess AEAD：请求头（已封装）、封装后的响应头，然后是两个方向上
        // 各自分块的单向 body。
        // 官方 `proxy/vmess/outbound/outbound.go:71`：`ExponentialBackoff(5, 200)`。
        let dest = server.to_string();
        let ss2 = ss.clone();
        // 官方 `transport/internet/raw/dialer.go:21` 的 `dialing TCP to` 在 `Dial` 内部，
        // 退避重试的每一次尝试都会再打一遍，所以日志要放在闭包里。
        let tcp = send_through::retry_with(5, 200, || {
            let dest = dest.clone();
            let ss2 = ss2.clone();
            log_outbound_tcp_dial(sid, &dest, &ss2);
            async move {
                match tokio::time::timeout(
                    std::time::Duration::from_secs(10),
                    open_transport(&dest, &ss2, via),
                )
                .await
                {
                    Ok(Ok(t)) => Ok(t),
                    Ok(Err(e)) if e.raw_os_error().is_some() => Err(io::Error::new(
                        e.kind(),
                        send_through::go_dial_err_wrapped(&dest, &e),
                    )),
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("transport/internet/raw: failed to dial to dest > dial tcp {dest}: i/o timeout"),
                    )),
                }
            }
        })
        .await
        .map_err(|e| {
            io::Error::new(e.kind(), format!("failed to find an available destination > {e}"))
        })?;
        log_tunneling_request(
            sid,
            "proxy/vmess/outbound",
            &format!("tcp:{}", crate::logsink::fmt_host(&req.host, req.port)),
            server,
        );
        // 出站统计包在 transport 上：vmess 的 header padding 与长度密文在 payload
        // 层算不出来，只能数 socket 上的真实字节。后面的上下行循环不再记账。
        let mut tcp = stats::outbound_meter(tcp, outbound_tag);
        let key = crate::vmess::cmd_key(uuid);
        let option = crate::vmess::body_option(security, vmess_experiments.as_deref());
        let keys = crate::vmess::client_handshake(
            &mut tcp,
            &key,
            &req.host,
            req.port,
            security,
            option,
            crate::vmess::CMD_TCP,
        )
        .await?;

        match reply {
            Reply::Socks { .. } => socks::reply_ok(client).await?,
            Reply::Http200 => {
                use tokio::io::AsyncWriteExt as _;
                client
                    .write_all(
                        b"HTTP/1.1 200 Connection established

",
                    )
                    .await?;
            }
            Reply::Silent => {}
        }

        let mut up_writer =
            crate::vmess::BodyWriter::new(security, &keys.body_key, &keys.body_iv, option)?;
        let mut down_reader = crate::vmess::BodyReader::new_with_len(
            security,
            &keys.response_body_key,
            &keys.response_body_iv,
            &keys.body_key,
            &keys.body_iv,
            option,
        )?;
        let (mut cr, mut cw) = tokio::io::split(&mut *client);
        let (mut sr, mut sw) = tokio::io::split(tcp);
        let up = async move {
            use tokio::io::AsyncWriteExt as _;
            // vmess 单个数据块上限 16384（含 AEAD 开销与填充），不能跟着放大。
            let mut buf = vec![0u8; 8192];
            if !prelude.is_empty() {
                up_writer.write_chunk(&mut sw, &prelude).await?;
                sw.flush().await?;
            }
            loop {
                use tokio::io::AsyncReadExt as _;
                let n = cr.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                up_writer.write_chunk(&mut sw, &buf[..n]).await?;
                sw.flush().await?;
            }
            Ok::<u64, io::Error>(0)
        };
        let down = async move {
            use tokio::io::AsyncWriteExt as _;
            // 官方服务端只在首批下行数据到来时才刷出缓存的响应头，
            // 因此请求与响应路径必须并发执行，
            // 而不是等头部到齐后再上传。
            crate::vmess::read_response_header(&mut sr, &keys).await?;
            let mut total = 0u64;
            let mut buf = Vec::with_capacity(8192);
            loop {
                buf.clear();
                let more = down_reader.read_chunk(&mut sr, &mut buf).await?;
                if !more {
                    break;
                }
                cw.write_all(&buf).await?;
                total += buf.len() as u64;
            }
            Ok::<u64, io::Error>(total)
        };
        let (up, down) = tokio::join!(up, down);
        let down_bytes = down?;
        // 出站已按块实时累加，这里只补入站（vmess 上行在 payload 层拿不到，保持 0）。
        stats::add_inbound(inbound_tag, 0, down_bytes);
        up?;
        return Ok(());
    }
    if let Some((addr, method, password)) = ss_server.as_ref() {
        let (ss_host, ss_port) = split_host_port(addr)?;
        // 官方 `proxy/shadowsocks/client.go:64`：出站拨号 5 次指数退避（批次 390）。
        let dest = addr.clone();
        // 官方 `proxy/shadowsocks_2022/outbound.go:78` 与经典 ss 的日志位置/**顺序**不同：
        // 2022 在拨号**之前**打 `proxy/shadowsocks_2022: tunneling request to <dest> via <server>`
        // （via 不带 network 前缀）；经典 ss 在拨号成功、写完请求头之后打
        // `proxy/shadowsocks: ... via TCP:<server>`（`proxy/shadowsocks/client.go:82`）。
        let ss_v2022 = matches!(method, SsMethod::V2022(_));
        let (ss_pkg, ss_via) = ss_tunneling_via(ss_v2022, "TCP", &dest);
        if ss_v2022 {
            log_tunneling_request(
                sid,
                ss_pkg,
                &format!("tcp:{}", crate::logsink::fmt_host(&req.host, req.port)),
                &ss_via,
            );
        }
        // ss 出站总是裸 TCP，官方 `transport/internet/raw` 的两行照样打；重试的每次尝试都打。
        let tcp = send_through::retry(|| {
            let dest = dest.clone();
            let host = ss_host.to_string();
            log_outbound_tcp_dial(sid, &dest, &StreamSettings::default());
            async move {
                dial_retry_once(
                    tokio::time::timeout(
                        std::time::Duration::from_secs(10),
                        sockopt::dial_tcp(&host, ss_port, &StreamSettings::default(), via),
                    )
                    .await,
                    &dest,
                )
            }
        })
        .await
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("failed to find an available destination > {e}"),
            )
        })?;
        tcp.set_nodelay(true).ok();
        // 同 vmess：ss 的 salt / AEAD tag / ss-2022 随机 padding 只有 socket 层看得到。
        let tcp = stats::outbound_meter(tcp, outbound_tag);
        let mut stream: SsStream<stats::OutMetered<TcpStream>> = match method {
            SsMethod::Legacy(m) => SsStream::Legacy(shadowsocks::client(tcp, *m, password).await?),
            SsMethod::V2022(m) => SsStream::V2022(ss2022::client_chain(tcp, *m, password)?),
        };
        // 官方会把首批载荷并进可变头；rxray 此时还没读到客户端数据，按空载荷处理
        // （规范要求此时填充非零），首批 payload 随后单独成一条 record。
        stream
            .write_request_header(&req.host, req.port, &[])
            .await?;
        // 官方 `proxy/shadowsocks/client.go:82`：`via <network>:<server>`（ss 固定 tcp，
        // 枚举名大写 `TCP`）。2022 已在拨号前打过自己的那行，这里只补经典 ss。
        if !ss_v2022 {
            log_tunneling_request(
                sid,
                ss_pkg,
                &format!("tcp:{}", crate::logsink::fmt_host(&req.host, req.port)),
                &ss_via,
            );
        }
        match reply {
            Reply::Socks { .. } => socks::reply_ok(client).await?,
            Reply::Http200 => {
                use tokio::io::AsyncWriteExt as _;
                client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await?;
            }
            Reply::Silent => {}
        }
        let (mut cr, mut cw) = tokio::io::split(&mut *client);
        let (up, down) = {
            use tokio::io::AsyncWriteExt as _;
            if !prelude.is_empty() {
                stream.write_all(&prelude).await?;
                stream.flush().await?;
            }
            let (mut sr, mut sw2) = {
                use tokio::io::AsyncReadExt as _;
                tokio::io::split(&mut stream)
            };
            let up = tokio::io::copy(&mut cr, &mut sw2);
            let down = async {
                let mut buf = vec![0u8; crate::app::stream::RELAY_BUF];
                let mut total = 0u64;
                use tokio::io::AsyncReadExt as _;
                loop {
                    let n = sr.read(&mut buf).await?;
                    if n == 0 {
                        return Ok::<u64, io::Error>(total);
                    }
                    cw.write_all(&buf[..n]).await?;
                    total += n as u64;
                }
            };
            tokio::join!(up, down)
        };
        let up_bytes = up.as_ref().copied().unwrap_or(0);
        let down_bytes = down.as_ref().copied().unwrap_or(0);
        // 出站由 socket 层实时计量（含加密开销），这里只补入站的 payload 字节。
        stats::add_inbound(inbound_tag, up_bytes, down_bytes);
        up?;
        down?;
        return Ok(());
    }
    // 官方 `proxy/trojan/client.go:62`（5×100）与 `proxy/vless/outbound/outbound.go:190`
    // （5×200）都在出站拨号处套退避；vless/vmess 的步长是 200ms（批次 390）。
    let mut stream = if trojan_password.is_some() {
        let dest = server.to_string();
        let ss2 = ss.clone();
        send_through::retry(|| {
            let dest = dest.clone();
            let ss2 = ss2.clone();
            log_outbound_tcp_dial(sid, &dest, &ss2);
            async move {
                open_transport(&dest, &ss2, via).await.map_err(|e| {
                    if e.raw_os_error().is_some() {
                        io::Error::new(e.kind(), send_through::go_dial_err_wrapped(&dest, &e))
                    } else {
                        e
                    }
                })
            }
        })
        .await
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("failed to find an available destination > {e}"),
            )
        })?
    } else {
        let dest = server.to_string();
        let ss2 = ss.clone();
        send_through::retry_with(5, 200, || {
            let dest = dest.clone();
            let ss2 = ss2.clone();
            log_outbound_tcp_dial(sid, &dest, &ss2);
            async move {
                open_transport(&dest, &ss2, via).await.map_err(|e| {
                    if e.raw_os_error().is_some() {
                        io::Error::new(e.kind(), send_through::go_dial_err_wrapped(&dest, &e))
                    } else {
                        e
                    }
                })
            }
        })
        .await
        .map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("failed to find an available destination > {e}"),
            )
        })?
    };
    // VLESS Encryption 打开时，出站统计改由 transport 层承担（见下）：握手与
    // 记录层的字节只有 socket 层看得见，payload 层数不出来。
    let enc_metered = enc.is_some();
    if let Some(spec) = enc.as_ref() {
        let inst = enc_client_for(spec)?;
        let conn = {
            let mut g = inst.lock().await;
            // 计数器包在握手之前：ML-KEM 握手的 ~4KB 与每条记录的 5+16 字节头
            // 都算进 uplink/downlink（官方 `getLink` 上的 `SizeStatWriter` 同理）。
            g.handshake(stats::outbound_meter(stream, outbound_tag), true)
                .await
                .map_err(|e| io::Error::new(e.kind(), format!("vless enc: {e}")))?
        };
        let (plain, enc_side) = tokio::io::duplex(crate::app::policy::pipe_capacity(0));
        tokio::spawn(async move {
            let _ = vless_enc::pump(conn, enc_side).await;
        });
        stream = Transport::Enc(plain);
    }
    if let Some(password) = trojan_password.as_deref() {
        trojan::write_request(&mut stream, password, &req.host, req.port).await?;
        log_tunneling_request(
            sid,
            "proxy/trojan",
            &format!("tcp:{}", crate::logsink::fmt_host(&req.host, req.port)),
            server,
        );
    } else {
        vless::write_request(&mut stream, uuid, vless_flow, &req.host, req.port).await?;
        log_tunneling_request(
            sid,
            "proxy/vless/outbound",
            &format!("tcp:{}", crate::logsink::fmt_host(&req.host, req.port)),
            server,
        );
    }
    // 官方在 transport 层计数，明文请求头也算进 uplink；这里补记一次头长度，
    // 后面的上下行循环只记 payload。
    if !enc_metered {
        stats::add_outbound(
            outbound_tag,
            plain_header_len(trojan_password.is_some(), &req.host),
            0,
        );
    }
    // Vision 对端会给载荷的前几个块加填充，回程时剥掉。
    let vision = vless_flow.is_some();
    let stream = if vision {
        let flag = match &stream {
            Transport::Tls(t) => {
                t.set_vision_uuid(*uuid);
                Some(t.raw_downlink_flag())
            }
            _ => None,
        };
        let mut reader = vision::UnpadReader::new(stream, *uuid);
        if let Some(flag) = flag {
            reader = reader.with_raw_downlink(flag);
        }
        Transport::Vision(Box::new(reader))
    } else {
        stream
    };
    match reply {
        Reply::Socks { .. } => socks::reply_ok(client).await?,
        Reply::Http200 => {
            use tokio::io::AsyncWriteExt as _;
            client
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await?
        }
        Reply::Silent => {}
    }

    let (mut cr, mut cw) = tokio::io::split(&mut *client);
    let (mut sr, mut sw) = tokio::io::split(stream);
    if !prelude.is_empty() {
        use tokio::io::AsyncWriteExt as _;
        sw.write_all(&prelude).await?;
        sw.flush().await?;
    }
    // 两个方向都跑到结束：curl 在请求后关闭写侧，
    // 因此上游拷贝结束不能把下游也拆掉。
    //
    // 出站统计走实时累加（官方在 `getLink` 上给 link 套 `SizeStatWriter`，
    // 每写一次就记一次），而不是连接结束时一次性入库：长连接期间
    // `api statsquery` 必须能立刻看到数值。
    let up_tag = outbound_tag.to_string();
    let up = async {
        use tokio::io::AsyncWriteExt as _;
        let mut buf = vec![0u8; crate::app::stream::RELAY_BUF];
        loop {
            let n = cr.read(&mut buf).await?;
            if n == 0 {
                return Ok::<(), io::Error>(());
            }
            sw.write_all(&buf[..n]).await?;
            if !enc_metered {
                stats::add_outbound(&up_tag, n as u64, 0);
            }
        }
    };
    // xray 的 VLESS 服务端不主动下发 2 字节确认（版本 0、无附加数据），
    // 而是把它放在首个下行载荷前面；这里把它剥掉。
    let down = async {
        let mut hdr_left = 2usize;
        let mut buf = vec![0u8; crate::app::stream::RELAY_BUF];
        let mut total = 0u64;
        loop {
            let n = sr.read(&mut buf).await?;
            if n == 0 {
                return Ok::<u64, io::Error>(total);
            }
            let mut off = 0usize;
            if hdr_left > 0 {
                // xray 只在部分路径上写确认字节；只有确实为
                // `00 00` 时才剥，否则原样透传。
                let take = hdr_left.min(n);
                if buf[..take].iter().all(|b| *b == 0) {
                    hdr_left -= take;
                    off = take;
                } else {
                    hdr_left = 0;
                }
            }
            // 出站下行按 socket 上真实收到的字节记（被剥掉的 2 字节确认也算），
            // 这样与服务端入站的 downlink 守恒。enc 打开时由 transport 层计。
            if !enc_metered {
                stats::add_outbound(outbound_tag, 0, n as u64);
            }
            if off < n {
                cw.write_all(&buf[off..n]).await?;
                total += (n - off) as u64;
            }
        }
    };
    let (up, down) = tokio::join!(up, down);
    let down_bytes = down.as_ref().copied().unwrap_or(0);
    // 出站字节已在上面按块实时累加；入站仍按连接结束时一次性入库。
    stats::add_inbound(inbound_tag, 0, down_bytes);
    up?;
    down?;
    let _ = client.flush().await;
    Ok(())
}

/// 客户端 ↔ mux 子流的对接：先按 `reply` 写应答，再双向搬运，按官方
/// `proxy/vless/multiplex: failed to fetch all input > …` 文案补失败日志。
/// 入站 mux 分流（`hand_off_mux`）与 socks/http 出站的 mux 复用共用这一段。
pub(crate) async fn mux_relay<C, S>(
    client: &mut C,
    session: S,
    mux_id: u32,
    client_addrs: Option<(std::net::SocketAddr, std::net::SocketAddr)>,
    reply: Reply,
) -> io::Result<()>
where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut session = session;
    // 入站在握手阶段已经回过带 Gateway 地址的应答，这里不能再补一次裸 `reply_ok`
    // （批次 402 实测：原来会多写 10 字节 `05 00 00 01 00 00 00 00 00 00`，
    //  客户端把首个 socks 应答读成两次，后续请求字节全错位）。
    match reply {
        Reply::Socks { .. } => socks::reply_ok(client).await?,
        Reply::Http200 => {
            use tokio::io::AsyncWriteExt as _;
            client
                .write_all(
                    b"HTTP/1.1 200 Connection established

",
                )
                .await?;
        }
        Reply::Silent => {}
    }
    // 批次 473 A 项：拆分双向拷贝以识别 client→session（官方 fetchInput）方向的失败。
    // 官方 common/mux/client.go:283-287：fetchInput 的 buf.Copy 遇到非干净 EOF 错误时打
    // `proxy/vless/multiplex: failed to fetch all input > <内层错误>`（Info、带 ctx 的 [sid]，与同次
    // dispatching request 同 id）；干净 EOF 由 common/buf/copy.go:104-113 吞掉返回 nil，不打。
    // session→client 下行失败对应官方 `failed to write to downstream`，不套本文案。
    // 官方 `writeFirstPayload`：`fetchInput` 先 `buf.CopyOnceTimeout(s.input, s, 100ms)`
    // 取一次首包——读到数据就把它塞进 NEW 帧；100ms 内没数据就 `WriteMultiBuffer(nil)`
    // 发一个空 NEW 帧；读到 EOF 或读错误则落 `failed to write first payload > <err>`
    // 并把子流关掉（不发 NEW，只发 END）。三态缺一都会让线上帧序与官方不同。
    {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut first = vec![0u8; 32 * 1024];
        match tokio::time::timeout(
            std::time::Duration::from_millis(100),
            client.read(&mut first),
        )
        .await
        {
            Err(_) => {
                // 超时：空 NEW 帧（会话尚未 started 时由 `poll_write` 发出去）。
                session.write_all(&[]).await?;
            }
            Ok(Ok(0)) => {
                crate::session::log_info(
                    mux_id,
                    "proxy/vless/multiplex: failed to write first payload > EOF",
                );
                let _ = AsyncWriteExt::shutdown(&mut session).await;
                return Ok(());
            }
            Ok(Ok(n)) => {
                session.write_all(&first[..n]).await?;
            }
            Ok(Err(e)) => {
                crate::session::log_info(
                    mux_id,
                    &format!("proxy/vless/multiplex: failed to write first payload > {e}"),
                );
                let _ = AsyncWriteExt::shutdown(&mut session).await;
                return Ok(());
            }
        }
    }
    let (mut client_r, mut client_w) = tokio::io::split(client);
    let (mut session_r, mut session_w) = tokio::io::split(&mut session);
    let mut up = Box::pin(tokio::io::copy(&mut client_r, &mut session_w));
    let mut down = Box::pin(tokio::io::copy(&mut session_r, &mut client_w));
    tokio::select! {
        r = &mut up => {
            let up_res = r;
            drop(up);
            match up_res {
                Ok(_) => {
                    // 上行干净 EOF：半关闭会话写侧并排空下行，不打 fetch 日志。
                    let _ = tokio::io::AsyncWriteExt::shutdown(&mut session_w).await;
                    let _ = down.await;
                }
                Err(e) => {
                    crate::session::log_info(
                        mux_id,
                        &format!("proxy/vless/multiplex: failed to fetch all input > {e}"),
                    );
                    let _ = tokio::io::AsyncWriteExt::shutdown(&mut session_w).await;
                    let _ = down.await;
                }
            }
        }
        r = &mut down => {
            let down_res = r;
            drop(down);
            match down_res {
                Ok(_) => {
                    // 批次 473 N2（处置 4）：下行（session→client）先干净结束（如 echo
                    // 服务端回完即关、mux 子流 END）时，官方入站处理器关闭客户端读侧，
                    // 挂起的上行读报 `use of closed network connection` 并打 fetch
                    // （官方 common/mux/client.go:283-287；2026-12-05 11:15–11:16 N 场景
                    // 6/6 每次恰好 1 条）。这里不再等待上行 EOF：直接终止上行拷贝，
                    // 按客户端 socket 真实 local/peer 补同形行（sid 用 mux_id）。
                    drop(up);
                    if let Some((local, remote)) = client_addrs {
                        crate::session::log_info(
                            mux_id,
                            &format!(
                                "proxy/vless/multiplex: failed to fetch all input > read tcp {}->{}: use of closed network connection",
                                local, remote
                            ),
                        );
                    }
                    let _ = tokio::io::AsyncWriteExt::shutdown(&mut client_w).await;
                }
                Err(_) => {
                    // 下行错误不套 fetch 文案（对应官方 failed to write to downstream）；
                    // 终止上行拷贝避免悬挂，不等待其 EOF。
                    drop(up);
                    let _ = tokio::io::AsyncWriteExt::shutdown(&mut client_w).await;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_is_plain_tcp_accepts_empty_tcp_raw() {
        let ss = StreamSettings::default();
        assert!(net_is_plain_tcp("", &ss));
        assert!(net_is_plain_tcp("tcp", &ss));
        assert!(net_is_plain_tcp("raw", &ss));
    }

    #[test]
    fn net_is_plain_tcp_rejects_other_networks() {
        let ss = StreamSettings::default();
        for net in [
            "udp",
            "ws",
            "grpc",
            "kcp",
            "quic",
            "httpupgrade",
            "xhttp",
            "TCP",
            "tcp ",
        ] {
            assert!(
                !net_is_plain_tcp(net, &ss),
                "network {net:?} 不应视为明文 TCP"
            );
        }
    }

    #[test]
    fn plain_header_len_trojan_by_address_family() {
        // IPv4 目标 trojan 头 68；IPv6 80；域名 64+(1+len)。
        assert_eq!(plain_header_len(true, "1.2.3.4"), 68);
        assert_eq!(plain_header_len(true, "2001:db8::1"), 80);
        assert_eq!(
            plain_header_len(true, "example.com"),
            64 + 1 + "example.com".len() as u64
        );
        assert_eq!(plain_header_len(true, ""), 65); // 空 host 走域名分支 1+0
    }

    #[test]
    fn plain_header_len_vless_by_address_family() {
        // IPv4 目标 vless 头 26；IPv6 38；域名 22+(1+len)。
        assert_eq!(plain_header_len(false, "1.2.3.4"), 26);
        assert_eq!(plain_header_len(false, "2001:db8::1"), 38);
        assert_eq!(
            plain_header_len(false, "example.com"),
            22 + 1 + "example.com".len() as u64
        );
        assert_eq!(plain_header_len(false, ""), 23);
    }

    #[test]
    fn plain_header_len_trojan_always_larger_than_vless() {
        for host in ["1.2.3.4", "2001:db8::1", "example.com", "a"] {
            assert!(plain_header_len(true, host) > plain_header_len(false, host));
        }
    }
}
