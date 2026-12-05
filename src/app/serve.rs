//! 单连接服务入口 handle()。

#![allow(unused_imports)]

use crate::*;

/// 官方 `transport/internet/tcp` 只在 `network` 是 tcp/raw（或未填）时生效。
pub(crate) fn net_is_plain_tcp(network: &str, _ss: &StreamSettings) -> bool {
    matches!(network, "" | "tcp" | "raw")
}

/// 出站拨到服务端的两行（官方 `transport/internet/tcp` 的 Dialer 只在 `network` 为 tcp/raw
/// 时打）：`[Info] transport/internet/tcp: dialing TCP to tcp:<server>` 与
/// `[Debug] transport/internet: dialing to tcp:<server>`，与入站同一个 ctx id。
pub(crate) fn log_outbound_tcp_dial(sid: u32, server: &str, ss: &StreamSettings) {
    if !net_is_plain_tcp(ss.network.as_deref().unwrap_or(""), ss) {
        return;
    }
    crate::session::log_info(
        sid,
        &format!("transport/internet/tcp: dialing TCP to tcp:{server}"),
    );
    crate::log_line(
        crate::LogLevel::Debug,
        &format!("[{sid}] transport/internet: dialing to tcp:{server}"),
    );
}

/// 官方各 proxy 出站请求头写完后的 `tunneling request to <network>:<dest> via <server>`
/// （vless/vmess/trojan/ss 的动词都是单 l 的 `tunneling`）。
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
        // xray's mux: one worker connection carries up to `concurrency` sessions.
        // 官方 `common/mux/client.go:276-278`：dispatch 先打 `dispatching request to <target>`，
        // 首 payload 写失败再打 `failed to write first payload`（内层 EOF，因为会话已关）。
        // 两行共用一个 id，且不打 `failed to process outbound traffic`。
        let mux_id = crate::session::new_id();
        crate::session::log_info(
            mux_id,
            &format!(
                "common/mux: dispatching request to tcp:{}:{}",
                if req.host.contains(':') {
                    format!("[{}]", req.host)
                } else {
                    req.host.clone()
                },
                req.port
            ),
        );
        let acquired = match vmess_security {
            Some(security) => {
                mux_acquire_vmess(
                    server,
                    uuid,
                    &ss,
                    security,
                    vmess_experiments.clone(),
                    mux_concurrency,
                    via,
                )
                .await
            }
            None => mux_acquire(server, uuid, vless_flow, &ss, mux_concurrency, via).await,
        };
        let worker = match acquired {
            Ok(w) => w,
            Err(_) => {
                // 批次 473 F2/F3（处置 5/6）：官方载波拨号失败路径**不**打
                // `failed to write first payload`——writeFirstPayload 写的是 mux 帧管道，
                // 管道接受即无可打错误（官方 common/mux/client.go:250-262）；载波 goroutine
                // 失败后 `c.Close()` 关闭 worker，挂起的 fetchInput 读报 closed-conn 才补出
                // fetch 行（client.go:139-166、283-287）。此处复用 mux_id（与 dispatching 同
                // sid），地址取客户端 socket 真实 local/peer，禁止硬编码。
                if let Some((local, remote)) = client_addrs {
                    crate::session::log_info(
                        mux_id,
                        &format!(
                            "common/mux: failed to fetch all input > read tcp {}->{}: use of closed network connection",
                            local, remote
                        ),
                    );
                }
                return Err(io::Error::other("mux: silent dial failure"));
            }
        };
        let mut session = worker.open_session(mux::Target::new(&req.host, req.port))?;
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
        // `common/mux: failed to fetch all input > <内层错误>`（Info、带 ctx 的 [sid]，与同次
        // dispatching request 同 id）；干净 EOF 由 common/buf/copy.go:104-113 吞掉返回 nil，不打。
        // session→client 下行失败对应官方 `failed to write to downstream`，不套本文案。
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
                            &format!("common/mux: failed to fetch all input > {e}"),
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
                                    "common/mux: failed to fetch all input > read tcp {}->{}: use of closed network connection",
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
        return Ok(());
    }
    if let Some(security) = vmess_security {
        // VMess AEAD: request header (sealed), sealed response header, then chunked
        // unidirectional body in each direction.
        // 官方 `proxy/vmess/outbound/outbound.go:71`：`ExponentialBackoff(5, 200)`。
        let dest = server.to_string();
        let ss2 = ss.clone();
        log_outbound_tcp_dial(sid, &dest, &ss);
        let mut tcp = send_through::retry_with(5, 200, || {
            let dest = dest.clone();
            let ss2 = ss2.clone();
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
                        format!("transport/internet/tcp: failed to dial to dest > dial tcp {dest}: i/o timeout"),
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
            &format!("tcp:{}:{}", req.host, req.port),
            server,
        );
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
            // The official server only flushes its buffered response header with
            // the first downlink data, so request and response paths must run
            // concurrently instead of waiting for the header before uploading.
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
        let up_bytes = up?;
        let down_bytes = down?;
        stats::add_inbound(inbound_tag, up_bytes, down_bytes);
        stats::add_outbound(outbound_tag, up_bytes, down_bytes);
        return Ok(());
    }
    if let Some((addr, method, password)) = ss_server.as_ref() {
        let (ss_host, ss_port) = split_host_port(addr)?;
        // 官方 `proxy/shadowsocks/client.go:64`：出站拨号 5 次指数退避（批次 390）。
        let dest = addr.clone();
        // ss 出站总是裸 TCP，官方 `transport/internet/tcp` 的两行照样打。
        log_outbound_tcp_dial(sid, &dest, &StreamSettings::default());
        let tcp = send_through::retry(|| {
            let dest = dest.clone();
            let host = ss_host.to_string();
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
        let mut stream: SsStream<TcpStream> = match method {
            SsMethod::Legacy(m) => SsStream::Legacy(shadowsocks::client(tcp, *m, password).await?),
            SsMethod::V2022(m) => SsStream::V2022(ss2022::client_chain(tcp, *m, password)?),
        };
        stream.write_request_header(&req.host, req.port).await?;
        // 官方 `proxy/shadowsocks/client.go:76`：`via <network>:<server>`（ss 固定 tcp）。
        // 官方 `proxy/shadowsocks/client.go:76` 的 via 是 `network` 的枚举名（大写 `TCP`）再加服务端地址。
        log_tunneling_request(
            sid,
            "proxy/shadowsocks",
            &format!("tcp:{}:{}", req.host, req.port),
            &format!("TCP:{dest}"),
        );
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
                let mut buf = vec![0u8; 16 * 1024];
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
        stats::add_inbound(inbound_tag, up_bytes, down_bytes);
        stats::add_outbound(outbound_tag, up_bytes, down_bytes);
        up?;
        down?;
        return Ok(());
    }
    // 官方 `proxy/trojan/client.go:62`（5×100）与 `proxy/vless/outbound/outbound.go:190`
    // （5×200）都在出站拨号处套退避；vless/vmess 的步长是 200ms（批次 390）。
    log_outbound_tcp_dial(sid, server, &ss);
    let mut stream = if trojan_password.is_some() {
        let dest = server.to_string();
        let ss2 = ss.clone();
        send_through::retry(|| {
            let dest = dest.clone();
            let ss2 = ss2.clone();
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
    if let Some(spec) = enc.as_ref() {
        let inst = enc_client_for(spec)?;
        let conn = {
            let mut g = inst.lock().await;
            g.handshake(stream, true)
                .await
                .map_err(|e| io::Error::new(e.kind(), format!("vless enc: {e}")))?
        };
        let (plain, enc_side) = tokio::io::duplex(1 << 16);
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
            &format!("tcp:{}:{}", req.host, req.port),
            server,
        );
    } else {
        vless::write_request(&mut stream, uuid, vless_flow, &req.host, req.port).await?;
        log_tunneling_request(
            sid,
            "proxy/vless/outbound",
            &format!("tcp:{}:{}", req.host, req.port),
            server,
        );
    }
    // Vision peers pad the first blocks of the payload; strip them on the way back.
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
    // Both directions run to completion: curl half-closes its write side after the
    // request, so a finished upstream copy must not tear down the downstream one.
    let up = tokio::io::copy(&mut cr, &mut sw);
    // Xray's VLESS server prepends a 2-byte acknowledgement (version 0, no addons)
    // to the first downstream payload instead of sending it eagerly; strip it here.
    let down = async {
        let mut hdr_left = 2usize;
        let mut buf = vec![0u8; 16 * 1024];
        let mut total = 0u64;
        loop {
            let n = sr.read(&mut buf).await?;
            if n == 0 {
                return Ok::<u64, io::Error>(total);
            }
            let mut off = 0usize;
            if hdr_left > 0 {
                // Xray only prepends the ack on some paths; strip it solely when the
                // bytes really are `00 00`, otherwise pass them through untouched.
                let take = hdr_left.min(n);
                if buf[..take].iter().all(|b| *b == 0) {
                    hdr_left -= take;
                    off = take;
                } else {
                    hdr_left = 0;
                }
            }
            if off < n {
                cw.write_all(&buf[off..n]).await?;
                total += (n - off) as u64;
            }
        }
    };
    let (up, down) = tokio::join!(up, down);
    let up_bytes = up.as_ref().copied().unwrap_or(0);
    let down_bytes = down.as_ref().copied().unwrap_or(0);
    stats::add_inbound(inbound_tag, up_bytes, down_bytes);
    stats::add_outbound(outbound_tag, up_bytes, down_bytes);
    up?;
    down?;
    let _ = client.flush().await;
    Ok(())
}
