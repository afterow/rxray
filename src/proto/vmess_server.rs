//! VMess 服务端（入站）：AEAD authID 匹配 → 封装请求头 → 封装
//! 响应头 → 分块中继。对齐 `proxy/vmess/encoding/server.go`。

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::vmess::{self, BodyReader, BodyWriter};

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    users: &[crate::stats::InboundUser],
    peer: Option<std::net::SocketAddr>,
    // 入站连接本地侧地址（批次 350）。
    local: Option<std::net::SocketAddr>,
    udp_ctx: Option<crate::trojan_server::UdpRouteCtx>,
    tcp_ctx: Option<(std::sync::Arc<crate::Ctx>, String)>,
) -> io::Result<()> {
    let mut auth = [0u8; 16];
    // 官方 `proxy/vmess/inbound/inbound.go:241`：读请求头失败且 cause 不是 io.EOF 时写 rejected 行，
    // Reason `proxy/vmess/encoding: failed to read request header > <err>`（这一段官方不 drain）。
    if let Err(e) = crate::trojan_server::read_full_go(&mut stream, &mut auth).await {
        if e != "EOF" {
            crate::logsink::write_access_status(
                &crate::log_timestamp(),
                &peer.map(|p| p.to_string()).unwrap_or_default(),
                "rejected",
                "",
                None,
                Some(&format!(
                    "proxy/vmess/encoding: failed to read request header > {e}"
                )),
                None,
            );
        }
        // 官方 `proxy/vmess/encoding`：读请求头失败统一包这一层（26.11.9 实测
        // `connection ends > proxy/vmess/encoding: failed to read request header > EOF`）。
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("proxy/vmess/encoding: failed to read request header > {e}"),
        ));
    }

    let mut found: Option<([u8; 16], String, u32)> = None;
    for u in users {
        let key = vmess::cmd_key(&u.uuid);
        if let Some((time, _)) = vmess::decode_auth_id(&key, &auth) {
            // xray 容忍 ±120s 的时钟偏移。
            if (time - now_secs()).abs() <= 120 {
                found = Some((key, u.email.clone(), u.level));
                break;
            }
        }
    }
    let (cmd_key, email, level) = match found {
        Some(v) => v,
        None => {
            // 官方 `proxy/vmess/encoding/server.go`：认证失败先 `drainConnection`，
            // 把已读的 auth 头 `AcknowledgeReceive` 掉，再读满 DrainSize 剩余部分。
            // 只有底层是明文 TCP/Unix 才 drain（`proxy/vmess/inbound/inbound.go` 的 `isDrain`），
            // TLS 之上不 drain。
            const INNER: &str = "proxy/vmess/encoding: invalid user > user do not exist";
            let msg = if std::any::TypeId::of::<S>() == std::any::TypeId::of::<TcpStream>() {
                let mut d = crate::drain::Drainer::new(auth.len());
                let res = d.drain(&mut stream).await;
                crate::drain::with_error(res, INNER)
            } else {
                INNER.to_string()
            };
            crate::logsink::write_access_status(
                &crate::log_timestamp(),
                &peer.map(|p| p.to_string()).unwrap_or_default(),
                "rejected",
                "",
                None,
                Some(&msg),
                None,
            );
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
        }
    };
    // 官方 #7545：把这条连接绑到用户身上，`rmu` / `rmi` 时整条连接被取消。
    crate::obs::conn_slot::bind_current(&email);
    // `statsUserOnline`：与 vless 一样按连接生命周期登记。
    let _online = if crate::stats::tracks_online(level) && !email.is_empty() {
        crate::stats::OnlineGuard::new(&email, &peer.map(|p| p.to_string()).unwrap_or_default())
    } else {
        crate::stats::OnlineGuard::disabled()
    };

    let (header, hdr_read) = match vmess::open_request_header(&mut stream, &cmd_key, &auth).await {
        Ok(h) => h,
        Err(e) => {
            let msg = e.to_string();
            // 官方 `proxy/vmess/encoding/server.go`：`foundAEAD` 之后 AEAD 失败分成两支，
            // `shouldDrain` 只决定文案（都仍然 drain，明文 TCP 才 drain）。
            let (inner, already) = if msg == vmess::AEAD_READ_FAILED {
                (
                    format!("proxy/vmess/encoding: AEAD read failed > {msg}"),
                    // auth(16) + 长度密文(18) + nonce(8)；官方还会 ack payload 段，
                    // 具体读掉多少字节不可观测。
                    16 + 18 + 8,
                )
            } else if msg == vmess::AEAD_UNEXPECTED_EOF {
                (
                    format!("proxy/vmess/encoding: AEAD read failed, drain skipped > {msg}"),
                    // `shouldDrain=false` 分支不 AcknowledgeReceive 已读字节。
                    16,
                )
            } else {
                // 其它错误（长度字段非法 / 明文头解析失败）保持原样，交给 proxy_serve_error_line。
                return Err(e);
            };
            let msg = if std::any::TypeId::of::<S>() == std::any::TypeId::of::<TcpStream>() {
                let mut d = crate::drain::Drainer::new(already);
                let res = d.drain(&mut stream).await;
                crate::drain::with_error(res, &inner)
            } else {
                inner
            };
            crate::logsink::write_access_status(
                &crate::log_timestamp(),
                &peer.map(|p| p.to_string()).unwrap_or_default(),
                "rejected",
                "",
                None,
                Some(&msg),
                None,
            );
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
        }
    };
    // 防重放：官方把 `(user, requestBodyKey, requestBodyIV)` 保留
    // 三分钟，重复出现的请求头直接丢弃。
    if !crate::session_history::check_session(&cmd_key, &header.body_key, &header.body_iv) {
        eprintln!("rxray: vmess duplicated session id (possible replay), connection dropped");
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "vmess: duplicated session id, possibly under replay attack",
        ));
    }
    if header.command != vmess::CMD_TCP
        && header.command != vmess::CMD_UDP
        && header.command != vmess::CMD_MUX
    {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("vmess: command {} not supported", header.command),
        ));
    }
    if header.security != vmess::SEC_NONE
        && header.security != vmess::SEC_AES128_GCM
        && header.security != vmess::SEC_CHACHA20
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "vmess: security",
        ));
    }

    // 响应头必须是客户端能读到的第一样东西。
    let response =
        vmess::seal_response_header(&header.body_key, &header.body_iv, header.response_header, 0);
    stream.write_all(&response).await?;
    stream.flush().await?;
    // 官方把统计包在 transport 连接上：inbound uplink 含 16 字节 authID + 请求头
    // （实测一次 5 字节回环 uplink 262 = 头 + payload，具体长度随客户端 padding 变化），
    // downlink 含响应头 20 字节。payload 由 dispatcher 的泵另行记账，这里只补协议头。
    if let Some((_, tag)) = tcp_ctx.as_ref() {
        crate::stats::add_inbound(tag, 16 + hdr_read, response.len() as u64);
    }

    let mut reader = BodyReader::new(
        header.security,
        &header.body_key,
        &header.body_iv,
        header.option,
    )?;
    let (resp_key, resp_iv) = {
        use sha2::{Digest, Sha256};
        let mut k = [0u8; 16];
        k.copy_from_slice(&Sha256::digest(header.body_key)[..16]);
        let mut iv = [0u8; 16];
        iv.copy_from_slice(&Sha256::digest(header.body_iv)[..16]);
        (k, iv)
    };
    // 响应体用响应密钥加密，但它的分块长度
    // 用「请求体」的 key/IV 认证（官方
    // `EncodeResponseBody`）。
    let mut writer = BodyWriter::new_with_len(
        header.security,
        &resp_key,
        &resp_iv,
        &header.body_key,
        &header.body_iv,
        header.option,
    )?;
    let (mut sr, mut sw) = tokio::io::split(stream);
    // 一个连接一个 ctx id：`received request` / access accepted / 出站失败 / `connection ends` 全用它。
    let sid = crate::session::new_id();

    // 官方 `proxy/vmess/inbound/inbound.go:265`：请求头解完立即打
    // `received request for <network>:<host>:<port>`。
    {
        let net = if header.command == vmess::CMD_UDP {
            "udp"
        } else {
            "tcp"
        };
        let dest = if header.host.contains(':') {
            format!("[{}]:{}", header.host, header.port)
        } else {
            format!("{}:{}", header.host, header.port)
        };
        crate::session::log_info(
            sid,
            &format!("proxy/vmess/inbound: received request for {net}:{dest}"),
        );
    }
    if std::env::var("RXRAY_DBG").is_ok() {
        eprintln!(
            "VDBG cmd={} host={} port={} opt={} sec={}",
            header.command, header.host, header.port, header.option, header.security
        );
    }
    match header.command {
        vmess::CMD_MUX => {
            // xray 走 mux 协议发 UDP（`v1.mux.cool:666`，xudp）。
            let email_for_access = email.clone();
            let (ours, theirs) = tokio::io::duplex(256 * 1024);
            tokio::spawn(async move {
                let (mut dr, mut dw) = tokio::io::split(theirs);
                let uplink = async {
                    let mut buf = Vec::with_capacity(8192);
                    loop {
                        buf.clear();
                        let more = reader.read_chunk(&mut sr, &mut buf).await?;
                        if !more {
                            let _ = dw.shutdown().await;
                            return Ok::<(), io::Error>(());
                        }
                        crate::stats::add_user(&email, level, buf.len() as u64, 0);
                        dw.write_all(&buf).await?;
                    }
                };
                let downlink = async {
                    let mut buf = vec![0u8; 8192];
                    loop {
                        let n = dr.read(&mut buf).await?;
                        if n == 0 {
                            return Ok::<(), io::Error>(());
                        }
                        writer.write_chunk(&mut sw, &buf[..n]).await?;
                        sw.flush().await?;
                        crate::stats::add_user(&email, level, 0, n as u64);
                    }
                };
                let (a, b) = tokio::join!(uplink, downlink);
                let _ = a;
                let _ = b;
            });
            let mux_access = peer.map(|p| crate::mux::MuxAccess {
                from: format!("tcp:{p}"),
                in_tag: udp_ctx
                    .as_ref()
                    .map(|(_, t)| t.clone())
                    .or_else(|| tcp_ctx.as_ref().map(|(_, t)| t.clone()))
                    .unwrap_or_default(),
                email: if email_for_access.is_empty() {
                    None
                } else {
                    Some(email_for_access.clone())
                },
                out_tag: crate::logsink::default_out_tag().unwrap_or_else(|| "direct".to_string()),
                sid,
            });
            return crate::mux::serve(ours, udp_ctx, mux_access, None).await;
        }
        vmess::CMD_UDP => {
            // 官方 VMess 入站的 UDP 同样进 `dispatcher`（`routing` 决定 block / direct / 出站转发）。
            let host = header.host.clone();
            let port = header.port;
            if let Some((router, tag)) = udp_ctx.as_ref() {
                match crate::trojan_server::udp_route(Some(router.as_ref()), &host, port, tag) {
                    crate::trojan_server::UdpVerdict::Drop(out) if out == "block" => return Ok(()),
                    crate::trojan_server::UdpVerdict::Drop(out) => {
                        crate::log_line(
                            crate::LogLevel::Warning,
                            &format!("rxray: vmess udp {host}:{port} -> outbound {out} not supported in server path, dropped"),
                        );
                        return Ok(());
                    }
                    crate::trojan_server::UdpVerdict::Forward(p) => {
                        let opened = tokio::time::timeout(
                            std::time::Duration::from_secs(10),
                            crate::open_udp_outbound(&p, &host, port, tag, None),
                        )
                        .await;
                        let conn = match opened {
                            Ok(Ok(c)) => c,
                            Ok(Err(e)) => {
                                crate::log_line(
                                    crate::LogLevel::Warning,
                                    &format!("rxray: vmess udp forward {host}:{port}: {e}"),
                                );
                                return Ok(());
                            }
                            Err(_) => {
                                crate::log_line(
                                    crate::LogLevel::Warning,
                                    &format!("rxray: vmess udp forward {host}:{port}: timed out"),
                                );
                                return Ok(());
                            }
                        };
                        crate::log_line(
                            crate::LogLevel::Info,
                            &format!("rxray: vmess udp {host}:{port} via outbound {}", p.tag),
                        );
                        let _inflight = p.inflight_guard();
                        return serve_udp_forward(&mut reader, &mut sr, &mut writer, &mut sw, conn)
                            .await;
                    }
                    crate::trojan_server::UdpVerdict::Direct => {}
                }
            }
            if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                if crate::finalrule::server_gate("udp", port, ip).is_some() {
                    return Ok(());
                }
            }
            // 每个 chunk body 一个数据报，无长度前缀（xray `buf.Copy`）。
            let addr = format!("{}:{}", host, port);
            let sock = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;
            sock.connect(&addr).await?;
            let sock = std::sync::Arc::new(sock);
            let uplink_sock = sock.clone();
            let uplink = async {
                let mut buf = Vec::with_capacity(8192);
                loop {
                    buf.clear();
                    let more = reader.read_chunk(&mut sr, &mut buf).await?;
                    if !more {
                        return Ok::<(), io::Error>(());
                    }
                    crate::stats::add_user(&email, level, buf.len() as u64, 0);
                    uplink_sock.send(&buf).await?;
                }
            };
            let downlink = async {
                let mut buf = vec![0u8; 65536];
                loop {
                    let n = match sock.recv(&mut buf).await {
                        Ok(0) | Err(_) => return Ok::<(), io::Error>(()),
                        Ok(n) => n,
                    };
                    writer.write_chunk(&mut sw, &buf[..n]).await?;
                    sw.flush().await?;
                    crate::stats::add_user(&email, level, 0, n as u64);
                }
            };
            let (a, b) = tokio::join!(uplink, downlink);
            a?;
            b?;
            return Ok(());
        }
        _ => {}
    }

    // 官方 vmess 入站 TCP 走 `dispatcher.DispatchLink`。这里的 body 是 chunk 帧，
    // 用一对 `duplex` 把它翻译成裸字节流（上行 `read -> write_chunk`，下行
    // `read_chunk -> write`），再交给统一分发（batch 294）。
    if let Some((ctx, tag)) = tcp_ctx {
        // 官方 vmess 入站的 link 是 dispatcher 的 `pipe.New(pipe.OptionsFromContext(ctx))`，
        // 容量取该 level 的 `bufferSize`（`policy.levels.*.bufferSize` / `XRAY_RAY_BUFFER_SIZE`）。
        let (a, b) = tokio::io::duplex(crate::app::policy::pipe_capacity(level));
        let (mut br, mut bw) = tokio::io::split(b);
        let email_pump = email.clone();
        tokio::spawn(async move {
            let uplink = async {
                let mut buf = vec![0u8; 8192];
                loop {
                    let n = match tokio::io::AsyncReadExt::read(&mut br, &mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    crate::stats::add_user(&email_pump, level, n as u64, 0);
                    if writer.write_chunk(&mut sw, &buf[..n]).await.is_err() {
                        break;
                    }
                    let _ = sw.flush().await;
                }
                let _ = sw.flush().await;
            };
            let downlink = async {
                loop {
                    let mut chunk = Vec::new();
                    match reader.read_chunk(&mut sr, &mut chunk).await {
                        Ok(false) | Err(_) => break,
                        Ok(true) => {
                            if bw.write_all(&chunk).await.is_err() {
                                break;
                            }
                            crate::stats::add_user(&email_pump, level, 0, chunk.len() as u64);
                        }
                    }
                }
                let _ = bw.shutdown().await;
            };
            tokio::join!(uplink, downlink);
        });
        // 官方 access 行：`from <peer> accepted tcp:<host>:<port> [<inTag> >> <outTag>]`。
        let access = peer.map(|p| crate::AccessCtx {
            from: crate::logsink::fmt_addr(p.ip(), p.port()),
            to: if header.host.contains(':') {
                format!("tcp:[{}]:{}", header.host, header.port)
            } else {
                format!("tcp:{}:{}", header.host, header.port)
            },
            detour: true,
            email: if email.is_empty() {
                None
            } else {
                Some(email.clone())
            },
            sid,
        });
        crate::dispatch_stream(
            ctx,
            a,
            crate::socks::Request {
                host: header.host.clone(),
                port: header.port,
                cmd: 1,
                socks4: false,
                // 官方 vmess 入站的 access 行带请求头 email。
                user: (!email.is_empty()).then(|| email.clone()),
            },
            tag,
            (local.map(|a| a.ip()), peer.map(|p| p.ip())),
            local.map(|a| a.port()).unwrap_or(0),
            if email.is_empty() {
                None
            } else {
                Some(email.clone())
            },
            access,
            // 批次 473：透传客户端 socket 两端地址给 mux fetch 行。
            local.zip(peer),
        )
        .await;
        return Ok(());
    }

    let addr = format!("{}:{}", header.host, header.port);
    if let Ok(ip) = header.host.parse::<std::net::IpAddr>() {
        if let Some(delay) = crate::finalrule::server_gate("tcp", header.port, ip) {
            tokio::time::sleep(delay).await;
            return Ok(());
        }
    }
    let upstream = tokio::net::TcpStream::connect(&addr).await?;
    upstream.set_nodelay(true).ok();
    let (mut ur, mut uw) = tokio::io::split(upstream);

    let uplink = async {
        let mut buf = Vec::with_capacity(8192);
        loop {
            buf.clear();
            let more = reader.read_chunk(&mut sr, &mut buf).await?;
            if !more {
                let _ = uw.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            crate::stats::add_user(&email, level, buf.len() as u64, 0);
            uw.write_all(&buf).await?;
        }
    };
    let downlink = async {
        let mut buf = vec![0u8; 8192];
        loop {
            let n = ur.read(&mut buf).await?;
            if n == 0 {
                let _ = sw.shutdown().await;
                return Ok::<(), io::Error>(());
            }
            writer.write_chunk(&mut sw, &buf[..n]).await?;
            sw.flush().await?;
            crate::stats::add_user(&email, level, 0, n as u64);
        }
    };
    let (a, b) = tokio::join!(uplink, downlink);
    a?;
    b?;
    Ok(())
}

/// VMess UDP 走代理出站：一条 datagram 对应一个 chunk body（无长度前缀），
/// 回包同样按 chunk 写回，等价官方 `dispatcher` 的 `Link` 全异步收发。
async fn serve_udp_forward<RS, SW>(
    reader: &mut BodyReader,
    sr: &mut RS,
    writer: &mut BodyWriter,
    sw: &mut SW,
    mut conn: crate::OutUdp,
) -> io::Result<()>
where
    RS: AsyncRead + Unpin,
    SW: AsyncWrite + Unpin,
{
    let mut buf: Vec<u8> = Vec::with_capacity(8192);
    loop {
        tokio::select! {
            r = reader.read_chunk(sr, &mut buf) => {
                let more = r?;
                if !more {
                    return Ok(());
                }
                let d = std::mem::replace(&mut buf, Vec::with_capacity(8192));
                conn.send(d);
            }
            r = conn.recv() => {
                let Some(d) = r else { return Ok(()) };
                writer.write_chunk(sw, &d).await?;
                sw.flush().await?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(uuid: [u8; 16]) -> crate::stats::InboundUser {
        crate::stats::InboundUser {
            uuid,
            email: "t@example.com".to_string(),
            level: 0,
            security: None,
            experiments: None,
            reverse: None,
        }
    }

    /// 用 duplex 造一个「先收到 `bytes` 再 EOF」的流；返回服务端这一端。
    async fn stream_of(bytes: Vec<u8>) -> tokio::io::DuplexStream {
        let (mut client, server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let _ = tokio::io::AsyncWriteExt::write_all(&mut client, &bytes).await;
        });
        server
    }

    async fn run<S>(stream: S, users: Vec<crate::stats::InboundUser>) -> io::Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        serve(stream, &users, None, None, None, None).await
    }

    #[test]
    fn now_secs_is_plausible() {
        let t = now_secs();
        assert!(t > 1_700_000_000, "t={t}");
        let real = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!((real - t).abs() <= 2, "t={t} real={real}");
    }

    #[tokio::test]
    async fn serve_short_auth_reports_request_header_failure() {
        // 4 字节就断流：读不满 16 字节 auth 头 → "unexpected EOF"。
        let err = run(stream_of(vec![1, 2, 3, 4]).await, vec![])
            .await
            .expect_err("短 auth 头必须失败");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(
            err.to_string(),
            "proxy/vmess/encoding: failed to read request header > unexpected EOF"
        );
    }

    #[tokio::test]
    async fn serve_empty_stream_reports_plain_eof() {
        // 一个字节都没有：首读即 0 → 文案是纯 EOF。
        let err = run(stream_of(vec![]).await, vec![])
            .await
            .expect_err("空流必须失败");
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(
            err.to_string(),
            "proxy/vmess/encoding: failed to read request header > EOF"
        );
    }

    #[tokio::test]
    async fn serve_rejects_unknown_user_without_drain() {
        // 随机 auth 头、用户表为空：非 TcpStream 不 drain，文案即内层错误。
        let err = run(stream_of(vec![7u8; 16]).await, vec![])
            .await
            .expect_err("未知用户必须被拒");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            err.to_string(),
            "proxy/vmess/encoding: invalid user > user do not exist"
        );
    }

    #[tokio::test]
    async fn serve_rejects_stale_and_future_timestamps() {
        let uuid = [3u8; 16];
        let key = vmess::cmd_key(&uuid);
        for skew in [-3600i64, 600] {
            let auth = vmess::create_auth_id(&key, now_secs() + skew);
            let err = run(stream_of(auth.to_vec()).await, vec![user(uuid)])
                .await
                .expect_err("超出 ±120s 必须被拒");
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(
                err.to_string(),
                "proxy/vmess/encoding: invalid user > user do not exist",
                "skew={skew}"
            );
        }
    }

    #[tokio::test]
    async fn serve_accepts_fresh_auth_then_fails_request_header() {
        // 时间在窗口内，认证通过，但后面没有请求头密文 → AEAD 分支。
        let uuid = [5u8; 16];
        let key = vmess::cmd_key(&uuid);
        let auth = vmess::create_auth_id(&key, now_secs());
        let err = run(stream_of(auth.to_vec()).await, vec![user(uuid)])
            .await
            .expect_err("缺请求头必须失败");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        let msg = err.to_string();
        assert!(msg.contains("AEAD read failed"), "msg={msg}");
        assert!(msg.contains("drain skipped"), "msg={msg}");
    }

    #[tokio::test]
    async fn serve_tolerates_small_clock_skew() {
        // -100s 在 ±120s 容差内：不报 invalid user，而是继续到请求头阶段。
        let uuid = [9u8; 16];
        let key = vmess::cmd_key(&uuid);
        let auth = vmess::create_auth_id(&key, now_secs() - 100);
        let err = run(stream_of(auth.to_vec()).await, vec![user(uuid)])
            .await
            .expect_err("缺请求头必须失败");
        assert_ne!(
            err.to_string(),
            "proxy/vmess/encoding: invalid user > user do not exist"
        );
    }
}
