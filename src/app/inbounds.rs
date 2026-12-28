//! 入站服务端：trojan 入站与 hysteria 入站配置。

#![allow(unused_imports)]

use crate::*;

/// VMess 入站（AEAD 头 + 分块 body）。目前只有裸 TCP；
/// ws/grpc/xhttp 等传输包装后续从同一个 `serve` 入口接入。
/// Trojan 入站：TLS（用配置的证书）或裸 TCP，然后是
/// `src/trojan_server.rs` 负责的 `<hex sha224(password)>\r\n` 头。
pub(crate) async fn run_trojan_server(
    cfg: &Config,
    inbound: &config::Inbound,
    ctx: std::sync::Arc<Ctx>,
) -> Result<(), String> {
    // trojan 入站 UDP 的目标判定复用 `routing`；判给已构建的 proxy 出站（vless/vmess/
    // trojan/shadowsocks/socks）时走 `open_udp_outbound` 真转发，block 才丢。
    // 与官方 `proxy/trojan/server.go::handleUDPPayload` 的 dispatcher 语义一致，
    // 端到端见 `testenv/e2e/udp_server_path_socks_out_e2e.py`。
    let mut proxies = build_proxies(cfg)?;
    // wireguard/hysteria/masque 是隧道型出站（不在 build_proxies 的五类里），
    // 从已构建的 ctx.misc 合成成带 udp_via 的 ProxyOut，服务端 UDP 才能 Forward。
    proxies.extend(crate::tunnel_proxies_from_misc(&ctx.misc));
    let router = route::Router::from_config(cfg).map(|r| {
        std::sync::Arc::new(trojan_server::UdpRouter {
            router: r,
            direct_tags: cfg
                .outbounds
                .iter()
                .filter(|o| o.protocol == "freedom")
                .map(|o| o.tag.clone().unwrap_or_else(|| "direct".to_string()))
                .collect(),
            proxies: proxies.clone(),
        })
    });
    let served_tag = inbound.tag.clone().unwrap_or_else(|| "trojan".to_string());
    // 官方 `InboundDetourConfig.Build` 允许缺省 `streamSettings`（等价 tcp + 无传输安全）。
    let default_ss = config::StreamSettings::default();
    let ss = inbound.stream_settings.as_ref().unwrap_or(&default_ss);
    let network = ss.network.clone().unwrap_or_else(|| "tcp".into());
    // 官方 trojan 入站和其它入站共用同一套 transport（`transport/internet`），
    // ws 与 httpupgrade 在 TLS/REALITY 之后按帧/裸流还原再交给 `proxy/trojan`。
    // 官方 trojan 入站与其它入站共用 `transport/internet`：grpc/xhttp 走 TCP/TLS 之上的
    // HTTP/2 或 HTTP 传输，kcp 走独立 UDP 监听（下面在 TCP bind 前分流）。
    if !trojan_transport_supported(&network) {
        return Err(format!(
            "trojan inbound: transport {network} not supported yet"
        ));
    }
    let security = ss.security.clone().unwrap_or_else(|| "none".into());
    let tls_mode = security == "tls";
    let reality_mode = security == "reality";
    if !matches!(security.as_str(), "tls" | "none" | "reality") {
        return Err(format!("trojan inbound: security {security} not supported"));
    }
    let passwords: Vec<trojan_server::TrojanUser> = inbound
        .settings
        .as_ref()
        .map(|s| {
            s.clients
                .iter()
                .filter_map(|c| {
                    let password = c.password.clone().or_else(|| {
                        if c.id.is_empty() {
                            None
                        } else {
                            Some(c.id.clone())
                        }
                    })?;
                    Some(trojan_server::TrojanUser {
                        password,
                        email: c.email.clone().unwrap_or_default(),
                        level: c.level.unwrap_or(0),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    // 官方 `TrojanServerConfig.Build` 只按 `users`/`clients` 建表，两者都缺时**不报错**，
    // 入站照常起监听、连接一律按 `invalid protocol or invalid user` 拒（实测）。
    // 早期这里按「空表即配置错误」返回 `trojan inbound: no clients`，与官方相反。
    // 运行期可增删：`xray api adu/rmu` 改的就是这一份，监听循环每接一条连接取快照。
    // 装表与官方 `infra/conf` 同一步：email 重复直接让入站起不来，同口令后写覆盖认证。
    let passwords: trojan_server::TrojanUserTable = std::sync::Arc::new(std::sync::RwLock::new(
        trojan_server::UserIndex::from_users(passwords, |u| trojan_server::user_key(&u.password))
            .map_err(|e| format!("failed to initiate user > {e}"))?,
    ));
    crate::obs::api::register_trojan_user_table(&served_tag, passwords.clone());
    // 官方 `TrojanServerConfig.Fallbacks`：首包判定失败时转给 fallback（批次 378）。
    let trojan_fallbacks = std::sync::Arc::new(
        inbound
            .settings
            .as_ref()
            .map(|s| s.fallbacks.clone())
            .unwrap_or_default(),
    );

    // `network: "hysteria"`：官方把它当通用传输，QUIC/H3 鉴权后中继出的每条流
    // 仍按入站协议（这里是 trojan）解析。走独立的 UDP 监听，不进下面的 TCP 分支。
    if network == "hysteria" {
        let listen = format!(
            "{}:{}",
            inbound.listen.clone().unwrap_or_else(|| "0.0.0.0".into()),
            inbound.port.unwrap_or(0)
        );
        let addr: std::net::SocketAddr = listen
            .parse()
            .map_err(|e| format!("trojan hysteria listen {listen}: {e}"))?;
        let settings = match hysteria_transport_settings(inbound) {
            Ok(s) => std::sync::Arc::new(s),
            Err(inner) => {
                return Err(format!(
                    "app/proxyman/inbound: failed to listen TCP on {} > transport/internet: failed to listen on address: {addr} > {inner}",
                    addr.port()
                ))
            }
        };
        let prebuilt = match hysteria_server::prebuild_mask_socket(
            addr,
            &settings.udp_layers,
            ss.sockopt
                .as_ref()
                .unwrap_or(&crate::config::Sockopt::default()),
        )
        .await
        {
            Ok(s) => s,
            Err(inner) => {
                return Err(format!(
                    "app/proxyman/inbound: failed to listen TCP on {} > transport/internet: failed to listen on address: {addr} > {inner}",
                    addr.port()
                ))
            }
        };
        let passwords = passwords.clone();
        let router = router.clone();
        let fallbacks = trojan_fallbacks.clone();
        let served_tag = served_tag.clone();
        let ctx_for_stream = ctx.clone();
        let on_tcp = Arc::new(
            move |stream: hysteria_server::QuicStream,
                  peer: std::net::SocketAddr,
                  _email: Option<String>| {
                let passwords = passwords.clone();
                let router = router.clone();
                let fallbacks = fallbacks.clone();
                let tag = served_tag.clone();
                let ctx = ctx_for_stream.clone();
                tokio::spawn(async move {
                    if let Err(e) = trojan_server::serve(
                        stream,
                        &passwords,
                        Some(peer),
                        None,
                        router,
                        &tag,
                        Some((ctx, tag.clone())),
                        &fallbacks,
                        None,
                    )
                    .await
                    {
                        eprintln!("rxray: trojan hysteria stream error: {e}");
                    }
                });
            },
        )
            as Arc<
                dyn Fn(hysteria_server::QuicStream, std::net::SocketAddr, Option<String>)
                    + Send
                    + Sync,
            >;
        return hysteria_server::serve_with_socket(
            addr,
            settings,
            hysteria_server::Callbacks {
                on_tcp: Some(on_tcp),
                on_udp: None,
            },
            prebuilt,
            ss.sockopt
                .as_ref()
                .unwrap_or(&crate::config::Sockopt::default()),
        )
        .await
        .map_err(|e| format!("trojan hysteria serve {listen}: {e}"));
    }

    let tls_cert = if tls_mode {
        let cert = ss
            .tls_settings
            .as_ref()
            .and_then(|t| t.certificates.first())
            .ok_or_else(|| "trojan tls: tlsSettings.certificates[0] required".to_string())?;
        let cert_file = cert
            .certificate_file
            .clone()
            .ok_or_else(|| "trojan tls: certificateFile required".to_string())?;
        let key_file = cert
            .key_file
            .clone()
            .ok_or_else(|| "trojan tls: keyFile required".to_string())?;
        Some(
            tls_cert::ServerCert::load_with_usage(
                &cert_file,
                &key_file,
                cert.usage.as_deref(),
                cert.build_chain,
            )
            .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };

    // 入站的 ws / httpupgrade 参数，供下面每条连接在 TLS 之后还原传输层。
    let ws_cfg = if network == "ws" {
        Some(crate::app::transport::ws_cfg_from(ss.ws_settings.as_ref()))
    } else {
        None
    };
    let up_path = if network == "httpupgrade" {
        Some(
            ss.httpupgrade_settings
                .as_ref()
                .and_then(|w| w.path.clone())
                .filter(|p| !p.is_empty())
                .unwrap_or_else(|| "/".to_string()),
        )
    } else {
        None
    };
    // grpc 服务名：官方 `GRPCConfig.Build` 在 serviceName 为空时归一为 `GunService`，
    // 与 rxray 出站侧（app/transport.rs）及 vless/vmess 入站（runserver.rs）保持一致。
    let grpc_service = if network == "grpc" {
        Some(trojan_grpc_service(ss))
    } else {
        None
    };
    // xhttp（含旧名 splithttp）：stream-one 直连路径复用 transport/xhttp 的 accept_cfg。
    let xhttp_cfg = if matches!(network.as_str(), "xhttp" | "splithttp") {
        Some(crate::app::checks::xhttp_cfg_from(
            ss.xhttp_settings.as_ref(),
        ))
    } else {
        None
    };
    // packet-up/stream-up（及 auto 非 REALITY）需要跨 TCP 连接共享的 XhttpHub 会话表：
    // 上行 POST 与下行 GET 是不同连接，必须落在同一个 hub 上（对齐 runserver.rs 的 xhttp_hub）。
    // 显式 stream-one 不建 hub，继续走下面的 accept_cfg_with_xff 单连接直连路径。
    let xhttp_hub = if matches!(network.as_str(), "xhttp" | "splithttp") {
        if let Some(cfg) = &xhttp_cfg {
            let mode = cfg.mode.as_str();
            let auto_needs_hub = match mode {
                "stream-one" | "packet-up" | "stream-up" => false,
                _ => security != "reality" || cfg.download.is_some(),
            };
            if matches!(mode, "packet-up" | "stream-up") || auto_needs_hub {
                Some(std::sync::Arc::new(crate::transport::xhttp::XhttpHub::new(
                    cfg.clone(),
                )))
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let params = if tls_mode || reality_mode {
        let rs = ss.reality_settings.as_ref();
        let private_key = match rs.and_then(|r| r.private_key.as_deref()) {
            Some(k) => StaticSecret::from(parse_reality_privkey(k)?),
            None if tls_mode => StaticSecret::random_from_rng(rand::rngs::OsRng),
            None => return Err("trojan reality: privateKey required".to_string()),
        };
        Some(std::sync::Arc::new(tls13_server::RealityServerParams {
            private_key,
            short_ids: rs
                .map(|r| r.short_ids.as_slice())
                .unwrap_or(&[])
                .iter()
                .filter_map(|s| hex::decode(s).ok())
                .collect(),
            server_names: rs.map(|r| r.server_names.clone()).unwrap_or_default(),
            dest: rs
                .and_then(|r| r.dest.as_ref())
                .map(reality_dest_text)
                .filter(|s| !s.is_empty())
                .or_else(|| inbound.settings.as_ref().and_then(|s| s.dest.clone()))
                .unwrap_or_else(|| "127.0.0.1:1".to_string()),
            max_time_diff_secs: rs.map(|r| r.max_time_diff).unwrap_or(0),
            cert: std::sync::Arc::new(
                crate::cert::RealityCert::generate().map_err(|e| e.to_string())?,
            ),
            tls_cert,
            plain: false,
            ws: None,
            httpupgrade: None,
            xhttp: false,
            // h2 是 TLS/ALPN 载体而非独立 mode：alpn 恰好 ["http/1.1"] 走 h1，
            // 其余（["h2"]/空/多元素）由 decide_xhttp_version 判为 h2（对齐 dialer.go:82-99）。
            xhttp_h2: crate::app::transport::decide_xhttp_version(ss) != "1.1",
            trusted_xff: Vec::new(),
            http_obfs: http_obfs_enabled(ss),
            grpc: None,
            tcp_masks: tls13_server::tcp_mask_steps(
                ss.finalmask
                    .as_ref()
                    .map(|f| f.tcp.as_slice())
                    .unwrap_or(&[]),
            )
            .map_err(|e| format!("infra/conf: {e}"))?,
            alpn: ss
                .tls_settings
                .as_ref()
                .map(|t| t.alpn.clone())
                .unwrap_or_default(),
            curve_groups: ss
                .tls_settings
                .as_ref()
                .map(|t| crate::transport::peer_verify::resolve_curve_names(&t.curve_preferences))
                .transpose()?
                .unwrap_or_default(),
        }))
    } else {
        None
    };

    let listen = format!(
        "{}:{}",
        inbound.listen.clone().unwrap_or_else(|| "0.0.0.0".into()),
        inbound.port.unwrap_or(0)
    );
    // HTTP/3 上的 XHTTP（trojan 侧此前只有 h2/TCP 载体）：TLS 在 QUIC 内部，
    // 入站要监听 UDP，每条 h3 流仍是一条独立 trojan 隧道。
    let h3_alpn = ss
        .tls_settings
        .as_ref()
        .map(|t| t.alpn.iter().any(|a| a == "h3"))
        .unwrap_or(false);
    if matches!(network.as_str(), "xhttp" | "splithttp") && h3_alpn {
        let tls = ss.tls_settings.as_ref().expect("tlsSettings for h3");
        let cert_path = tls
            .certificates
            .first()
            .and_then(|c| c.certificate_file.clone())
            .ok_or_else(|| "trojan h3: certificateFile required".to_string())?;
        let cert_usage = tls.certificates.first().and_then(|c| c.usage.clone());
        let cert_build_chain = tls
            .certificates
            .first()
            .map(|c| c.build_chain)
            .unwrap_or(false);
        let key_path = tls
            .certificates
            .first()
            .and_then(|c| c.key_file.clone())
            .ok_or_else(|| "trojan h3: keyFile required".to_string())?;
        let addr: std::net::SocketAddr = listen
            .parse()
            .map_err(|e| format!("trojan h3: bad listen addr {listen}: {e}"))?;
        log_line(
            LogLevel::Info,
            &format!("transport/internet/splithttp: listening QUIC for XHTTP/3 on {listen}"),
        );
        let server_addr = addr;
        let handler = {
            let passwords = passwords.clone();
            let fallbacks = trojan_fallbacks.clone();
            let router = router.clone();
            let tag = served_tag.clone();
            let ctx = ctx.clone();
            let tls_meta: Option<(String, Option<String>)> = None;
            move |stream: crate::xhttp::XhttpStream, peer: Option<std::net::SocketAddr>| {
                let passwords = passwords.clone();
                let fallbacks = fallbacks.clone();
                let router = router.clone();
                let tag = tag.clone();
                let ctx = ctx.clone();
                let tls_meta = tls_meta.clone();
                async move {
                    let meta = tls_meta.as_ref().map(|(s, a)| (s.as_str(), a.as_deref()));
                    if let Err(e) = trojan_server::serve(
                        stream,
                        &passwords,
                        peer,
                        Some(server_addr),
                        router,
                        &tag,
                        Some((ctx, tag.clone())),
                        &fallbacks,
                        meta,
                    )
                    .await
                    {
                        eprintln!("rxray: trojan h3 stream error: {e}");
                    }
                }
            }
        };
        let trusted = std::sync::Arc::new(
            ss.sockopt
                .as_ref()
                .map(|s| s.trusted_x_forwarded_for.clone())
                .unwrap_or_default(),
        );
        // QUIC/h3 服务端走 rustls 栈，曲线偏好解析后透传（ring 能力内组）。
        let curve_groups_h3 = crate::transport::peer_verify::resolve_curve_names(
            &ss.tls_settings
                .as_ref()
                .map(|t| t.curve_preferences.clone())
                .unwrap_or_default(),
        )?;
        return match xhttp_hub.clone() {
            Some(hub) => crate::transport::http3::serve_hub(
                addr,
                &cert_path,
                &key_path,
                hub,
                trusted,
                handler,
                ss.quic_params.as_ref(),
                cert_usage.as_deref(),
                cert_build_chain,
                &curve_groups_h3,
            )
            .await
            .map_err(|e| format!("trojan h3 serve {listen}: {e}")),
            None => crate::transport::http3::serve(
                addr,
                &cert_path,
                &key_path,
                trusted,
                handler,
                ss.quic_params.as_ref(),
                cert_usage.as_deref(),
                cert_build_chain,
                &curve_groups_h3,
            )
            .await
            .map_err(|e| format!("trojan h3 serve {listen}: {e}")),
        };
    }
    // kcp 是 UDP 传输：官方 `streamSettings.network=kcp` 时直接起 UDP 监听，
    // 不走下面的 TCP/TLS accept 循环（与 runserver.rs 里 vless/vmess 的 kcp 分支一致）。
    // 每条 KcpStream 是一条可靠字节流，还原后交给 `proxy/trojan`。
    if network == "kcp" {
        let addr: std::net::SocketAddr = listen
            .parse()
            .map_err(|e| format!("bad listen addr {listen}: {e}"))?;
        // kcp 是 transport 层的 UDP listener，官方只有 `transport/internet/kcp:
        // listening on` 一行，没有 proxyman UDP worker 的 `listening UDP on`。
        log_line(
            LogLevel::Info,
            &format!("transport/internet/kcp: listening on {listen}"),
        );
        let passwords_k = passwords.clone();
        let fallbacks_k = trojan_fallbacks.clone();
        let router_k = router.clone();
        let tag_k = served_tag.clone();
        let ctx_k = ctx.clone();
        let udp_layers_k = crate::transport::finalmask_udp::layers_from_chain(
            &ss.finalmask
                .as_ref()
                .map(|f| f.udp.clone())
                .unwrap_or_default(),
        )
        .map_err(|e| format!("finalmask.udp: {e}"))?;
        return crate::transport::kcp::serve(
            addr,
            crate::app::transport::kcp_cfg_from(ss.kcp_settings.as_ref()),
            &udp_layers_k,
            move |stream, peer| {
                let passwords = passwords_k.clone();
                let fallbacks = fallbacks_k.clone();
                let router = router_k.clone();
                let tag = tag_k.clone();
                let ctx = ctx_k.clone();
                async move {
                    if let Err(e) = trojan_server::serve(
                        stream,
                        &passwords,
                        Some(peer),
                        None,
                        router,
                        &tag,
                        Some((ctx, tag.clone())),
                        &fallbacks,
                        None,
                    )
                    .await
                    {
                        eprintln!("rxray: trojan kcp error: {e}");
                    }
                }
            },
        )
        .await
        .map_err(|e| format!("kcp serve {listen}: {e}"));
    }
    let mask = maskfilter::from_inbound(inbound, true)?;
    let listener =
        crate::app::run::bind_inbound_tcp(&listen, inbound.port.unwrap_or(0), false).await?;
    log_transport_listening(ss.network.as_deref(), &listen);
    // 这条监听已就绪：登记给 `wait_started` 的门闸（官方 started 行在所有 listen 行之后）。
    crate::app::startup::mark_listening();
    let accept_proxy = inbound
        .stream_settings
        .as_ref()
        .and_then(|s| s.sockopt.as_ref())
        .and_then(|s| s.accept_proxy_protocol)
        .unwrap_or(false);
    loop {
        let (mut socket, peer) = match maskfilter::accept_checked(&listener, mask.as_ref()).await {
            Ok(v) => v,
            Err(e) => {
                eprintln!("rxray: trojan accept error: {e}");
                continue;
            }
        };
        socket.set_nodelay(true).ok();
        if accept_proxy {
            match sockopt::accept_proxy_header(&mut socket, true).await {
                Ok(Some(real)) => eprintln!("rxray: trojan PROXY src {real} (peer {peer})"),
                Ok(None) => {}
                Err(e) => {
                    eprintln!("rxray: trojan bad PROXY header from {peer}: {e}");
                    continue;
                }
            }
        }
        let passwords = passwords.clone();
        let trojan_fallbacks = trojan_fallbacks.clone();
        let params = params.clone();
        let xhttp_h2 = params.as_ref().map(|p| p.xhttp_h2).unwrap_or(false);
        let router = router.clone();
        let served_tag = served_tag.clone();
        let ctx_conn = ctx.clone();
        let network_conn = network.clone();
        let ws_cfg_conn = ws_cfg.clone();
        let up_path_conn = up_path.clone();
        let grpc_service_conn = grpc_service.clone();
        let xhttp_cfg_conn = xhttp_cfg.clone();
        let xhttp_hub_conn = xhttp_hub.clone();
        // `security: "tls"` 且没写 `tlsSettings.alpn` 时客户端不会协商出 h2，
        // 实际发 HTTP/1.1；服务端若按配置意图等 h2 preface 会挂到超时。
        let security_conn = security.clone();
        tokio::spawn(async move {
            // 入站连接的本地侧地址：`localIP`/`localPort` 规则与 `sendThrough: origin` 都要它。
            let conn_local = socket.local_addr().ok();
            let addrs = tls13_server::MaskAddrs {
                local: socket.local_addr().ok(),
                remote: socket.peer_addr().ok(),
            };
            let stream = match params.as_ref() {
                None => Some(SocketOrTls::Raw(socket)),
                Some(p) => match tls13_server::accept_with_addrs(socket, p, addrs).await {
                    Ok(tls13_server::Accepted::Proxy(s)) => Some(SocketOrTls::Tls(Box::new(s))),
                    Ok(tls13_server::Accepted::Fallback) => None,
                    Err(e) => {
                        eprintln!("rxray: trojan tls error: {e}");
                        None
                    }
                },
            };
            let Some(stream) = stream else { return };
            let res = match stream {
                SocketOrTls::Raw(s) => {
                    serve_trojan_transport(
                        s,
                        &network_conn,
                        ws_cfg_conn.as_ref(),
                        up_path_conn.as_deref(),
                        grpc_service_conn.as_deref(),
                        xhttp_cfg_conn.as_ref(),
                        xhttp_hub_conn.clone(),
                        xhttp_h2,
                        &passwords,
                        Some(peer),
                        conn_local,
                        router.clone(),
                        &served_tag,
                        ctx_conn.clone(),
                        &trojan_fallbacks,
                        None,
                    )
                    .await
                }
                SocketOrTls::Tls(s) => {
                    let sni = s.sni().map(|x| x.to_string());
                    let alpn = s.alpn().map(|x| x.to_string());
                    let xhttp_h2_conn = crate::app::transport::server_xhttp_h2(
                        xhttp_h2,
                        security_conn.as_str(),
                        alpn.as_deref(),
                    );
                    serve_trojan_transport(
                        *s,
                        &network_conn,
                        ws_cfg_conn.as_ref(),
                        up_path_conn.as_deref(),
                        grpc_service_conn.as_deref(),
                        xhttp_cfg_conn.as_ref(),
                        xhttp_hub_conn.clone(),
                        xhttp_h2_conn,
                        &passwords,
                        Some(peer),
                        conn_local,
                        router.clone(),
                        &served_tag,
                        ctx_conn.clone(),
                        &trojan_fallbacks,
                        Some((sni.as_deref().unwrap_or(""), alpn.as_deref())),
                    )
                    .await
                }
            };
            // 官方这条路径只写入站日志（access/connection ends 两行），不额外打自有文案；
            // 这里的错误已经在上面的协议层记过日志，静默丢弃。
            let _ = res;
        });
    }
}

/// trojan 入站在 TLS/REALITY 之后还原传输层，再交给 `proxy/trojan`。
///
/// 官方 trojan 入站与其它入站共用 `transport/internet`：ws 走 HTTP Upgrade + 帧，
/// httpupgrade 只做 Upgrade 之后就是裸流。这里用 `ws::accept_*` 复用同一套实现，
/// 其余（tcp/raw）直通。
#[allow(clippy::too_many_arguments)]
async fn serve_trojan_transport<S>(
    stream: S,
    network: &str,
    ws_cfg: Option<&crate::transport::ws::WsConfig>,
    up_path: Option<&str>,
    grpc_service: Option<&str>,
    xhttp_cfg: Option<&crate::transport::xhttp::XhttpConfig>,
    hub: Option<std::sync::Arc<crate::transport::xhttp::XhttpHub>>,
    xhttp_h2: bool,
    passwords: &trojan_server::TrojanUserTable,
    peer: Option<std::net::SocketAddr>,
    local: Option<std::net::SocketAddr>,
    router: Option<std::sync::Arc<trojan_server::UdpRouter>>,
    tag: &str,
    ctx: std::sync::Arc<Ctx>,
    fallbacks: &[crate::config::Fallback],
    tls_meta: Option<(&str, Option<&str>)>,
) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    // ws/httpupgrade 的握手都需要对端地址（PROXY protocol / xff 判定）。
    let remote = peer.unwrap_or_else(|| {
        "0.0.0.0:0"
            .parse()
            .expect("0.0.0.0:0 一定是合法 SocketAddr")
    });
    match network {
        "ws" => {
            let cfg = ws_cfg.cloned().unwrap_or_default();
            let (s, p) = crate::transport::ws::accept_with_xff(stream, &cfg, &[], remote).await?;
            trojan_server::serve(
                s,
                passwords,
                Some(p),
                local,
                router,
                tag,
                Some((ctx, tag.to_string())),
                fallbacks,
                tls_meta,
            )
            .await
        }
        "httpupgrade" => {
            let (s, p) = crate::transport::ws::accept_httpupgrade_with_xff(
                stream,
                up_path.unwrap_or("/"),
                &[],
                remote,
            )
            .await?;
            trojan_server::serve(
                s,
                passwords,
                Some(p),
                local,
                router,
                tag,
                Some((ctx, tag.to_string())),
                fallbacks,
                tls_meta,
            )
            .await
        }
        "grpc" => {
            // 一条 h2 会话上的每条 `/<service>/Tun` 流都是一条独立 trojan 连接
            // （官方客户端会在一条 h2 连接上复用多条隧道）。handler 必须是 'static，
            // 因此把表/路由/上下文/回退等克隆进闭包。
            let service = grpc_service.unwrap_or("GunService").to_string();
            let passwords = passwords.clone();
            let fallbacks = fallbacks.to_vec();
            let router = router.clone();
            let tag = tag.to_string();
            let ctx = ctx.clone();
            let tls_meta_owned: Option<(String, Option<String>)> =
                tls_meta.map(|(s, a)| (s.to_string(), a.map(str::to_string)));
            let res = crate::transport::grpc::serve_session(stream, service, move |s| {
                let passwords = passwords.clone();
                let fallbacks = fallbacks.clone();
                let router = router.clone();
                let tag = tag.clone();
                let ctx = ctx.clone();
                let tls_meta = tls_meta_owned.clone();
                async move {
                    let meta = tls_meta.as_ref().map(|(s, a)| (s.as_str(), a.as_deref()));
                    if let Err(e) = trojan_server::serve(
                        s,
                        &passwords,
                        Some(remote),
                        local,
                        router,
                        &tag,
                        Some((ctx, tag.clone())),
                        &fallbacks,
                        meta,
                    )
                    .await
                    {
                        eprintln!("rxray: trojan grpc stream error: {e}");
                    }
                }
            })
            .await;
            // 与 runserver 的 grpc 入站同口径：握手失败官方全程静默，仅 RXRAY_DBG_ERR 时打印。
            if let Err(e) = res {
                crate::app::dispatch::log_grpc_error(remote, &e);
            }
            Ok(())
        }
        "xhttp" | "splithttp" => {
            if let Some(hub) = hub {
                if xhttp_h2 {
                    // h2 载体：一条 h2 连接上每条 stream 是一条独立 trojan 隧道，
                    // 复用 http2::serve_session 的 hub 状态机（packet-up/stream-up）。
                    let trusted = std::sync::Arc::new(Vec::<String>::new());
                    let passwords = passwords.clone();
                    let fallbacks = fallbacks.to_vec();
                    let router = router.clone();
                    let tag = tag.to_string();
                    let ctx = ctx.clone();
                    let tls_meta_owned: Option<(String, Option<String>)> =
                        tls_meta.map(|(s, a)| (s.to_string(), a.map(str::to_string)));
                    let res = crate::transport::http2::serve_session(
                        stream,
                        hub,
                        trusted,
                        remote,
                        move |s, p| {
                            let passwords = passwords.clone();
                            let fallbacks = fallbacks.clone();
                            let router = router.clone();
                            let tag = tag.clone();
                            let ctx = ctx.clone();
                            let tls_meta = tls_meta_owned.clone();
                            async move {
                                let meta =
                                    tls_meta.as_ref().map(|(s, a)| (s.as_str(), a.as_deref()));
                                if let Err(e) = trojan_server::serve(
                                    s,
                                    &passwords,
                                    Some(p),
                                    local,
                                    router,
                                    &tag,
                                    Some((ctx, tag.clone())),
                                    &fallbacks,
                                    meta,
                                )
                                .await
                                {
                                    eprintln!("rxray: trojan h2 stream error: {e}");
                                }
                            }
                        },
                    )
                    .await;
                    if let Err(e) = res {
                        crate::app::dispatch::log_xhttp_error(remote, &e);
                    }
                    Ok(())
                } else {
                    // h1 载体：hub.handle 处理 POST/GET 多请求会话；GET 下行返回
                    // XhttpStream 后才跑 trojan，POST/分片连接返回 Ok(None)。
                    let peer_slot = std::sync::Arc::new(std::sync::Mutex::new(remote));
                    let slot = peer_slot.clone();
                    let res = hub.handle(stream, &[], remote, &slot).await;
                    match res {
                        Ok(Some(s)) => {
                            trojan_server::serve(
                                s,
                                passwords,
                                Some(remote),
                                local,
                                router,
                                tag,
                                Some((ctx, tag.to_string())),
                                fallbacks,
                                tls_meta,
                            )
                            .await
                        }
                        Ok(None) => Ok(()),
                        Err(e) => {
                            // 与 runserver 的 xhttp 入站同口径：path/padding 失败按官方文案落日志。
                            crate::app::dispatch::log_xhttp_error(remote, &e);
                            Ok(())
                        }
                    }
                }
            } else {
                // stream-one 直连路径：accept 读完 HTTP 请求头并回 200，返回双向 XhttpStream，
                // 再把 trojan 协议跑在这条流上。
                let cfg = xhttp_cfg.cloned().unwrap_or_default();
                match crate::transport::xhttp::accept_cfg_with_xff(stream, &cfg, &[], remote).await
                {
                    Ok((s, p)) => {
                        trojan_server::serve(
                            s,
                            passwords,
                            Some(p),
                            local,
                            router,
                            tag,
                            Some((ctx, tag.to_string())),
                            fallbacks,
                            tls_meta,
                        )
                        .await
                    }
                    Err(e) => {
                        // 与 runserver 的 xhttp 入站同口径：path/padding 失败按官方文案落日志，其余静默。
                        crate::app::dispatch::log_xhttp_error(remote, &e);
                        Ok(())
                    }
                }
            }
        }
        _ => {
            trojan_server::serve(
                stream,
                passwords,
                peer,
                local,
                router,
                tag,
                Some((ctx, tag.to_string())),
                fallbacks,
                tls_meta,
            )
            .await
        }
    }
}

/// `protocol: hysteria` 入站的运行期配置（官方 `proxy/hysteria.Server` + `hysteria.Config`）。
pub(crate) fn hysteria_inbound_settings(
    inb: &config::Inbound,
) -> Result<hysteria_server::HysteriaServerSettings, String> {
    let ss = inb
        .stream_settings
        .as_ref()
        .ok_or_else(|| "hysteria inbound: streamSettings is required".to_string())?;
    if ss.network.as_deref() != Some("hysteria") {
        return Err(
            "main: failed to create server > proxy/hysteria: not hysteria transport".to_string(),
        );
    }
    let tls = ss
        .tls_settings
        .as_ref()
        .ok_or_else(|| "hysteria inbound: tlsSettings is required".to_string())?;
    let cert_file = tls
        .certificates
        .first()
        .and_then(|c| c.certificate_file.clone())
        .ok_or_else(|| {
            "hysteria inbound: tlsSettings.certificates[0].certificateFile required".to_string()
        })?;
    let key_file = tls
        .certificates
        .first()
        .and_then(|c| c.key_file.clone())
        .ok_or_else(|| {
            "hysteria inbound: tlsSettings.certificates[0].keyFile required".to_string()
        })?;
    let hs = ss.hysteria_settings.clone().unwrap_or_default();
    let masq = hs.masquerade.clone().unwrap_or_default();
    // 官方 `HysteriaServerConfig.Clients` 是多用户字段（`users` 是旧名）：clients 非空时优先。
    let users: Vec<hysteria_server::HysteriaUser> = inb
        .settings
        .as_ref()
        .map(|s| {
            let list = if s.clients.is_empty() {
                &s.users
            } else {
                &s.clients
            };
            list.iter()
                .map(|u| hysteria_server::HysteriaUser {
                    auth: u
                        .auth
                        .clone()
                        .or_else(|| u.password.clone())
                        .unwrap_or_default(),
                    email: u.email.clone(),
                    level: u.level.unwrap_or(0),
                })
                .filter(|u| !u.auth.is_empty())
                .collect()
        })
        .unwrap_or_default();
    let cc = crate::quic_cc::plan(ss.finalmask.as_ref().and_then(|f| f.quic_params.as_ref()))?;
    let quic_params = ss.finalmask.as_ref().and_then(|f| f.quic_params.clone());
    let udp_layers = ss
        .finalmask
        .as_ref()
        .map(|f| crate::finalmask_udp::layers_from_chain(&f.udp))
        .transpose()?
        .unwrap_or_default();
    // 官方 hysteria 是 UDP 传输：`filter` 只可能出现在 `finalmask.udp` 链上。
    let filter = maskfilter::from_inbound(inb, false)?.map(std::sync::Arc::new);
    let first_cert = tls.certificates.first();
    Ok(hysteria_server::HysteriaServerSettings {
        auth: hs.auth.clone().unwrap_or_default(),
        users,
        protocol_mode: true,
        udp_idle: hs.udp_idle_timeout.filter(|v| *v > 0).unwrap_or(60) as u64,
        masquerade: masq,
        cert_file,
        key_file,
        cert_usage: first_cert.and_then(|c| c.usage.clone()),
        cert_build_chain: first_cert.map(|c| c.build_chain).unwrap_or(false),
        curve_groups: crate::transport::peer_verify::resolve_curve_names(&tls.curve_preferences)?,
        udp_layers,
        cc,
        quic: quic_params,
        filter,
    })
}

// ---------------------------------------------------------------------------
// trojan 入站传输分派的纯函数（grpc/xhttp/kcp 接入，台账 A10 剩余项）。
// ---------------------------------------------------------------------------

/// trojan 入站支持的传输网络。官方 trojan 入站与其它入站共用 `transport/internet`，
/// 这里只放行已在 `run_trojan_server` / `serve_trojan_transport` 落地的传输；
/// 其余网络仍由入口显式报错，避免「配置说支持、实际裸奔」。
/// hysteria 传输（非 `protocol: hysteria` 入站）的运行期配置：和
/// `hysteria_inbound_settings` 同源，但 `protocol_mode=false`（流由 hub 中继，
/// 不走 hysteria 自己的 0x401 首帧协议），鉴权用户表留空、由 `hysteriaSettings.auth`
/// 单口令校验。
fn hysteria_transport_settings(
    inb: &config::Inbound,
) -> Result<hysteria_server::HysteriaServerSettings, String> {
    let ss = inb
        .stream_settings
        .as_ref()
        .ok_or_else(|| "hysteria transport: streamSettings is required".to_string())?;
    let tls = ss
        .tls_settings
        .as_ref()
        .ok_or_else(|| "hysteria transport: tlsSettings is required".to_string())?;
    let cert_file = tls
        .certificates
        .first()
        .and_then(|c| c.certificate_file.clone())
        .ok_or_else(|| "hysteria transport: certificateFile required".to_string())?;
    let key_file = tls
        .certificates
        .first()
        .and_then(|c| c.key_file.clone())
        .ok_or_else(|| "hysteria transport: keyFile required".to_string())?;
    let hs = ss.hysteria_settings.clone().unwrap_or_default();
    // 官方 `transport/internet/hysteria:Listen`：hysteria 入站有 validator 上下文；
    // trojan 等其它协议没有，`validator == nil && Auth == ""` 时直接拒绝启动
    // （`transport/internet/hysteria: validator is nil`），否则等于开放无鉴权的
    // QUIC 端点。官方 `-test` 不触发 Listen，只有真起服务才报。
    if hs.auth.as_deref().unwrap_or("").is_empty() {
        return Err("transport/internet/hysteria: validator is nil".to_string());
    }
    Ok(hysteria_server::HysteriaServerSettings {
        auth: hs.auth.clone().unwrap_or_default(),
        users: Vec::new(),
        protocol_mode: false,
        udp_idle: hs.udp_idle_timeout.filter(|v| *v > 0).unwrap_or(60) as u64,
        masquerade: hs.masquerade.clone().unwrap_or_default(),
        cert_file,
        key_file,
        cert_usage: tls.certificates.first().and_then(|c| c.usage.clone()),
        cert_build_chain: tls
            .certificates
            .first()
            .map(|c| c.build_chain)
            .unwrap_or(false),
        curve_groups: crate::transport::peer_verify::resolve_curve_names(&tls.curve_preferences)?,
        udp_layers: ss
            .finalmask
            .as_ref()
            .map(|f| crate::finalmask_udp::layers_from_chain(&f.udp))
            .transpose()?
            .unwrap_or_default(),
        cc: crate::quic_cc::plan(ss.finalmask.as_ref().and_then(|f| f.quic_params.as_ref()))
            .unwrap_or_default(),
        quic: ss.finalmask.as_ref().and_then(|f| f.quic_params.clone()),
        filter: maskfilter::from_inbound(inb, false)?.map(std::sync::Arc::new),
    })
}

fn trojan_transport_supported(network: &str) -> bool {
    matches!(
        network,
        "tcp" | "raw" | "ws" | "httpupgrade" | "grpc" | "xhttp" | "splithttp" | "kcp" | "hysteria"
    )
}

/// grpc 服务名缺省归一：官方 `GRPCConfig.Build` 在 `serviceName` 为空时落 `GunService`，
/// 与 rxray 出站侧（`app/transport.rs`）及 vless/vmess 入站（`runserver.rs`）一致。
fn trojan_grpc_service(ss: &config::StreamSettings) -> String {
    ss.grpc_settings
        .as_ref()
        .and_then(|g| g.service_name.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "GunService".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trojan_transport_gate_allows_implemented() {
        for n in [
            "tcp",
            "raw",
            "ws",
            "httpupgrade",
            "grpc",
            "xhttp",
            "splithttp",
            "kcp",
            "hysteria",
        ] {
            assert!(trojan_transport_supported(n), "{n} 应被 trojan 入站支持");
        }
    }

    #[test]
    fn trojan_transport_gate_rejects_unimplemented() {
        for n in ["masque", "quic", "xdrive", ""] {
            assert!(!trojan_transport_supported(n), "{n} 不应被静默放行");
        }
    }

    #[test]
    fn trojan_grpc_service_defaults_to_gun_service() {
        let ss = config::StreamSettings::default();
        assert_eq!(trojan_grpc_service(&ss), "GunService");
    }

    #[test]
    fn trojan_grpc_service_uses_configured_name() {
        let grpc: config::GrpcSettings = serde_json::from_value(serde_json::json!({
            "serviceName": "my-svc"
        }))
        .expect("grpcSettings JSON 可解析");
        let ss = config::StreamSettings {
            grpc_settings: Some(grpc),
            ..Default::default()
        };
        assert_eq!(trojan_grpc_service(&ss), "my-svc");
    }

    #[test]
    fn trojan_xhttp_cfg_selects_stream_one() {
        let x: config::XhttpSettings = serde_json::from_value(serde_json::json!({
            "path": "/tjx",
            "mode": "stream-one"
        }))
        .expect("xhttpSettings JSON 可解析");
        let cfg = crate::app::checks::xhttp_cfg_from(Some(&x));
        assert_eq!(cfg.path, "/tjx");
        assert_eq!(cfg.mode, "stream-one");
    }

    #[test]
    fn trojan_kcp_cfg_maps_overrides() {
        let k: config::KcpSettings = serde_json::from_value(serde_json::json!({
            "mtu": 1234,
            "tti": 20
        }))
        .expect("kcpSettings JSON 可解析");
        let cfg = crate::app::transport::kcp_cfg_from(Some(&k));
        assert_eq!(cfg.mtu, 1234);
        assert_eq!(cfg.tti, 20);
        // 缺省配置也能构造（不 panic）。
        let _ = crate::app::transport::kcp_cfg_from(None);
    }

    // ===== hysteria 入站 / 传输 settings 映射 =====

    fn hysteria_test_stream() -> serde_json::Value {
        serde_json::json!({
            "network": "hysteria",
            "tlsSettings": {
                "certificates": [{
                    "certificateFile": "/c.pem",
                    "keyFile": "/k.key",
                    "usage": "AUTHORITY_ISSUE",
                    "buildChain": true
                }]
            },
            "hysteriaSettings": {"auth": "srv-auth", "udpIdleTimeout": 30}
        })
    }

    fn hysteria_test_inbound(
        stream: serde_json::Value,
        settings: Option<serde_json::Value>,
    ) -> config::Inbound {
        let mut obj = serde_json::json!({"protocol": "hysteria", "streamSettings": stream});
        if let Some(s) = settings {
            obj["settings"] = s;
        }
        serde_json::from_value(obj).expect("Inbound JSON 可解析")
    }

    #[test]
    fn hysteria_inbound_maps_clients_and_cert() {
        let settings = serde_json::json!({
            "clients": [
                {"auth": "c1", "email": "a@x", "level": 2},
                {"password": "p1", "email": "b@x", "level": 1},
                {"auth": "", "email": "dropped"}
            ],
            "users": [{"auth": "old", "email": "old@x"}]
        });
        let inb = hysteria_test_inbound(hysteria_test_stream(), Some(settings));
        let s = hysteria_inbound_settings(&inb).expect("合法 hysteria 入站");
        assert!(s.protocol_mode);
        assert_eq!(s.auth, "srv-auth");
        assert_eq!(s.udp_idle, 30);
        assert_eq!(s.cert_file, "/c.pem");
        assert_eq!(s.key_file, "/k.key");
        assert_eq!(s.cert_usage.as_deref(), Some("AUTHORITY_ISSUE"));
        assert!(s.cert_build_chain);
        // clients 非空时优先于旧名 users；空 auth 账号被过滤。
        assert_eq!(s.users.len(), 2);
        assert_eq!(s.users[0].auth, "c1");
        assert_eq!(s.users[0].email.as_deref(), Some("a@x"));
        assert_eq!(s.users[0].level, 2);
        assert_eq!(s.users[1].auth, "p1", "password 回退为 auth");
        assert_eq!(s.users[1].level, 1);
    }

    #[test]
    fn hysteria_inbound_defaults_idle_and_empty_users() {
        let stream = serde_json::json!({
            "network": "hysteria",
            "tlsSettings": {"certificates": [{"certificateFile": "/c", "keyFile": "/k"}]}
        });
        let inb = hysteria_test_inbound(stream, None);
        let s = hysteria_inbound_settings(&inb).unwrap();
        assert_eq!(s.udp_idle, 60);
        assert_eq!(s.auth, "");
        assert!(s.users.is_empty());
        assert_eq!(s.cert_usage, None);
        assert!(!s.cert_build_chain);
    }

    #[test]
    fn hysteria_inbound_nonpositive_idle_falls_back() {
        for v in [0, -5] {
            let stream = serde_json::json!({
                "network": "hysteria",
                "tlsSettings": {"certificates": [{"certificateFile": "/c", "keyFile": "/k"}]},
                "hysteriaSettings": {"udpIdleTimeout": v}
            });
            let inb = hysteria_test_inbound(stream, None);
            let s = hysteria_inbound_settings(&inb).unwrap();
            assert_eq!(s.udp_idle, 60, "udpIdleTimeout={v} 应回退默认 60");
        }
    }

    #[test]
    fn hysteria_inbound_rejects_missing_parts() {
        // 无 streamSettings
        let inb: config::Inbound =
            serde_json::from_value(serde_json::json!({"protocol": "hysteria"})).unwrap();
        assert!(hysteria_inbound_settings(&inb)
            .unwrap_err()
            .contains("streamSettings is required"));

        // network 非 hysteria
        let inb = hysteria_test_inbound(serde_json::json!({"network": "tcp"}), None);
        assert!(hysteria_inbound_settings(&inb)
            .unwrap_err()
            .contains("not hysteria transport"));

        // 缺 tlsSettings
        let inb = hysteria_test_inbound(serde_json::json!({"network": "hysteria"}), None);
        assert!(hysteria_inbound_settings(&inb)
            .unwrap_err()
            .contains("tlsSettings is required"));

        // 缺 certificateFile
        let inb = hysteria_test_inbound(
            serde_json::json!({
                "network": "hysteria",
                "tlsSettings": {"certificates": [{"keyFile": "/k"}]}
            }),
            None,
        );
        assert!(hysteria_inbound_settings(&inb)
            .unwrap_err()
            .contains("certificateFile required"));

        // 缺 keyFile
        let inb = hysteria_test_inbound(
            serde_json::json!({
                "network": "hysteria",
                "tlsSettings": {"certificates": [{"certificateFile": "/c"}]}
            }),
            None,
        );
        assert!(hysteria_inbound_settings(&inb)
            .unwrap_err()
            .contains("keyFile required"));
    }

    #[test]
    fn hysteria_transport_maps_without_protocol_mode() {
        let stream = serde_json::json!({
            "network": "hysteria",
            "tlsSettings": {"certificates": [{"certificateFile": "/c", "keyFile": "/k", "usage": "ENCIPHERMENT"}]},
            "hysteriaSettings": {"auth": "t-auth", "udpIdleTimeout": 12}
        });
        let inb = hysteria_test_inbound(stream, None);
        let s = hysteria_transport_settings(&inb).expect("合法 hysteria 传输");
        assert!(!s.protocol_mode);
        assert!(s.users.is_empty());
        assert_eq!(s.auth, "t-auth");
        assert_eq!(s.udp_idle, 12);
        assert_eq!(s.cert_file, "/c");
        assert_eq!(s.cert_usage.as_deref(), Some("ENCIPHERMENT"));
    }

    #[test]
    fn hysteria_transport_requires_auth_and_certs() {
        // auth 为空 → validator is nil（cert 齐全，走到鉴权检查）
        let stream = serde_json::json!({
            "network": "hysteria",
            "tlsSettings": {"certificates": [{"certificateFile": "/c", "keyFile": "/k"}]}
        });
        let inb = hysteria_test_inbound(stream, None);
        assert!(hysteria_transport_settings(&inb)
            .unwrap_err()
            .contains("validator is nil"));

        // 无 streamSettings
        let inb: config::Inbound = serde_json::from_value(serde_json::json!({})).unwrap();
        assert!(hysteria_transport_settings(&inb)
            .unwrap_err()
            .contains("streamSettings is required"));

        // 缺 tlsSettings
        let inb = hysteria_test_inbound(serde_json::json!({"network": "hysteria"}), None);
        assert!(hysteria_transport_settings(&inb)
            .unwrap_err()
            .contains("tlsSettings is required"));

        // 缺 certificateFile
        let inb = hysteria_test_inbound(
            serde_json::json!({
                "network": "hysteria",
                "tlsSettings": {"certificates": [{"keyFile": "/k"}]}
            }),
            None,
        );
        assert!(hysteria_transport_settings(&inb)
            .unwrap_err()
            .contains("certificateFile required"));

        // 缺 keyFile
        let inb = hysteria_test_inbound(
            serde_json::json!({
                "network": "hysteria",
                "tlsSettings": {"certificates": [{"certificateFile": "/c"}]}
            }),
            None,
        );
        assert!(hysteria_transport_settings(&inb)
            .unwrap_err()
            .contains("keyFile required"));
    }
}
