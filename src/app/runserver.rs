//! 服务端主循环：监听、接入与关闭。

#![allow(unused_imports)]

use crate::util::lockok::LockOk;
use crate::*;

pub(crate) async fn run_server(cfg: &Config, ctx: std::sync::Arc<Ctx>) -> Result<(), String> {
    run_server_dyn(cfg, ctx, false).await
}

/// `dynamic` 为真时（`xray api adi` 动态加入）监听失败只作为错误返回给 API，
/// 不像启动期那样直接 `Failed to start:` + 255 退出。
pub(crate) async fn run_server_dyn(
    cfg: &Config,
    ctx: std::sync::Arc<Ctx>,
    dynamic: bool,
) -> Result<(), String> {
    // `finalrule` 策略在 `run()` 里对所有服务端式配置统一安装
    // （包括纯 shadowsocks / dokodemo），因此这里已经就位。
    if let Some(inbound) = cfg.trojan_inbound() {
        return run_trojan_server(cfg, inbound, ctx).await;
    }
    let (inbound, kind) = if let Some(i) = cfg.vmess_inbound() {
        (i, ProxyKind::Vmess)
    } else if let Some(i) = cfg.vless_inbound() {
        (i, ProxyKind::Vless)
    } else {
        return Err("no vless/vmess/trojan inbound in config".to_string());
    };
    let is_vmess = matches!(kind, ProxyKind::Vmess);
    // vless / vmess 入站 TCP 也走同一个 dispatcher（需要 `Ctx`），UDP 复用 trojan 的判定器。
    let tcp_tag = inbound.tag.clone().unwrap_or_default();
    if let Some(dec) = inbound
        .settings
        .as_ref()
        .and_then(|s| s.decryption.as_deref())
        .filter(|d| !d.is_empty() && *d != "none")
    {
        let (tail, xor_mode, seconds_from, seconds_to, padding) =
            match crate::confpb::parse_mlkem(dec, true) {
                Some(p) => (
                    p.tail.clone(),
                    p.xor_mode,
                    p.seconds_from,
                    p.seconds_to,
                    p.padding.clone(),
                ),
                None => return Err(format!("vless decryption: 无法解析 {dec}")),
            };
        let keys = parse_vless_enc_keys(&tail, &[32, 64])
            .ok_or_else(|| "vless decryption: 无法解析密钥".to_string())?;
        let inst =
            vless_enc::ServerInstance::init(keys, xor_mode, seconds_from, seconds_to, &padding)
                .map_err(|e| format!("vless decryption: {e}"))?;
        enc_server_install(&tcp_tag, inst);
    }
    let tcp_ctx: Option<(std::sync::Arc<Ctx>, String)> = Some((ctx.clone(), tcp_tag));
    // vless / vmess 入站的 UDP 也进 `routing`（官方 dispatcher 语义），复用 trojan 的判定器。
    let udp_ctx: Option<trojan_server::UdpRouteCtx> = {
        let inbound_tag = inbound.tag.clone().unwrap_or_default();
        let mut proxies = build_proxies(cfg)?;
        // 隧道型出站（wireguard/hysteria/masque）经 ctx.misc 合成进 UDP 路由表。
        proxies.extend(crate::tunnel_proxies_from_misc(&ctx.misc));
        route::Router::from_config(cfg).map(|r| {
            (
                std::sync::Arc::new(trojan_server::UdpRouter {
                    router: r,
                    direct_tags: cfg
                        .outbounds
                        .iter()
                        .filter(|o| o.protocol == "freedom")
                        .map(|o| o.tag.clone().unwrap_or_else(|| "direct".to_string()))
                        .collect(),
                    proxies,
                }),
                inbound_tag,
            )
        })
    };
    let default_ss = StreamSettings {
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
    };
    let ss = inbound.stream_settings.as_ref().unwrap_or(&default_ss);
    let tls_mode = matches!(ss.security.as_deref(), Some("tls"));
    let plain = !matches!(ss.security.as_deref(), Some("reality") | Some("tls"));
    let tls_cert = if tls_mode {
        let cert = ss
            .tls_settings
            .as_ref()
            .and_then(|t| t.certificates.first())
            .ok_or_else(|| "security tls: tlsSettings.certificates[0] required".to_string())?;
        let cert_file = cert
            .certificate_file
            .clone()
            .ok_or_else(|| "security tls: certificateFile required".to_string())?;
        let key_file = cert
            .key_file
            .clone()
            .ok_or_else(|| "security tls: keyFile required".to_string())?;
        // 官方 `BuildCertificates`：配对失败只告警并跳过（进程照常监听），
        // 见 `tls_cert::load_pair_or_warn`。
        tls_cert::load_pair_or_warn(
            &cert_file,
            &key_file,
            cert.usage.as_deref(),
            cert.build_chain,
        )
        .map_err(|e| e.to_string())?
    } else {
        None
    };
    if let Some(net) = ss.network.as_deref() {
        if !matches!(
            net,
            "tcp"
                | "raw"
                | "ws"
                | "httpupgrade"
                | "xhttp"
                | "splithttp"
                | "grpc"
                | "gun"
                | "kcp"
                | "hysteria"
                | "xdrive"
        ) {
            return Err(format!("transport {net} not implemented"));
        }
        if matches!(net, "xhttp" | "splithttp") {
            check_xhttp_download_settings(ss)?;
        }
        if net == "kcp" {
            check_kcp_build(ss)?;
        }
    }

    let rs = ss.reality_settings.as_ref();
    let private_key = match rs.and_then(|r| r.private_key.as_deref()) {
        Some(k) => StaticSecret::from(parse_reality_privkey(k)?),
        // 普通 TLS 从不使用静态密钥；REALITY 需要它。
        None if plain => StaticSecret::random_from_rng(rand::rngs::OsRng),
        None if matches!(ss.security.as_deref(), Some("tls")) => {
            StaticSecret::random_from_rng(rand::rngs::OsRng)
        }
        None => return Err("realitySettings.privateKey is required".to_string()),
    };

    let dest = rs
        .and_then(|r| r.target.as_ref().or(r.dest.as_ref()))
        .map(reality_dest_text)
        .filter(|s| !s.is_empty())
        .or_else(|| inbound.settings.as_ref().and_then(|s| s.dest.clone()))
        .unwrap_or_else(|| "127.0.0.1:1".to_string());

    let users_vec: Vec<vless_server::VlessUser> = inbound
        .settings
        .as_ref()
        .map(|s| {
            s.clients
                .iter()
                .filter_map(|c| {
                    parse_uuid(&c.id).ok().map(|uuid| vless_server::VlessUser {
                        uuid,
                        email: c.email.clone().unwrap_or_default(),
                        level: c.level.unwrap_or(0),
                        // 只有 vmess 的 account 带 security/experiments，vless 这两个字段在
                        // `inbounduser` 里不出现。
                        security: if is_vmess { c.security.clone() } else { None },
                        experiments: if is_vmess {
                            c.experiments.clone()
                        } else {
                            None
                        },
                        // 只有 vless 入站认 `reverse.tag`；vmess/trojan 的用户表同构，填 None。
                        reverse: if is_vmess {
                            None
                        } else {
                            c.reverse
                                .as_ref()
                                .and_then(|r| r.tag.clone())
                                .filter(|t| !t.is_empty())
                        },
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    if users_vec.is_empty() {
        return Err("vless inbound: no valid clients".to_string());
    }
    // 运行期可增删的用户表：`xray api adu/rmu` 改的就是这一份，监听循环每接一条连接取快照。
    // 装表与官方 `infra/conf` 同一步：email 重复直接让入站起不来（同 UUID 不报错，后写覆盖认证）。
    // vmess 的列表带空 email 的用户（官方 `GetUsers` 读的是 TimedUserValidator 的切片）。
    let policy = if is_vmess {
        vless_server::IndexPolicy::Append
    } else {
        vless_server::IndexPolicy::UniqueEmail
    };
    let users: vless_server::UserTable = std::sync::Arc::new(std::sync::RwLock::new(
        vless_server::UserIndex::from_users_with(policy, users_vec, |u| {
            vless_server::user_key(&u.uuid)
        })
        .map_err(|e| format!("failed to initiate user > {e}"))?,
    ));
    crate::obs::api::register_vless_user_table(
        &inbound.tag.clone().unwrap_or_default(),
        users.clone(),
    );
    // `inbounduser` 要按协议输出不同的 account（vmess 带 `securitySettings`/`testsEnabled`）。
    crate::obs::api::register_user_table_proto(&inbound.tag.clone().unwrap_or_default(), is_vmess);

    let short_ids: Vec<Vec<u8>> = rs
        .map(|r| r.short_ids.as_slice())
        .unwrap_or(&[])
        .iter()
        .filter_map(|s| hex::decode(s).ok())
        .collect();
    let fallbacks = inbound
        .settings
        .as_ref()
        .map(|s| s.fallbacks.clone())
        .unwrap_or_default();
    // 官方在配置加载期（`infra/conf/vless.go`）就拒绝这些非法 fallback 项。
    validate_fallbacks(&fallbacks)?;
    let cert = Arc::new(crate::cert::RealityCert::generate()?);
    let params = Arc::new(tls13_server::RealityServerParams {
        private_key,
        short_ids,
        server_names: rs.map(|r| r.server_names.clone()).unwrap_or_default(),
        dest: dest.clone(),
        max_time_diff_secs: rs.map(|r| r.max_time_diff).unwrap_or(0),
        cert,
        tls_cert,
        plain,
        ws: match ss.network.as_deref() {
            Some("ws") => Some(ws_cfg_from(ss.ws_settings.as_ref())),
            Some("httpupgrade") => Some(ws::WsConfig::default()),
            _ => None,
        },
        httpupgrade: if ss.network.as_deref() == Some("httpupgrade") {
            Some(crate::app::transport::httpupgrade_path(
                ss.httpupgrade_settings.as_ref(),
            ))
        } else {
            None
        },
        http_obfs: http_obfs_enabled(ss),
        xhttp: net_is(ss, "xhttp"),
        trusted_xff: ss
            .sockopt
            .as_ref()
            .map(|s| s.trusted_x_forwarded_for.clone())
            .unwrap_or_default(),
        xhttp_h2: net_is(ss, "xhttp") && decide_xhttp_version(ss) != "1.1",
        grpc: match ss.network.as_deref() {
            Some("grpc") | Some("gun") => Some(
                ss.grpc_settings
                    .as_ref()
                    .and_then(|g| g.service_name.clone())
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| "GunService".to_string()),
            ),
            _ => None,
        },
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
    });

    let listen = format!(
        "{}:{}",
        inbound.listen.clone().unwrap_or_else(|| "0.0.0.0".into()),
        inbound.port.unwrap_or(0)
    );
    let xhttp_cfg = xhttp_cfg_from(ss.xhttp_settings.as_ref());
    // packet-up / stream-up 经 path 共享同一个会话 id，因此需要
    // 按入站区分的 hub；stream-one 保持单流路径。
    //
    // `mode` 缺省（官方语义 `auto`）时，客户端按安全层选模式：REALITY 走
    // `stream-one`（带 `downloadSettings` 时走 `stream-up`），其余走 `packet-up`。
    // 所以 auto 在非 REALITY、或 REALITY 带下载配置时也必须建 hub，否则
    // packet-up / stream-up 请求会被误当成 stream-one，读完请求头即 EOF。
    let xhttp_auto_needs_hub = match xhttp_cfg.mode.as_str() {
        "stream-one" | "packet-up" | "stream-up" => false,
        _ => ss.security.as_deref() != Some("reality") || xhttp_cfg.download.is_some(),
    };
    let xhttp_hub = if net_is(ss, "xhttp")
        && (matches!(xhttp_cfg.mode.as_str(), "packet-up" | "stream-up") || xhttp_auto_needs_hub)
    {
        Some(Arc::new(xhttp::XhttpHub::new(xhttp_cfg.clone())))
    } else {
        None
    };
    // HTTP/3 上的 XHTTP：TLS 在 QUIC 内部，因此入站监听 UDP。
    let h3 = net_is(ss, "xhttp")
        && ss
            .tls_settings
            .as_ref()
            .map(|t| t.alpn.iter().any(|a| a == "h3"))
            .unwrap_or(false);
    if h3 {
        let tls = ss.tls_settings.as_ref().expect("tlsSettings for h3");
        let cert_path = tls
            .certificates
            .first()
            .and_then(|c| c.certificate_file.clone())
            .ok_or_else(|| {
                "h3 server: tlsSettings.certificates[0].certificateFile required".to_string()
            })?;
        let key_path = tls
            .certificates
            .first()
            .and_then(|c| c.key_file.clone())
            .ok_or_else(|| "h3 server: tlsSettings.certificates[0].keyFile required".to_string())?;
        let cert_usage = tls.certificates.first().and_then(|c| c.usage.clone());
        let cert_build_chain = tls
            .certificates
            .first()
            .map(|c| c.build_chain)
            .unwrap_or(false);
        // QUIC/h3 服务端走 rustls 栈，曲线偏好解析后透传给 rustls_server_config（ring 能力内组）。
        let curve_groups_h3 =
            crate::transport::peer_verify::resolve_curve_names(&tls.curve_preferences)?;
        let addr: std::net::SocketAddr = listen
            .parse()
            .map_err(|e| format!("bad listen addr {listen}: {e}"))?;
        // 官方 xhttp/3 只有 splithttp 这一行（QUIC 的 `listening UDP` 不打）。
        log_line(
            LogLevel::Info,
            &format!("transport/internet/splithttp: listening QUIC for XHTTP/3 on {listen}"),
        );
        crate::app::startup::mark_listening();
        let h3_obfs = http_obfs_enabled(ss);
        if let Some(hub) = xhttp_hub.clone() {
            let trusted = Arc::new(
                ss.sockopt
                    .as_ref()
                    .map(|s| s.trusted_x_forwarded_for.clone())
                    .unwrap_or_default(),
            );
            http3::serve_hub(
                addr,
                &cert_path,
                &key_path,
                hub,
                trusted,
                move |stream, peer| {
                    let udp_ctx = udp_ctx.clone();
                    let tcp_ctx = tcp_ctx.clone();
                    let users = users.clone();
                    async move {
                        if let Err(e) = proxy_serve(
                            kind,
                            stream,
                            &users,
                            peer,
                            None,
                            udp_ctx.clone(),
                            h3_obfs,
                            tcp_ctx.clone(),
                        )
                        .await
                        {
                            log_proxy_serve_error(kind, None, &e);
                        }
                    }
                },
                ss.quic_params.as_ref(),
                cert_usage.as_deref(),
                cert_build_chain,
                &curve_groups_h3,
            )
            .await
            .map_err(|e| format!("h3 serve {listen}: {e}"))?;
            return Ok(());
        }
        let trusted = Arc::new(
            ss.sockopt
                .as_ref()
                .map(|s| s.trusted_x_forwarded_for.clone())
                .unwrap_or_default(),
        );
        http3::serve(
            addr,
            &cert_path,
            &key_path,
            trusted,
            move |stream, peer| {
                let udp_ctx = udp_ctx.clone();
                let tcp_ctx = tcp_ctx.clone();
                let users = users.clone();
                async move {
                    if let Err(e) = proxy_serve(
                        kind,
                        stream,
                        &users,
                        peer,
                        None,
                        udp_ctx.clone(),
                        h3_obfs,
                        tcp_ctx.clone(),
                    )
                    .await
                    {
                        log_proxy_serve_error(kind, None, &e);
                    }
                }
            },
            ss.quic_params.as_ref(),
            cert_usage.as_deref(),
            cert_build_chain,
            &curve_groups_h3,
        )
        .await
        .map_err(|e| format!("h3 serve {listen}: {e}"))?;
        return Ok(());
    }

    // hysteria 入站：QUIC(UDP) + HTTP/3 鉴权（`POST hysteria/auth`）+ 流首帧 0x401 的 TCP 中继，
    // 与官方 `transport/internet/hysteria/hub.go` 同构；中继出来的流按本入站协议解析。
    if ss.network.as_deref() == Some("hysteria") {
        let hs = ss
            .hysteria_settings
            .as_ref()
            .ok_or_else(|| "hysteria inbound: hysteriaSettings is required".to_string())?;
        let tls = ss
            .tls_settings
            .as_ref()
            .ok_or_else(|| "hysteria inbound: tlsSettings is required".to_string())?;
        let cert_path = tls
            .certificates
            .first()
            .and_then(|c| c.certificate_file.clone())
            .ok_or_else(|| {
                "hysteria inbound: tlsSettings.certificates[0].certificateFile required".to_string()
            })?;
        let key_path = tls
            .certificates
            .first()
            .and_then(|c| c.key_file.clone())
            .ok_or_else(|| {
                "hysteria inbound: tlsSettings.certificates[0].keyFile required".to_string()
            })?;
        let addr: std::net::SocketAddr = listen
            .parse()
            .map_err(|e| format!("bad listen addr {listen}: {e}"))?;
        let settings = Arc::new(hysteria_server::HysteriaServerSettings {
            auth: hs.auth.clone().unwrap_or_default(),
            users: Vec::new(),
            protocol_mode: false,
            udp_idle: hs.udp_idle_timeout.filter(|v| *v > 0).unwrap_or(60) as u64,
            masquerade: hs.masquerade.clone().unwrap_or_default(),
            cert_file: cert_path,
            key_file: key_path,
            cert_usage: tls.certificates.first().and_then(|c| c.usage.clone()),
            cert_build_chain: tls
                .certificates
                .first()
                .map(|c| c.build_chain)
                .unwrap_or(false),
            curve_groups: crate::transport::peer_verify::resolve_curve_names(
                &tls.curve_preferences,
            )?,
            udp_layers: ss
                .finalmask
                .as_ref()
                .map(|f| finalmask_udp::layers_from_chain(&f.udp))
                .transpose()?
                .unwrap_or_default(),
            cc: crate::quic_cc::plan(ss.finalmask.as_ref().and_then(|f| f.quic_params.as_ref()))
                .unwrap_or_default(),
            quic: ss.finalmask.as_ref().and_then(|f| f.quic_params.clone()),
            filter: maskfilter::from_inbound(inbound, false)?.map(std::sync::Arc::new),
        });
        // 同 `protocol: hysteria`：mask socket 在 listen 阶段建，失败照官方错误链退出。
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
                eprintln!(
                    "Failed to start: app/proxyman/inbound: failed to listen TCP on {} > \
transport/internet: failed to listen on address: {addr} > {inner}",
                    addr.port()
                );
                std::process::exit(255);
            }
        };
        // hysteria 自己建 quic.Transport，不走 proxyman 的 UDP worker，
        // 官方也没有 `listening UDP on` 这一行。
        crate::app::startup::mark_listening();
        let hy_obfs = http_obfs_enabled(ss);
        let on_tcp = {
            let users = users.clone();
            Arc::new(
                move |stream: hysteria_server::QuicStream,
                      peer: std::net::SocketAddr,
                      _email: Option<String>| {
                    let udp_ctx = udp_ctx.clone();
                    let tcp_ctx = tcp_ctx.clone();
                    let users = users.clone();
                    let udp_ctx = udp_ctx.clone();
                    let tcp_ctx = tcp_ctx.clone();
                    tokio::spawn(async move {
                        if let Err(e) = proxy_serve(
                            kind,
                            stream,
                            &users,
                            Some(peer),
                            None,
                            udp_ctx,
                            hy_obfs,
                            tcp_ctx.clone(),
                        )
                        .await
                        {
                            log_proxy_serve_error(kind, None, &e);
                        }
                    });
                },
            )
                as Arc<
                    dyn Fn(hysteria_server::QuicStream, std::net::SocketAddr, Option<String>)
                        + Send
                        + Sync,
                >
        };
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
        .map_err(|e| format!("hysteria serve {listen}: {e}"));
    }

    if ss.network.as_deref() == Some("kcp") {
        let addr: std::net::SocketAddr = listen
            .parse()
            .map_err(|e| format!("bad listen addr {listen}: {e}"))?;
        // 同上：kcp 只有 transport 层的那一行。
        log_line(
            LogLevel::Info,
            &format!("transport/internet/kcp: listening on {listen}"),
        );
        crate::app::startup::mark_listening();
        let http_obfs = http_obfs_enabled(ss);
        let udp_layers = crate::transport::finalmask_udp::layers_from_chain(
            &ss.finalmask
                .as_ref()
                .map(|f| f.udp.clone())
                .unwrap_or_default(),
        )
        .map_err(|e| format!("finalmask.udp: {e}"))?;
        return kcp::serve(
            addr,
            kcp_cfg_from(ss.kcp_settings.as_ref()),
            &udp_layers,
            move |stream, peer| {
                let udp_ctx = udp_ctx.clone();
                let tcp_ctx = tcp_ctx.clone();
                let users = users.clone();
                async move {
                    if let Err(e) = proxy_serve(
                        kind,
                        stream,
                        &users,
                        Some(peer),
                        None,
                        udp_ctx.clone(),
                        http_obfs,
                        tcp_ctx.clone(),
                    )
                    .await
                    {
                        log_proxy_serve_error(kind, None, &e);
                    }
                }
            },
        )
        .await
        .map_err(|e| format!("kcp serve {listen}: {e}"));
    }

    // `network: "xdrive"`：服务端不绑端口，而是轮询对象存储里的 `sessions/` 接受连接。
    if ss.network.as_deref() == Some("xdrive") {
        if !matches!(kind, ProxyKind::Vless) {
            return Err("the xdrive transport can only be used by VLESS".to_string());
        }
        let settings = ss.xdrive_settings.clone();
        log_line(
            LogLevel::Info,
            &format!(
                "transport/internet/xdrive: serving sessions from {:?}",
                settings
                    .as_ref()
                    .and_then(|x| x.remote_folder.clone())
                    .unwrap_or_default()
            ),
        );
        // 官方 `Listener.collectLoop`：长期没人接的 session 目录会被删掉。
        let collect_settings = settings.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::xdrive::collect_idle(collect_settings.as_ref()).await {
                eprintln!("rxray: xdrive collect: {e}");
            }
        });
        let users = users.clone();
        let udp_ctx = udp_ctx.clone();
        let tcp_ctx = tcp_ctx.clone();
        return crate::xdrive::serve(settings.as_ref(), move |conn, session| {
            let users = users.clone();
            let udp_ctx = udp_ctx.clone();
            let tcp_ctx = tcp_ctx.clone();
            tokio::spawn(async move {
                if let Err(e) = proxy_serve(
                    ProxyKind::Vless,
                    conn,
                    &users,
                    None,
                    None,
                    udp_ctx,
                    false,
                    tcp_ctx,
                )
                .await
                {
                    eprintln!("rxray: xdrive session {session}: {e}");
                }
            });
        })
        .await
        .map_err(|e| format!("xdrive serve: {e}"));
    }

    let mask = maskfilter::from_inbound(inbound, true)?;
    // 监听失败按官方错误链（`app/proxyman/inbound: failed to listen TCP on …`）
    let listener =
        crate::app::run::bind_inbound_tcp(&listen, inbound.port.unwrap_or(0), dynamic).await?;
    let _kind_label = match kind {
        ProxyKind::Vless => "vless",
        ProxyKind::Vmess => "vmess",
    };
    log_transport_listening(ss.network.as_deref(), &listen);
    crate::app::startup::mark_listening();
    let local = listener.local_addr().ok();
    let accept_proxy = inbound
        .stream_settings
        .as_ref()
        .and_then(|s| s.sockopt.as_ref())
        .and_then(|s| s.accept_proxy_protocol)
        .unwrap_or(false);
    // xhttp 的 HTTP/2 分帧不能只看配置意图：`security: "tls"` 且没写
    // `tlsSettings.alpn` 时客户端（rxray/官方）不会协商出 h2，实际发的是
    // HTTP/1.1 请求；服务端若仍按 h2 等 preface 会一直挂到超时
    // （rxray 服务端 + rxray 客户端自环必现）。REALITY 不协商 ALPN，沿用配置意图。
    let server_security = ss.security.clone().unwrap_or_default();

    loop {
        let (mut socket, mut peer) =
            match maskfilter::accept_checked(&listener, mask.as_ref()).await {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("rxray: accept error: {e}");
                    continue;
                }
            };
        socket.set_nodelay(true).ok();
        if accept_proxy {
            match sockopt::accept_proxy_header(&mut socket, true).await {
                Ok(Some(real)) => eprintln!("rxray: vless PROXY src {real} (peer {peer})"),
                Ok(None) => {}
                Err(e) => {
                    log_proxy_serve_error(kind, Some(peer), &e);
                    continue;
                }
            }
        }
        let params = params.clone();
        let users = users.clone();
        let xhttp_hub = xhttp_hub.clone();
        let xhttp_cfg = xhttp_cfg.clone();
        let fallbacks = fallbacks.clone();
        // 官方 PROXY 头用的是每条连接的 `LocalAddr()`，监听 0.0.0.0 时会落到真实本地地址。
        let conn_local = socket.local_addr().ok().or(local);
        let udp_ctx = udp_ctx.clone();
        let tcp_ctx = tcp_ctx.clone();
        let server_security = server_security.clone();
        tokio::spawn(async move {
            let http_obfs = params.http_obfs;
            if params.plain {
                if params.xhttp {
                    if let Some(hub) = xhttp_hub.clone() {
                        let peer_slot = Arc::new(std::sync::Mutex::new(peer));
                        let slot = Arc::clone(&peer_slot);
                        let res = hub.handle(socket, &params.trusted_xff, peer, &slot).await;
                        peer = *peer_slot.lock_ok();
                        match res {
                            Ok(Some(s)) => {
                                if let Err(e) = proxy_serve(
                                    kind,
                                    s,
                                    &users,
                                    Some(peer),
                                    conn_local,
                                    udp_ctx.clone(),
                                    http_obfs,
                                    tcp_ctx.clone(),
                                )
                                .await
                                {
                                    log_proxy_serve_error(kind, Some(peer), &e);
                                }
                            }
                            Ok(None) => {}
                            Err(e) => log_xhttp_error(peer, &e),
                        }
                        return;
                    }
                    if params.xhttp_h2 {
                        let trusted = Arc::new(params.trusted_xff.clone());
                        if let Err(e) = http2::serve_streams(
                            socket,
                            trusted,
                            peer,
                            xhttp_cfg.h2_params.clone(),
                            move |s, p| {
                                let udp_ctx = udp_ctx.clone();
                                let tcp_ctx = tcp_ctx.clone();
                                let users = users.clone();
                                async move {
                                    if let Err(e) = proxy_serve(
                                        kind,
                                        s,
                                        &users,
                                        Some(p),
                                        conn_local,
                                        udp_ctx.clone(),
                                        http_obfs,
                                        tcp_ctx.clone(),
                                    )
                                    .await
                                    {
                                        log_proxy_serve_error(kind, Some(p), &e);
                                    }
                                }
                            },
                        )
                        .await
                        {
                            eprintln!("rxray: xhttp/h2 error from {peer}: {e}");
                        }
                        return;
                    }
                    let accepted =
                        xhttp::accept_cfg_with_xff(socket, &xhttp_cfg, &params.trusted_xff, peer)
                            .await;
                    match accepted {
                        Ok((s, p)) => {
                            peer = p;
                            if let Err(e) = proxy_serve(
                                kind,
                                s,
                                &users,
                                Some(peer),
                                conn_local,
                                udp_ctx.clone(),
                                http_obfs,
                                tcp_ctx.clone(),
                            )
                            .await
                            {
                                log_proxy_serve_error(kind, Some(peer), &e);
                            }
                        }
                        Err(e) => log_xhttp_error(peer, &e),
                    }
                    return;
                }
                if let Some(service) = params.grpc.clone() {
                    let service = service.clone();
                    if let Err(e) = grpc::serve_session(socket, service, move |s| {
                        let udp_ctx = udp_ctx.clone();
                        let tcp_ctx = tcp_ctx.clone();
                        let users = users.clone();
                        async move {
                            if let Err(e) = proxy_serve(
                                kind,
                                s,
                                &users,
                                Some(peer),
                                conn_local,
                                udp_ctx.clone(),
                                http_obfs,
                                tcp_ctx.clone(),
                            )
                            .await
                            {
                                log_proxy_serve_error(kind, None, &e);
                            }
                        }
                    })
                    .await
                    {
                        log_grpc_error(peer, &e);
                    }
                    return;
                }
                let wcfg = params.ws.clone();
                let plain_tcp_masks = params.tcp_masks.clone();
                let plain_ws = params.ws.is_none() && params.httpupgrade.is_none();
                let upgrade = params.httpupgrade.clone();
                // `finalmask.tcp` 在这条裸 TCP 路径上也要生效（官方在 transport/internet
                // 层包 conn，裸入站与 TLS 入站同等对待），先过链再做 ws/httpupgrade。
                let serve_raw = |socket: tls13_server::MaskedStream, wcfg: Option<ws::WsConfig>| async move {
                    match wcfg {
                        Some(_cfg) if upgrade.is_some() => {
                            let hu_path = upgrade.clone().unwrap_or_else(|| "/".to_string());
                            match ws::accept_httpupgrade_with_xff(
                                socket,
                                &hu_path,
                                &params.trusted_xff,
                                peer,
                            )
                            .await
                            {
                                Ok((s, p)) => {
                                    peer = p;
                                    if let Err(e) = proxy_serve(
                                        kind,
                                        s,
                                        &users,
                                        Some(peer),
                                        conn_local,
                                        udp_ctx.clone(),
                                        http_obfs,
                                        tcp_ctx.clone(),
                                    )
                                    .await
                                    {
                                        log_proxy_serve_error(kind, Some(peer), &e);
                                    }
                                }
                                Err(e) => log_httpupgrade_error(&e),
                            }
                        }
                        Some(cfg) => {
                            match ws::accept_with_xff(socket, &cfg, &params.trusted_xff, peer).await
                            {
                                Ok((s, p)) => {
                                    peer = p;
                                    if let Err(e) = proxy_serve(
                                        kind,
                                        s,
                                        &users,
                                        Some(peer),
                                        conn_local,
                                        udp_ctx.clone(),
                                        http_obfs,
                                        tcp_ctx.clone(),
                                    )
                                    .await
                                    {
                                        log_proxy_serve_error(kind, Some(peer), &e);
                                    }
                                }
                                Err(e) => log_ws_handshake_error(&e),
                            }
                        }
                        None => {
                            if let Err(e) = proxy_serve(
                                kind,
                                socket,
                                &users,
                                Some(peer),
                                conn_local,
                                udp_ctx.clone(),
                                http_obfs,
                                tcp_ctx.clone(),
                            )
                            .await
                            {
                                log_proxy_serve_error(kind, Some(peer), &e);
                            }
                        }
                    }
                };
                let mask_addrs = tls13_server::MaskAddrs {
                    local: socket.local_addr().ok(),
                    remote: socket.peer_addr().ok(),
                };
                // 官方 `isDrain` 判的是交给协议层的 conn 类型：被 finalmask 或 ws 包过
                // 就不再是 `*net.TCPConn`，vmess 的认证失败 drain 不生效。
                let is_plain_tcp = plain_tcp_masks.is_empty() && plain_ws;
                match tls13_server::apply_in_tcp_masks(socket, &plain_tcp_masks, mask_addrs).await {
                    Ok(s) => {
                        crate::drain::PLAIN_TCP
                            .scope(is_plain_tcp, serve_raw(s, wcfg))
                            .await
                    }
                    Err(e) => eprintln!("rxray: finalmask tcp error from {peer}: {e}"),
                }
                return;
            }
            let addrs = tls13_server::MaskAddrs {
                local: socket.local_addr().ok(),
                remote: socket.peer_addr().ok(),
            };
            match tls13_server::accept_with_addrs(socket, &params, addrs).await {
                Ok(tls13_server::Accepted::Proxy(stream)) => {
                    // 与出站侧 `native_tls_h2` 同一口径：TLS 看协商值，REALITY 沿用配置。
                    let xhttp_h2 = crate::app::transport::server_xhttp_h2(
                        params.xhttp_h2,
                        server_security.as_str(),
                        stream.alpn(),
                    );
                    if params.xhttp {
                        if let Some(hub) = xhttp_hub.clone() {
                            if xhttp_h2 {
                                let users_h2 = users.clone();
                                let trusted = Arc::new(params.trusted_xff.clone());
                                if let Err(e) =
                                    http2::serve_session(stream, hub, trusted, peer, move |s, p| {
                                        let udp_ctx = udp_ctx.clone();
                                        let tcp_ctx = tcp_ctx.clone();
                                        let users = users_h2.clone();
                                        async move {
                                            if let Err(e) = proxy_serve(
                                                kind,
                                                s,
                                                &users,
                                                Some(p),
                                                conn_local,
                                                udp_ctx.clone(),
                                                http_obfs,
                                                tcp_ctx.clone(),
                                            )
                                            .await
                                            {
                                                log_proxy_serve_error(kind, None, &e);
                                            }
                                        }
                                    })
                                    .await
                                {
                                    eprintln!("rxray: xhttp/h2 dispatcher error from {peer}: {e}");
                                }
                            } else {
                                let peer_slot = Arc::new(std::sync::Mutex::new(peer));
                                let slot = Arc::clone(&peer_slot);
                                let res =
                                    hub.handle(stream, &params.trusted_xff, peer, &slot).await;
                                peer = *peer_slot.lock_ok();
                                match res {
                                    Ok(Some(s)) => {
                                        if let Err(e) = proxy_serve(
                                            kind,
                                            s,
                                            &users,
                                            Some(peer),
                                            conn_local,
                                            udp_ctx.clone(),
                                            http_obfs,
                                            tcp_ctx.clone(),
                                        )
                                        .await
                                        {
                                            log_proxy_serve_error(kind, Some(peer), &e);
                                        }
                                    }
                                    Ok(None) => {}
                                    Err(e) => log_xhttp_error(peer, &e),
                                }
                            }
                            return;
                        }
                        if xhttp_h2 {
                            let trusted = Arc::new(params.trusted_xff.clone());
                            if let Err(e) = http2::serve_streams(
                                stream,
                                trusted,
                                peer,
                                xhttp_cfg.h2_params.clone(),
                                move |s, p| {
                                    let udp_ctx = udp_ctx.clone();
                                    let tcp_ctx = tcp_ctx.clone();
                                    let users = users.clone();
                                    async move {
                                        if let Err(e) = proxy_serve(
                                            kind,
                                            s,
                                            &users,
                                            Some(p),
                                            conn_local,
                                            udp_ctx.clone(),
                                            http_obfs,
                                            tcp_ctx.clone(),
                                        )
                                        .await
                                        {
                                            log_proxy_serve_error(kind, Some(p), &e);
                                        }
                                    }
                                },
                            )
                            .await
                            {
                                eprintln!("rxray: xhttp/h2 error from {peer}: {e}");
                            }
                            return;
                        }
                        let accepted = xhttp::accept_cfg_with_xff(
                            stream,
                            &xhttp_cfg,
                            &params.trusted_xff,
                            peer,
                        )
                        .await;
                        match accepted {
                            Ok((s, p)) => {
                                peer = p;
                                if let Err(e) = proxy_serve(
                                    kind,
                                    s,
                                    &users,
                                    Some(peer),
                                    conn_local,
                                    udp_ctx.clone(),
                                    http_obfs,
                                    tcp_ctx.clone(),
                                )
                                .await
                                {
                                    log_proxy_serve_error(kind, Some(peer), &e);
                                }
                            }
                            Err(e) => log_xhttp_error(peer, &e),
                        }
                        return;
                    }
                    if let Some(service) = params.grpc.clone() {
                        let service = service.clone();
                        if let Err(e) = grpc::serve_session(stream, service, move |s| {
                            let udp_ctx = udp_ctx.clone();
                            let tcp_ctx = tcp_ctx.clone();
                            let users = users.clone();
                            async move {
                                if let Err(e) = proxy_serve(
                                    kind,
                                    s,
                                    &users,
                                    Some(peer),
                                    conn_local,
                                    udp_ctx.clone(),
                                    http_obfs,
                                    tcp_ctx.clone(),
                                )
                                .await
                                {
                                    log_proxy_serve_error(kind, None, &e);
                                }
                            }
                        })
                        .await
                        {
                            log_grpc_error(peer, &e);
                        }
                        return;
                    }
                    if let Some(wcfg) = params.ws.clone() {
                        match ws::accept_with_xff(stream, &wcfg, &params.trusted_xff, peer).await {
                            Ok((s, p)) => {
                                peer = p;
                                if let Err(e) = proxy_serve(
                                    kind,
                                    s,
                                    &users,
                                    Some(peer),
                                    conn_local,
                                    udp_ctx.clone(),
                                    http_obfs,
                                    tcp_ctx.clone(),
                                )
                                .await
                                {
                                    log_proxy_serve_error(kind, Some(peer), &e);
                                }
                            }
                            Err(e) => log_ws_handshake_error(&e),
                        }
                        return;
                    }
                    let sni_of = stream.sni().map(|s| s.to_string());
                    let alpn_of = stream.alpn().map(|s| s.to_string());
                    let res = match kind {
                        ProxyKind::Vless => {
                            vless_server::serve_with_fallback(
                                stream,
                                &users,
                                &fallbacks,
                                sni_of.as_deref(),
                                alpn_of.as_deref(),
                                Some(peer),
                                conn_local,
                                udp_ctx.clone(),
                                tcp_ctx.clone(),
                            )
                            .await
                        }
                        ProxyKind::Vmess => {
                            proxy_serve(
                                kind,
                                stream,
                                &users,
                                Some(peer),
                                conn_local,
                                udp_ctx.clone(),
                                http_obfs,
                                tcp_ctx.clone(),
                            )
                            .await
                        }
                    };
                    if let Err(e) = res {
                        // vless 的读请求失败已在 `vless_server::serve` 里按官方文案打过 Info 行
                        // （那里知道 peer，能拼 `invalid request from <peer>`），这里只管 vmess。
                        if matches!(kind, ProxyKind::Vmess) {
                            log_inbound_connection_end(Some("proxy/vmess/inbound"), &e.to_string());
                        }
                    }
                }
                Ok(tls13_server::Accepted::Fallback) => {}
                Err(e) => eprintln!("rxray: handshake error from {peer}: {e}"),
            }
        });
    }
}
