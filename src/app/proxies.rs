//! 出站实例构建。

#![allow(unused_imports)]

use crate::*;

/// 构建 vless/vmess/trojan/shadowsocks 出站；客户端路径与 trojan 服务端 UDP 转发共用。
pub(crate) fn build_proxies(cfg: &Config) -> Result<Vec<std::sync::Arc<ProxyOut>>, String> {
    let _proxies: Vec<std::sync::Arc<ProxyOut>> = Vec::new();
    let mut proxies: Vec<std::sync::Arc<ProxyOut>> = Vec::new();
    for ob in &cfg.outbounds {
        let is_trojan = ob.protocol == "trojan";
        let is_ss = ob.protocol == "shadowsocks";
        let is_vmess = ob.protocol == "vmess";
        let is_vless = ob.protocol == "vless";
        if ob.protocol != "vless" && !is_trojan && !is_ss && !is_vmess {
            continue;
        }
        let tag = ob
            .tag
            .clone()
            .unwrap_or_else(|| format!("proxy{}", proxies.len()));
        let mut vnexts = Vec::new();
        let mut trojan_password = None;
        let mut ss_server = None;
        if is_ss {
            let st = ob.settings.clone().unwrap_or_default();
            let srv = out_servers(&st)
                .into_iter()
                .next()
                .ok_or_else(|| format!("outbound {tag}: shadowsocks needs settings.servers"))?;
            let method = srv
                .method
                .as_deref()
                .and_then(SsMethod::parse)
                .ok_or_else(|| format!("outbound {tag}: unsupported shadowsocks method"))?;
            ss_server = Some((
                format!(
                    "{}:{}",
                    srv.address.clone().unwrap_or_default(),
                    srv.port.unwrap_or(0)
                ),
                method,
                srv.password.clone().unwrap_or_default(),
            ));
        }
        let mut vmess_security = None;
        let mut vmess_experiments: Option<String> = None;
        if is_vmess {
            vmess_experiments = ob
                .settings
                .as_ref()
                .and_then(|s| s.vnext.as_ref())
                .and_then(|l| l.first())
                .and_then(|v| v.users.first())
                .and_then(|u| u.experiments.clone());
            let security = ob
                .settings
                .as_ref()
                .and_then(|s| s.vnext.as_ref())
                .and_then(|l| l.first())
                .and_then(|v| v.users.first())
                .and_then(|u| u.security.as_deref())
                .unwrap_or("auto");
            vmess_security = Some(match security {
                // xray >= 26.x 从线上枚举里删掉了 NONE/ZERO，并把
                // `none` 升级成 aes-128-gcm；这里照此处理。
                "none" | "zero" | "auto" => crate::vmess::SEC_AES128_GCM,
                "aes-128-gcm" => crate::vmess::SEC_AES128_GCM,
                "chacha20-poly1305" => crate::vmess::SEC_CHACHA20,
                _ => crate::vmess::SEC_AES128_GCM,
            });
        }
        if is_trojan {
            for srv in out_servers(&ob.settings.clone().unwrap_or_default()) {
                vnexts.push(VnextClient {
                    server: format!(
                        "{}:{}",
                        srv.address.clone().unwrap_or_default(),
                        srv.port.unwrap_or(0)
                    ),
                    uuid: [0u8; 16],
                    flow: String::new(),
                    enc: None,
                });
                trojan_password = Some(srv.password.clone().unwrap_or_default());
            }
        }
        let vnext_list = ob.settings.as_ref().and_then(|s| s.vnext.as_ref());
        if let Some(list) = vnext_list {
            for vnext in list {
                let Some(user) = vnext.users.first() else {
                    continue;
                };
                let uuid = parse_uuid(&user.id)?;
                let enc = if is_vless {
                    user.encryption
                        .as_deref()
                        .filter(|e| !e.is_empty() && *e != "none")
                        .and_then(|e| {
                            parse_vless_enc(e, user.xor_mode, user.seconds, user.padding.as_deref())
                        })
                } else {
                    None
                };
                vnexts.push(VnextClient {
                    server: format!(
                        "{}:{}",
                        vnext.address.clone().unwrap_or_default(),
                        vnext.port
                    ),
                    uuid,
                    flow: user.flow.clone(),
                    enc,
                });
            }
        }
        // 官方 vless/vmess outbound 也接受扁平写法（v2rayN 生成的就是扁平形态），
        // `settings.address/port/id` 等价于单条 vnext + 单用户。
        if vnexts.is_empty() && (is_vless || is_vmess) {
            if let (Some(addr), Some(p), Some(id)) = (
                ob.settings
                    .as_ref()
                    .and_then(|s| s.address.as_ref().and_then(|a| a.text())),
                ob.settings.as_ref().and_then(|s| s.port),
                ob.settings.as_ref().and_then(|s| s.id.clone()),
            ) {
                let flow = ob
                    .settings
                    .as_ref()
                    .and_then(|s| s.flow.clone())
                    .unwrap_or_default();
                let enc = if is_vless {
                    ob.settings
                        .as_ref()
                        .and_then(|s| s.encryption.as_deref())
                        .filter(|e| !e.is_empty() && *e != "none")
                        .and_then(|e| parse_vless_enc(e, None, None, None))
                } else {
                    None
                };
                vnexts.push(VnextClient {
                    server: format!("{addr}:{p}"),
                    uuid: parse_uuid(&id)?,
                    flow,
                    enc,
                });
                if is_vmess {
                    vmess_security = Some(crate::vmess::SEC_AES128_GCM);
                }
            }
        }
        if vnexts.is_empty() && ss_server.is_none() {
            return Err(format!("outbound {tag}: missing settings.vnext/servers"));
        }
        let stream_settings = ob.stream_settings.clone();
        if let Some(x) = stream_settings
            .as_ref()
            .and_then(|s| s.xhttp_settings.as_ref())
            .and_then(|x| x.xmux.as_ref())
        {
            if x.max_connections.map(|r| r.to).unwrap_or(0) > 0
                && x.max_concurrency.map(|r| r.to).unwrap_or(0) > 0
            {
                return Err(
                    "xhttp: maxConnections cannot be specified together with maxConcurrency"
                        .to_string(),
                );
            }
        }
        // 官方 `MuxConfig.Build`：Concurrency < 0 完全关闭 mux；0 视作默认 8。
        let mux_concurrency_raw = ob.mux.as_ref().and_then(|m| m.concurrency).unwrap_or(8);
        let mux_enabled =
            ob.mux.as_ref().map(|m| m.enabled).unwrap_or(false) && mux_concurrency_raw > 0;
        let mux_concurrency = if mux_concurrency_raw > 0 {
            mux_concurrency_raw as usize
        } else {
            8
        };
        // VLESS 出站的 `settings.reverse.tag`：bridge 端。主动向 portal 建反向通道，
        // 并在本地表现为一个入口（收到的子流按目标地址在本机分发）。
        if is_vless {
            if let Some(rtag) = ob
                .settings
                .as_ref()
                .and_then(|s| s.reverse.as_ref())
                .and_then(|r| r.tag.clone())
            {
                if let Some(v) = vnexts.first() {
                    crate::app::reverse::spawn_bridge(crate::app::reverse::BridgeSpec {
                        tag: rtag,
                        server: v.server.clone(),
                        uuid: v.uuid,
                        flow: if v.flow.is_empty() {
                            None
                        } else {
                            Some(v.flow.clone())
                        },
                        ss: stream_settings.clone().unwrap_or_default(),
                        via: None,
                    });
                }
            }
        }
        proxies.push(std::sync::Arc::new(ProxyOut {
            tag,
            vnexts,
            ss: stream_settings,
            mux_enabled,
            mux_concurrency,
            next: std::sync::atomic::AtomicUsize::new(0),
            inflight: std::sync::atomic::AtomicUsize::new(0),
            rtt_ms: std::sync::atomic::AtomicU32::new(u32::MAX),
            trojan_password,
            ss_server,
            vmess_security,
            vmess_experiments,
        }));
    }
    Ok(proxies)
}
