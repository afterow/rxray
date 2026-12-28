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
        let is_socks = ob.protocol == "socks";
        if ob.protocol != "vless" && !is_trojan && !is_ss && !is_vmess && !is_socks {
            continue;
        }
        let tag = ob
            .tag
            .clone()
            .unwrap_or_else(|| format!("proxy{}", proxies.len()));
        let mut vnexts = Vec::new();
        let mut trojan_password = None;
        let mut ss_server = None;
        let mut socks_server = None;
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
        if is_socks {
            let st = ob.settings.clone().unwrap_or_default();
            let srv = out_servers(&st)
                .into_iter()
                .next()
                .ok_or_else(|| format!("outbound {tag}: socks needs settings.servers"))?;
            let user = srv.users.first().and_then(|u| u.user.clone());
            let pass = srv.users.first().and_then(|u| u.pass.clone());
            socks_server = Some((
                format!(
                    "{}:{}",
                    srv.address.clone().unwrap_or_default(),
                    srv.port.unwrap_or(0)
                ),
                user,
                pass,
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
        if vnexts.is_empty() && ss_server.is_none() && socks_server.is_none() {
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
        // v26.12.22：出站顶层 `mux`（enabled/concurrency/xudpConcurrency）整套失效，
        // 只剩 `settings.multiplex` 的连接池参数；且只有 vless/vmess 的
        // `OutboundConfig` 带 `multiplex` 字段，其它协议写了也不认。
        let is_mux_proto = matches!(ob.protocol.as_str(), "vless" | "vmess");
        let mp = if is_mux_proto {
            ob.settings.as_ref().and_then(|s| s.multiplex.as_ref())
        } else {
            None
        };
        // 官方 `multiplex.NewClient`：`network == "xdrive"` 时无条件建 TCP 池，
        // 并把 maxInnerConns 抬到至少 128、maxReuseTimes 固定 65535。
        let xdrive_carrier =
            stream_settings.as_ref().and_then(|s| s.network.as_deref()) == Some("xdrive");
        let tcp_inner = mp.and_then(|m| m.tcp_inner_conns());
        let mux_enabled = tcp_inner.is_some() || xdrive_carrier;
        let mux_concurrency = if xdrive_carrier {
            tcp_inner.unwrap_or(0).max(128) as usize
        } else {
            tcp_inner.unwrap_or(0) as usize
        };
        let udp443 = mp
            .and_then(|m| m.xudp_proxy_udp_443.clone())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "reject".to_string());
        // `xudpMaxInnerConns` 为 0 表示不开 UDP 池（UDP 退回走 TCP 池）。
        let xudp_concurrency = mp
            .and_then(|m| m.udp_inner_conns())
            .map(|v| v as usize)
            .unwrap_or(0);
        // 官方 `ClientStrategy.MaxReuseTimes`：一条载波累计承载这么多个会话后不再复用
        // （`ClientWorker.TryAdmit` 用 `count >= MaxReuseTimes` 拒绝，池子于是新建载波）；
        // 0 表示不限。xdrive 载波固定 65535。
        let reuse_times: u32 = if xdrive_carrier {
            65535
        } else {
            mp.and_then(|m| m.max_reuse_times).unwrap_or(0).max(0) as u32
        };
        let xudp_reuse_times: u32 =
            mp.and_then(|m| m.xudp_max_reuse_times).unwrap_or(0).max(0) as u32;
        proxies.push(std::sync::Arc::new(ProxyOut {
            tag,
            vnexts,
            ss: stream_settings,
            mux_enabled,
            mux_concurrency,
            udp443,
            xudp_concurrency,
            max_reuse_times: reuse_times,
            xudp_max_reuse_times: xudp_reuse_times,
            next: std::sync::atomic::AtomicUsize::new(0),
            inflight: std::sync::atomic::AtomicUsize::new(0),
            rtt_ms: std::sync::atomic::AtomicU32::new(u32::MAX),
            trojan_password,
            ss_server,
            socks_server,
            vmess_security,
            vmess_experiments,
            udp_via: None,
        }));
    }
    Ok(proxies)
}

#[cfg(test)]
mod tests {
    use super::*;

    const UUID: &str = "11111111-2222-3333-4444-555555555555";

    fn cfg(json: &str) -> crate::config::Config {
        serde_json::from_str(json).expect("测试配置应可反序列化")
    }

    fn build(json: &str) -> Vec<std::sync::Arc<ProxyOut>> {
        build_proxies(&cfg(json)).expect("应成功构建出站")
    }

    fn build_err(json: &str) -> String {
        build_proxies(&cfg(json)).err().expect("应构建失败")
    }

    #[test]
    fn unsupported_protocols_are_skipped() {
        let out = build(
            r#"{"outbounds":[
            {"tag":"d","protocol":"freedom","settings":{}},
            {"tag":"b","protocol":"blackhole","settings":{}},
            {"tag":"dns","protocol":"dns","settings":{}}
        ]}"#,
        );
        assert!(out.is_empty());
    }

    #[test]
    fn vless_vnext_built_with_tag_and_uuid() {
        let out = build(&format!(
            r#"{{"outbounds":[{{"tag":"vl","protocol":"vless","settings":{{"vnext":[{{
                "address":"1.2.3.4","port":443,
                "users":[{{"id":"{UUID}","flow":"xtls-rprx-vision"}}]
            }}]}}}}]}}"#
        ));
        assert!(out.len() == 1, "应构建 1 个出站");
        let p = &out[0];
        assert_eq!(p.tag, "vl");
        assert_eq!(p.vnexts.len(), 1);
        let v = &p.vnexts[0];
        assert_eq!(v.server, "1.2.3.4:443");
        assert_eq!(v.uuid, parse_uuid(UUID).unwrap());
        assert_eq!(v.flow, "xtls-rprx-vision");
        assert!(v.enc.is_none());
    }

    #[test]
    fn missing_tag_auto_names_proxy_index() {
        let out = build(
            r#"{"outbounds":[
            {"protocol":"vless","settings":{"vnext":[{"address":"a","port":1,"users":[{"id":"11111111-2222-3333-4444-555555555555"}]}]}},
            {"protocol":"vless","settings":{"vnext":[{"address":"b","port":2,"users":[{"id":"11111111-2222-3333-4444-555555555555"}]}]}}
        ]}"#,
        );
        assert_eq!(out[0].tag, "proxy0");
        assert_eq!(out[1].tag, "proxy1");
    }

    #[test]
    fn vless_flat_address_id_form() {
        let out = build(&format!(
            r#"{{"outbounds":[{{"tag":"flat","protocol":"vless","settings":{{
                "address":"5.6.7.8","port":8443,"id":"{UUID}","flow":"xtls-rprx-vision"
            }}}}]}}"#
        ));
        assert!(out.len() == 1, "应构建 1 个出站");
        assert_eq!(out[0].vnexts.len(), 1);
        assert_eq!(out[0].vnexts[0].server, "5.6.7.8:8443");
        assert_eq!(out[0].vnexts[0].uuid, parse_uuid(UUID).unwrap());
        assert_eq!(out[0].vnexts[0].flow, "xtls-rprx-vision");
    }

    #[test]
    fn vless_missing_any_server_errors() {
        let err = build_err(r#"{"outbounds":[{"tag":"x","protocol":"vless","settings":{}}]}"#);
        assert!(
            err.contains("missing settings.vnext/servers"),
            "实际: {err}"
        );
    }

    #[test]
    fn shadowsocks_server_built_with_method() {
        let out = build(
            r#"{"outbounds":[{"tag":"ss","protocol":"shadowsocks","settings":{
            "servers":[{"address":"ss.example","port":8388,"method":"aes-256-gcm","password":"pw"}]
        }}]}"#,
        );
        assert!(out.len() == 1, "应构建 1 个出站");
        let (server, method, password) = out[0].ss_server.as_ref().expect("ss_server");
        assert_eq!(server, "ss.example:8388");
        assert!(matches!(method, SsMethod::Legacy(_)));
        assert_eq!(password, "pw");
    }

    #[test]
    fn shadowsocks_unsupported_method_errors() {
        let err = build_err(
            r#"{"outbounds":[{"tag":"ss","protocol":"shadowsocks","settings":{
            "servers":[{"address":"a","port":1,"method":"bogus-method","password":"p"}]
        }}]}"#,
        );
        assert!(
            err.contains("unsupported shadowsocks method"),
            "实际: {err}"
        );
    }

    #[test]
    fn shadowsocks_empty_settings_never_reaches_method() {
        // 26.12.22 的空 shadowsocks 出站在配置校验阶段就报 `Invalid Shadowsocks port.`
        // （见 `validate` 的同名测试），所以这一层的 method 兜底永远到不了；这里只锁住
        // 「不会因为 method 缺失而 panic」这一事实。
        let err =
            build_err(r#"{"outbounds":[{"tag":"ss","protocol":"shadowsocks","settings":{}}]}"#);
        assert!(
            err.contains("unsupported shadowsocks method"),
            "实际: {err}"
        );
    }

    #[test]
    fn socks_server_extracts_credentials() {
        let out = build(
            r#"{"outbounds":[{"tag":"sk","protocol":"socks","settings":{
            "servers":[{"address":"sock.example","port":1080,"users":[{"user":"u","pass":"p"}]}]
        }}]}"#,
        );
        let (server, user, pass) = out[0].socks_server.as_ref().expect("socks_server");
        assert_eq!(server, "sock.example:1080");
        assert_eq!(user.as_deref(), Some("u"));
        assert_eq!(pass.as_deref(), Some("p"));
    }

    #[test]
    fn vmess_security_mapping() {
        let mk = |sec: &str| -> Vec<std::sync::Arc<ProxyOut>> {
            build(&format!(
                r#"{{"outbounds":[{{"tag":"vm","protocol":"vmess","settings":{{"vnext":[{{
                    "address":"a","port":1,"users":[{{"id":"{UUID}","security":"{sec}"}}]
                }}]}}}}]}}"#
            ))
        };
        assert_eq!(
            mk("none")[0].vmess_security,
            Some(crate::vmess::SEC_AES128_GCM)
        );
        assert_eq!(
            mk("zero")[0].vmess_security,
            Some(crate::vmess::SEC_AES128_GCM)
        );
        assert_eq!(
            mk("auto")[0].vmess_security,
            Some(crate::vmess::SEC_AES128_GCM)
        );
        assert_eq!(
            mk("aes-128-gcm")[0].vmess_security,
            Some(crate::vmess::SEC_AES128_GCM)
        );
        assert_eq!(
            mk("chacha20-poly1305")[0].vmess_security,
            Some(crate::vmess::SEC_CHACHA20)
        );
        assert_eq!(
            mk("unknown-cipher")[0].vmess_security,
            Some(crate::vmess::SEC_AES128_GCM)
        );
    }

    #[test]
    fn trojan_builds_vnext_and_password() {
        let out = build(
            r#"{"outbounds":[{"tag":"tj","protocol":"trojan","settings":{
            "servers":[{"address":"tj.example","port":443,"password":"tpw"}]
        }}]}"#,
        );
        assert!(out.len() == 1, "应构建 1 个出站");
        assert_eq!(out[0].vnexts.len(), 1);
        assert_eq!(out[0].vnexts[0].server, "tj.example:443");
        assert_eq!(out[0].vnexts[0].uuid, [0u8; 16]);
        assert_eq!(out[0].trojan_password.as_deref(), Some("tpw"));
    }

    #[test]
    fn xhttp_max_connections_and_concurrency_conflict() {
        let err = build_err(
            r#"{"outbounds":[{"tag":"x","protocol":"vless","settings":{
            "vnext":[{"address":"a","port":1,"users":[{"id":"11111111-2222-3333-4444-555555555555"}]}]
        },"streamSettings":{"xhttpSettings":{"xmux":{"maxConnections":4,"maxConcurrency":8}}}}]}"#,
        );
        assert!(
            err.contains("maxConnections cannot be specified together with maxConcurrency"),
            "实际: {err}"
        );
    }

    #[test]
    fn mux_enabled_and_concurrency_normalization() {
        // v26.12.22：出站顶层 `mux` 已失效，mux 池参数只在
        // `settings.multiplex`（vless/vmess 才有），并且只有正数 maxInnerConns 才开池；
        // 传输是 xdrive 时无条件建 TCP 池且并发至少 128。
        let mk = |multiplex: &str, network: &str| -> (bool, usize) {
            let out = build(&format!(
                r#"{{"outbounds":[{{"tag":"m","protocol":"vless","settings":{{
                    "address":"a","port":1,"id":"{UUID}","multiplex":{multiplex}
                }},"streamSettings":{{"network":"{network}"}}}}]}}"#
            ));
            (out[0].mux_enabled, out[0].mux_concurrency)
        };
        // 缺省 / 0 / 负数都不开池。
        assert_eq!(mk("{}", "tcp"), (false, 0));
        assert_eq!(mk(r#"{"maxInnerConns":0}"#, "tcp"), (false, 0));
        assert_eq!(mk(r#"{"maxInnerConns":8}"#, "tcp"), (true, 8));
        // xdrive 载波无条件开池，且抬到至少 128。
        assert_eq!(mk("{}", "xdrive"), (true, 128));
        assert_eq!(mk(r#"{"maxInnerConns":8}"#, "xdrive"), (true, 128));
        assert_eq!(mk(r#"{"maxInnerConns":256}"#, "xdrive"), (true, 256));
    }

    #[test]
    fn mixed_protocols_keep_order() {
        let out = build(
            r#"{"outbounds":[
            {"tag":"v","protocol":"vless","settings":{"vnext":[{"address":"a","port":1,"users":[{"id":"11111111-2222-3333-4444-555555555555"}]}]}},
            {"tag":"s","protocol":"shadowsocks","settings":{"servers":[{"address":"b","port":2,"method":"aes-256-gcm","password":"p"}]}},
            {"tag":"k","protocol":"socks","settings":{"servers":[{"address":"c","port":3,"users":[{"user":"u","pass":"p"}]}]}},
            {"tag":"t","protocol":"trojan","settings":{"servers":[{"address":"d","port":4,"password":"p"}]}},
            {"tag":"m","protocol":"vmess","settings":{"vnext":[{"address":"e","port":5,"users":[{"id":"11111111-2222-3333-4444-555555555555"}]}]}}
        ]}"#,
        );
        let tags: Vec<&str> = out.iter().map(|p| p.tag.as_str()).collect();
        assert_eq!(tags, ["v", "s", "k", "t", "m"]);
    }
}
