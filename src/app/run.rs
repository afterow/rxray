//! 运行期总装配：从配置到各入站监听任务。

#![allow(unused_imports)]

use crate::*;

/// `freedom` 内置默认规则（封禁私网）作用的入站，按**运行期 tag** 收集。
/// 官方判定依据是 `session.Inbound.Name`（协议名）；本仓路由侧只有入站 tag，
/// 因此这里把「协议属于代理类」翻译成「该入站实际会用的 tag」。
pub(crate) fn proxy_inbound_tags(cfg: &Config) -> Vec<String> {
    cfg.inbounds
        .iter()
        .filter(|i| {
            !matches!(
                finalrule::default_rule_for_tag(&i.protocol),
                finalrule::DefaultRule::None
            )
        })
        .map(|i| {
            i.tag
                .clone()
                .unwrap_or_else(|| inbound_default_tag(&i.protocol).to_string())
        })
        .collect()
}

/// 各代理入站服务端在用户没写 `tag` 时实际使用的运行期 tag。
/// 官方没有这个 tag，把它对齐成服务端真实取值，`proxy_inbound_tags` 才能反查到入站。
pub(crate) fn inbound_default_tag(protocol: &str) -> &'static str {
    match protocol {
        // `inbounds.rs::run_trojan_server`（trojan / hysteria / masque 共用）
        "trojan" | "hysteria" | "masque" => "trojan",
        // `run()` 里 shadowsocks 分支
        "shadowsocks" => "in",
        // vless / vmess（`runserver.rs`）缺省为空 tag
        _ => "",
    }
}

pub(crate) async fn run(cfg: Config, raw_cfg: Option<serde_json::Value>) -> Result<(), String> {
    if let Some(e) = vless_encryption_startup_check(&cfg) {
        return Err(e);
    }
    // `XRAY_BROWSER_DIALER`：与官方 `browser_dialer` 的 init 一样在启动期起来，
    // 之后所有 ws 出站的拨号都转交页面里的浏览器。
    crate::transport::browser_dialer::init_from_env();
    stats::configure(&cfg);
    // `/debug/vars`（v2rayN 的流量显示）由 `app::boot` 在启动期绑定并拉起
    // （listen 失败是致命错误，见 `boot::start_metrics`），这里不再重复启动。
    // Stats gRPC（`xray api statsquery`）在客户端与服务端
    // 配置下都可用 —— 官方把它当作通用能力，而不是仅服务端路径。
    //
    // 两种写法都支持：
    // 1. rxray 扩展 `api.listen`（一个地址直接起 gRPC）；
    // 2. 官方写法 —— `dokodemo-door` 入站 + routing 规则把它的流量指到 `api` tag
    //    （`api.tag`，缺省 "api"）。官方靠 `app/api` 注册的同名 handler 接管连接，
    //    rxray 之前没有这个 handler，官方标准配置跑起来 api 是静默不生效的。
    let api_state = cfg.api.as_ref().map(|_| {
        let state = std::sync::Arc::new(api::ApiState::from_raw(raw_cfg.as_ref()));
        // api 入站先于 `Ctx` 开始服务，告诉它「`Ctx` 后面会来」，启动瞬间的
        // `TestRoute` 才不会被当成「没有路由信息」直接拒掉。
        state.mark_ctx_expected();
        state
    });
    let api_tag = cfg
        .api
        .as_ref()
        .and_then(|a| a.tag.clone())
        .unwrap_or_else(|| "api".to_string());
    let mut api_gateways: Vec<(String, String)> = Vec::new();
    if cfg.api.is_some() {
        let rules = cfg
            .routing
            .as_ref()
            .map(|r| r.rules.as_slice())
            .unwrap_or(&[]);
        for inb in &cfg.inbounds {
            if !matches!(inb.protocol.as_str(), "dokodemo-door" | "tunnel") {
                continue;
            }
            let tag = inb.tag.clone().unwrap_or_else(|| "in".to_string());
            let hit = rules.iter().any(|rule| {
                rule.outbound_tag.as_deref() == Some(api_tag.as_str())
                    && rule
                        .inbound_tag
                        .as_ref()
                        .is_none_or(|tags| tags.contains(&tag))
            });
            if hit {
                let host = inb.listen.clone().unwrap_or_else(|| "0.0.0.0".to_string());
                api_gateways.push((
                    tag,
                    crate::sockopt::join_host_port(&host, inb.port.unwrap_or(0)),
                ));
            }
        }
    }
    if let (Some(state), Some(listen)) = (
        api_state.clone(),
        cfg.api.as_ref().and_then(|a| a.listen.clone()),
    ) {
        tokio::spawn(async move {
            if let Err(e) = api::serve(&listen, state).await {
                eprintln!("rxray: stats api: {e}");
            }
        });
    }
    for (_tag, listen) in &api_gateways {
        let Some(state) = api_state.clone() else {
            break;
        };
        let listen = listen.clone();
        tokio::spawn(async move {
            if let Err(e) = api::serve(&listen, state).await {
                eprintln!("rxray: stats api: {e}");
            }
        });
    }

    // 服务端中继路径直接拨号，需要 freedom 的 `finalRules`
    // 策略（以及默认的私网封禁）。在任何入站启动之前就为
    // 每个服务端形态的配置装好它 —— 纯 shadowsocks /
    // dokodemo 配置从不走 `run_server`，过去因此
    // 没有策略，静默禁用了 `finalrule::server_gate`。
    let is_server = cfg
        .inbounds
        .iter()
        .any(|i| !matches!(i.protocol.as_str(), "socks" | "http" | "mixed"));
    if is_server {
        let rules = cfg
            .outbounds
            .iter()
            .filter(|o| o.protocol == "freedom")
            .flat_map(|o| {
                o.settings
                    .as_ref()
                    .and_then(|s| s.firewall.clone().or_else(|| s.final_rules.clone()))
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>();
        // 官方 `getDefaultFinalRule(inbound)` 只在入站 tag 恰好是协议名（或 `shadowsocks*`
        // 前缀）时才兜底阻断私有地址；tag 是 `vless-in` 这类自定义名字时官方不阻断。
        // 官方 `session.Inbound.Name` 是各入站实现自己写的协议名（`proxy/*/server.go`
        // 里的 `inbound.Name = "vless"` 等），不是用户的 tag；`getDefaultFinalRule`
        // 就按这个协议名决定是否兜底阻断私有地址。
        let block_private = cfg.inbounds.iter().any(|i| {
            matches!(
                finalrule::default_rule_for_tag(&i.protocol),
                finalrule::DefaultRule::BlockPrivate | finalrule::DefaultRule::BlockAll
            )
        });
        finalrule::install(finalrule::RuleSet::from_config(&rules), block_private);
    }

    // 代理入站（vless/vmess/trojan）各自跑在独立任务里，最后要和其它入站一起 await，
    // 否则 `run()` 提前返回会让整个进程退出。官方是一个 config 起全部入站，这里同样
    // 按「一个代理入站一个任务」拆开，vless + vmess + trojan 可以同时监听。
    // 客户端侧：socks 与 http 入站都在下面提供，只有
    // tag 不同。两者都没有则视为硬错误。
    let inbound = cfg
        .inbounds
        .first()
        .cloned()
        .ok_or_else(|| "no inbound in config".to_string())?;
    let proxies = build_proxies(&cfg)?;
    // 没有 vless 出站的配置仍然合法（纯 freedom，例如
    // redirect/blackhole 盒子）；这时代理动作按连接失败。
    let freedom_tags: Vec<String> = cfg
        .outbounds
        .iter()
        .filter(|o| o.protocol == "freedom")
        .map(|o| o.tag.clone().unwrap_or_else(|| "direct".to_string()))
        .collect();
    // 与 Xray 的 GetDefaultHandler 对齐：未命中规则时走第一个出站（不看协议），
    // `default_tag` 必须与首出站一致，否则 UseIP 回退与"是否走默认"的判断会错位。
    let default_tag = cfg
        .outbounds
        .first()
        .map(|o| o.tag.clone().unwrap_or_else(|| o.protocol.clone()))
        .unwrap_or_else(|| "direct".into());
    crate::logsink::set_default_out_tag(default_tag.clone());
    let first_outbound = Some(default_tag.clone());
    let router = route::Router::from_config(&cfg).map(std::sync::Arc::new);
    // `routing.script`：官方 `Router.Start` 里建状态池、执行脚本顶层并校验
    // `HandleRoute`，失败即启动失败（退出码 255，与前一批 dns.script 的处理一致）。
    if let Some(r) = &router {
        r.bind_script();
        if let Err(e) = r.start_script() {
            println!(
                "Failed to start: app/router: failed to initialize routing script > app/router: {e}"
            );
            std::process::exit(255);
        }
    }
    let _inbound_tag = inbound
        .tag
        .clone()
        .unwrap_or_else(|| "socks-in".to_string());
    // dns.servers：官方 `NameServerConfig.Address` 是 `conf.Address`，字符串写法整体
    // 当作一个地址（`net.ParseAddress`），**不做 `host:port` 切分**；对象写法才是
    // `address` + `port`。地址不是 IP 时官方把它当域名交给 `url.Parse`，带冒号又不像
    // scheme 就会在 `app/dns` 建 client 时失败（批次 337）。
    let mut dns_servers: Vec<dns::DnsServer> = Vec::new();
    if let Some(d) = cfg.dns.as_ref() {
        // 顶层 `dns.clientIp` 是所有 server 的默认 ECS，`servers[].clientIp` 再覆盖。
        let top_client_ip = d.client_ip.as_deref().and_then(parse_client_ip);
        for v in &d.servers {
            if let Some(mut server) = dns_server_entry(v)? {
                if server.client_ip.is_none() {
                    server.client_ip = top_client_ip;
                }
                dns_servers.push(server)
            }
        }
    }
    // 官方 `defaultTag`：`servers[].tag` 为空时用顶层 `dns.tag`，再为空就随机生成
    // （只用于 `IsOwnLink` 相等比较，这里用下标保证不与任何入站 tag 撞车）。
    {
        let top_tag = cfg
            .dns
            .as_ref()
            .and_then(|d| d.tag.clone())
            .unwrap_or_default();
        for (idx, server) in dns_servers.iter_mut().enumerate() {
            if server.tag.is_empty() {
                server.tag = if top_tag.is_empty() {
                    format!("xray.system.{idx}")
                } else {
                    top_tag.clone()
                };
            }
        }
    }
    let dns_hosts = parse_dns_hosts(
        cfg.dns.as_ref().and_then(|d| d.hosts.as_ref()),
        cfg.dns.as_ref().is_some_and(|d| d.use_system_hosts),
    );
    // 批次 340：顶层 `dns.queryStrategy` 决定 A/AAAA 开关（`useSystem` 再按本机路由收窄）。
    let (mut gv4, mut gv6, system) =
        resolve_query_strategy(cfg.dns.as_ref().and_then(|d| d.query_strategy.as_deref()));
    if system {
        let (r4, r6) = probe_routes();
        gv4 &= r4;
        gv6 &= r6;
    }
    apply_server_strategy((gv4, gv6), &mut dns_servers)?;
    // 官方 `app/dns.New` + `DNS.Start`：编译脚本、建状态池，并校验脚本定义了
    // `HandleDNSQuery`；任何一步失败都按启动失败处理（退出码 23）。
    let dns_script = match cfg.dns.as_ref().and_then(|d| d.script.as_deref()) {
        Some(script) if !script.is_empty() => {
            let loaded = crate::app::dnsconf::lua_script_load(script)
                .and_then(|(src, name)| crate::dns_script::DnsScript::new(src, name));
            match loaded {
                Ok(engine) => Some(std::sync::Arc::new(engine)),
                Err(e) => {
                    println!(
                        "Failed to start: main: failed to create server > app/dns: failed to prepare DNS script > {e}"
                    );
                    std::process::exit(23);
                }
            }
        }
        _ => None,
    };
    let mut dns_resolver = dns::Resolver::with_strategy(
        dns_servers,
        dns_hosts,
        cfg.dns.as_ref().is_some_and(|d| d.disable_fallback),
        cfg.dns
            .as_ref()
            .is_some_and(|d| d.disable_fallback_if_match),
        gv4,
        gv6,
    );
    dns_resolver.set_parallel(cfg.dns.as_ref().is_some_and(|d| d.enable_parallel_query));
    dns_resolver.set_disable_cache(cfg.dns.as_ref().is_some_and(|d| d.disable_cache));
    dns_resolver.set_serve_stale(
        cfg.dns.as_ref().is_some_and(|d| d.serve_stale),
        cfg.dns.as_ref().map(|d| d.serve_expired_ttl).unwrap_or(0),
    );
    // 顶层 `fakeDns`：官方 `FakeDNSEngine`，池建不起来就是启动失败。
    if let Some(v) = cfg.fake_dns.as_ref() {
        match crate::fakedns::FakeDnsPools::from_config(v) {
            Ok(pools) => dns_resolver.set_fake_pools(std::sync::Arc::new(pools)),
            Err(e) => {
                // 同上：`app/dns` 的 `Start()` 失败，官方渲染成单项 multierr。
                println!("Failed to start: multierr: app/dns/fakedns: {e} | ");
                std::process::exit(255);
            }
        }
    }
    let resolver = std::sync::Arc::new(dns_resolver);
    // 官方 `DNS.Start`：建状态池时执行脚本顶层并校验 `HandleDNSQuery`，失败即启动失败。
    if let Some(engine) = dns_script {
        if let Err(e) = engine.init(resolver.script_servers()) {
            // 官方 `xruntime.Instance.Start`：组件 `Start()` 失败时用
            // `errors.Combine(err, closeLocked())` 包裹，单个错误也渲染成
            // `multierr: <err> | `（末尾带分隔符）。
            println!("Failed to start: multierr: app/dns: failed to initialize DNS script > app/dns: {e} | ");
            std::process::exit(255);
        }
        resolver.set_script(engine);
    }
    // `sockopt.domainStrategy` 与 `happyEyeballs` 的解析必须走配置里的 DNS
    // （官方 `DialSystem` 用的就是 xray dns client，而不是系统解析器）。
    crate::sockopt::set_resolver(resolver.clone());
    // freedom `finalRules` 看到的是与配置相同的顺序，跨多个
    // freedom 出站合并（这里的 `direct` 在路由里不带 per-outbound tag）。
    // 官方 freedom：`sockopt.dialerProxy` 非空时它「不是最后一个出站」，自己的
    // `finalRules` 一律不建（有配置才打一条 warning）。这里按 tag 收集，后面
    // `direct_target` 会对这些出站跳过全部 finalRules / 默认私有地址策略。
    let mut freedom_dialers: std::collections::HashMap<String, Option<crate::sockopt::DialerHop>> =
        std::collections::HashMap::new();
    let mut freedom_dialer_tags: Vec<String> = Vec::new();
    for o in cfg.outbounds.iter().filter(|o| o.protocol == "freedom") {
        let proxy = o
            .stream_settings
            .as_ref()
            .and_then(|st| st.sockopt.as_ref())
            .and_then(|so| so.dialer_proxy.clone())
            .filter(|p| !p.is_empty());
        let Some(proxy) = proxy else { continue };
        let tag = o.tag.clone().unwrap_or_else(|| o.protocol.clone());
        let hop = resolve_dialer_hop(&cfg, &proxy);
        if hop.is_some() {
            eprintln!("rxray: redirecting dials of outbound {tag} to {proxy}");
        }
        if o.settings
            .as_ref()
            .and_then(|s| s.firewall.as_ref().or(s.final_rules.as_ref()))
            .is_some_and(|r| !r.is_empty())
        {
            // 官方 `proxy/freedom/freedom.go` Init：`errors.LogWarning` 走日志系统，
            // 受 log 级别过滤，且无任何前缀。
            crate::log_line(
                crate::LogLevel::Warning,
                "The \"firewall\" setting is ignored when \"sockopt.dialerProxy\" is set, since freedom is not the final outbound.",
            );
        }
        freedom_dialers.insert(tag.clone(), hop);
        freedom_dialer_tags.push(tag);
    }
    let final_rules = finalrule::RuleSet::from_config(
        &cfg.outbounds
            .iter()
            .filter(|o| o.protocol == "freedom")
            .filter(|o| {
                let tag = o.tag.clone().unwrap_or_else(|| o.protocol.clone());
                !freedom_dialer_tags.contains(&tag)
            })
            .flat_map(|o| {
                o.settings
                    .as_ref()
                    .and_then(|s| s.firewall.clone().or_else(|| s.final_rules.clone()))
                    .unwrap_or_default()
            })
            .collect::<Vec<_>>(),
    );
    // 默认的「封禁私有 / 保留地址」策略只作用于代理类入站（官方
    // `getDefaultFinalRule(inbound)` 按 `session.Inbound.Name` 即**协议名**判定，
    // 与用户写的 tag 无关）。这里按协议筛出入站，再收它们各自的**运行期 tag**：
    // `direct_target` / `udpdirect` 只能用 tag 反查，所以缺省 tag 必须和各服务端
    // 实际使用的一致 —— trojan 系（含 hysteria/masque）缺省是 `trojan`，
    // shadowsocks 缺省是 `in`，vless/vmess 缺省是空串。
    let proxy_inbound_tags = proxy_inbound_tags(&cfg);
    let domain_strategy = cfg
        .routing
        .as_ref()
        .and_then(|r| r.domain_strategy.clone())
        .unwrap_or_else(|| "AsIs".to_string());

    let redirect = cfg
        .outbounds
        .iter()
        .filter(|o| o.protocol == "freedom")
        .find_map(|o| o.settings.as_ref().and_then(|s| s.redirect.clone()))
        .and_then(|r| {
            let (h, p) = r.rsplit_once(':')?;
            Some((h.to_string(), p.parse::<u16>().ok()?))
        });
    // 不经过代理握手就接入路由的出站。
    //
    /// v26.12.22：出站顶层 `mux` 已被官方整体忽略（改用 `settings.multiplex`，且只有
    /// vless/vmess 认），socks/http 出站不再有 mux 通路，一律按普通隧道处理。
    fn outbound_mux(_ob: &config::Outbound) -> Option<usize> {
        None
    }

    // socks/http 出站端点：官方两种 JSON 写法二选一，`servers` 必须单成员。
    fn misc_proxy_endpoint(
        st: &config::OutSettings,
        label: &str,
    ) -> Result<(String, Option<String>, Option<String>), String> {
        if let Some(a) = st.address.as_ref().and_then(|a| a.text()) {
            let port = st.port.unwrap_or(0);
            return Ok((format!("{a}:{port}"), st.user.clone(), st.pass.clone()));
        }
        let servers = st.servers.clone().unwrap_or_default();
        if servers.len() != 1 {
            return Err(format!(
                "{label} settings: \"servers\" should have one and only one member. Multiple endpoints in \"servers\" should use multiple {label} outbounds and routing balancer instead"
            ));
        }
        let s = &servers[0];
        if s.users.len() > 1 {
            return Err(format!(
                "{label} servers: \"users\" should have one member at most. Multiple members in \"users\" should use multiple {label} outbounds and routing balancer instead"
            ));
        }
        let addr = format!(
            "{}:{}",
            s.address.clone().unwrap_or_default(),
            s.port.unwrap_or(0)
        );
        let (user, pass) = s
            .users
            .first()
            .map(|u| (u.user.clone(), u.pass.clone()))
            .unwrap_or((None, None));
        Ok((addr, user, pass))
    }
    let mut misc: Vec<(String, MiscOutbound)> = Vec::new();
    let dialer_cfg = &cfg;
    for ob in &cfg.outbounds {
        let tag = ob.tag.clone().unwrap_or_else(|| ob.protocol.clone());
        let st = ob.settings.clone().unwrap_or_default();
        match ob.protocol.as_str() {
            "blackhole" => misc.push((
                tag,
                MiscOutbound::Blackhole {
                    response: st.response.as_ref().and_then(|r| r.kind.clone()),
                },
            )),
            "loopback" => {
                if let Some(inbound) = st.inbound_tag.clone() {
                    misc.push((tag, MiscOutbound::Loopback { inbound }));
                }
            }
            // 官方 `SocksClientConfig.Build` / `HTTPClientConfig.Build`：扁平
            // `address/port/user/pass` 与 `servers:[{address,port,users:[{user,pass}]}]`
            // 两种写法，后者必须恰好一个成员。之前只认扁平写法，`servers` 配置
            // 的出站会被静默丢掉（`non existing outTag`），批次 389 修复。
            "socks" => {
                let (addr, user, pass) = misc_proxy_endpoint(&st, "SOCKS")?;
                misc.push((
                    tag,
                    MiscOutbound::Socks {
                        addr,
                        user,
                        pass,
                        mux: outbound_mux(ob),
                    },
                ));
            }
            "http" => {
                let (addr, user, pass) = misc_proxy_endpoint(&st, "HTTP")?;
                misc.push((
                    tag,
                    MiscOutbound::Http {
                        addr,
                        user,
                        pass,
                        mux: outbound_mux(ob),
                    },
                ));
            }
            "hysteria" => {
                let c = hysteria::HysteriaSettings::from_out(&st, ob.stream_settings.as_ref())?;
                misc.push((
                    tag,
                    MiscOutbound::Hysteria(hysteria::HysteriaOutbound::new(c)?),
                ));
            }
            "dns" => {
                // 官方 `nonIPQuery` 只认 reject/drop/skip（空串按 reject），
                // 其它值在 Build 阶段就报错。
                let non_ip_query = match st.non_ip_query.as_deref().unwrap_or("") {
                    "" | "reject" => dns_out::NonIpQuery::Reject,
                    "drop" => dns_out::NonIpQuery::Drop,
                    "skip" => dns_out::NonIpQuery::Skip,
                    other => {
                        return Err(format!(
                            "infra/conf: failed to build outbound config with tag {tag} > \
infra/conf: failed to build outbound handler for protocol dns > infra/conf: unknown nonIPQuery: {other}"
                        ))
                    }
                };
                let rules = dns_rules_from_settings(&st)?;
                misc.push((
                    tag,
                    MiscOutbound::Dns(std::sync::Arc::new(dns_out::DnsOutbound {
                        rules,
                        // 官方 `rewriteAddress/rewritePort/rewriteNetwork` 是 `address/port/network`
                        // 的旧式别名（`Build` 里先拷贝再覆盖）。
                        server: st
                            .address
                            .as_ref()
                            .or(st.rewrite_address.as_ref())
                            .and_then(|a| a.text()),
                        port: st.port.or(st.rewrite_port),
                        network: st.network.clone().or_else(|| st.rewrite_network.clone()),
                        non_ip_query,
                        block_types: st
                            .block_types
                            .clone()
                            .unwrap_or_default()
                            .into_iter()
                            .filter_map(|t| u16::try_from(t).ok())
                            .collect(),
                        // 官方 `proxy/dns` 的 `Init`：
                        // `h.timeout = policyManager.ForLevel(config.UserLevel).Timeouts.ConnectionIdle`
                        // —— 空闲超时来自 `policy.levels[<userLevel>].connIdle`，
                        // 未配置该 level 时是官方默认 300s。`settings.timeout`
                        // 是本仓库扩展键（官方忽略未知键），显式写了才覆盖。
                        timeout: crate::app::policy::dns_idle_timeout(
                            st.user_level.unwrap_or(0),
                            st.timeout,
                        ),
                        resolver: std::sync::Arc::clone(&resolver),
                    })),
                ));
            }
            "wireguard" => {
                let mut wg = wireguard_out::WgSettings::from_out(&st)
                    .map_err(|e| format!("outbound {tag}: {e}"))?;
                // 官方 `MakeResolveLocal` 读的是 `streamSettings.sockopt.domainStrategy`。
                wg.sockopt_domain_strategy = ob
                    .stream_settings
                    .as_ref()
                    .and_then(|ss| ss.sockopt.as_ref())
                    .and_then(|so| so.domain_strategy.clone());
                let ob = wireguard_out::WireguardOutbound::new(&wg)
                    .map_err(|e| format!("outbound {tag}: {e}"))?;
                misc.push((tag, MiscOutbound::Wireguard(std::sync::Arc::new(ob))));
            }
            "masque" => {
                let mut cfg =
                    masque::MasqueClientSettings::from_out(&st, ob.stream_settings.as_ref())?;
                if let Some(dp) = cfg.dialer_proxy_tag.clone() {
                    cfg.dialer_hop = resolve_dialer_hop(dialer_cfg, &dp);
                }
                misc.push((
                    tag,
                    MiscOutbound::Masque(std::sync::Arc::new(masque_out::MasqueOutbound::new(cfg))),
                ));
            }
            _ => {}
        }
    }
    // freedom 出站的 TCP 分段（官方 `FragmentWriter`），按 tag 存，`direct` 落到默认出站。
    let mut fragments: std::collections::HashMap<String, freedom_fragment::FragmentCfg> =
        std::collections::HashMap::new();
    for ob in &cfg.outbounds {
        if ob.protocol != "freedom" {
            continue;
        }
        let Some(f) = ob.settings.as_ref().and_then(|s| s.fragment.as_ref()) else {
            continue;
        };
        if let Some(c) = fragment_cfg_from(f) {
            fragments.insert(ob.tag.clone().unwrap_or_else(|| "freedom".to_string()), c);
        }
    }
    let noises: Vec<freedom_noise::NoiseCfg> = cfg
        .outbounds
        .iter()
        .filter(|o| o.protocol == "freedom")
        .filter_map(|o| o.settings.as_ref())
        .flat_map(noise_cfgs_from)
        .collect();
    // 官方 `SocksServerConfig.UdpEnabled` 默认 false：没写 `settings.udp: true` 的
    // socks/mixed 入站对 UDP associate 回 0x07。
    let udp_tags: Vec<String> = cfg
        .inbounds
        .iter()
        .filter(|i| matches!(i.protocol.as_str(), "socks" | "mixed"))
        .filter(|i| i.settings.as_ref().and_then(|s| s.udp).unwrap_or(false))
        // tag 缺省值必须和监听器实际使用的 tag 一致（`for inb in &cfg.inbounds` 分支
        // 里缺省是 `in`），否则「写了 `settings.udp: true` 却没给 tag」的配置会对
        // UDP associate 回 0x07（官方按入站对象判断，不看 tag）。
        .map(|i| i.tag.clone().unwrap_or_else(|| "in".to_string()))
        .collect();
    // 官方 `SenderConfig.Via`：出站级源地址。`origin` / `srcip` 需要入站上下文，
    // 目前只支持 IP 与 `IP/前缀`。
    let send_throughs: std::collections::HashMap<String, send_through::SendThrough> = cfg
        .outbounds
        .iter()
        .filter_map(|o| {
            let raw = o.send_through.as_deref()?;
            let tag = o.tag.clone().unwrap_or_else(|| o.protocol.clone());
            Some((tag, send_through::parse(raw)?))
        })
        .collect();
    // 官方 freedom 出站把 `streamSettings.sockopt` 交给 `DialSystem`，因此
    // `mark` / `interface` / `tcp*` / `domainStrategy` / `happyEyeballs` / `customSockopt`
    // 在 freedom 上都真的生效；按 tag 取出来供 `handle_direct` 使用。
    // 官方 freedom 的 `tcpSettings.header.type=http` 走 `transport/internet/raw` 的
    // Dialer，和 vless 出站同一层包装；这里按 tag 记下 request 原值。
    let freedom_obfs: std::collections::HashMap<String, Option<serde_json::Value>> = cfg
        .outbounds
        .iter()
        .filter(|o| o.protocol == "freedom")
        .filter_map(|o| {
            let st = o.stream_settings.as_ref()?;
            let tcp = st.tcp_settings.as_ref()?;
            let h = tcp.header.as_ref()?;
            if !h
                .kind
                .as_deref()
                .map(|k| k.eq_ignore_ascii_case("http"))
                .unwrap_or(false)
            {
                return None;
            }
            // 无 tag 的出站由路由默认落 `"direct"`，与 `handle_direct` 的入参一致。
            let tag = o.tag.clone().unwrap_or_else(|| "direct".to_string());
            Some((tag, h.request.clone()))
        })
        .collect();
    let freedom_sockopts: std::collections::HashMap<String, config::Sockopt> = cfg
        .outbounds
        .iter()
        .filter(|o| o.protocol == "freedom")
        .filter_map(|o| {
            let st = o.stream_settings.as_ref()?;
            let opts = st.sockopt.clone()?;
            let tag = o.tag.clone().unwrap_or_else(|| o.protocol.clone());
            Some((tag, opts))
        })
        .collect();
    // 官方 `filter` 在 udp 链上包 `PacketConn`：socks/mixed 的 UDP associate 一样要看来源地址。
    let udp_filters: std::collections::HashMap<String, std::sync::Arc<maskfilter::MaskFilter>> =
        cfg.inbounds
            .iter()
            .filter(|i| matches!(i.protocol.as_str(), "socks" | "mixed"))
            .filter_map(|i| {
                let f = maskfilter::from_inbound(i, false).ok().flatten()?;
                Some((
                    i.tag.clone().unwrap_or_else(|| "in".to_string()),
                    std::sync::Arc::new(f),
                ))
            })
            .collect();
    let sniffings: std::collections::HashMap<String, sniff::SniffCfg> = cfg
        .inbounds
        .iter()
        .filter_map(|i| {
            let sn = sniff::SniffCfg::from_cfg(i.sniffing.as_ref()?);
            if !sn.enabled {
                return None;
            }
            // 无 tag 的入站，`run_server` 用的是常量 `in`（5232 行），嗅探配置的键必须跟它一致，
            // 否则「不带 tag 的 socks 入站 + sniffing」永远查不到嗅探配置（批次 352 修正）。
            Some((i.tag.clone().unwrap_or_else(|| "in".to_string()), sn))
        })
        .collect();
    // 批次 383：access 行的 Detour 段要用配置里**真实**的 tag。官方缺省 tag 是空串，
    // 这里把 rxray 的内部占位（入站 `in`、出站 `direct`/协议名）登记成空显示值。
    {
        let mut in_display = std::collections::HashMap::new();
        for i in &cfg.inbounds {
            if i.tag.is_none() {
                in_display.insert("in".to_string(), String::new());
            }
        }
        let mut out_display = std::collections::HashMap::new();
        for o in &cfg.outbounds {
            if o.tag.is_none() {
                out_display.insert(o.protocol.clone(), String::new());
                if o.protocol == "freedom" {
                    out_display.insert("direct".to_string(), String::new());
                }
            }
        }
        crate::logsink::set_display_tags(in_display, out_display);
    }
    // freedom 出站 `streamSettings.finalmask.tcp` 里的 `proxy-protocol`（26.12.22）：
    // 官方在该出站拨号成功后立刻把 PROXY 头写进 socket。
    let freedom_proxyproto: std::collections::HashMap<String, u8> = cfg
        .outbounds
        .iter()
        .filter(|o| o.protocol == "freedom")
        .filter_map(|o| {
            let st = o.stream_settings.as_ref()?;
            let fm = st.finalmask.as_ref()?;
            let e = fm.tcp.iter().find(|e| e.kind == "proxy-protocol")?;
            Some((
                o.tag.clone().unwrap_or_else(|| "direct".to_string()),
                crate::app::proxyprotocol::version_of(e.settings.as_ref()),
            ))
        })
        .collect();
    let ctx = std::sync::Arc::new(Ctx {
        proxies,
        misc,
        redirect,
        fragments,
        noises,
        udp_tags,
        udp_filters,
        send_throughs,
        freedom_sockopts,
        freedom_obfs,
        freedom_proxyproto,
        freedom_dialers,
        freedom_dialer_tags,
        freedom_tags,
        first_outbound,
        default_tag,
        router,
        resolver,
        domain_strategy,
        final_rules,
        sniffings,
        proxy_inbound_tags,
    });
    // VLESS 反向代理的 bridge 端：配置里带 `settings.reverse.tag` 的出站要在 `Ctx`
    // 就绪后启动（子流分发要用路由表），每 2 秒维护一条到 portal 的反向通道。
    crate::app::reverse::start_bridges(&cfg, ctx.clone());
    // `xray.router.PickOutbound` 需要 `Ctx` 才有在途计数与 observatory 时延：
    // Router 只持弱引用，Ctx 建好后回填。
    if let Some(r) = &ctx.router {
        let weak =
            std::sync::Arc::downgrade(&(ctx.clone() as std::sync::Arc<dyn route::BalancerPicker>));
        r.bind_picker(weak);
    }
    // `api router test`（`RoutingService/TestRoute`）要真实路由表与 balancer 选择器，
    // `Ctx` 就绪后回填给 api 服务（它比 `Ctx` 更早启动，之前只有配置快照）。
    if let Some(s) = &api_state {
        s.set_ctx(ctx.clone());
        // `api adi` 起 vless/vmess/trojan 时要按启动时的同一份配置复制出站、路由等段。
        s.set_cfg(std::sync::Arc::new(cfg.clone()));
    }
    // 官方 `tcp://` / `https://`（不带 `+local`）把「拨到 DNS 服务器」交给 dispatcher：
    // 先按路由规则选出站，再由出站把连接打到 DNS 服务器。`Ctx` 就绪后回填这个回调，
    // 之前的早期查询（启动期解析）仍是直连，与官方 DNS 先于 dispatcher 可用的时序一致。
    {
        let ctx_dial = ctx.clone();
        ctx.resolver.bind_dial(std::sync::Arc::new(
            move |host: String, port: u16, routed: bool| {
                let c = ctx_dial.clone();
                Box::pin(async move {
                    crate::app::dispatch::dial_through_dispatcher(c, &host, port, routed).await
                })
                    as std::pin::Pin<
                        Box<
                            dyn std::future::Future<
                                    Output = std::io::Result<crate::net::dns::DispatchStream>,
                                > + Send,
                        >,
                    >
            },
        ));
    }

    // UDP 上游（`dns.servers` 里的裸地址）在官方是 `udp.Dispatcher.Dispatch`：
    // 出站由 dispatcher 决定，默认出站是代理时会跟着走代理。这里同样回填一个回调。
    {
        let ctx_udp = ctx.clone();
        ctx.resolver.bind_udp_dial(std::sync::Arc::new(
            move |host: String, port: u16, payload: Vec<u8>, wait: std::time::Duration| {
                let c = ctx_udp.clone();
                Box::pin(async move {
                    crate::app::dispatch::udp_roundtrip_through_dispatcher(
                        c, &host, port, payload, wait,
                    )
                    .await
                })
                    as std::pin::Pin<
                        Box<
                            dyn std::future::Future<Output = std::io::Result<Option<Vec<u8>>>>
                                + Send,
                        >,
                    >
            },
        ));
    }

    // observatory / burstObservatory：周期观测成员时延，供 `leastPing` 择小（批次 296）。
    {
        fn sel_list(v: &serde_json::Value, key: &str) -> Vec<String> {
            v.get(key)
                .and_then(|x| x.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default()
        }
        fn interval_of(v: &serde_json::Value, path: &[&str]) -> std::time::Duration {
            let mut cur = v;
            for k in path {
                match cur.get(*k) {
                    Some(next) => cur = next,
                    None => return std::time::Duration::from_secs(10),
                }
            }
            cur.as_str()
                .and_then(|s| crate::godur::parse_duration(s).ok())
                .map(|ns| std::time::Duration::from_nanos(ns.max(1_000_000) as u64))
                .unwrap_or(std::time::Duration::from_secs(10))
        }
        if let Some(obs) = cfg.observatory.as_ref() {
            let ctx_obs = ctx.clone();
            let sel = sel_list(obs, "subjectSelector");
            let iv = interval_of(obs, &["probeInterval"]);
            let url = obs
                .get("probeURL")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            // 批次 463：官方 `enableConcurrency` 决定串行切片轮询还是一轮并发全探。
            let concurrent = observatory_concurrent_enabled(obs);
            tokio::spawn(async move {
                observatory_loop(ctx_obs, sel, iv, url, concurrent).await;
            });
        }
        if let Some(obs) = cfg.burst_observatory.as_ref() {
            let ctx_obs = ctx.clone();
            let sel = sel_list(obs, "subjectSelector");
            // 官方 `burst.NewHealthPing`：interval 为 0 或缺省按 1 分钟；非 0 且小于 10s
            // 打这条 Warning 并抬到 10s。（`-test` 成功路径上官方异步 logger 常在退出前
            // 丢掉它，所以那里不打，避免与官方多数情况相反。）
            let cfg_iv = obs
                .get("pingConfig")
                .and_then(|p| p.get("interval"))
                .and_then(|v| v.as_str())
                .and_then(|s| crate::godur::parse_duration(s).ok())
                .map(|ns| std::time::Duration::from_nanos(ns.max(0) as u64));
            let iv = match cfg_iv {
                None => std::time::Duration::from_secs(60),
                Some(d) if d.is_zero() => std::time::Duration::from_secs(60),
                Some(d) if d < std::time::Duration::from_secs(10) => {
                    log_line(
                        LogLevel::Warning,
                        "app/observatory/burst: health check interval is too small, 10s is applied",
                    );
                    std::time::Duration::from_secs(10)
                }
                Some(d) => d,
            };
            // burstObservatory 复用同一近似循环；其单成员配置下串行/并发节拍一致，
            // 这里按默认串行切片调度（批次 463）。
            tokio::spawn(async move {
                observatory_loop(ctx_obs, sel, iv, None, false).await;
            });
        }
    }

    let mut server_tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let proxy_inbounds: Vec<crate::config::Inbound> = cfg
        .inbounds
        .iter()
        .filter(|i| {
            matches!(i.protocol.as_str(), "vless" | "vmess" | "trojan")
                && !crate::app::validate::listen_is_unix_socket(i)
        })
        .cloned()
        .collect();
    // 官方 `core: Xray … started` 打在所有入站 listen 行之后，所以代理入站的监听
    // 就绪要作为一个门闸：`run_server` 每 bind 好一个就 `mark_listening()`。
    crate::app::startup::expect(proxy_inbounds.len());
    if !proxy_inbounds.is_empty() {
        for i in &cfg.inbounds {
            if !matches!(i.protocol.as_str(), "vless" | "vmess" | "trojan") {
                log_line(
                    LogLevel::Warning,
                    &format!(
                        "inbound {} ({}) starts alongside the proxy inbound(s)",
                        i.tag.clone().unwrap_or_else(|| "in".into()),
                        i.protocol
                    ),
                );
            }
        }
        for pi in proxy_inbounds {
            // `run_server` 只服务 config 里第一个代理入站，所以按入站拆出子 config。
            let mut sub = cfg.clone();
            sub.inbounds = vec![pi.clone()];
            let ctx_srv = ctx.clone();
            server_tasks.push(tokio::spawn(async move {
                if let Err(e) = run_server(&sub, ctx_srv).await {
                    // 官方启动阶段任一入站监听失败都会让整个进程退出（`Failed to start:`），
                    // 不允许「日志报错但进程常驻」。API 动态添加走 `dynamic` 分支，不在此列。
                    println!("Failed to start: {e}");
                    std::process::exit(1);
                }
            }));
        }
    }

    // 每个入站一个监听；socks 与 http 共用同一个分发器。
    let mut tasks: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    for inb in &cfg.inbounds {
        // Unix Domain Socket 形式的 `listen`：官方无监听（见 `listen_is_unix_socket`）。
        if crate::app::validate::listen_is_unix_socket(inb) {
            continue;
        }
        tasks.extend(spawn_inbound_listeners(ctx.clone(), &cfg, inb, &api_gateways, false).await?);
    }
    // 监听全部就绪后才打 `core: Xray … started`（官方顺序：Logger started → 入站 listen → started）。
    crate::app::startup::wait_started().await;
    // 派生任务里的 listen 行（如 ss 的 UDP 侧）可能晚于 mark 落盘，等它们稳定再打 started。
    // 期望行数 = 监听任务数 + shadowsocks 开启 `udp` 时同一个任务里多打的一行 UDP listen。
    let ss_udp_lines = cfg
        .inbounds
        .iter()
        .filter(|i| !crate::app::validate::listen_is_unix_socket(i))
        .filter(|i| {
            // ss 的 udp 选项缺省即为开启，只有显式关闭才不打 UDP listen 行
            i.protocol == "shadowsocks" && i.settings.as_ref().and_then(|s| s.udp).unwrap_or(true)
        })
        .count();
    crate::app::startup::wait_listen_lines_settled(tasks.len() + ss_udp_lines).await;
    log_line(
        LogLevel::Warning,
        &format!(
            "core: Xray {} started",
            crate::app::log::XRAY_COMPAT_VERSION
        ),
    );
    let had_tasks = !tasks.is_empty();
    for t in tasks {
        let _ = t.await;
    }
    for t in server_tasks {
        let _ = t.await;
    }
    if !had_tasks {
        // 没有任何监听任务可 await 时，官方进程仍然是常驻的；直接 return 会让运行时销毁。
        std::future::pending::<()>().await;
    }
    Ok(())
}

/// 按单个 inbound 起监听，返回本轮起的任务（`dokodemo-door` 会同时起 TCP 与 UDP 两个）。
///
/// `run` 启动时逐条调用；`xray api adi` 走的是同一条路径 —— 官方 `AddInbound` 会真的
/// `Start()` 这个 handler 并绑定端口，rxray 早先只往 API 快照里塞一条，`lsi` 能看到、
/// 端口却没人听。`dynamic` 为真时，`vless`/`vmess`/`trojan` 这类由 `run_server`
/// 负责的协议也在这里单独起一个。
///
/// Go `net.Listen` 失败时 `OpError.Err` 的措辞（`syscall` 错误号 → 官方文案）。
pub(crate) fn go_bind_reason(e: &std::io::Error) -> String {
    let base = match e.raw_os_error() {
        Some(98) if cfg!(target_os = "linux") => "address already in use".to_string(),
        Some(99) => "cannot assign requested address".to_string(),
        Some(13) => "permission denied".to_string(),
        _ => e.to_string(),
    };
    format!("bind: {base}")
}

/// 官方入站 TCP 监听失败时的错误链：`app/proxyman/inbound` → `transport/internet` →
/// `transport/internet/raw` → 系统 `net.Listen`。启动期由 `main` 用 `fmt.Println`
/// 打到 stdout 前缀 `Failed to start: `，退出码 255（`os.Exit(-1)`）；动态添加
/// （`xray api adi`）时作为错误返回给 API。
pub(crate) fn tcp_listen_fail_chain(listen: &str, port: u16, e: &std::io::Error) -> String {
    format!(
        "app/proxyman/inbound: failed to listen TCP on {port} > \
transport/internet: failed to listen on address: {listen} > \
transport/internet/raw: failed to listen tcp on {listen} > \
listen tcp {listen}: {}",
        go_bind_reason(e)
    )
}

/// 官方 `transport/internet/system_listener.go` 的 `getControlFunc` 对**每个**入站
/// 监听都无条件 `setReusePort(fd)`，所以同一端口能被多个入站各绑一次（实测：
/// 两个 socks 入站同端口，官方打两行 `listening tcp on`、照常 started）。
/// 这里同样在 bind 前设 `SO_REUSEADDR` + `SO_REUSEPORT`；端口已被**没有**设
/// SO_REUSEPORT 的进程占用时仍然会 `address already in use`（与官方一致）。
async fn bind_tcp_reuse(listen: &str) -> std::io::Result<tokio::net::TcpListener> {
    let addr = tokio::net::lookup_host(listen)
        .await?
        .next()
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("no address for {listen}"),
            )
        })?;
    let socket = if addr.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    socket.set_reuseport(true)?;
    socket.bind(addr)?;
    socket.listen(1024)
}

/// 入站 TCP 监听：失败时按官方行为分流（启动期直接打 stdout + 255 退出，
/// 动态添加则返回错误链）。
pub(crate) async fn bind_inbound_tcp(
    listen: &str,
    port: u16,
    dynamic: bool,
) -> Result<tokio::net::TcpListener, String> {
    match bind_tcp_reuse(listen).await {
        Ok(l) => Ok(l),
        Err(e) => {
            let chain = tcp_listen_fail_chain(listen, port, &e);
            if dynamic {
                return Err(chain);
            }
            println!("Failed to start: {chain}");
            std::process::exit(255);
        }
    }
}

pub(crate) async fn spawn_inbound_listeners(
    ctx: std::sync::Arc<crate::app::router::Ctx>,
    cfg: &Config,
    inb: &crate::config::Inbound,
    api_gateways: &[(String, String)],
    dynamic: bool,
) -> Result<Vec<tokio::task::JoinHandle<()>>, String> {
    let mut out: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    // Unix Domain Socket 形式的 `listen`：官方把 PortList 置空后不建任何 listener
    // （连 `creating stream worker` 都不打），这里同样直接返回。
    if crate::app::validate::listen_is_unix_socket(inb) {
        return Ok(out);
    }
    // vless/vmess/trojan 入站由 `run_server` 跑：启动时 `run` 里已经按子 config 排好队，
    // 动态添加（`xray api adi`）时这里自己起一个 —— 否则新加的节点根本不会监听。
    if matches!(inb.protocol.as_str(), "vless" | "vmess" | "trojan") {
        if dynamic {
            let mut sub = cfg.clone();
            sub.inbounds = vec![inb.clone()];
            let ctx_srv = ctx.clone();
            out.push(tokio::spawn(async move {
                if let Err(e) = crate::app::runserver::run_server_dyn(&sub, ctx_srv, true).await {
                    eprintln!("rxray: server: {e}");
                }
            }));
        }
        return Ok(out);
    }
    let host = inb.listen.clone().unwrap_or_else(|| "0.0.0.0".to_string());
    let listen = crate::sockopt::join_host_port(&host, inb.port.unwrap_or(0));
    let tag = inb.tag.clone().unwrap_or_else(|| "in".to_string());
    // API 网关入站已经由内置 gRPC handler 接管，不能再按 dokodemo 拨号。
    if api_gateways.iter().any(|(t, _)| *t == tag) {
        return Ok(out);
    }
    match inb.protocol.as_str() {
        "socks" => {
            let l = bind_inbound_tcp(&listen, inb.port.unwrap_or(0), dynamic).await?;
            log_line(
                LogLevel::Info,
                &format!("transport/internet/raw: listening tcp on {listen}"),
            );
            let accounts = inb
                .settings
                .as_ref()
                .map(|s| {
                    s.accounts
                        .iter()
                        .map(|a| (a.user.clone(), a.pass.clone()))
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            // 官方 `AuthType` 只看 `settings.auth`（`socks.go` 的 switch，其它值落 noauth），
            // 与 `accounts` 是否配置无关。
            let auth_required = inb
                .settings
                .as_ref()
                .and_then(|s| s.auth.as_deref())
                .map(|a| a == "password")
                .unwrap_or(false);
            // 官方 `inbound.Gateway` = 监听配置，CONNECT 成功响应直接回它（listen 缺省 0.0.0.0）。
            let bnd = listen.parse::<std::net::SocketAddr>().ok();
            // 官方 `filter` 包的是 tcp `Listener`：socks 入站同样适用。
            let mask = maskfilter::from_inbound(inb, true)?;
            // 官方 listener 层还套一条 `finalmask.tcp` 链；其中 `proxy-protocol` 在
            // accept 后立刻剥头（其它 mask 类型在 socks 入站上暂未复刻）。
            let socks_pp = inb
                .stream_settings
                .as_ref()
                .and_then(|s| s.finalmask.as_ref())
                .is_some_and(|f| f.tcp.iter().any(|e| e.kind == "proxy-protocol"));
            let ctx = ctx.clone();
            // 官方 `ServerConfig.UdpEnabled`：没写 `settings.udp: true` 时 UDP ASSOCIATE
            // 在握手阶段就回 0x07 并写 rejected 行（`UDP is not enabled.`）。
            let udp_ok = inb.settings.as_ref().and_then(|s| s.udp).unwrap_or(false);
            // 官方 socks 入站在首字节不是 `0x05` / `0x04` 时把连接回退给 HTTP 解析
            // （`proxy/socks` 内嵌的 http handler；失败时报 `proxy/http: failed to read http request …`）。
            let h = std::sync::Arc::new(
                httpin::Handler::detached(accounts.clone())
                    .await
                    .map_err(|e| format!("socks http fallback: {e}"))?,
            );
            out.push(tokio::spawn(async move {
                loop {
                    let accepted = match maskfilter::accept_checked(&l, mask.as_ref()).await {
                        Ok((mut c, _)) => {
                            let mut peer = c.peer_addr().ok();
                            // 官方 `finalmask.tcp` 的 `proxy-protocol`（服务端）在 listener
                            // 层包住连接：首次读时先剥掉 PROXY 头并把来源地址换成头里的。
                            if socks_pp {
                                match crate::app::proxyprotocol::server_accept(&mut c).await {
                                    Ok(src) => {
                                        if src.is_some() {
                                            peer = src;
                                        }
                                    }
                                    Err(e) => {
                                        // 官方 go-proxyproto 走 bufio（默认 4 KiB），报错前
                                        // 已把内核缓冲里的字节吸走，关闭时发 FIN；这里同样
                                        // 把已到达的数据读掉，避免残留导致 RST。
                                        let mut sink = [0u8; 4096];
                                        for _ in 0..8 {
                                            match c.try_read(&mut sink) {
                                                Ok(0) | Err(_) => break,
                                                Ok(_) => {}
                                            }
                                        }
                                        crate::log_inbound_connection_end(
                                            Some("proxy/socks"),
                                            &format!("failed to read from connection > {e}"),
                                        );
                                        continue;
                                    }
                                }
                            }
                            let mut first = [0u8; 1];
                            let peeked = c.peek(&mut first).await;
                            // 官方 `proxy/socks:Process` 是先读 1 字节再分流：读到 0 字节 EOF
                            // 时记 `Connection closed immediately, likely health check connection`
                            // （Info）后正常返回，既不进 HTTP 回退、也不落 malformed。
                            if let Ok(0) = peeked {
                                let sid = crate::session::new_id();
                                log_line(
                                    LogLevel::Info,
                                    &format!(
                                        "[{sid}] proxy/socks: Connection closed immediately, likely \
health check connection"
                                    ),
                                );
                                continue;
                            }
                            let socks_first = peeked
                                .map(|n| n > 0 && (first[0] == 0x05 || first[0] == 0x04))
                                .unwrap_or(false);
                            if !socks_first {
                                if let Ok(Some((c, r, mode, pre, attrs, url, hs_sid, hs_read))) =
                                    h.handle_stream(c, None).await
                                {
                                    let reply = match mode {
                                        httpin::Mode::Tunnel => Reply::Http200,
                                        httpin::Mode::Forward => Reply::Silent,
                                    };
                                    let reply_len = if matches!(reply, Reply::Http200) {
                                        39
                                    } else {
                                        0
                                    };
                                    crate::stats::add_inbound(&tag, hs_read, reply_len);
                                    // socks 入站内嵌 http 回退（官方 `proxy/socks` 内嵌 http
                                    // handler），CONNECT `v1.mux.cool:9527` 同样要当 mux 载波。
                                    if matches!(mode, httpin::Mode::Tunnel)
                                        && is_mux_carrier(&r.host, r.port)
                                    {
                                        let peer_addr = peer;
                                        hand_off_mux(c, peer_addr, pre, Reply::Http200, &tag, None)
                                            .await;
                                        continue;
                                    }
                                    ctx.spawn_dispatch(
                                        c,
                                        r,
                                        tag.clone(),
                                        reply,
                                        pre,
                                        attrs,
                                        false,
                                        false,
                                        Some(url),
                                        false,
                                        Some(hs_sid),
                                        false,
                                    );
                                }
                                continue;
                            }
                            match socks::handshake_ex(c, &accounts, auth_required, udp_ok).await {
                                Ok(v) => Ok(v),
                                Err(e) => {
                                    // 官方 `server.go` processTCP：握手失败且 source 有效 → rejected 行
                                    // （To 为空 → `rejected` 与 Reason 之间两个空格），随后 worker 写
                                    // `connection ends > proxy/socks: failed to read request > …`。
                                    // 例外：未知 Socks 版本官方实测不写（首字节非 5/4 走 HTTP 回退）。
                                    //
                                    // b470：standalone socks 与 mixed 同走官方 proxy/socks Server
                                    // （infra/conf/xray.go 中 "mixed" 也映射 SocksServerConfig），
                                    // 行序对齐 b469a mixed 臂的 ends→rejected。注意官方 access rejected
                                    // 与 inbound ends 由两个异步 buffered logger 写出，实测行序竞态
                                    // （b470 8 轮 × standalone/mixed 双协议双序均现，证据见
                                    // artifacts/logs/b470-official-standalone-fore-run1.log 与
                                    // b470-order-repeat 记录），rxray 按 b469a 既定口径确定性地先写
                                    // ends 再写 rejected；官方侧行序在定点脚本中仅软记录、不判失败。
                                    let msg = e.to_string();
                                    if let Some(p) =
                                        peer.filter(|_| !msg.starts_with("unknown Socks version"))
                                    {
                                        // 先写 connection ends（inbound Info 通道）。
                                        if socks::handshake_writes_ends(&msg) {
                                            crate::log_inbound_connection_end(
                                                Some("proxy/socks"),
                                                &format!(
                                                    "failed to read request > proxy/socks: {msg}"
                                                ),
                                            );
                                        }
                                        // 再写 rejected access 行（access 通道，To 为空 → 两空格）。
                                        crate::logsink::write_access_status(
                                            &log_timestamp(),
                                            &format!("tcp:{p}"),
                                            "rejected",
                                            "",
                                            None,
                                            Some(&if msg == "EOF" || msg == "unexpected EOF" {
                                                msg.clone()
                                            } else {
                                                format!("proxy/socks: {msg}")
                                            }),
                                            None,
                                        );
                                    }
                                    Err(e)
                                }
                            }
                        }
                        Err(e) => Err(e),
                    };
                    match accepted {
                        Ok((mut c, r, hs_read, hs_written)) => {
                            // 官方把 dispatcher 包在 `common/mux.Server` 里：socks 客户端
                            // 开 mux 时请求的就是 `v1.mux.cool:9527`，握手成功后应立即回
                            // 成功响应，再把这条连接交给 mux 会话（后续子流各自独立）。
                            if r.host == crate::mux::MUX_COOL_HOST
                                && r.port == crate::mux::MUX_COOL_PORT
                                && !r.socks4
                            {
                                let peer_addr = c.peer_addr().ok();
                                crate::stats::add_inbound(&tag, hs_read, hs_written + 10);
                                let sid = crate::session::new_id();
                                crate::log_line(
                                    crate::LogLevel::Info,
                                    &format!(
                                        "[{sid}] proxy/socks: TCP Connect request to tcp:{}:{}",
                                        crate::mux::MUX_COOL_HOST,
                                        crate::mux::MUX_COOL_PORT
                                    ),
                                );
                                if socks::reply_ok(&mut c).await.is_err() {
                                    continue;
                                }
                                let mux_access = crate::mux::MuxAccess {
                                    from: peer_addr.map(|p| format!("tcp:{p}")).unwrap_or_default(),
                                    in_tag: tag.clone(),
                                    email: None,
                                    out_tag: crate::logsink::default_out_tag()
                                        .unwrap_or_else(|| "direct".to_string()),
                                    sid,
                                };
                                let _ = crate::mux::serve(c, None, Some(mux_access), None).await;
                                continue;
                            }
                            // 官方 inbound 统计含 SOCKS 握手、请求与成功应答字节：
                            // 应答是 v4 的 8 字节或 v5 的 10 字节（BND 为 IPv4 时）。
                            let reply_len = if r.socks4 { 8 } else { 10 };
                            crate::stats::add_inbound(&tag, hs_read, hs_written + reply_len);
                            // socks 入站同样创建 AccessMessage（官方 `server.go:147`）。
                            // SOCKS4 的成功应答已经在 `handshake_ex` 里按 v4 格式写过，
                            // 这里必须静默（否则客户端会先读到一条多余的 socks5 应答）。
                            let reply = if r.socks4 {
                                Reply::Silent
                            } else {
                                Reply::Socks { bnd }
                            };
                            ctx.spawn_dispatch(
                                c,
                                r,
                                tag.clone(),
                                reply,
                                Vec::new(),
                                Vec::new(),
                                true,
                                true,
                                None,
                                false,
                                None,
                                true,
                            )
                        }
                        Err(e) => {
                            if e.kind() != io::ErrorKind::PermissionDenied {
                                // 官方这里不额外打自有文案（只有 access rejected
                                // 与 `connection ends` 两行），rxray 保持同样的静默。
                            }
                        }
                    }
                }
            }));
        }
        // xray 的 `mixed`：同一端口先按首字节分流，0x05 走 SOCKS5，其余按 HTTP 代理。
        // v2rayN 生成的客户端配置默认就是 `protocol: "mixed"`。
        "mixed" => {
            let l = bind_inbound_tcp(&listen, inb.port.unwrap_or(0), dynamic).await?;
            log_tcp_listening(&listen);
            let accounts: Vec<(String, String)> = inb
                .settings
                .as_ref()
                .map(|s| {
                    s.accounts
                        .iter()
                        .map(|a| (a.user.clone(), a.pass.clone()))
                        .collect()
                })
                .unwrap_or_default();
            // mixed 的 socks 部分：`settings.auth == "password"` 才算要口令；未配置
            // `auth` 时按「有 accounts 就要口令」兜底（本仓历史行为，官方 mixed 未实测）。
            let auth_required = inb
                .settings
                .as_ref()
                .and_then(|s| s.auth.as_deref())
                .map(|a| a == "password")
                .unwrap_or_else(|| !accounts.is_empty());
            let h = std::sync::Arc::new(
                httpin::Handler::detached(accounts.clone())
                    .await
                    .map_err(|e| format!("mixed http handler: {e}"))?,
            );
            let bnd = listen.parse::<std::net::SocketAddr>().ok();
            let mask = maskfilter::from_inbound(inb, true)?;
            // mixed 的 socks 部分按本入站的 `settings.udp` 决定 UDP ASSOCIATE。
            let udp_ok = inb.settings.as_ref().and_then(|s| s.udp).unwrap_or(false);
            // 官方 mask 在 listener 层：mixed 的 socks 与 http 两条路径都先剥 PROXY 头。
            let mixed_pp = inb
                .stream_settings
                .as_ref()
                .and_then(|s| s.finalmask.as_ref())
                .is_some_and(|f| f.tcp.iter().any(|e| e.kind == "proxy-protocol"));
            let ctx = ctx.clone();
            out.push(tokio::spawn(async move {
                    loop {
                        match maskfilter::accept_checked(&l, mask.as_ref()).await {
                            Ok((mut s, _)) => {
                                let ctx = ctx.clone();
                                let tag = tag.clone();
                                let accounts = accounts.clone();
                                let h = h.clone();
                                tokio::spawn(async move {
                                    // D9/D1 共用本连接自己的 sid：accept 后立即分配一次，
                                    // 零字节探活的 health-check Info 与进入 HTTP 回退后的
                                    // Not Socks Debug / method 行都复用它。
                                    let conn_sid = crate::session::new_id();
                                    // `finalmask.tcp.proxy-protocol`（服务端）：官方 listener
                                    // 在首次读之前把 PROXY 头剥掉，来源地址改成头里的。
                                    let mut pp_src = None;
                                    if mixed_pp {
                                        match crate::app::proxyprotocol::server_accept(&mut s)
                                            .await
                                        {
                                            Ok(src) => pp_src = src,
                                            Err(e) => {
                                                // 官方 mixed 无头时与 standalone socks 同一文案。
                                                let mut sink = [0u8; 4096];
                                                for _ in 0..8 {
                                                    match s.try_read(&mut sink) {
                                                        Ok(0) | Err(_) => break,
                                                        Ok(_) => {}
                                                    }
                                                }
                                                crate::log_inbound_connection_end(
                                                    Some("proxy/socks"),
                                                    &format!(
                                                        "failed to read from connection > {e}"
                                                    ),
                                                );
                                                return;
                                            }
                                        }
                                    }
                                    let mut first = [0u8; 1];
                                    match s.peek(&mut first).await {
                                        // 对端建连后立即关闭（零字节 EOF）：官方记
                                        // `proxy/socks: Connection closed immediately, likely
                                        // health check connection`（Info）后直接返回，不进 HTTP 解析。
                                        Ok(0) => {
                                            crate::log_line(
                                                crate::LogLevel::Info,
                                                &format!("[{conn_sid}] proxy/socks: Connection closed immediately, likely health check connection"),
                                            );
                                            return;
                                        }
                                        // peek 出错（RST 等）：静默返回，不落 malformed。
                                        Err(_) => return,
                                        Ok(_) => {}
                                    }
                                    if first[0] == 0x05 || first[0] == 0x04 {
                                        let peer = pp_src.or_else(|| s.peer_addr().ok());
                                        match socks::handshake_ex(s, &accounts, auth_required, udp_ok).await {
                                            // D2：mixed 的 socks 部分与 standalone socks 同形态
                                            // （官方 O-min:13 `from tcp:<peer> accepted tcp:<dest>`）：
                                            // From 带 `tcp:` 前缀、To 为 `tcp:host:port`，不是 `//host:port`。
                                            // SOCKS4 的应答同 socks 入站一样已在握手层写过。
                                            Ok((c, r, hs_read, hs_written)) => {
                                                let reply_len = if r.socks4 { 8 } else { 10 };
                                                crate::stats::add_inbound(
                                                    &tag,
                                                    hs_read,
                                                    hs_written + reply_len,
                                                );
                                                let reply = if r.socks4 { Reply::Silent } else { Reply::Socks { bnd } };
                                                // mixed 的 socks 部分同样是 mux 载波的入口。
                                                if is_mux_carrier(&r.host, r.port) && !r.socks4 {
                                                    hand_off_mux(
                                                        c,
                                                        peer,
                                                        Vec::new(),
                                                        Reply::Socks { bnd },
                                                        &tag,
                                                        Some(conn_sid),
                                                    )
                                                    .await;
                                                    return;
                                                }
                                                ctx.spawn_dispatch(c, r, tag, reply, Vec::new(), Vec::new(), true, true, None, false, None, true)
                                            }
                                            Err(e) => {
                                                let msg = e.to_string();
                                                if let Some(p) = peer
                                                    .filter(|_| !msg.starts_with("unknown Socks version"))
                                                {
                                                    // D5：mixed socks 握手失败对齐官方 ends→rejected
                                                    // （官方 O-full:11 ends 早于 O-full:12 rejected）。
                                                    // b470 起 standalone socks 臂（约 6042 行）也已对齐
                                                    // 同一 ends→rejected 顺序；官方两端行序本身异步竞态，
                                                    // 定点脚本对官方侧仅软记录，rxray 侧严格断言。
                                                    if socks::handshake_writes_ends(&msg) {
                                                        crate::log_inbound_connection_end(
                                                            Some("proxy/socks"),
                                                            &format!("failed to read request > proxy/socks: {msg}"),
                                                        );
                                                    }
                                                    crate::logsink::write_access_status(
                                                        &log_timestamp(),
                                                        &format!("tcp:{p}"),
                                                        "rejected",
                                                        "",
                                                        None,
                                                        Some(&if msg == "EOF" || msg == "unexpected EOF" {
                                                            msg.clone()
                                                        } else {
                                                            format!("proxy/socks: {msg}")
                                                        }),
                                                        None,
                                                    );
                                                }
                                            }
                                        }
                                    } else if let Ok(Some((c, r, mode, pre, attrs, url, hs_sid, hs_read))) = h.handle_stream(s, Some(conn_sid)).await {
                                        let reply = match mode {
                                            httpin::Mode::Tunnel => Reply::Http200,
                                            httpin::Mode::Forward => Reply::Silent,
                                        };
                                        let reply_len =
                                            if matches!(reply, Reply::Http200) { 39 } else { 0 };
                                        crate::stats::add_inbound(&tag, hs_read, reply_len);
                                        // mixed 的 http 部分同上：CONNECT `v1.mux.cool:9527`
                                        // 是 mux 载波，握手缓冲里的首段 smux 帧要补回。
                                        if matches!(mode, httpin::Mode::Tunnel)
                                            && is_mux_carrier(&r.host, r.port)
                                        {
                                            hand_off_mux(c, None, pre, Reply::Http200, &tag, None)
                                                .await;
                                            return;
                                        }
                                        ctx.spawn_dispatch(c, r, tag, reply, pre, attrs, false, false, Some(url), false, Some(hs_sid), false);
                                    }
                                });
                            }
                            Err(e) => eprintln!("rxray: mixed accept error: {e}"),
                        }
                    }
                }));
        }
        "http" => {
            let users = inb
                .settings
                .as_ref()
                .map(|s| {
                    s.accounts
                        .iter()
                        .map(|a| (a.user.clone(), a.pass.clone()))
                        .collect()
                })
                .unwrap_or_default();
            let h = std::sync::Arc::new(
                httpin::Handler::from_listener(
                    bind_inbound_tcp(&listen, inb.port.unwrap_or(0), dynamic).await?,
                    users,
                )
                .with_filter(maskfilter::from_inbound(inb, true)?.map(std::sync::Arc::new)),
            );
            log_tcp_listening(&listen);
            let ctx = ctx.clone();
            out.push(tokio::spawn(async move {
                loop {
                    match h.accept().await {
                        Ok((mut c, r, mode, pre, attrs, url, hs_sid, hs_read)) => {
                            // 官方 dispatcher 外面包的是 `common/mux.Server`：http 出站开 mux 时
                            // 第一条请求就是 `CONNECT v1.mux.cool:9527`，这里把它当 mux 载波。
                            // 握手阶段可能已经把部分 smux 帧一起读进 `pre`，需要用 Prefixed 补回去。
                            if matches!(mode, httpin::Mode::Tunnel)
                                && r.host == crate::mux::MUX_COOL_HOST
                                && r.port == crate::mux::MUX_COOL_PORT
                            {
                                use tokio::io::AsyncWriteExt as _;
                                let peer_addr = c.peer_addr().ok();
                                crate::stats::add_inbound(&tag, hs_read, 39);
                                if c.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                                    .await
                                    .is_err()
                                {
                                    continue;
                                }
                                let mux_access = crate::mux::MuxAccess {
                                    from: peer_addr.map(|p| format!("tcp:{p}")).unwrap_or_default(),
                                    in_tag: tag.clone(),
                                    email: None,
                                    out_tag: crate::logsink::default_out_tag()
                                        .unwrap_or_else(|| "direct".to_string()),
                                    sid: crate::session::new_id(),
                                };
                                let stream = crate::trojan_server::Prefixed {
                                    prefix: pre,
                                    pos: 0,
                                    inner: c,
                                };
                                let _ =
                                    crate::mux::serve(stream, None, Some(mux_access), None).await;
                                continue;
                            }
                            let reply = match mode {
                                httpin::Mode::Tunnel => Reply::Http200,
                                httpin::Mode::Forward => Reply::Silent,
                            };
                            // 官方 inbound 统计含 HTTP 请求头与 200 应答的字节。
                            let reply_len = if matches!(reply, Reply::Http200) {
                                39
                            } else {
                                0
                            };
                            crate::stats::add_inbound(&tag, hs_read, reply_len);
                            ctx.spawn_dispatch(
                                c,
                                r,
                                tag.clone(),
                                reply,
                                pre,
                                attrs,
                                false,
                                false,
                                Some(url),
                                false,
                                Some(hs_sid),
                                false,
                            );
                        }
                        Err(e) => eprintln!("rxray: http accept error: {e}"),
                    }
                }
            }));
        }
        // `tun` 入站：官方在 Handler.Init 里 NewTun（拿不到设备直接失败）。
        // 数据面走与 wireguard 共用的 L3 栈：设备读到的 IP 包注入栈，栈的回包写回设备。
        // 注意设备本身不带地址/路由配置，路由由用户侧工具负责（与官方一致）。
        "tun" => {
            let settings = inb.settings.clone().unwrap_or_default();
            let tun = config::TunInbound::from_settings(&settings)?;
            out.push(
                tuninbound::start(ctx.clone(), tun, &tag)
                    .await
                    .map_err(|e| format!("tun inbound: {e}"))?,
            );
        }
        // `wireguard` 入站：UDP 握手 + 内层 IP 包交给 L3 栈（与 `tun` 共用数据面）。
        // 配置缺 secretKey/peers 直接失败，不起一个「空监听」。
        "wireguard" => {
            let settings = inb.settings.clone().unwrap_or_default();
            let wg = wginbound::WgInboundCfg::from_settings(&settings)?;
            let (h, _bound) = wginbound::start(ctx.clone(), wg, &listen, &tag).await?;
            out.push(h);
        }
        // 官方把 `tunnel` 直接映射到 DokodemoConfig（`infra/conf/xray.go`）。
        "dokodemo-door" | "tunnel" => {
            let settings = inb.settings.clone().unwrap_or_default();
            let addr = settings
                .address
                .as_ref()
                .map(|a| a.text_or_empty())
                .unwrap_or_default();
            let port = settings.port.unwrap_or(0);
            // 官方 `dokodemo-door` 的 `settings.port` 可省略（`infra/conf` 里是
            // `*PortList`，缺省即目标端口 0）。最典型的就是 API 入站：
            // `{"address":"127.0.0.1"}` —— 只给地址，端口靠路由规则里的 tag 分发。
            // 官方 `proxy/dokodemo/dokodemo.go:85-110`：`settings.address` 可以不写。
            // 此时目标地址取连接本地地址（`127.0.0.1` / `::1`），端口取监听端口；
            // `portMap` 命中还能再改写一次。详见 `dokodemo_target`。
            let port_map = settings.port_map.clone();
            let follow_redirect = settings.follow_redirect.unwrap_or(false);
            let network = settings.network.clone().unwrap_or_else(|| "tcp".into());
            if network.contains("udp") {
                let udp_mask = maskfilter::from_inbound(inb, false)?.map(std::sync::Arc::new);
                // 必须把 handle 收进 tasks：否则 `run()` 在 tasks 为空时立即返回，
                // 运行时销毁，这个 UDP 监听连 bind 都来不及做。
                out.push(spawn_dokodemo_udp(
                    ctx.clone(),
                    listen.clone(),
                    (addr.clone(), port, port_map.clone()),
                    tag.clone(),
                    udp_mask,
                    follow_redirect,
                ));
                log_udp_listening(&listen);
            }
            if network.contains("tcp") || network.is_empty() {
                let l = bind_inbound_tcp(&listen, inb.port.unwrap_or(0), dynamic).await?;
                log_tcp_listening(&listen);
                let mask = maskfilter::from_inbound(inb, true)?;
                let ctx = ctx.clone();
                out.push(tokio::spawn(async move {
                        loop {
                            match maskfilter::accept_checked(&l, mask.as_ref()).await {
                                Ok((c, _)) => {
                                    // 官方 `proxy/dokodemo/dokodemo.go`：Debug `processing connection from: <peer>`，
                                    // 紧接着 Info `received request for <peer>`（两者与 access/出站行同 ctx id）。
                                    let sid = crate::session::new_id();
                                    if let Ok(peer) = c.peer_addr() {
                                        let text = crate::logsink::fmt_addr(peer.ip(), peer.port());
                                        crate::log_line(
                                            crate::LogLevel::Debug,
                                            &format!("[{sid}] proxy/dokodemo: processing connection from: {text}"),
                                        );
                                        crate::session::log_info(
                                            sid,
                                            &format!("proxy/dokodemo: received request for {text}"),
                                        );
                                    }
                                    // `followRedirect: true`：目标取 iptables REDIRECT 之前的原始目的地址
                                    // （官方从 context 的 outbound target 取，等价）。取不到就断开 ——
                                    // 官方在没有 outbound target、也没有 TLS SNI 时报 `unable to get destination`。
                                    let target = if follow_redirect {
                                        orig_dst_target(&c)
                                    } else {
                                        crate::app::udp::dokodemo_target(
                                            &addr,
                                            port,
                                            c.local_addr().ok(),
                                            port_map.as_ref(),
                                        )
                                    };
                                    let Some((host, port)) = target else {
                                        continue;
                                    };
                                    let req = socks::Request { host, port, cmd: 1, socks4: false, user: None };
                                    ctx.spawn_dispatch(c, req, tag.clone(), Reply::Silent, Vec::new(), Vec::new(), true, false, None, false, Some(sid), false);
                                }
                                Err(e) => eprintln!("rxray: dokodemo accept error: {e}"),
                            }
                        }
                    }));
            }
        }
        "shadowsocks" => {
            let settings = inb.settings.clone().unwrap_or_default();
            let method = settings.method.as_deref().and_then(SsMethod::parse);
            let Some(method) = method else {
                eprintln!(
                    "rxray: shadowsocks {listen}: unsupported method {:?}",
                    settings.method
                );
                return Ok(out);
            };
            let password = settings.password.clone().unwrap_or_default();
            // 官方 `ShadowsocksServerConfig.Email/Level`：单密码形态的账号标识。
            let ss_email = settings.email.clone().unwrap_or_default();
            let ss_level = settings.level.unwrap_or(0);
            // 多用户形态：PSK 与 email/level 一一对应（顺序与 `clients` 一致）。
            let client_users: Vec<(String, String, u32)> = settings
                .clients
                .iter()
                .filter_map(|u| {
                    u.password.clone().map(|psk| {
                        (
                            psk,
                            u.email.clone().unwrap_or_default(),
                            u.level.unwrap_or(0),
                        )
                    })
                })
                .collect();
            let client_psks: Vec<String> = client_users.iter().map(|u| u.0.clone()).collect();
            // 运行期用户表：多用户形态放 `clients`，单密码形态放一条合成账号
            // （`settings.email`/`level`），这样 `api inbounduser` 在两种形态下都能列出人。
            let mut ss_entries: Vec<shadowsocks::UserEntry> = client_users
                .iter()
                .map(|(psk, email, level)| shadowsocks::UserEntry {
                    password: psk.clone(),
                    email: email.clone(),
                    level: *level,
                })
                .collect();
            if ss_entries.is_empty() {
                ss_entries.push(shadowsocks::UserEntry {
                    password: password.clone(),
                    email: ss_email.clone(),
                    level: ss_level,
                });
            }
            let ss_cipher = settings
                .method
                .as_deref()
                .map(shadowsocks::cipher_type_name)
                .unwrap_or("UNKNOWN")
                .to_string();
            let ss_users =
                shadowsocks::new_user_table(ss_cipher, !client_users.is_empty(), ss_entries);
            crate::obs::api::register_shadowsocks_user_table(&tag, ss_users.clone());
            if password.is_empty() {
                eprintln!("rxray: shadowsocks {listen}: missing settings.password");
                return Ok(out);
            }
            let wants_udp = settings
                .network
                .as_deref()
                .map(|n| n.split(',').any(|x| x.trim() == "udp"))
                .unwrap_or(false);
            // 官方 tcp 与 udp 是两个独立的 inbound worker，manager 先起 tcp worker
            // 再起 udp worker：所以 `listening tcp on` 一定早于 `listening UDP on`。
            let l = bind_inbound_tcp(&listen, inb.port.unwrap_or(0), dynamic).await?;
            // 官方 `filter` 在 tcp 链上包 `Listener`：shadowsocks 走 tcp 传输，同样适用。
            let mask = maskfilter::from_inbound(inb, true)?;
            log_tcp_listening(&listen);
            let udp_before_lines = crate::app::startup::listen_line_count();
            if wants_udp {
                // 入站 UDP 的 routing 上下文（与 vless/vmess/trojan 共用同一个判定器）。
                // ctx.proxies 是五类代理出站；隧道型（wireguard/hysteria/masque）从
                // ctx.misc 合成后追加，SS 入站 UDP 才能 Forward 到它们。
                let mut udp_proxies = ctx.proxies.clone();
                udp_proxies.extend(crate::tunnel_proxies_from_misc(&ctx.misc));
                let udp_ctx: Option<trojan_server::UdpRouteCtx> = route::Router::from_config(cfg)
                    .map(|r| {
                        (
                            std::sync::Arc::new(trojan_server::UdpRouter {
                                router: r,
                                direct_tags: ctx.freedom_tags.clone(),
                                proxies: udp_proxies.clone(),
                            }),
                            tag.clone(),
                        )
                    });
                let udp_ctx_child = udp_ctx.clone();
                let udp_ctx_2022 = udp_ctx.clone();
                match method {
                    SsMethod::V2022(m) => {
                        // 多用户（EIH）：`password` 作 master，每包按 EIH 反查 user；
                        // 单用户仍走原入口（头用自身 PSK 加密，无 EIH 块）。
                        let r = if client_psks.is_empty() {
                            ss2022_udp::serve(listen.clone(), m, password.clone(), udp_ctx_2022)
                        } else {
                            // 用户表从控制面口径现取：`api inbounduser add/remove` 之后
                            // 无需重启进程，下一个 UDP 包即按新表鉴权。
                            let table = ss_users.clone();
                            let key_len = m.key_len();
                            let src: ss2022_udp::SsUsersSource = std::sync::Arc::new(move || {
                                shadowsocks::snapshot(&table)
                                    .entries
                                    .into_iter()
                                    .filter_map(|u| {
                                        ss2022_udp::psk_of(&u.password)
                                            .ok()
                                            .filter(|k| k.len() == key_len)
                                            .map(|k| (k, u.email))
                                    })
                                    .collect()
                            });
                            ss2022_udp::serve_multi_dynamic(
                                listen.clone(),
                                m,
                                password.clone(),
                                src,
                                udp_ctx_2022,
                            )
                        };
                        if let Err(e) = r {
                            eprintln!("rxray: shadowsocks-2022 udp {listen}: {e}");
                        }
                    }
                    SsMethod::Legacy(m) => {
                        let listen2 = listen.clone();
                        let password2 = password.clone();
                        tokio::spawn(async move {
                            if let Err(e) =
                                ss_udp::serve(listen2, m, password2, udp_ctx_child).await
                            {
                                eprintln!("rxray: shadowsocks udp: {e}");
                            }
                        });
                    }
                }
            }
            if wants_udp {
                // ss 的 UDP 侧在派生任务里 bind 完才打 `listening UDP on`，
                // 官方是在 Start 里同步打完再返回，所以这里等这一行落盘再继续。
                crate::app::startup::wait_listen_line_after(udp_before_lines).await;
            }
            let ctx = ctx.clone();
            // 官方 `Inbound.saltFilter = antireplay.NewMapFilter(60)`：进程内所有 ss-2022 连接共享。
            let salt_filter = std::sync::Arc::new(ss2022::SaltFilter::new(60));
            out.push(tokio::spawn(async move {
                    loop {
                        match maskfilter::accept_checked(&l, mask.as_ref()).await {
                            Ok((c, ss_peer)) => {
                                c.set_nodelay(true).ok();
                                let ss_local = c.local_addr().ok();
                                let ss_local_ip = ss_local.map(|a| a.ip());
                                let ss_local_port = ss_local.map(|a| a.port()).unwrap_or(0);
                                let ctx = ctx.clone();
                                let tag = tag.clone();
                                let password = password.clone();
                                let ss_users = ss_users.clone();
                                let ss_email = ss_email.clone();
                                let salt_filter = salt_filter.clone();
                                tokio::spawn(async move {
                                    let slot = crate::obs::conn_slot::ConnSlot::new(&tag);
                                    let cancelled = slot.clone();
                                    crate::obs::conn_slot::SLOT.scope(slot, async move {
                                    tokio::select! {
                                    r = async move {
                                    // 官方把 `stat.CounterConnection` 包在 transport 连接上，
                                    // shadowsocks 入站记的是 socket 上的加密字节（salt、长度、
                                    // AEAD tag、ss-2022 的随机 padding 都算），payload 层推不出来。
                                    // 计数器跟着连接走，Drop 时一次入库；同时声明这个 tag 由
                                    // transport 层记账，dispatcher 不再按 payload 重复计。
                                    let ss_up = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                                    let ss_down = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
                                    let _ss_stat = shadowsocks::TransportStatGuard::new(
                                        tag.clone(),
                                        ss_up.clone(),
                                        ss_down.clone(),
                                    );
                                    let mut c = shadowsocks::CountingStream::new(c, ss_up, ss_down);
                                    // 每连接读一次用户表：`api adu`/`rmu` 改完，下一个连接就生效。
                                    let ss_snap = shadowsocks::snapshot(&ss_users);
                                    let ss_psks: Vec<String> =
                                        ss_snap.entries.iter().map(|u| u.password.clone()).collect();
                                    // 官方 `proxy/shadowsocks/protocol.go:59`：`ReadTCPSession` 先读满 50 字节，
                                    // 读不满 → `failed to read 50 bytes > <err>`；user 匹配不上 →
                                    // `failed to match an user > proxy/shadowsocks: Not Found`；
                                    // 两种都先 drain 掉剩余字节（`drain.WithError`），再打 connection ends 与 rejected 行。
                                    let mut prefix: Vec<u8> = Vec::new();
                                    let handshake_deadline = tokio::time::Instant::now()
                                        + crate::app::policy::handshake_timeout();
                                    if let SsMethod::Legacy(m) = &method {
                                        let mut head = [0u8; 50];
                                        let mut got = 0usize;
                                        let mut why: Option<String> = None;
                                        // 官方读这 50 字节时带着 `Handshake`（level 0）读超时：
                                        // 超时表现为 `failed to read 50 bytes > i/o timeout`，之后照旧
                                        // drain 残留并记 rejected，所以这里不直接 `?`，而是填 `why`。
                                        while got < head.len() {
                                            let remaining = handshake_deadline.saturating_duration_since(tokio::time::Instant::now());
                                            if remaining.is_zero() {
                                                why = Some("i/o timeout".to_string());
                                                break;
                                            }
                                            match tokio::time::timeout(remaining, c.read(&mut head[got..])).await {
                                                Ok(Ok(0)) => {
                                                    why = Some(if got == 0 { "EOF" } else { "unexpected EOF" }.to_string());
                                                    break;
                                                }
                                                Ok(Ok(n)) => got += n,
                                                Ok(Err(e)) => {
                                                    why = Some(e.to_string());
                                                    break;
                                                }
                                                Err(_) => {
                                                    why = Some("i/o timeout".to_string());
                                                    break;
                                                }
                                            }
                                        }
                                        let handshake_timed_out = why.as_deref() == Some("i/o timeout");
                                        let inner = match why {
                                            Some(e) => Some(format!("proxy/shadowsocks: failed to read 50 bytes > {e}")),
                                            None if !ss_psks
                                                .iter()
                                                .any(|p| shadowsocks::user_matches(*m, p, &head)) => Some(
                                                "proxy/shadowsocks: failed to match an user > proxy/shadowsocks: Not Found"
                                                    .to_string(),
                                            ),
                                            None => None,
                                        };
                                        if let Some(inner) = inner {
                                            let mut d = crate::drain::Drainer::new(got);
                                            // 官方这里 drain 也受同一个读 deadline 约束：握手已超时，
                                            // deadline 早就到了，drain 立即失败（等于不读）。照着来，
                                            // 否则空闲连接会卡在 drain 的 read 上不释放。
                                            let res = if handshake_timed_out
                                                || handshake_deadline
                                                    <= tokio::time::Instant::now()
                                            {
                                                Ok(())
                                            } else {
                                                match tokio::time::timeout_at(
                                                    handshake_deadline,
                                                    d.drain(&mut c),
                                                )
                                                .await
                                                {
                                                    Ok(r) => r,
                                                    Err(_) => Err("i/o timeout".to_string()),
                                                }
                                            };
                                            let msg = crate::drain::with_error(res, &inner);
                                            let peer_str = ss_peer.to_string();
                                            crate::logsink::write_access_status(
                                                &crate::log_timestamp(),
                                                &peer_str,
                                                "rejected",
                                                "",
                                                None,
                                                Some(&msg),
                                                None,
                                            );
                                            log_inbound_connection_end(
                                                Some("proxy/shadowsocks"),
                                                &format!("failed to create request from: {peer_str} > {msg}"),
                                            );
                                            return;
                                        }
                                        prefix = head.to_vec();
                                    }
                                    let c = crate::trojan_server::Prefixed { prefix, pos: 0, inner: c };
                                    let mut io: SsStream<
                                        crate::trojan_server::Prefixed<shadowsocks::CountingStream<TcpStream>>,
                                    > = match method {
                                        SsMethod::Legacy(m) => {
                                            SsStream::Legacy(shadowsocks::server(c, m, &password).await)
                                        }
                                        SsMethod::V2022(m) => match if ss_snap.multi && !ss_psks.is_empty()
                                        {
                                            ss2022::server_multi(c, m, &password, &ss_psks)
                                        } else {
                                            ss2022::server(c, m, &password)
                                        } {
                                            Ok(io) => SsStream::V2022(io),
                                            Err(e) => {
                                                eprintln!("rxray: shadowsocks-2022 {tag}: {e}");
                                                return;
                                            }
                                        },
                                    };
                                    let sid = crate::session::new_id();
                                    let io_kind_2022 = matches!(io, SsStream::V2022(_));
                                    if let SsStream::V2022(ref mut s) = io {
                                        s.set_salt_filter(salt_filter.clone());
                                    }
                                    // 官方 `proxy/shadowsocks`：请求头读取受 `Handshake`（level 0）读超时约束。
                                    let header = crate::app::policy::handshake_read_until(
                                        handshake_deadline,
                                        io.read_request_header(),
                                    )
                                    .await;
                                    // user 统计：单密码形态用 settings.email/level，
                                    // 多用户形态用 EIH 反查命中的 clients[i]。
                                    let (email, level) = match &io {
                                        SsStream::V2022(s) => match s.chosen_user {
                                            Some(i) => ss_snap
                                                .entries
                                                .get(i)
                                                .map(|u| (u.email.clone(), u.level))
                                                .unwrap_or((ss_email.clone(), ss_level)),
                                            None => (ss_email.clone(), ss_level),
                                        },
                                        SsStream::Legacy(_) => (ss_email.clone(), ss_level),
                                    };
                                    let _online = if crate::stats::tracks_online(level) && !email.is_empty() {
                                        crate::stats::OnlineGuard::new(&email, &ss_peer.to_string())
                                    } else {
                                        crate::stats::OnlineGuard::disabled()
                                    };
                                    match header {
                                        Ok((host, port)) => {
                                            // 官方入站把 dispatcher 包在 `common/mux.Server` 里：
                                            // 目标地址是 `v1.mux.cool` 的请求按 mux 载波处理
                                            // （ss 出站开 mux 时首包请求头就指向 `v1.mux.cool:9527`，
                                            // 随后是 smux 帧）。日志仍是普通 access 行。
                                            if host == crate::mux::MUX_COOL_HOST
                                                && port == crate::mux::MUX_COOL_PORT
                                            {
                                                // 官方 ss 入站对 mux 载波只打自己的隧道路由行
                                                // （`proxy/shadowsocks: tunnelling request to …`），
                                                // 不打 `from … accepted …`（实测 2026-12-28）。
                                                crate::log_line(
                                                    crate::LogLevel::Info,
                                                    &format!(
                                                        "[{}] proxy/shadowsocks: tunnelling request to tcp:{}:{}",
                                                        sid,
                                                        crate::mux::MUX_COOL_HOST,
                                                        crate::mux::MUX_COOL_PORT
                                                    ),
                                                );
                                                let mux_access = crate::mux::MuxAccess {
                                                    from: format!("tcp:{ss_peer}"),
                                                    in_tag: tag.to_string(),
                                                    email: if email.is_empty() {
                                                        None
                                                    } else {
                                                        Some(email.clone())
                                                    },
                                                    out_tag: crate::logsink::default_out_tag()
                                                        .unwrap_or_else(|| "direct".to_string()),
                                                    sid,
                                                };
                                                let stream =
                                                    crate::stats::meter(io, email.clone(), level);
                                                let _ = crate::mux::serve(
                                                    stream, None, Some(mux_access), None,
                                                )
                                                .await;
                                                return;
                                            }
                                            // 与服务端 vless/vmess/trojan 保持一致：shadowsocks
                                            // 入站的拨号也必须过 freedom finalRules 这道门。
                                            if let Some(peer) = tokio::net::lookup_host((host.as_str(), port))
                                                .await
                                                .ok()
                                                .and_then(|mut it| it.next())
                                            {
                                                if let Some(gate) = finalrule::server_gate_full("tcp", peer.port(), peer.ip()) {
                                                    // 官方 freedom `firewall[].reply` 是把字节写回
                                                    // 这条入站连接（ss 加密流）再看 `delay` 后关闭。
                                                    if !gate.reply.is_empty() {
                                                        use tokio::io::AsyncWriteExt as _;
                                                        let _ = io.write_all(&gate.reply).await;
                                                        let _ = io.flush().await;
                                                    }
                                                    tokio::time::sleep(gate.delay).await;
                                                    finalrule::log_closed(&gate.dest, gate.log);
                                                    return;
                                                }
                                            }
                                            // 官方 `proxy/shadowsocks/server.go`：目标解析完成后先打
                                            // `[Info] [<id>] proxy/shadowsocks: tunnelling request to tcp:<host>:<port>`，
                                            // access 行带 `[<in> >> <out>]`，收尾再打
                                            // `connection ends > proxy/shadowsocks: connection ends > io: read/write on closed pipe`，
                                            // 三行共用同一个 id。
                                            // 官方 ss-2022 的包名与动词都与 v1 不同：
                                            // `proxy/shadowsocks_2022: tunneling request to …`（单 l）。
                                            let (pkg, verb) = if io_kind_2022 {
                                                ("proxy/shadowsocks_2022", "tunneling request to")
                                            } else {
                                                ("proxy/shadowsocks", "tunnelling request to")
                                            };
                                            // 官方多用户形态（`inbound_multi.go`）在这条 info 末尾多打
                                            // ` for user <email>`；单用户形态没有（`inbound.go`）。
                                            let user_suffix = if ss_snap.multi && !email.is_empty() {
                                                format!(" for user {email}")
                                            } else {
                                                String::new()
                                            };
                                            crate::session::log_info(
                                                sid,
                                                &format!("{pkg}: {verb} tcp:{}{user_suffix}", crate::logsink::fmt_host(&host, port)),
                                            );
                                            let access = crate::AccessCtx {
                                                from: crate::logsink::fmt_addr(ss_peer.ip(), ss_peer.port()),
                                                to: format!("tcp:{}", crate::logsink::fmt_host(&host, port)),
                                                detour: true,
                                                email: if email.is_empty() { None } else { Some(email.clone()) },
                                                sid,
                                            };
                                            let before = outbound_failure_count();
                                            let _end = dispatch_stream(
                                                ctx,
                                                crate::stats::meter(io, email.clone(), level),
                                                socks::Request { host, port, cmd: 1, socks4: false, user: None },
                                                tag,
                                                (ss_local_ip, Some(ss_peer.ip())),
                                                ss_local_port,
                                                if email.is_empty() { None } else { Some(email.clone()) },
                                                Some(access),
                                                ss_local.map(|l| (l, ss_peer)),
                                            )
                                            .await;
                                            // 官方两种收尾（同 id）：出站失败后是 `io: read/write on closed pipe`，
                                            // 正常 relay 被客户端关闭是 `context canceled`（26.11.9 实测）。
                                            let tail = if outbound_failure_count() > before {
                                                "connection ends > io: read/write on closed pipe"
                                            } else {
                                                "connection ends > context canceled"
                                            };
                                            log_inbound_connection_end_with_id(sid, Some(pkg), tail);
                                        }
                                        Err(e) => {
                                            // 官方 `protocol.go:115-127`：地址解析失败也走 drain，
                                            // 外层 `failed to create request from: <peer> >` 只出现在
                                            // connection ends 行，rejected 行是纯错误链。
                                            let inner_msg = format!("proxy/shadowsocks: {e}");
                                            match io {
                                                SsStream::Legacy(s) => {
                                                    let mut stream = s.into_inner();
                                                    let mut d = crate::drain::Drainer::new(50);
                                                    let res = d.drain(&mut stream).await;
                                                    let msg = crate::drain::with_error(res, &inner_msg);
                                                    let peer_str = ss_peer.to_string();
                                                    crate::logsink::write_access_status(
                                                        &crate::log_timestamp(),
                                                        &peer_str,
                                                        "rejected",
                                                        "",
                                                        None,
                                                        Some(&msg),
                                                        None,
                                                    );
                                                    log_inbound_connection_end(
                                                        Some("proxy/shadowsocks"),
                                                        &format!("failed to create request from: {peer_str} > {msg}"),
                                                    );
                                                }
                                                SsStream::V2022(_) => {
                                                    // 官方 `app/proxyman/inbound` 的统一收尾行；文案来自
                                                    // `InitServerStream` 的错误链（批次 418）。
                                                    log_inbound_connection_end_with_id(
                                                        sid,
                                                        Some("proxy/shadowsocks_2022"),
                                                        &e.to_string(),
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    } => r,
                                    _ = cancelled.killed() => {
                                        log_inbound_connection_end(
                                            Some("proxy/shadowsocks"),
                                            "connection ends > context canceled",
                                        );
                                    }
                                    }
                                    })
                                    .await;
                                });
                            }
                            Err(e) => eprintln!("rxray: shadowsocks accept error: {e}"),
                        }
                    }
                }));
        }
        // masque 入站（9-6c）：TLS(ALPN h2) + HTTP/2 扩展 CONNECT(`:protocol: connect-ip`)。
        // 地址池来自 `settings.address`，认证来自 `settings.users`；h3 路径留待后续。
        "masque" => {
            let settings = std::sync::Arc::new(
                masque::MasqueServerSettings::from_in(
                    inb.settings.as_ref().unwrap_or(&Default::default()),
                    inb.stream_settings.as_ref(),
                )
                .map_err(|e| format!("masque inbound: {e}"))?,
            );
            // 官方在 `proxy/masque.NewServer` 才检查「前缀内可用主机地址」，错误链挂创建期。
            settings
                .validate_host_addrs()
                .map_err(|e| format!("main: failed to create server > proxy/masque: {e}"))?;
            let ss = inb
                .stream_settings
                .as_ref()
                .ok_or_else(|| "masque inbound: streamSettings required".to_string())?;
            let cert = ss
                .tls_settings
                .as_ref()
                .and_then(|t| t.certificates.first())
                .ok_or_else(|| {
                    "masque inbound: tlsSettings.certificates[0] required".to_string()
                })?;
            let cert_file = cert
                .certificate_file
                .clone()
                .ok_or_else(|| "masque inbound: certificateFile required".to_string())?;
            let key_file = cert
                .key_file
                .clone()
                .ok_or_else(|| "masque inbound: keyFile required".to_string())?;
            let tls_cert = tls_cert::ServerCert::load_with_usage(
                &cert_file,
                &key_file,
                cert.usage.as_deref(),
                cert.build_chain,
            )
            .map_err(|e| e.to_string())?;
            // 官方 `hub.go` 的 `serverVersions`：`h2 = alpn 含 h2`，`h3 = alpn 含 h3 || !h2`
            // （也就是说「没写 alpn」默认只开 h3）。
            let alpn: Vec<String> = ss
                .tls_settings
                .as_ref()
                .map(|t| t.alpn.iter().map(|a| a.to_ascii_lowercase()).collect())
                .unwrap_or_default();
            let (h2, h3) = masque::server_versions(&alpn);
            // 官方 `hub.go`：`h2` 开 TCP/h2 监听，`h3` 开 QUIC 监听（同一地址端口，UDP）。
            let pool = std::sync::Arc::new(masque_h2_server::MasquePool::new(&settings.address));
            // h3 分支要用的副本必须先取，h2 分支会把 settings/pool 移进监听任务。
            let settings_h3 = settings.clone();
            let pool_h3 = pool.clone();
            let cert_h3 = cert_file.clone();
            let cert_usage_h3 = ss
                .tls_settings
                .as_ref()
                .and_then(|t| t.certificates.first())
                .and_then(|c| c.usage.clone());
            let cert_chain_h3 = ss
                .tls_settings
                .as_ref()
                .and_then(|t| t.certificates.first())
                .map(|c| c.build_chain)
                .unwrap_or(false);
            let key_h3 = key_file.clone();
            // MASQUE over h3 走 rustls/QUIC 栈，曲线偏好解析后透传（ring 能力内组）。
            let curve_h3 = ss
                .tls_settings
                .as_ref()
                .map(|t| crate::transport::peer_verify::resolve_curve_names(&t.curve_preferences))
                .transpose()?
                .unwrap_or_default();
            if h2 {
                // 官方 `hub.go` 的 serverVersions：alpn 含 h2 才开 TCP/h2 监听。
                let params = std::sync::Arc::new(tls13_server::RealityServerParams {
                    private_key: x25519_dalek::StaticSecret::random_from_rng(rand::rngs::OsRng),
                    short_ids: Vec::new(),
                    server_names: Vec::new(),
                    dest: "127.0.0.1:1".to_string(),
                    max_time_diff_secs: 0,
                    cert: std::sync::Arc::new(
                        crate::cert::RealityCert::generate().map_err(|e| e.to_string())?,
                    ),
                    tls_cert: Some(tls_cert),
                    plain: false,
                    ws: None,
                    httpupgrade: None,
                    xhttp: false,
                    xhttp_h2: false,
                    trusted_xff: Vec::new(),
                    grpc: None,
                    tcp_masks: tls13_server::tcp_mask_steps(
                        ss.finalmask
                            .as_ref()
                            .map(|f| f.tcp.as_slice())
                            .unwrap_or(&[]),
                    )
                    .map_err(|e| format!("infra/conf: {e}"))?,
                    alpn: vec!["h2".to_string()],
                    curve_groups: ss
                        .tls_settings
                        .as_ref()
                        .map(|t| {
                            crate::transport::peer_verify::resolve_curve_names(&t.curve_preferences)
                        })
                        .transpose()?
                        .unwrap_or_default(),
                    http_obfs: http_obfs_enabled(ss),
                });
                // 官方 `hub.go` 的 h2 监听走 `internet.ListenTCP(ctx, addr, listen, SocketSettings)`：
                // listener 本身也要吃 `sockopt`（mark / interface），interface 失败整体失败。
                let listen_addr: std::net::SocketAddr = listen
                    .parse()
                    .map_err(|e| format!("masque inbound: bad listen {listen}: {e}"))?;
                let std_l = crate::sockopt::bind_tcp_listener(
                    listen_addr,
                    ss.sockopt
                        .as_ref()
                        .unwrap_or(&crate::config::Sockopt::default()),
                )
                .map_err(|e| format!("bind {listen}: {e}"))?;
                let l = TcpListener::from_std(std_l).map_err(|e| format!("bind {listen}: {e}"))?;
                // 官方对 inbound 的统一包装：`sockopt.acceptProxyProtocol` 时先吃掉 PROXY 头，
                // 再交给 TLS 层（masque h2 同样适用）。
                let accept_proxy = ss
                    .sockopt
                    .as_ref()
                    .and_then(|o| o.accept_proxy_protocol)
                    .unwrap_or(false);
                // 官方 `filter` 包 tcp `Listener`：masque 入站（h2 over TLS）同样适用。
                let mask = maskfilter::from_inbound(inb, true)?;
                // 批次 472 取证（官方 transport/internet/masque/hub.go:86）：h2 监听打
                // `transport/internet/masque: listening TCP for MASQUE over HTTP/2 on <addr>`，
                // 不再用泛化的 `transport/internet/raw: listening tcp on`。
                crate::log_line(
                        crate::LogLevel::Info,
                        &format!("transport/internet/masque: listening TCP for MASQUE over HTTP/2 on {listen}"),
                    );
                out.push(tokio::spawn(async move {
                    loop {
                        let (mut c, peer) =
                            match maskfilter::accept_checked(&l, mask.as_ref()).await {
                                Ok(v) => v,
                                Err(e) => {
                                    eprintln!("rxray: masque accept error: {e}");
                                    continue;
                                }
                            };
                        if accept_proxy {
                            match sockopt::accept_proxy_header(&mut c, true).await {
                                Ok(Some(real)) => {
                                    eprintln!("rxray: masque PROXY src {real} (peer {peer})")
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    eprintln!("rxray: masque bad PROXY header from {peer}: {e}");
                                    continue;
                                }
                            }
                        }
                        let params = params.clone();
                        let settings = settings.clone();
                        let pool = pool.clone();
                        tokio::spawn(async move {
                            let addrs = tls13_server::MaskAddrs {
                                local: c.local_addr().ok(),
                                remote: c.peer_addr().ok(),
                            };
                            // 官方 `hub.go:206`：TLS 握手有 10s 上限，超时直接断开。
                            let accepted = tokio::time::timeout(
                                std::time::Duration::from_secs(10),
                                tls13_server::accept_with_addrs(c, &params, addrs),
                            )
                            .await;
                            match accepted {
                                Ok(Ok(tls13_server::Accepted::Proxy(stream))) => {
                                    if let Err(e) =
                                        masque_h2_server::serve(stream, settings, pool, peer).await
                                    {
                                        eprintln!("rxray: masque/h2: {e}");
                                    }
                                }
                                Ok(Ok(tls13_server::Accepted::Fallback)) => {}
                                Ok(Err(e)) => eprintln!("rxray: masque tls accept: {e}"),
                                Err(_) => {
                                    eprintln!("rxray: masque tls handshake timed out (10s)")
                                }
                            }
                        });
                    }
                }));
            }
            if h3 {
                let addr: std::net::SocketAddr = listen
                    .parse()
                    .map_err(|e| format!("masque h3 listen {listen}: {e}"))?;
                // 批次 472 取证（官方 transport/internet/masque/hub.go:79）：h3(QUIC) 监听打
                // `transport/internet/masque: listening UDP for MASQUE over HTTP/3 on <addr>`，
                // 不再用泛化的 `transport/internet/udp: listening UDP on`。
                crate::log_line(
                        crate::LogLevel::Info,
                        &format!("transport/internet/masque: listening UDP for MASQUE over HTTP/3 on {listen}"),
                    );
                let quic_h3 = inb
                    .stream_settings
                    .as_ref()
                    .and_then(|s| s.quic_params.clone());
                // 官方 `hub.go` 的 `finalmask.filter` 包的是 `ListenPacket`，h3（QUIC）同样生效；
                // 早先这里只给 h2 的 TCP 监听挂了 filter，h3 上「配置期通过、运行期不生效」。
                let filter_h3 = maskfilter::from_inbound(inb, false)
                    .map_err(|e| format!("infra/conf: {e}"))?
                    .map(std::sync::Arc::new);
                out.push(tokio::spawn(async move {
                    if let Err(e) = masque_h3::serve(
                        addr,
                        &cert_h3,
                        &key_h3,
                        settings_h3,
                        pool_h3,
                        quic_h3.as_ref(),
                        filter_h3,
                        cert_usage_h3.as_deref(),
                        cert_chain_h3,
                        &curve_h3,
                    )
                    .await
                    {
                        eprintln!("rxray: masque/h3: {e}");
                    }
                }));
            }
        }
        // `protocol: hysteria`（官方 `proxy/hysteria` 协议 + `network: hysteria` 传输）。
        "hysteria" => {
            let settings = Arc::new(hysteria_inbound_settings(inb)?);
            // 官方 `proxy/hysteria` 的 UDP listener 走 `ListenSystemPacket(ctx, addr, listen, SocketSettings)`：
            // `streamSettings.sockopt` 的 v6only / mark / interface 都要落在监听 socket 上。
            let hy_opts = inb
                .stream_settings
                .as_ref()
                .and_then(|s| s.sockopt.clone())
                .unwrap_or_default();
            // 官方 `proxy/hysteria` 在回成功响应后走 `dispatcher.DispatchLink`，
            // 因此这里的 TCP 会话必须交给 routing（含出站选择与 freedom finalRules），
            // 不能直连。
            let ctx_tcp = ctx.clone();
            let tag_tcp = tag.clone();
            let on_tcp = Arc::new(
                move |stream: hysteria_server::QuicStream,
                      peer: std::net::SocketAddr,
                      email: Option<String>| {
                    let ctx = ctx_tcp.clone();
                    let tag = tag_tcp.clone();
                    tokio::spawn(async move {
                        let sid = crate::session::new_id();
                        let dispatch = move |s: hysteria_server::QuicStream,
                                             host: String,
                                             port: u16| {
                            let ctx = ctx.clone();
                            let tag = tag.clone();
                            async move {
                                let to = format!("tcp:{}", crate::logsink::fmt_host(&host, port));
                                dispatch_stream(
                                    ctx,
                                    s,
                                    socks::Request {
                                        host,
                                        port,
                                        cmd: 1,
                                        socks4: false,
                                        user: None,
                                    },
                                    tag,
                                    // hysteria 走 QUIC/UDP，拿不到 TCP 语义的「本地地址」，
                                    // `origin` 在这种入站上退化为不绑源地址。
                                    (None, Some(peer.ip())),
                                    0,
                                    None,
                                    Some(crate::AccessCtx {
                                        from: crate::logsink::fmt_addr(peer.ip(), peer.port()),
                                        to,
                                        email: email.clone(),
                                        sid,
                                        // 官方 hysteria 入站同样写 access 行，且带 `[hy-in >> <out>]`
                                        // （批次 436 用 access 文件取证；出站无 tag 时只剩 `email: u1`）。
                                        detour: true,
                                    }),
                                    // hysteria 走 QUIC/UDP，无 TCP 语义的客户端 socket，传 None。
                                    None,
                                )
                                .await;
                            }
                        };
                        if let Err(e) =
                            hysteria_proxy::serve_tcp_session(stream, Some(peer), sid, dispatch)
                                .await
                        {
                            eprintln!("rxray: hysteria error: {e}");
                        }
                    });
                },
            )
                as Arc<
                    dyn Fn(hysteria_server::QuicStream, std::net::SocketAddr, Option<String>)
                        + Send
                        + Sync,
                >;
            // UDP 会话同样要过 routing（官方 `udpSessionManager` → `DispatchLink`）。
            let ctx_udp = ctx.clone();
            let tag_udp = tag.clone();
            let router: hysteria_proxy::UdpRouter = Arc::new(move |host: String, port: u16| {
                let ctx = ctx_udp.clone();
                let tag = tag_udp.clone();
                Box::pin(async move {
                    let mut req = socks::Request {
                        host,
                        port,
                        cmd: 3,
                        socks4: false,
                        user: None,
                    };
                    match ctx.resolve(&mut req, &tag, "udp").await {
                        Target::Block => hysteria_proxy::UdpVerdict::Deny,
                        Target::BlockDelay(gate) => {
                            hysteria_proxy::UdpVerdict::DenyDelay(gate.delay)
                        }
                        // 批次 467：缺 handler 与 block 同义（该路径不置位 defer，仅防御）。
                        Target::MissingTag(_) => hysteria_proxy::UdpVerdict::Deny,
                        // `outboundTag` 指向 blackhole 出站时也是阻断（官方同义）。
                        Target::Misc(MiscOutbound::Blackhole { .. }, _) => {
                            hysteria_proxy::UdpVerdict::Deny
                        }
                        // proxy 出站：交给 outbound 的 UDP 处理（官方 DispatchLink 语义）。
                        Target::Proxy(_) => hysteria_proxy::UdpVerdict::Forward,
                        _ => hysteria_proxy::UdpVerdict::Allow,
                    }
                })
                    as std::pin::Pin<
                        Box<dyn std::future::Future<Output = hysteria_proxy::UdpVerdict> + Send>,
                    >
            });
            // 会话内按目标缓存出站通道：hysteria 一个 UDP session 固定一个目标。
            let out_udp: Arc<tokio::sync::Mutex<std::collections::HashMap<(String, u16), OutUdp>>> =
                Arc::new(tokio::sync::Mutex::new(std::collections::HashMap::new()));
            let ctx_fwd = ctx.clone();
            let tag_fwd = tag.clone();
            let forwarder: hysteria_proxy::UdpForwarder =
                Arc::new(move |host: String, port: u16, data: Vec<u8>| {
                    let ctx = ctx_fwd.clone();
                    let tag = tag_fwd.clone();
                    let cache = out_udp.clone();
                    Box::pin(async move {
                        let mut req = socks::Request {
                            host: host.clone(),
                            port,
                            cmd: 3,
                            socks4: false,
                            user: None,
                        };
                        let Target::Proxy(p) = ctx.resolve(&mut req, &tag, "udp").await else {
                            return None;
                        };
                        let key = (host.clone(), port);
                        let mut g = cache.lock().await;
                        if !g.contains_key(&key) {
                            let opened = tokio::time::timeout(
                                std::time::Duration::from_secs(10),
                                open_udp_outbound(&p, &host, port, &tag, None),
                            )
                            .await;
                            match opened {
                                Ok(Ok(c)) => {
                                    crate::log_line(
                                        crate::LogLevel::Info,
                                        &format!(
                                            "rxray: hysteria udp {host}:{port} via outbound {}",
                                            p.tag
                                        ),
                                    );
                                    g.insert(key.clone(), c);
                                }
                                Ok(Err(e)) => {
                                    eprintln!("rxray: hysteria udp forward {host}:{port}: {e}");
                                    return None;
                                }
                                Err(_) => {
                                    eprintln!(
                                        "rxray: hysteria udp forward {host}:{port}: timed out"
                                    );
                                    return None;
                                }
                            }
                        }
                        let c = g.get_mut(&key)?;
                        c.send(data);
                        tokio::time::timeout(std::time::Duration::from_secs(10), c.recv())
                            .await
                            .ok()
                            .flatten()
                    })
                        as std::pin::Pin<
                            Box<dyn std::future::Future<Output = Option<Vec<u8>>> + Send>,
                        >
                });
            let on_udp = Arc::new(
                move |conn: quinn::Connection,
                      id: u32,
                      rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
                      _user: Option<hysteria_server::HysteriaUser>| {
                    let idle = std::time::Duration::from_secs(60);
                    let router = router.clone();
                    let forwarder = forwarder.clone();
                    Box::pin(async move {
                        let _ = hysteria_proxy::serve_udp_session(
                            conn,
                            id,
                            rx,
                            idle,
                            Some(router),
                            Some(forwarder),
                        )
                        .await;
                    }) as hysteria_server::UdpFuture
                },
            ) as hysteria_server::UdpHandler;
            let addr: std::net::SocketAddr = listen
                .parse()
                .map_err(|e| format!("bad listen addr {listen}: {e}"))?;
            // 官方在 inbound `listen` 阶段就构建 mask socket（`finalmask.NewServer`），
            // 失败时错误链直接以 `Failed to start:` 终止启动。这里提前建，文案见
            // `hysteria_server::prebuild_mask_socket`。
            let prebuilt =
                match hysteria_server::prebuild_mask_socket(addr, &settings.udp_layers, &hy_opts)
                    .await
                {
                    Ok(s) => s,
                    Err(inner) => {
                        eprintln!(
                            "Failed to start: app/proxyman/inbound: failed to listen TCP on {} > \
transport/internet: failed to listen on address: {addr} > {inner}",
                            addr.port()
                        );
                        // 官方这里是致命错误（整个进程不启动），且实测退出码是 255
                        // （`os.Exit(-1)`），这里逐一对照。
                        std::process::exit(255);
                    }
                };
            // 官方 hysteria 入站走的是 QUIC（`hub.go` 里自己 set up `quic.Transport`），
            // 没有 `transport/internet/udp` 的 `listening UDP on` 行（批次 436 实测）。
            let hy_opts = hy_opts.clone();
            out.push(tokio::spawn(async move {
                if let Err(e) = hysteria_server::serve_with_socket(
                    addr,
                    settings,
                    hysteria_server::Callbacks {
                        on_tcp: Some(on_tcp),
                        on_udp: Some(on_udp),
                    },
                    prebuilt,
                    &hy_opts,
                )
                .await
                {
                    eprintln!("rxray: hysteria serve {addr}: {e}");
                }
            }));
        }
        other => eprintln!("rxray: inbound protocol '{other}' not implemented, skip {listen}"),
    }
    Ok(out)
}

/// `followRedirect` 的 TCP 目标：Linux 上取 `SO_ORIGINAL_DST`，其它平台按「取不到」处理
/// （官方也只在 Linux 装了这个传输层钩子）。单独抽出来是因为 `as_raw_fd` 是 unix 专属，
/// 内联在分支里会让 Windows 编译不过。
#[cfg(target_os = "linux")]
fn orig_dst_target(c: &tokio::net::TcpStream) -> Option<(String, u16)> {
    use std::os::fd::AsRawFd;
    crate::net::origdst::original_dst(c.as_raw_fd())
        .ok()
        .map(|dst| (dst.ip().to_string(), dst.port()))
}

/// 官方把入站 dispatcher 整个包在 `common/mux.Server` 里：任何入站只要请求目标就是
/// `v1.mux.cool:9527`，这条连接就该交给 mux 会话，而不是当一个普通隧道去拨号。
/// `reply` 是进入 mux 前要先写出的应答（socks 成功应答 / HTTP 200），`pre` 是握手阶段
/// 已经读进缓冲的字节（可能含首段 smux 帧），必须补回再交。
/// 返回 `true` 表示这条连接已被接管，调用方不要再分发。
pub(crate) async fn hand_off_mux<W>(
    client: W,
    peer: Option<std::net::SocketAddr>,
    pre: Vec<u8>,
    reply: Reply,
    in_tag: &str,
    sid: Option<u32>,
) -> bool
where
    W: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use tokio::io::AsyncWriteExt as _;
    let mut client = client;
    let sid = sid.unwrap_or_else(crate::session::new_id);
    // socks 载波：官方 `proxy/socks` 在握手成功后先打请求行，再回成功应答。
    // http 载波没有这一行（它的 `request to Method [CONNECT] …` 已在解析阶段打过）。
    if matches!(reply, Reply::Socks { .. }) {
        crate::log_line(
            crate::LogLevel::Info,
            &format!(
                "[{sid}] proxy/socks: TCP Connect request to tcp:{}:{}",
                crate::mux::MUX_COOL_HOST,
                crate::mux::MUX_COOL_PORT
            ),
        );
    }
    let wrote = match reply {
        Reply::Socks { .. } => socks::reply_ok(&mut client).await.is_ok(),
        Reply::Http200 => client
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .is_ok(),
        Reply::Silent => true,
    };
    if !wrote {
        return true;
    }
    let mux_access = crate::mux::MuxAccess {
        from: peer.map(|p| format!("tcp:{p}")).unwrap_or_default(),
        in_tag: in_tag.to_string(),
        email: None,
        out_tag: crate::logsink::default_out_tag().unwrap_or_else(|| "direct".to_string()),
        sid,
    };
    let stream = crate::trojan_server::Prefixed {
        prefix: pre,
        pos: 0,
        inner: client,
    };
    let _ = crate::mux::serve(stream, None, Some(mux_access), None).await;
    true
}

/// 判断请求目标是否就是 mux 载波地址。
pub(crate) fn is_mux_carrier(host: &str, port: u16) -> bool {
    host == crate::mux::MUX_COOL_HOST && port == crate::mux::MUX_COOL_PORT
}

#[cfg(not(target_os = "linux"))]
fn orig_dst_target(_c: &tokio::net::TcpStream) -> Option<(String, u16)> {
    None
}
